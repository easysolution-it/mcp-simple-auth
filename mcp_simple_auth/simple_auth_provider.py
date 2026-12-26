"""
Simple OAuth provider for MCP servers.

This module contains a basic OAuth implementation using configured user credentials
for demonstration purposes. No external authentication provider is required.

NOTE: this is a simplified example for demonstration purposes.
This is not a production-ready implementation.

"""

from contextvars import ContextVar
import hashlib
import unicodedata
import logging
import json
import sqlite3
from pathlib import Path
from collections.abc import MutableMapping
from jinja2 import Environment, PackageLoader
from urllib.parse import urlencode, urlsplit
from cryptography.fernet import InvalidToken
from .totp import Factor
from .audit import AuditLog
from .audit_ip import networks
from .providers import (AuthProvider, Identity, IdentityDisabled, ProviderManager,
                        ProviderUnavailable, SingleProvider)
import secrets
import time

from pydantic import AnyHttpUrl, Field, PrivateAttr, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

logger = logging.getLogger(__name__)


_templates = Environment(loader=PackageLoader("mcp_simple_auth"), autoescape=True)
_login = _templates.get_template("login.html")
_totp = _templates.get_template("totp.html")


class RequestAccess(AccessToken):
    """Fresh per bearer lookup. Private attributes never enter OAuth metadata."""

    _identity: Identity | None = PrivateAttr(default=None)


ACCESS_TTL = 3600
REFRESH_TTL = 30 * 24 * 3600
requested_resource: ContextVar[str | None] = ContextVar("requested_resource", default=None)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class TokenStore:
    """Only digests and non-bearer metadata cross the SQLite boundary."""

    def __init__(self, db, namespace, model):
        self.db = db
        self.namespace = namespace
        self.model = model

    def row(self, grant, pair_id):
        metadata = grant.model_dump(mode="json", exclude={"token"})
        if pair_id is not None:
            metadata["pair_id"] = pair_id
        return self.namespace, token_digest(grant.token), json.dumps(metadata)

    def get(self, token):
        row = self.db.execute(
            "SELECT value FROM oauth_state WHERE namespace=? AND key=?",
            (self.namespace, token_digest(token)),
        ).fetchone()
        if row is None:
            return None
        # The SDK requires the presented bearer in memory, never the digest.
        return self.model.model_validate({**json.loads(row[0]), "token": token})

    def delete(self, token):
        return self.db.execute(
            "DELETE FROM oauth_state WHERE namespace=? AND key=?",
            (self.namespace, token_digest(token)),
        ).rowcount


class SQLiteMapping(MutableMapping):
    """Small persistent mapping for OAuth state."""

    def __init__(self, db, namespace, model=None):
        self.db = db
        self.namespace = namespace
        self.model = model

    def __getitem__(self, key):
        row = self.db.execute(
            "SELECT value FROM oauth_state WHERE namespace=? AND key=?",
            (self.namespace, key),
        ).fetchone()
        if row is None:
            raise KeyError(key)
        return self.model.model_validate_json(row[0]) if self.model else json.loads(row[0])

    def __setitem__(self, key, value):
        data = value.model_dump_json() if self.model else json.dumps(value)
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO oauth_state(namespace,key,value) VALUES(?,?,?)",
                (self.namespace, key, data),
            )

    def __delitem__(self, key):
        with self.db:
            cursor = self.db.execute(
                "DELETE FROM oauth_state WHERE namespace=? AND key=?",
                (self.namespace, key),
            )
            if not cursor.rowcount:
                raise KeyError(key)

    def __iter__(self):
        return iter([row[0] for row in self.db.execute(
            "SELECT key FROM oauth_state WHERE namespace=?", (self.namespace,)
        )])

    def __len__(self):
        return self.db.execute(
            "SELECT COUNT(*) FROM oauth_state WHERE namespace=?", (self.namespace,)
        ).fetchone()[0]


class SimpleAuthSettings(BaseSettings):
    """Simple OAuth settings for demo purposes."""

    model_config = SettingsConfigDict(env_prefix="AUTH_", env_file=".env", extra="ignore")

    providers: str = "single"
    provider_timeout: float = Field(default=3.0, gt=0, allow_inf_nan=False)
    authorization_provider: str = Field(default="single", validation_alias="AUTHORIZATION_PROVIDER")
    username: str | None = Field(default=None, min_length=1)
    password_hash: SecretStr | None = None
    totp_encryption_key: SecretStr | None = None

    single_admin_audit: bool = False
    audit_enabled: bool = Field(default=True, validation_alias="AUDIT_ENABLED")
    audit_log_ip: bool = Field(default=True, validation_alias="AUDIT_LOG_IP")
    trusted_proxies: list[str] = Field(default_factory=list, validation_alias="TRUSTED_PROXIES")

    @field_validator("trusted_proxies")
    @classmethod
    def validate_proxies(cls, values):
        networks(values)
        return values

    audit_retention_days: int = Field(default=30, gt=0, le=2**63 // 86400,
                                      validation_alias="AUDIT_RETENTION_DAYS")

    @field_validator("audit_enabled", "audit_log_ip", mode="before")
    @classmethod
    def validate_audit_enabled(cls, value):
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.lower() in ("true", "false"):
            return value.lower() == "true"
        raise ValueError("Audit flags must be true or false")

    login_account_max_attempts: int = Field(default=5, gt=0)

    def provider_manager(self, external: tuple[AuthProvider, ...] = ()):
        available = list(external)
        if "single" in (part.strip() for part in self.providers.split(",")):
            if not self.username or not self.password_hash:
                raise ValueError("Missing single credentials")
            available.insert(0, SingleProvider(self.username, self.password_hash))
        return ProviderManager(self.providers, available, timeout=self.provider_timeout)

    dev_mode: bool = Field(default=False, validation_alias="DEV_MODE")

    @field_validator("dev_mode", mode="before")
    @classmethod
    def explicit_dev_mode(cls, value):
        return value is True or (isinstance(value, str) and value.strip().lower() == "true")

    totp_issuer: str = Field(default="MCP Simple Auth", validation_alias="TOTP_ISSUER")

    @field_validator("totp_issuer")
    @classmethod
    def validate_totp_issuer(cls, value: str) -> str:
        if not value.strip() or ":" in value or any(unicodedata.category(c) == "Cc" for c in value):
            raise ValueError("TOTP_ISSUER must be nonblank and contain no colons or control characters")
        return value

    server_name: str = "MCP Resource Server"
    server_version: str = ""
    server_instructions: str = "MCP server with direct OAuth token verification"
    allowed_hosts: list[str] | None = None
    allowed_origins: list[str] | None = None
    allow_loopback: bool = True

    login_max_attempts: int = Field(default=5, gt=0)
    login_window_seconds: int = Field(default=300, gt=0)
    totp_max_attempts: int = Field(default=5, gt=0)
    totp_window_seconds: int = Field(default=300, gt=0)

    # MCP OAuth scope
    mcp_scope: str = "user"
    db_path: str = "auth.db"


class SimpleOAuthProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    """
    Simple OAuth provider for demo purposes.

    This provider handles the OAuth flow by:
    1. Providing a simple login form for demo credentials
    2. Issuing MCP tokens after successful authentication
    3. Maintaining token state for direct verification
    """

    def __init__(self, settings: SimpleAuthSettings, auth_callback_url: str, server_url: str, *, auth_providers: tuple[AuthProvider, ...] = ()):
        self.settings = settings
        self.providers = settings.provider_manager(auth_providers)
        self.auth_callback_url = auth_callback_url
        self.server_url = server_url
        self.resource_url: str | None = None
        if settings.db_path != ":memory:":
            Path(settings.db_path).parent.mkdir(parents=True, exist_ok=True)
        # Single ASGI worker; synchronous database operations do not span awaits.
        self.db = sqlite3.connect(settings.db_path, check_same_thread=False)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS oauth_state ("
                "namespace TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, "
                "PRIMARY KEY(namespace,key))"
            )
            self.db.execute("CREATE TABLE IF NOT EXISTS login_failures (timestamp REAL NOT NULL)")
            # Older versions allowed ':' in the raw single username. Do not
            # reinterpret such an owner as a plugin account on upgrade.
            self.db.execute("CREATE TABLE IF NOT EXISTS auth_schema (migration TEXT PRIMARY KEY)")
            if not self.db.execute("SELECT 1 FROM auth_schema WHERE migration='subject_v1'").fetchone():
                legacy = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='totp'").fetchone()
                if legacy and self.db.execute("SELECT 1 FROM totp WHERE instr(account, ':') > 0").fetchone():
                    raise ValueError("Migrate legacy colon-containing accounts before startup")
                self.db.execute("INSERT INTO auth_schema VALUES ('subject_v1')")
            if "bucket" not in {r[1] for r in self.db.execute("PRAGMA table_info(login_failures)")}:
                self.db.execute("ALTER TABLE login_failures ADD COLUMN bucket TEXT")
            single = self.providers.active.get("single")
            owner = single.bind(self.db) if single else None
        self.audit = AuditLog(self.db, self.providers, settings.audit_enabled, settings.audit_retention_days)
        self.clients = SQLiteMapping(self.db, "clients", OAuthClientInformationFull)
        self.auth_codes = SQLiteMapping(self.db, "auth_codes", AuthorizationCode)
        self.tokens = TokenStore(self.db, "tokens", RequestAccess)
        self.refresh_tokens = TokenStore(self.db, "refresh_tokens", RefreshToken)
        self.state_mapping = SQLiteMapping(self.db, "state_mapping")
        Factor(self.db, owner, settings.totp_encryption_key)
        self.pending = SQLiteMapping(self.db, "totp_pending")

    def factor_for(self, identity: Identity):
        return Factor(self.db, identity.subject, self.settings.totp_encryption_key)

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        """Get OAuth client information."""
        return self.clients.get(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull):
        """Register a new OAuth client."""
        if not client_info.client_id:
            raise ValueError("No client_id provided")
        self.clients[client_info.client_id] = client_info

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        """Generate an authorization URL for simple login flow."""
        state = secrets.token_hex(32)

        # Store state mapping for callback
        self.state_mapping[state] = {
            "client_state": params.state,
            "expires_at": time.time() + 300,
            "redirect_uri": str(params.redirect_uri),
            "code_challenge": params.code_challenge,
            "redirect_uri_provided_explicitly": str(params.redirect_uri_provided_explicitly),
            "client_id": client.client_id,
            "resource": params.resource,  # RFC 8707
        }

        # Build simple login URL that points to login page
        auth_url = f"{self.auth_callback_url}?{urlencode({'state': state})}"

        return auth_url

    async def get_login_page(self, state: str) -> HTMLResponse:
        """Generate login page HTML for the given state."""
        if state not in self.state_mapping or self.state_mapping[state]["expires_at"] < time.time():
            raise HTTPException(400, "Invalid or expired login state")

        html_content = _login.render(action=self.server_url.rstrip("/") + "/login/callback",
                                     providers=self.providers.configured, state=state)
        response = HTMLResponse(html_content, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
        self._cookie(response, "login", state)
        return response

    def _cookie(self, response, name, value):
        response.set_cookie(name, value, max_age=300, httponly=True, samesite="strict",
                            secure=self.server_url.startswith("https://"),
                            path=urlsplit(self.server_url).path.rstrip("/") + "/login")

    def _consume(self, mapping, state):
        data = mapping.get(state)
        if not data or data["expires_at"] <= time.time():
            raise HTTPException(400, "Invalid or expired login")
        self.db.execute("DELETE FROM oauth_state WHERE namespace=? AND key=?", (mapping.namespace, state))
        return data

    def _challenge(self, data, identity: Identity, owner):
        state = secrets.token_urlsafe(32)
        binding = secrets.token_urlsafe(32)
        factor = owner.state()
        image = None
        if factor.status == "pending":
            image = owner.enrollment_image(self.settings.totp_issuer, identity.username)
        data.update(username=identity.subject, revision=factor.revision, binding=hashlib.sha256(binding.encode()).hexdigest())
        self.db.execute("INSERT INTO oauth_state VALUES(?,?,?)", ("totp_pending", state, json.dumps(data)))
        html = _totp.render(action=self.server_url.rstrip("/") + "/login/totp", image=image, state=state)
        response = HTMLResponse(html, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                                "Content-Security-Policy": "default-src 'none'; img-src data:; base-uri 'none'; frame-ancestors 'none'"})
        self._cookie(response, "factor", binding)
        return response

    async def verify_factor(self, request: Request) -> Response:
        form = await request.form()
        state, otp = form.get("state"), form.get("otp")
        if not isinstance(state, str) or not isinstance(otp, str):
            self.audit.record("totp_failed", reason="invalid_session")
            raise HTTPException(400, "Missing verification fields")
        binding = hashlib.sha256(request.cookies.get("factor", "").encode()).hexdigest()
        try:
            pending = self.pending.get(state)
            if not pending or pending["expires_at"] <= time.time():
                raise HTTPException(400, "Invalid or expired login")
            identity = await self.providers.resolve(pending["username"], strict=True)
            if identity is None:
                raise HTTPException(403, "Invalid login session")
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                data = self._consume(self.pending, state)
                if data["username"] != identity.subject:
                    raise HTTPException(403, "Invalid login session")
                owner = self.factor_for(identity)
                if (owner.account != data["username"]
                        or data.get("revision") != owner.state().revision
                        or not secrets.compare_digest(binding, data["binding"])):
                    raise HTTPException(403, "Invalid login session")
                enrolling = owner.state().status == "pending"
                status = owner.verify(
                    otp, max_attempts=self.settings.totp_max_attempts,
                    window_seconds=self.settings.totp_window_seconds,
                )
                if status == 200:
                    response = self._finish(data, identity)
                    self.audit.record("totp_enrolled" if enrolling else "totp_success", identity)
                    return response
                self.audit.record("totp_failed", identity, "rate_limited" if status == 429 else "invalid_code")
        except HTTPException:
            self.audit.record("totp_failed", reason="invalid_session")
            raise
        except IdentityDisabled:
            self.audit.record("totp_failed", reason="invalid_session")
            raise HTTPException(403, "Invalid login session") from None
        except (ProviderUnavailable, InvalidToken, ValueError):
            self.audit.record("totp_failed", reason="unavailable")
            raise HTTPException(503, "Verification unavailable") from None
        except sqlite3.Error:
            raise HTTPException(503, "Verification unavailable") from None
        # The transaction must commit before returning an authentication error.
        raise HTTPException(status, "Verification failed. Restart sign-in.")

    def _login_blocked(self, timestamp: float, bucket: str) -> bool:
        total, local = self.db.execute(
            "SELECT count(*), count(CASE WHEN bucket=? THEN 1 END) FROM login_failures WHERE timestamp > ?",
            (bucket, timestamp - self.settings.login_window_seconds)).fetchone()
        return total >= self.settings.login_max_attempts or local >= self.settings.login_account_max_attempts

    async def handle_login_callback(self, request: Request) -> Response:
        """Handle login form submission callback."""
        form = await request.form()
        username = form.get("username")
        password = form.get("password")
        state = form.get("state")

        if not username or not password or not state:
            raise HTTPException(400, "Missing username, password, or state parameter")

        # Ensure we have strings, not UploadFile objects
        if not isinstance(username, str) or not isinstance(password, str) or not isinstance(state, str):
            raise HTTPException(400, "Invalid parameter types")

        if state not in self.state_mapping:
            raise HTTPException(400, "Invalid login")
        def complete(identity):
            data = self._consume(self.state_mapping, state)
            owner = self.factor_for(identity)
            if owner.state().status != "disabled":
                if not secrets.compare_digest(request.cookies.get("login", "").encode(), state.encode()):
                    raise HTTPException(403, "Invalid login session")
                try:
                    return self._challenge(data, identity, owner)
                except (InvalidToken, ValueError, sqlite3.Error):
                    raise HTTPException(503, "Enrollment unavailable") from None
            return self._finish(data, identity)

        return await self.authenticate_form(form, username, password, complete)

    async def authenticate_form(self, form, username, password, complete):
        """Share provider validation and throttling. Complete synchronously under the writer lock."""
        # Skip expensive hashing while blocked. Recheck under the SQLite writer
        # lock after the await so concurrent requests cannot exceed the limit.
        selected = form.get("provider", self.providers.configured[0] if len(self.providers.active) == 1 else None)
        if not isinstance(selected, str) or selected not in self.providers.active or len(form.getlist("provider")) > 1:
            raise HTTPException(400, "Invalid provider")
        bucket = hashlib.sha256(f"{selected}:{username.strip().casefold()}".encode()).hexdigest()
        if self._login_blocked(time.time(), bucket):
            self.audit.record("login_failed", reason="rate_limited")
            return Response("Too many login attempts", status_code=429)
        failure = "invalid_credentials"
        try:
            identity = await self.providers.authenticate(username, password, provider=selected)
        except IdentityDisabled:
            identity = None
            failure = "disabled"
        except ProviderUnavailable:
            self.audit.record("login_failed", reason="unavailable")
            return Response("Authentication unavailable", status_code=503)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            timestamp = time.time()
            self.db.execute("DELETE FROM login_failures WHERE timestamp <= ?",
                            (timestamp - self.settings.login_window_seconds,))
            if self._login_blocked(timestamp, bucket):
                self.audit.record("login_failed", reason="rate_limited")
                return Response("Too many login attempts", status_code=429)
            if identity is None:
                self.db.execute("INSERT INTO login_failures(timestamp,bucket) VALUES (?,?)", (timestamp,bucket))
                self.audit.record("login_failed", reason=failure)
                if failure == "disabled":
                    return Response("Account disabled", status_code=403)
                return Response("Invalid credentials", status_code=401)
            return complete(identity)

    def _finish(self, state_data, identity: Identity):
        redirect_uri = state_data["redirect_uri"]
        code_challenge = state_data["code_challenge"]
        redirect_uri_provided_explicitly = state_data["redirect_uri_provided_explicitly"] == "True"
        client_id = state_data["client_id"]
        resource = state_data.get("resource")  # RFC 8707

        # These are required values from our own state mapping
        assert redirect_uri is not None
        assert code_challenge is not None
        assert client_id is not None

        # Create MCP authorization code
        new_code = f"mcp_{secrets.token_hex(16)}"
        auth_code = AuthorizationCode(
            code=new_code,
            client_id=client_id,
            redirect_uri=AnyHttpUrl(redirect_uri),
            redirect_uri_provided_explicitly=redirect_uri_provided_explicitly,
            expires_at=time.time() + 300,
            scopes=[self.settings.mcp_scope],
            code_challenge=code_challenge,
            resource=resource,  # RFC 8707
            subject=identity.subject,
        )
        self.db.execute("INSERT INTO oauth_state VALUES(?,?,?)", ("auth_codes", new_code, auth_code.model_dump_json()))
        location = construct_redirect_uri(redirect_uri, code=new_code, state=state_data["client_state"])
        return RedirectResponse(location, status_code=302, headers={"Cache-Control": "no-store"})

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        """Load an authorization code."""
        return self.auth_codes.get(authorization_code)

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        return await self._exchange(client, self.auth_codes, authorization_code.code, authorization_code.scopes)

    async def _exchange(self, client: OAuthClientInformationFull, source: SQLiteMapping | TokenStore,
                  key: str, scopes: list[str]) -> OAuthToken:
        candidate = source.get(key)
        identity = await self.providers.resolve(candidate.subject) if candidate else None
        if identity is None:
            raise TokenError("invalid_grant")
        # Acquire the writer lock before re-reading the grant. Two callers may
        # both have passed the SDK checks before either reaches this point.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            grant = source.get(key)
            now = int(time.time())
            resource = requested_resource.get()
            if (not grant or grant.client_id != client.client_id or not grant.expires_at
                    or grant.expires_at <= time.time() or not grant.resource
                    or (self.resource_url is not None and grant.resource != self.resource_url)
                    or (resource is not None and resource != grant.resource)
                    or grant.subject != identity.subject):
                raise TokenError("invalid_grant")
            if scopes != grant.scopes or scopes != [self.settings.mcp_scope]:
                raise TokenError("invalid_scope")

            binding = dict(client_id=grant.client_id, subject=grant.subject,
                           resource=grant.resource, scopes=grant.scopes)
            access = AccessToken(token=secrets.token_urlsafe(32), expires_at=now + ACCESS_TTL, **binding)
            refresh = RefreshToken(token=secrets.token_urlsafe(32), expires_at=now + REFRESH_TTL, **binding)
            result = OAuthToken(access_token=access.token, refresh_token=refresh.token,
                                token_type="Bearer", expires_in=ACCESS_TTL, scope=" ".join(scopes))

            pair_id = secrets.token_hex(16) if self.settings.dev_mode else None
            if isinstance(source, TokenStore):
                source.delete(key)
            else:
                self.db.execute("DELETE FROM oauth_state WHERE namespace=? AND key=?", (source.namespace, key))
            self.db.executemany(
                "INSERT INTO oauth_state(namespace,key,value) VALUES(?,?,?)",
                [self.tokens.row(access, pair_id), self.refresh_tokens.row(refresh, pair_id)],
            )
            event = "refresh_success" if source is self.refresh_tokens else "login_success"
            self.audit.record(event, identity)
            return result

    async def load_access_token(self, token: str) -> RequestAccess | None:
        """Load and validate an access token."""
        access_token = self.tokens.get(token)
        if not access_token:
            return None

        # Check if expired
        if access_token.expires_at and access_token.expires_at < time.time():
            with self.db:
                self.tokens.delete(token)
            return None

        identity = await self.providers.resolve(access_token.subject)
        if identity is None:
            return None
        # A concurrent administrator may have revoked the token during resolution.
        if self.tokens.get(token) != access_token or (access_token.expires_at and access_token.expires_at <= time.time()):
            return None
        access_token._identity = identity
        return access_token

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        grant = self.refresh_tokens.get(refresh_token)
        if grant and grant.client_id == client.client_id and grant.expires_at and grant.expires_at > time.time() and await self.providers.resolve(grant.subject):
            return grant
        return None

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        return await self._exchange(client, self.refresh_tokens, refresh_token.token, scopes)

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        mapping = self.refresh_tokens if isinstance(token, RefreshToken) else self.tokens
        identity = await self.providers.resolve(token.subject)
        with self.db:
            if mapping.delete(token.token):
                self.audit.record("authorization_revoked", identity)
