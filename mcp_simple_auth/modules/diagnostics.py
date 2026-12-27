"""Read-only, per-request OAuth diagnostics for the unified server."""
from datetime import datetime, timezone
from importlib.metadata import version
import os
from pathlib import Path
import platform
import time
from typing import Annotated

from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.mcpserver import Context, MCPServer
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field, model_serializer

from . import _admin_diagnostics
from ..rbac import Rule

from ..audit import Event
from ..authorization import current_authorization, get_request_context
from ..simple_auth_provider import ACCESS_TTL, SimpleOAuthProvider, token_digest


class AuditResult(BaseModel):
    enabled: bool
    events: list[dict[str, str | None]]


class TokenInfo(BaseModel):
    server_time: str
    access_token_issued_at: str | None
    access_token_expires_at: str | None
    access_token_remaining_seconds: int | None
    refresh_token_expires_at: str | None
    refresh_token_remaining_seconds: int | None
    totp_enabled: bool | None


def utc(timestamp: int) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


class AuthInfo(BaseModel):
    subject: str
    provider: str
    username: str
    totp_enabled: bool


class AuthorizationInfo(BaseModel):
    subject: str
    authentication_provider: str
    authorization_provider: str
    mode: str
    effective_permissions: list[str] | None
    assigned_roles: list[str] | None = None
    effective_roles: list[str] | None = None
    denials: list[str] | None = None
    wildcard_grants: list[str] | None = None
    conditional_rules: list[Rule] | None = None

    @model_serializer(mode="wrap")
    def omit_rbac_fields(self, handler):
        result = handler(self)
        return {k: v for k, v in result.items() if v is not None or k == "effective_permissions"}


class ProvidersInfo(BaseModel):
    implemented: list[str]
    configured: list[str]
    active: list[str]


class ServerInfo(BaseModel):
    modules: list[str]
    app_version: str
    python_version: str
    mcp_sdk_version: str
    uptime_seconds: int


def process_uptime() -> int:
    # Linux process start time (field 22) uses clock ticks since boot.
    stat = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()
    started = int(stat[19]) / os.sysconf("SC_CLK_TCK")
    return max(0, int(time.clock_gettime(time.CLOCK_BOOTTIME) - started))


class DiagnosticsModule:
    id = "diagnostics"
    permissions = {
        **_admin_diagnostics.PERMISSIONS,
        "get_authorization_info": "diagnostics.authorization.read",
        "get_token_info": "diagnostics.token.read",
        "get_auth_info": "diagnostics.auth.read",
        "get_providers": "diagnostics.providers.read",
        "get_server_info": "diagnostics.server.read",
        "get_audit_log": "diagnostics.audit.read",
    }

    def __init__(self):
        self._provider: SimpleOAuthProvider | None = None
        self._active: tuple[str, ...] = ()

    def _bind(self, provider: SimpleOAuthProvider, active: tuple[str, ...], guard, security, web):
        # A caller may reuse the same module instance across independent apps.
        bound = DiagnosticsModule()
        bound._provider = provider
        bound._active = active
        bound._admin = (guard, security, web)
        return bound

    def register(self, server: MCPServer) -> None:
        if self._provider is None or not self._provider.settings.dev_mode:
            raise ValueError("Diagnostics require create_app and development mode")
        _register(server, self._provider, self._active, *self._admin)


def _register(server: MCPServer, provider: SimpleOAuthProvider, active: tuple[str, ...], guard, security, web) -> None:
    annotations = ToolAnnotations(read_only_hint=True, open_world_hint=False)

    def authenticated(ctx: Context):
        # Use the verified identity bound by this message’s policy middleware.
        request = ctx.request_context.request
        user = request.scope.get("user") if request is not None else None
        if not isinstance(user, AuthenticatedUser):
            raise ValueError("Authentication required")
        access = user.access_token
        identity = current_authorization().identity
        if identity.subject != access.subject:
            raise ValueError("Unknown authorization")
        return access, identity

    @server.tool(annotations=annotations)
    async def get_audit_log(
        ctx: Context,
        limit: Annotated[int, Field(strict=True, ge=1, le=100)] = 20,
        event: Event | None = None,
        hours: Annotated[int, Field(strict=True, ge=1)] = 24,
        ip: str | None = None,
    ) -> AuditResult:
        """List recent access events, newest first. Scope depends on the configured single audit policy."""
        _, identity = authenticated(ctx)
        global_view = identity.provider == "single" and provider.settings.single_admin_audit
        subject = None if global_view else identity.subject
        return AuditResult(**provider.audit.read(limit, event, hours, subject=subject, ip=ip))

    @server.tool(annotations=annotations)
    async def get_auth_info(ctx: Context) -> AuthInfo:
        """Show the current user's sign-in provider, username and TOTP status."""
        _, identity = authenticated(ctx)
        status = get_request_context().totp_status
        if status is None:
            raise ValueError("Unknown account")
        return AuthInfo(subject=identity.subject, provider=identity.provider, username=identity.username, totp_enabled=status == "enabled")

    @server.tool(annotations=annotations)
    async def get_authorization_info(ctx: Context) -> AuthorizationInfo:
        """Show this caller's authorization mode and enumerable permissions."""
        _, identity = authenticated(ctx)
        request = get_request_context()
        snapshot = await request.effective_permissions()
        details = snapshot.model_dump() if snapshot is not None else {
            "effective_permissions": ["*"] if request.mode == "single" else None}
        return AuthorizationInfo(subject=identity.subject, authentication_provider=identity.provider,
                                 authorization_provider=request.authorization_provider,
                                 mode=request.mode, **details)

    @server.tool(annotations=annotations)
    async def get_providers(ctx: Context) -> ProvidersInfo:
        """List implemented, configured and active authentication providers."""
        authenticated(ctx)
        manager = provider.providers
        return ProvidersInfo(implemented=list(manager.implemented), configured=list(manager.configured),
                             active=list(manager.active))

    @server.tool(annotations=annotations)
    async def get_server_info(ctx: Context) -> ServerInfo:
        """Show software versions and process uptime in whole seconds."""
        authenticated(ctx)
        request = get_request_context()
        visible = [name for name in active if await request.has_permission(name + ".access", module=name)]
        return ServerInfo(modules=visible, app_version=version("mcp-simple-auth"), python_version=platform.python_version(),
                          mcp_sdk_version=version("mcp"), uptime_seconds=process_uptime())

    @server.tool(annotations=annotations)
    async def get_token_info(ctx: Context) -> TokenInfo:
        """Show UTC expiry and TOTP status for the current authenticated request."""
        access, _ = authenticated(ctx)
        # A single snapshot, without loading token values or encrypted TOTP data.
        # Missing pair IDs (legacy grants), rotated pairs and duplicates yield null.
        row = provider.db.execute("""
            SELECT t.status, CASE WHEN count(r.key) = 1 THEN max(json_extract(r.value, '$.expires_at')) END
            FROM oauth_state AS a
            LEFT JOIN totp AS t ON t.account = json_extract(a.value, '$.subject')
            LEFT JOIN oauth_state AS r ON r.namespace = 'refresh_tokens'
              AND json_extract(r.value, '$.pair_id') = json_extract(a.value, '$.pair_id')
              AND json_extract(r.value, '$.client_id') = json_extract(a.value, '$.client_id')
              AND json_extract(r.value, '$.subject') = t.account
              AND json_extract(r.value, '$.resource') = json_extract(a.value, '$.resource')
              AND json_extract(r.value, '$.scopes') = json_extract(a.value, '$.scopes')
            WHERE a.namespace = 'tokens' AND a.key = ?
              AND json_extract(a.value, '$.client_id') = ?
              AND json_extract(a.value, '$.subject') = ?
            GROUP BY a.key, t.status
        """, (token_digest(access.token), access.client_id, access.subject)).fetchone()
        if row is None:
            raise ValueError("Authorization unavailable")
        status, refresh = row
        now = int(time.time())
        expiry = access.expires_at
        return TokenInfo(
            server_time=utc(now),
            access_token_issued_at=utc(expiry - ACCESS_TTL) if expiry is not None else None,
            access_token_expires_at=utc(expiry) if expiry is not None else None,
            access_token_remaining_seconds=max(0, expiry - now) if expiry is not None else None,
            refresh_token_expires_at=utc(refresh) if refresh is not None else None,
            refresh_token_remaining_seconds=max(0, refresh - now) if refresh is not None else None,
            totp_enabled=status == "enabled" if status is not None else None,
        )

    _admin_diagnostics.register(server, annotations, authenticated, provider, active, guard, security, web)
