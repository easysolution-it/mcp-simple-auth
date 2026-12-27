"""Primary credentials and identity resolution. OAuth and TOTP live elsewhere."""

import inspect
import re
import secrets
from collections.abc import Awaitable
from dataclasses import dataclass
from typing import Protocol

from anyio import current_time, fail_after, to_thread

from pydantic import SecretStr

from .passwords import verify_password


@dataclass(frozen=True)
class Identity:
    provider: str
    username: str

    user_id: str | None = None
    groups: tuple[str, ...] = ()

    def __post_init__(self):
        if not isinstance(self.groups, tuple) or any(not isinstance(g, str) or not g for g in self.groups):
            raise ValueError("Expected a tuple of provider group names")
        if not self.username or not isinstance(self.username, str):
            raise ValueError("Missing canonical username")
        if self.provider == "single":
            if ":" in self.username or (self.user_id is not None and (not self.user_id or ":" in self.user_id)):
                raise ValueError("Reserved subject namespace")
        elif not isinstance(self.user_id, str) or not re.fullmatch(
            r"[A-Za-z0-9._~-]{1,128}", self.user_id
        ):
            raise ValueError("A stable opaque user_id is required")

    @property
    def subject(self) -> str:
        # Preserve the original OAuth subject and encrypted TOTP owner for single.
        return (
            (self.user_id or self.username)
            if self.provider == "single"
            else f"{self.provider}:{self.user_id}"
        )


class IdentityDisabled(Exception):
    """The provider has disabled this identity."""


class ProviderUnavailable(Exception):
    """The provider cannot safely determine the authentication result."""


Result = Identity | None
ProviderResult = Result | Awaitable[Result]


class AuthProvider(Protocol):
    """Trusted adapter with a unique, immutable lower-case name.

    Return None for invalid credentials or an unknown subject. Raise
    IdentityDisabled for inactive accounts, ProviderUnavailable on outages.
    Implementations can be asynchronous or thread-safe synchronous methods.
    """

    name: str

    def authenticate(self, username: str, password: str) -> ProviderResult:
        """Verify credentials and return an active identity with an immutable ID."""
        ...

    def resolve(self, subject: str) -> ProviderResult:
        """Recheck the full provider-qualified subject without a password."""
        ...


async def _invoke(timeout: float, method, *args) -> Result:
    try:
        with fail_after(timeout) as scope:
            if inspect.iscoroutinefunction(method):
                result = await method(*args)
            else:
                result = await to_thread.run_sync(method, *args, abandon_on_cancel=True)
                if inspect.isawaitable(result):
                    result = await result
        # A coroutine can finish late without reaching a cancellation checkpoint.
        if scope.cancel_called or current_time() >= scope.deadline:
            raise ProviderUnavailable()
        if result is not None and type(result) is not Identity:
            raise ProviderUnavailable()
        return result
    except IdentityDisabled:
        raise IdentityDisabled() from None
    except Exception:
        raise ProviderUnavailable() from None


class SingleProvider:
    admin_capabilities = frozenset({"get_user", "search_users"})

    def admin_execute(self, operation, **params):
        if operation == "get_user":
            return self.resolve(params["subject"])
        if operation == "search_users":
            query = params.get("query", "").casefold()
            return [self.identity] if query in self.identity.username.casefold() else []
        raise NotImplementedError(operation)

    name = "single"

    def __init__(self, username: str, password_hash: SecretStr):
        self.identity = Identity(self.name, username)
        self._password_hash = password_hash

    def bind(self, db) -> str:
        # One permanent owner per database. Login renames do not re-key grants.
        db.execute("CREATE TABLE IF NOT EXISTS single_owner (id INTEGER PRIMARY KEY CHECK(id=1), subject TEXT NOT NULL)")
        db.execute("INSERT OR IGNORE INTO single_owner VALUES (1, ?)", (self.identity.username,))
        subject = db.execute("SELECT subject FROM single_owner WHERE id=1").fetchone()[0]
        self.identity = Identity(self.name, self.identity.username, subject)
        return subject

    def resolve(self, subject: str) -> Identity | None:
        return (
            self.identity
            if secrets.compare_digest(subject.encode(), self.identity.subject.encode())
            else None
        )

    def authenticate(self, username: str, password: str) -> Identity | None:
        identity = self.identity if secrets.compare_digest(username.encode(), self.identity.username.encode()) else None
        if (
            verify_password(password, self._password_hash.get_secret_value())
            and identity
        ):
            return identity
        return None


class ProviderManager:
    def __init__(self, configured: str, available: list[AuthProvider], *, timeout: float = 3.0):
        self.timeout = timeout
        registry = {provider.name: provider for provider in available}
        if len(registry) != len(available) or any(
            not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name)
            or (name == "single" and type(item) is not SingleProvider)
            or not callable(getattr(item, "authenticate", None))
            or not callable(getattr(item, "resolve", None))
            for name, item in registry.items()
        ):
            raise ValueError("Invalid or duplicate provider")
        names = tuple(name.strip() for name in configured.split(","))
        if len(set(names)) != len(names) or any(
            not name or name not in registry for name in names
        ):
            raise ValueError("Invalid or duplicate AUTH_PROVIDERS entry")
        self.implemented = tuple(registry)
        self.configured = names
        self.active = {name: registry[name] for name in names}

    async def resolve(self, subject: str | None, *, strict: bool = False) -> Result:
        if not subject:
            return None
        name = subject.partition(":")[0] if ":" in subject else "single"
        backend = self.active.get(name)
        if not backend:
            return None
        try:
            result = await _invoke(self.timeout, backend.resolve, subject)
            if result and (result.provider != name or result.subject != subject):
                raise ProviderUnavailable()
            return result
        except (IdentityDisabled, ProviderUnavailable):
            if strict:
                raise
            return None

    async def authenticate(self, username: str, password: str, *, provider: str) -> Result:
        backend = self.active.get(provider)
        if not backend:
            return None
        identity = await _invoke(self.timeout, backend.authenticate, username, password)
        if identity is None:
            return None
        if identity.provider != provider:
            raise ProviderUnavailable()
        active = await self.resolve(identity.subject, strict=True)
        if active is None:
            raise IdentityDisabled()
        return active
