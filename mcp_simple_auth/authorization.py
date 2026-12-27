"""Public authorization contract and fail-closed provider boundary."""
from collections.abc import Awaitable, Callable, Mapping
from contextlib import contextmanager
from functools import cached_property
from contextvars import ContextVar
from dataclasses import dataclass
import inspect
import math
import re
from typing import TYPE_CHECKING, Literal, Protocol, get_args

import anyio

from .audit_ip import current_address
from .providers import Identity, ProviderUnavailable

if TYPE_CHECKING:
    from .rbac import EffectivePermissions

Reason = Literal["denied", "disabled", "missing_permission", "unavailable", "timeout",
                 "provider_error", "unsupported", "constraints"]
PERMISSION = re.compile(r"[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)+")


@dataclass(frozen=True)
class AuthorizationRequest:
    identity: Identity
    permission: str
    module: str | None = None
    feature: str | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    context: Mapping[str, object] | None = None
    discovery: bool = False


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: Reason | None = None
    constraints: Mapping[str, object] | None = None


class AuthorizationProvider(Protocol):
    name: str

    def check(self, request: AuthorizationRequest) -> Decision | Awaitable[Decision]: ...


class SingleAuthorizationProvider:
    name = "single"

    def check(self, request: AuthorizationRequest) -> Decision:
        return Decision(request.identity.provider == "single")


class Authorization:
    """One application policy. The caller must enforce any returned constraints."""

    def __init__(self, provider: AuthorizationProvider, *, timeout: float = 3.0, audit=None):
        self.name = getattr(provider, "name", None)
        if (not isinstance(self.name, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", self.name)
                or not callable(getattr(provider, "check", None))
                or (self.name == "single" and type(provider) is not SingleAuthorizationProvider)
                or not math.isfinite(timeout) or timeout <= 0):
            raise ValueError("Invalid authorization provider or timeout")
        self.provider = provider
        self.timeout = timeout
        self.audit = audit
        self.granular = type(provider) is not SingleAuthorizationProvider

    def deny(self, request: AuthorizationRequest, reason: Reason) -> Decision:
        if self.audit:
            self.audit.record("authorization_denied", request.identity, reason,
                              authorization_provider=self.name, module=request.module,
                              feature=request.feature, permission=request.permission)
        return Decision(False, reason)

    async def check(self, *, identity: Identity, permission: str, module: str | None = None,
                    feature: str | None = None, resource_type: str | None = None,
                    resource_id: str | None = None, context: Mapping[str, object] | None = None,
                    discovery: bool = False, enforce_unconstrained: bool = False) -> Decision:
        req = AuthorizationRequest(identity, permission, module, feature, resource_type, resource_id, context, discovery)
        if not PERMISSION.fullmatch(permission):
            return self.deny(req, "missing_permission")
        try:
            with anyio.fail_after(self.timeout) as scope:
                check = self.provider.check
                if not self.granular or inspect.iscoroutinefunction(check):
                    result = check(req)
                else:
                    result = await anyio.to_thread.run_sync(check, req, abandon_on_cancel=True)
                if inspect.isawaitable(result):
                    result = await result
            # Reject late decisions even if the provider suppressed cancellation.
            if scope.cancel_called or anyio.current_time() >= scope.deadline:
                return self.deny(req, "timeout")
            if (type(result) is not Decision or type(result.allowed) is not bool
                    or (result.reason is not None and (type(result.reason) is not str
                        or result.reason not in get_args(Reason) or result.allowed))
                    or (result.constraints is not None and not isinstance(result.constraints, Mapping))):
                return self.deny(req, "provider_error")
            if not result.allowed:
                return self.deny(req, result.reason or "denied")
            if enforce_unconstrained and result.constraints:
                return self.deny(req, "constraints")
            return result
        except TimeoutError:
            return self.deny(req, "timeout")
        except ProviderUnavailable:
            return self.deny(req, "unavailable")
        except Exception:
            return self.deny(req, "provider_error")


def configured_authorization(auth_settings, authorization_provider=None, authorization_timeout=3.0):
    from .rbac import SQLiteAuthorizationProvider

    if auth_settings.authorization_provider == "sqlite":
        if authorization_provider is not None:
            raise ValueError("SQLite uses the configured application database")
        authorization_provider = SQLiteAuthorizationProvider(auth_settings.db_path)
    elif authorization_provider is None:
        authorization_provider = SingleAuthorizationProvider()
    auth = Authorization(authorization_provider, timeout=authorization_timeout)
    if auth.name != auth_settings.authorization_provider:
        raise ValueError("Authorization provider does not match configuration")
    return auth


@dataclass(frozen=True)
class AuthorizationContext:
    authorization: Authorization
    identity: Identity


class RequestContext:
    """Read-only handle to one authenticated MCP message."""
    __slots__ = ()

    @property
    def identity(self) -> Identity:
        return _bound(self).auth.identity

    @property
    def subject(self) -> str:
        return self.identity.subject

    @property
    def username(self) -> str:
        return self.identity.username

    @property
    def groups(self) -> tuple[str, ...]:
        return self.identity.groups

    @property
    def authentication_provider(self) -> str:
        return self.identity.provider

    @property
    def authorization_provider(self) -> str:
        return _bound(self).auth.authorization.name

    @property
    def mode(self) -> str:
        return "granular" if _bound(self).auth.authorization.granular else "single"

    @property
    def totp_status(self) -> str | None:
        """Account configuration only. No assertion about an OTP challenge."""
        return _bound(self).status

    @property
    def client_ip(self) -> str | None:
        _bound(self)
        return current_address.get().client_ip

    @property
    def peer_ip(self) -> str | None:
        _bound(self)
        return current_address.get().peer_ip

    @property
    def ip_source(self) -> str | None:
        _bound(self)
        return current_address.get().ip_source

    async def effective_permissions(self) -> "EffectivePermissions | None":
        """Return the existing SQLite RBAC snapshot when available."""
        from .rbac import SQLiteAuthorizationProvider
        provider = _bound(self).auth.authorization.provider
        if isinstance(provider, SQLiteAuthorizationProvider):
            result = await anyio.to_thread.run_sync(provider.effective, self.identity)
            _bound(self)
            return result
        return None

    async def has_permission(self, permission: str, *, module: str | None = None,
                             feature: str | None = None, resource_type: str | None = None,
                             resource_id: str | None = None, context: Mapping[str, object] | None = None) -> bool:
        auth = _bound(self).auth
        decision = await auth.authorization.check(
            identity=auth.identity, permission=permission, module=module, feature=feature,
            resource_type=resource_type, resource_id=resource_id, context=context,
            enforce_unconstrained=True)
        _bound(self)
        return decision.allowed

    async def require_permission(self, permission: str, **selectors) -> None:
        if not await self.has_permission(permission, **selectors):
            raise PermissionError("Access denied")


@dataclass
class _Binding:
    auth: AuthorizationContext
    request: RequestContext | None
    read_status: Callable[[str], str | None]

    @cached_property
    def status(self):
        return self.read_status(self.auth.identity.subject)


_current: ContextVar[_Binding] = ContextVar("mcp_authorization")


@contextmanager
def _bind_request(auth: AuthorizationContext, read_status):
    binding = _Binding(auth, RequestContext(), read_status)
    token = _current.set(binding)
    try:
        yield
    finally:
        # Child tasks can retain a copy of the ContextVar after dispatch.
        binding.request = None
        _current.reset(token)


def _bound(request: RequestContext | None = None) -> _Binding:
    binding = _current.get(None)
    if binding is None or binding.request is None or (request is not None and binding.request is not request):
        raise LookupError("No matching active MCP request")
    return binding


def get_request_context() -> RequestContext:
    """Return the current message handle or raise LookupError outside MCP."""
    request = _bound().request
    assert request is not None
    return request


def current_authorization() -> AuthorizationContext:
    """Only available inside an authorized MCP handler."""
    return _bound().auth
