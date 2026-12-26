"""Trusted local maintenance and permission-checked in-process administration."""
from contextlib import closing, contextmanager
from functools import partial
import inspect
from typing import Literal, Protocol, get_args

import anyio

from .authorization import configured_authorization
from .providers import AuthProvider, Identity
from .rbac import RBACAdmin
from .simple_auth_provider import SimpleAuthSettings, SimpleOAuthProvider
from .totp import revoke_subject

UserAction = Literal["get_user", "search_users", "groups", "create_user", "update_user",
                     "delete_user", "enable_user", "disable_user", "set_password"]
PolicyAction = Literal["roles", "assignments", "mappings", "create_role", "rename_role",
                       "delete_role", "assign", "unassign", "map_group", "unmap_group",
                       "rules", "add_rule", "remove_rule", "effective"]


class AuthProviderAdmin(Protocol):
    """Optional extension for a configured authentication provider."""
    admin_capabilities: frozenset[UserAction]

    def admin_execute(self, operation: UserAction, **params): ...


class AuthorizationProviderAdmin(Protocol):
    """Optional extension for an authorization provider or its local RBAC unit."""
    admin_capabilities: frozenset[PolicyAction]

    def admin_execute(self, operation: PolicyAction, **params): ...


_USERS = frozenset(get_args(UserAction))
_POLICY = frozenset(get_args(PolicyAction))
_READ = {"get_user", "search_users", "groups", "roles", "assignments", "mappings",
         "rules", "effective", "totp_status", "audit", "capabilities", "grants"}
_PERMISSIONS = {
    **{op: "admin.users.read" if op in _READ else "admin.users.manage" for op in _USERS},
    **{op: "admin.roles.manage" for op in _POLICY},
    **{op: "admin.permissions.manage" for op in ("rules", "add_rule", "remove_rule", "effective")},
    **{"totp_" + op: "admin.totp.manage" for op in ("status", "enable", "disable", "reset")},
    "revoke": "admin.oauth.revoke", "grants": "admin.oauth.revoke", "audit": "admin.audit.read", "capabilities": "admin.users.read",
}


def _capabilities(backend, allowed):
    caps = getattr(backend, "admin_capabilities", None)
    if not isinstance(caps, frozenset) or not callable(getattr(backend, "admin_execute", None)):
        return frozenset()
    return allowed.intersection(caps)


def _target(params, fallback):
    for key in ("subject", "rule_id", "role", "group", "name", "username"):
        value = params.get(key)
        if type(value) in (str, int) and value != "":
            return str(value)[:256]
    return fallback


def _open(settings, providers):
    if settings.db_path == ":memory:":
        raise ValueError("Administration needs a shared database file")
    return SimpleOAuthProvider(settings, "", "", auth_providers=providers)


def _grants(service, subject):
    if not subject:
        raise ValueError("Missing subject")
    rows = service.db.execute("""
        SELECT namespace, json_extract(value,'$.client_id'), json_extract(value,'$.expires_at')
        FROM oauth_state WHERE namespace IN ('tokens','refresh_tokens','auth_codes')
        AND json_extract(value,'$.subject')=? ORDER BY 3 DESC LIMIT 100
    """, (subject,))
    return [dict(kind=kind, client_id=client, expires_at=expiry) for kind, client, expiry in rows]


class AccountAdmin:
    """Trusted synchronous maintenance. ASGI callers use OperatorAdmin instead."""

    def __init__(self, service: SimpleOAuthProvider):
        self._service = service

    def single_subject(self):
        single = self._service.providers.active.get("single")
        if single is None:
            raise ValueError("Single authentication is inactive")
        return single.identity.subject

    def _apply(self, subject, operation, confirm, identity, actor):
        service = self._service
        if not isinstance(subject, str) or not subject:
            raise ValueError("Invalid subject")
        if operation != "revoke" and (identity is None or identity.subject != subject):
            raise ValueError("Unknown or inactive identity")
        if operation == "totp_status":
            row = service.db.execute("SELECT status FROM totp WHERE account=?", (subject,)).fetchone()
            return row[0] if row else "disabled"
        if confirm is not True:
            raise PermissionError("Explicit confirmation required")
        with service.db:
            service.db.execute("BEGIN IMMEDIATE")
            if operation == "revoke":
                result = revoke_subject(service.db, subject).rowcount
            else:
                result, revoked = service.factor_for(identity).configure(
                    operation.removeprefix("totp_"), confirm=confirm)
                if revoked:
                    service.audit.record("authorization_revoked", actor, module="admin",
                                         feature=operation, target=subject)
            service.audit.record("authorization_revoked" if operation == "revoke" else "admin_changed",
                                 actor, module="admin", feature=operation, target=subject)
            return result

    def _local(self, subject, operation, confirm):
        try:
            if operation not in {"totp_status", "totp_enable", "totp_reset", "totp_disable", "revoke"}:
                raise ValueError("Invalid operation")
            identity = None
            if operation != "revoke":
                identity = anyio.run(self._service.providers.resolve, subject)
            return self._apply(subject, operation, confirm, identity, None)
        except Exception:
            self._service.audit.record("admin_denied", None, "failed", module="admin",
                                       feature=operation if operation in _PERMISSIONS else "unknown",
                                       target=_target({"subject": subject}, "account"))
            raise

    def totp(self, subject: str, operation: str, *, confirm=False):
        return self._local(subject, "totp_" + operation, confirm)

    def revoke(self, subject: str, *, confirm=False) -> int:
        return self._local(subject, "revoke", confirm)


@contextmanager
def account_admin(settings: SimpleAuthSettings, *, auth_providers: tuple[AuthProvider, ...] = ()):
    try:
        anyio.get_current_task()
    except RuntimeError:
        pass
    else:
        raise RuntimeError("Run trusted local maintenance in a worker thread")
    service = _open(settings, auth_providers)
    with closing(service.db):
        yield AccountAdmin(service)


async def _worker(fn, *args, **kwargs):
    return await anyio.to_thread.run_sync(partial(fn, *args, **kwargs))


class OperatorAdmin:
    """The host must supply an authenticated actor, never a caller-selected identity."""

    def __init__(self, settings, *, auth_providers=(), authorization_provider=None, authorization_timeout=3.0):
        self._settings = settings
        self._providers = tuple(auth_providers)
        self._policy = authorization_provider
        self._timeout = authorization_timeout

    async def available(self, service, identity, authorization):
        """Menu discovery only. execute independently enforces every operation."""
        actions = {op: () for op in _PERMISSIONS.keys() - _USERS - _POLICY - {"capabilities"}}
        for name, provider in service.providers.active.items():
            for op in _capabilities(provider, _USERS):
                actions[op] = (*actions.get(op, ()), name)
        backend = RBACAdmin if authorization.name == "sqlite" else authorization.provider
        for op in _capabilities(backend, _POLICY):
            actions[op] = ()
        return {op: providers for op, providers in actions.items()
                if (await authorization.check(identity=identity, permission=_PERMISSIONS[op],
                                              module="admin", feature=op,
                                              enforce_unconstrained=True)).allowed}

    async def execute(self, actor: Identity, operation: str, *, auth_provider=None, confirm=False, **params):
        service = await _worker(_open, self._settings, self._providers)
        operator = None
        reason = "denied"
        action = operation if type(operation) is str and operation in _PERMISSIONS else "unknown"
        target = _target(params, auth_provider if type(auth_provider) is str else "admin")
        try:
            if not isinstance(actor, Identity):
                raise PermissionError("Authenticated operator required")
            operator = await service.providers.resolve(actor.subject, strict=True)
            if operator is None or operator.provider != actor.provider or action == "unknown":
                raise PermissionError("Access denied")
            auth = await _worker(configured_authorization, self._settings, self._policy, self._timeout)
            decision = await auth.check(identity=operator, permission=_PERMISSIONS[action],
                                        module="admin", feature=action, enforce_unconstrained=True)
            if not decision.allowed:
                raise PermissionError("Access denied")
            reason = "failed"
            if action == "capabilities":
                return {"authentication": {name: _capabilities(p, _USERS)
                                           for name, p in service.providers.active.items()},
                        "authorization": _capabilities(RBACAdmin if auth.name == "sqlite"
                                                       else auth.provider, _POLICY)}
            if action in _USERS:
                backend = service.providers.active.get(operator.provider if auth_provider is None else auth_provider)
                supported = _capabilities(backend, _USERS)
            elif action in _POLICY:
                backend = RBACAdmin(service.db, service.audit, operator) if auth.name == "sqlite" else auth.provider
                supported = _capabilities(backend, _POLICY)
            else:
                supported = {action}
            if action not in supported:
                reason = "unsupported"
                raise NotImplementedError("Unsupported administrative operation")
            if action not in _READ and confirm is not True:
                reason = "unconfirmed"
                raise PermissionError("Explicit confirmation required")
            if action == "grants":
                return await _worker(_grants, service, params["subject"])
            if action == "audit":
                limit = params.pop("limit", 20)
                hours = params.pop("hours", 24)
                if type(limit) is not int or not 1 <= limit <= 100 or type(hours) is not int or hours < 1:
                    raise ValueError("Invalid audit range")
                return await _worker(service.audit.read, limit, params.pop("event", None), hours,
                                     subject=params.pop("subject", None), **params)
            if action.startswith("totp_") or action == "revoke" or action == "effective":
                subject = params["subject"]
                identity = None if action == "revoke" else await service.providers.resolve(subject, strict=True)
                if action != "effective":
                    return await _worker(AccountAdmin(service)._apply, subject, action, confirm, identity, operator)
                if identity is None:
                    raise ValueError("Unknown identity")
                params = {"identity": identity}
            if action in _POLICY and auth.name == "sqlite":
                def local():
                    service.db.execute("PRAGMA foreign_keys=ON")
                    with service.db:
                        service.db.execute("BEGIN IMMEDIATE")
                        return backend.admin_execute(action, **params)
                return await _worker(local)
            if action in _USERS and action not in {"create_user", "search_users", "groups"} and "subject" not in params:
                raise ValueError("A canonical subject is required")
            if action in _USERS and "subject" in params:
                subject = params["subject"]
                owner = subject.partition(":")[0] if ":" in subject else "single"
                if owner != backend.name:
                    raise PermissionError("Mismatched identity provider")
            if action in {"search_users", "groups"}:
                limit = params.setdefault("limit", 20)
                if type(limit) is not int or not 1 <= limit <= 100:
                    raise ValueError("Invalid result limit")
            method = backend.admin_execute
            result = (method(action, **params) if inspect.iscoroutinefunction(method)
                      else await _worker(method, action, **params))
            if inspect.isawaitable(result):
                result = await result
            if action in {"search_users", "groups"}:
                result = result[:limit]
                if action == "groups" and not all(type(group) is str for group in result):
                    raise ValueError("Expected group names")
            if action in {"get_user", "search_users"}:
                users = result if action == "search_users" else ([] if result is None else [result])
                if any(type(user) is not Identity or user.provider != backend.name or
                       (action == "get_user" and user.subject != params["subject"]) for user in users):
                    raise ValueError("Invalid provider result")
            if action not in _READ:
                await _worker(service.audit.record, "admin_changed", operator, module="admin",
                              feature=action, target=target)
                return None
            return result
        except Exception:
            await _worker(service.audit.record, "admin_denied", operator, reason,
                          module="admin", feature=action, target=target)
            raise
        finally:
            with anyio.CancelScope(shield=True):
                await _worker(service.db.close)


class AdminLogin:
    """Password and second-factor checks without creating an OAuth grant."""

    def __init__(self, service):
        self.service = service

    def revision(self, subject):
        row = self.service.db.execute("SELECT revision FROM totp WHERE account=?", (subject,)).fetchone()
        return row[0] if row else None

    async def primary(self, form):
        def complete(identity):
            state = self.service.factor_for(identity).state()
            return identity, state.revision, state.status

        return await self.service.authenticate_form(form, form["username"], form["password"], complete)

    def enroll(self, identity, revision):
        with self.service.db:
            self.service.db.execute("BEGIN IMMEDIATE")
            if self.revision(identity.subject) != revision:
                raise PermissionError
            return self.service.factor_for(identity).enrollment_image(
                self.service.settings.totp_issuer, identity.username)

    def verify(self, identity, revision, otp):
        service = self.service
        with service.db:
            service.db.execute("BEGIN IMMEDIATE")
            factor = service.factor_for(identity)
            state = factor.state()
            if state.revision != revision:
                service.audit.record("totp_failed", identity, "invalid_session", module="admin")
                return 403, None
            code = factor.verify(otp, max_attempts=service.settings.totp_max_attempts,
                                 window_seconds=service.settings.totp_window_seconds)
            if code == 200:
                service.audit.record("totp_enrolled" if state.status == "pending" else "totp_success",
                                     identity, module="admin")
            else:
                service.audit.record("totp_failed", identity, "rate_limited" if code == 429 else "invalid_code",
                                     module="admin")
            return code, self.revision(identity.subject)
