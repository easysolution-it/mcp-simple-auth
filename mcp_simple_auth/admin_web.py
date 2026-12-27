"""Optional single-worker administration console. No OAuth transport endpoints."""
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
import sqlite3
import json
from datetime import datetime, timezone
from typing import get_args
from importlib.metadata import version
import re
import secrets
from time import monotonic
from urllib.parse import parse_qsl, urlsplit

from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.datastructures import FormData
from starlette.exceptions import HTTPException
from starlette.responses import HTMLResponse, Response
from starlette.routing import Route

from .admin import AdminLogin, OperatorAdmin, _open, _READ, _PERMISSIONS
from .audit import Event
from .audit_ip import AuditIPMiddleware
from .authorization import AuthorizationRequest, configured_authorization
from .providers import Identity
from .rbac import EffectivePermissions, Rule
from .simple_auth_provider import _templates
from .transport import AuthorityGuard, policy

_SECTIONS = {
    "Users": {"search_users": "query? limit?", "get_user": "subject",
              "create_user": "username password", "update_user": "subject username",
              "enable_user": "subject", "disable_user": "subject", "set_password": "subject password",
              "delete_user": "subject"},
    "TOTP": {f"totp_{op}": "subject" for op in ("status", "enable", "reset", "disable")},
    "OAuth": {"grants": "subject", "revoke": "subject"},
    "Groups": {"groups": "limit?", "mappings": "provider", "map_group": "provider external group",
               "unmap_group": "provider external group"},
    "Roles": {"roles": "", "create_role": "name", "rename_role": "name new_name", "delete_role": "name",
              "assignments": "subject? group?", "assign": "role subject? group?", "unassign": "role subject? group?"},
    "Permissions": {"rules": "role? subject? group?", "add_rule": "role? subject? group? rule",
                    "remove_rule": "rule_id", "effective": "subject"},
    "Audit": {"audit": "subject? event? hours? ip? limit?"},
}
_TITLES = {
    "search_users": "Find Users", "get_user": "View User Details", "groups": "List External Groups",
    "create_user": "Create User", "update_user": "Rename User", "enable_user": "Enable Account",
    "disable_user": "Disable Account", "set_password": "Replace User Password", "delete_user": "Delete Account",
    "totp_status": "View TOTP Status", "totp_enable": "Enable TOTP Enrollment",
    "totp_reset": "Reset TOTP Enrollment", "totp_disable": "Disable TOTP",
    "grants": "View OAuth Grants", "revoke": "Revoke All User Grants",
    "roles": "Available Roles", "create_role": "Create Role", "rename_role": "Rename Role",
    "delete_role": "Delete Role", "assignments": "Current Role Assignments",
    "assign": "Assign Roles to Users or Groups", "unassign": "Remove Role Assignment",
    "mappings": "Current Group Mappings", "map_group": "Map External Groups to Local Groups",
    "unmap_group": "Remove Group Mapping", "rules": "View Direct Permission Rules",
    "add_rule": "Manage Role and User Permissions", "remove_rule": "Remove Permission Rule",
    "effective": "View Effective User Permissions", "audit": "Filter Audit Events",
}
_FIELDS = {op: fields.split() for section in _SECTIONS.values() for op, fields in section.items()}
_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "same-origin",
            "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"}
_TEMPLATE = _templates.get_template("admin.html")


@dataclass(frozen=True)
class AdminWebConfig:
    path: str = "/admin"
    session_seconds: int = 1800

    def __post_init__(self):
        if not re.fullmatch(r"(/[A-Za-z0-9_-]+)+", self.path):
            raise ValueError("Invalid console path")
        if type(self.session_seconds) is not int or self.session_seconds <= 0:
            raise ValueError("Invalid session lifetime")


@dataclass
class _Session:
    expires: float
    stage: str
    subject: str | None = None
    revision: int | None = None
    csrf: str = field(default_factory=lambda: secrets.token_urlsafe(32))


class FormError(ValueError):
    pass


def _rule(form):
    permission = form.get("permission")
    if permission == "custom":
        permission = form.get("custom_permission", "").strip()
    options = {key: form[key] for key in ("module", "feature", "resource_type", "resource_id")
               if form.get(key)}
    try:
        if form.get("context"):
            options["context"] = json.loads(form["context"])
        options["visibility_only"] = form.get("visibility_only") == "yes"
        return Rule(permission=permission, effect=form.get("effect"), **options)
    except ValueError:
        raise FormError("Choose Allow or Deny and a valid permission. Context must map text keys to text values.") from None


def _arguments(action, form, providers):
    args = {}
    if providers:
        if form.get("auth_provider") not in providers:
            raise PermissionError
        args["auth_provider"] = form["auth_provider"]
    for field_name in _FIELDS[action]:
        key = field_name.rstrip("?")
        if key == "rule":
            args[key] = _rule(form)
            continue
        value = form.get(key)
        if key in {"subject", "role", "provider", "hours", "group", "external"} and form.get("custom_" + key):
            if value:
                raise FormError("Clear the selection before entering an unlisted value.")
            value = form["custom_" + key]
        if not value:
            if field_name.endswith("?"):
                continue
            raise FormError("Enter a value for " + key.replace("_", " ") + ".")
        if key in {"hours", "limit", "rule_id"}:
            value = int(value)
        args[key] = value
    if action in {"add_rule", "rules", "assign", "unassign", "assignments"}:
        targets = ("subject", "group") if action.startswith(("assign", "unassign")) else ("role", "subject", "group")
        if sum(key in args for key in targets) != 1:
            raise FormError("Select exactly one target.")
    return args


def _display(value):
    """Render only structured administrative results, never a provider object's repr."""
    if type(value) is Identity:
        return dict(subject=value.subject, username=value.username, groups=value.groups)
    if type(value) in (EffectivePermissions, Rule):
        return value.model_dump()
    if type(value) in (list, tuple):
        return [_display(item) for item in value]
    if type(value) is dict:
        return {str(k): _display(v) for k, v in value.items() if type(k) in (str, int)}
    if type(value) in (str, int, float, bool) or value is None:
        return value
    raise ValueError("Invalid administrative response")


def _rows(action, data):
    if action == "audit":
        return data["events"]
    if action == "rules":
        return [{"rule_id": key, **rule} for key, rule in data.items()]
    if action in {"roles", "assignments"}:
        return [{"role": role} for role in sorted(data)]
    if action == "groups":
        return [{"group": group} for group in sorted(data)]
    if action == "mappings":
        return [dict(external=a, group=b) for a, b in data]
    if action == "get_user":
        return [data] if data else []
    if action == "search_users":
        return sorted(data, key=lambda row: row["username"].casefold())
    if action == "grants":
        for row in data:
            if row["expires_at"] is not None:
                row["expires_at"] = datetime.fromtimestamp(row["expires_at"], timezone.utc).isoformat()
        return data
    if action == "effective":
        return [{"category": k, "values": v} for k, v in data.items()]
    return [{"status": data}]


class Console:
    def __init__(self, service, origin, config, modules, auth_providers, authorization_provider, timeout=3.0):
        if not origin.startswith("https://") or service.settings.db_path == ":memory:":
            raise ValueError("Console requires an HTTPS origin and a shared database file")
        self.service = service
        self.login = AdminLogin(service)
        self.config = config
        self.origin = origin
        self.modules = {m.id: dict(getattr(m, "permissions", {})) for m in modules}
        self.admin = OperatorAdmin(service.settings, auth_providers=auth_providers,
                                   authorization_provider=authorization_provider, authorization_timeout=timeout)
        self.policy = configured_authorization(service.settings, authorization_provider, timeout)
        self.sessions = {}
        self.cookie = "__Host-mcp-admin-" + secrets.token_hex(6)

    def page(self, session, status=200, **values):
        nonce = secrets.token_urlsafe(24)
        csp = (f"default-src 'none'; style-src 'nonce-{nonce}'; img-src data:; "
               "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        html = _TEMPLATE.render(session=session, nonce=nonce, providers=self.service.providers.configured,
                                titles=_TITLES, sections=_SECTIONS, fields=_FIELDS, reads=_READ, **values)
        return HTMLResponse(html, status, headers={**_HEADERS, "Content-Security-Policy": csp})

    def issue(self, stage="login", subject=None, revision=None, **values):
        lifetime = self.config.session_seconds if stage == "active" else 300
        if len(self.sessions) >= 4096:
            oldest = next((k for k, s in self.sessions.items() if s.stage == "login"), None)
            if oldest is None:
                return Response(status_code=503, headers=_HEADERS)
            del self.sessions[oldest]
        key = secrets.token_urlsafe(32)
        session = _Session(monotonic() + lifetime, stage, subject, revision)
        self.sessions[key] = session
        response = self.page(session, **values)
        response.set_cookie(self.cookie, key, httponly=True, secure=True, samesite="strict",
                            path="/", max_age=lifetime)
        return response

    def denied(self, identity, action):
        self.service.audit.record("admin_denied", identity, "denied", module="admin",
                                  feature=action if action in _FIELDS else "console")
        return self.issue(status=403, error="Access denied. Sign in again.")

    async def endpoint(self, request):
        if request.headers.getlist("host") != [urlsplit(self.origin).netloc]:
            return Response(status_code=421, headers=_HEADERS)
        post = request.method == "POST"
        origins = request.headers.getlist("origin")
        if (post or origins) and origins != [self.origin]:
            return Response(status_code=403, headers=_HEADERS)
        now = monotonic()
        for key in [k for k, s in self.sessions.items() if s.expires <= now]:
            del self.sessions[key]
        key = request.cookies.get(self.cookie, "")
        session = self.sessions.get(key)
        form = {}
        action = ""
        if post:
            if not session or request.headers.get("content-type", "").split(";")[0] != "application/x-www-form-urlencoded":
                return Response(status_code=403, headers=_HEADERS)
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > 32768:
                    return Response(status_code=413, headers=_HEADERS)
            form = FormData(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True))
            if (len(form) != len(form.multi_items()) or self.sessions.get(key) is not session
                    or not secrets.compare_digest(form.get("csrf", "").encode(), session.csrf.encode())):
                self.service.audit.record("admin_denied", None, "denied", module="admin", feature="csrf")
                return Response(status_code=403, headers=_HEADERS)
            action = form.get("action", "")
            if action == "logout":
                self.sessions.pop(key, None)
                return self.issue(message="Signed out.")
        if not post and (not session or session.stage != "active"):
            self.sessions.pop(key, None)
            return self.issue()
        try:
            return await self.dispatch(key, session, action, form, post, request.query_params.get("section"),
                                       request.query_params.get("source"))
        except (ValueError, KeyError, HTTPException):
            return self.issue(status=400, error="Invalid input. Sign in again.")
        except PermissionError:
            return self.issue(status=403, error="Access denied.")
        except Exception:
            self.sessions.pop(key, None)
            return self.issue(status=503, error="Service unavailable. Try again later.")

    async def _preview(self, target, effective):
        """Describe registered permission gates using the configured SQLite policy."""
        denies = [Rule(permission=p, effect="deny") for p in effective.denials]

        async def status(permission, **scope):
            decision = await self.policy.check(identity=target, permission=permission,
                                               enforce_unconstrained=True, **scope)
            if decision.reason not in (None, "denied", "constraints"):
                return "Unknown"
            if any(rule.covers(permission) for rule in denies):
                return "Deny"
            request = AuthorizationRequest(target, permission, **scope)
            for rule in effective.conditional_rules:
                if not rule.covers(permission) or rule.visibility_only:
                    continue
                if any(scope.get(k) and getattr(rule, k) not in (None, scope[k]) for k in ("module", "feature")):
                    continue
                if rule.context or rule.resource_type or rule.resource_id:
                    return "Conditional"
                if rule.effect == "deny" and rule.matches(request):
                    return "Deny"
            if decision.allowed:
                return "Allow"
            return "Conditional" if decision.constraints else "Missing"

        server = await status("mcp.access")
        rows = []
        for module, features in self.modules.items():
            for key, permission in features.items():
                scope = dict(module=module, feature=key.split(":", 1)[-1])
                gates = [("Server", "mcp.access", server),
                         ("Module", module + ".access", await status(module + ".access", **scope)),
                         ("Feature", permission, await status(permission, **scope) if permission else "Missing")]
                rows.append((module, key, gates))
        return rows

    async def workspace(self, session, identity, view, section, action="", args=None, result=None,
                        status=200, error=None):
        actions = view["actions"]
        args = args or {}
        section = next((name for name, ops in _SECTIONS.items() if action in ops), section)
        if section not in _SECTIONS or not (actions.keys() & _SECTIONS[section].keys()):
            section = section if section == "Settings" else "Dashboard"
        providers = self.service.providers.configured
        source = args.get("auth_provider") or args.get("provider") or view["source"]
        if args.get("subject"):
            source = args["subject"].partition(":")[0] if ":" in args["subject"] else "single"
        source = source if source in providers else providers[0]
        view["source"] = source
        users, roles = {}, []
        preview, origins = [], []
        mappings = []
        options = {"event": sorted(get_args(Event)),
                   "hours": [1, 6, 12, 24, 48, 168, 720]}
        permissions = set(_PERMISSIONS.values()) | {"mcp.access", "*"}
        for name, declared in self.modules.items():
            permissions.add(name + ".access")
            permissions.update(v for v in declared.values() if isinstance(v, str))
        message = None
        show = action if action in _READ and not error else ""
        if action and not error and not show:
            target = " · ".join(str(args[k]) for k in ("subject", "role", "group", "external", "name",
                                                         "new_name", "username", "rule_id") if k in args)
            message = f"{_TITLES[action]} completed. {target}"
        try:
            if section in _SECTIONS:
                if section != "Groups" and source in actions.get("search_users", ()):
                    found = await self.admin.execute(identity, "search_users", auth_provider=source, query="", limit=100)
                    for user in found:
                        users[user.subject] = user.username
                if section in ("Groups", "Roles", "Permissions") and "mappings" in actions:
                    mappings = result if show == "mappings" else await self.admin.execute(identity, "mappings", provider=source)
                    options["group"] = sorted({local for _, local in mappings})
                if section == "Groups":
                    external = {name for name, _ in mappings}
                    if source in actions.get("groups", ()):
                        external.update(await self.admin.execute(identity, "groups", auth_provider=source, limit=100))
                    options["external"] = sorted(external)
                    if not show and "mappings" in actions:
                        show, result = "mappings", mappings
                        args["provider"] = source
                if section in ("Roles", "Permissions") and "roles" in actions:
                    roles = sorted(await self.admin.execute(identity, "roles"))
            if show == "effective" and self.policy.name == "sqlite" and type(result) is EffectivePermissions:
                target = await self.service.providers.resolve(args["subject"], strict=True)
                if target is None or target.subject != args["subject"]:
                    raise PermissionError
                preview = await self._preview(target, result)
                if "rules" in actions:
                    principals = [("subject", target.subject), *(("role", r) for r in result.effective_roles)]
                    if target.provider == source and source in actions.get("get_user", ()):
                        visible = await self.admin.execute(identity, "get_user", auth_provider=source,
                                                           subject=target.subject)
                        if visible:
                            groups = set(visible.groups).intersection(target.groups)
                            principals.extend(("group", g) for g in sorted({g for e, g in mappings if e in groups}))
                    for kind, name in principals:
                        rules = await self.admin.execute(identity, "rules", **{kind: name})
                        origins.extend((kind, name, rule) for rule in rules.values())
            if not action and section == "Users" and source in actions.get("search_users", ()):
                show = "search_users"
                result = [dict(subject=k, username=v) for k, v in users.items()]
            if not action and section == "Audit" and "audit" in actions:
                show = "audit"
                result = await self.admin.execute(identity, "audit")
            if section == "Roles" and not show and "roles" in actions:
                show, result = "roles", roles
            if action == "add_rule" and not error and "rules" in actions:
                show = "rules"
                result = await self.admin.execute(identity, show, **{k: v for k, v in args.items() if k != "rule"})
        except (PermissionError, NotImplementedError):
            return self.page(session, 403, section="Dashboard", error="Access changed. Reload the page.", **view)
        if session.expires <= monotonic() or self.login.revision(identity.subject) != session.revision:
            raise PermissionError
        if show:
            rows = _rows(show, _display(result))
            columns = list(dict.fromkeys(k for row in rows for k in row))
        else:
            rows, columns = [], []
        return self.page(session, status, section=section, users=users, roles=roles, options=options,
                         permissions=sorted(permissions), rows=rows, columns=columns, show=show,
                         filters={k: v for k, v in args.items() if k not in ("password", "rule")},
                         preview=preview, origins=origins, message=message, error=error, **view)

    async def dispatch(self, key, session, action, form, post, section, source):
        if session.stage != "active":
            self.sessions.pop(key, None)
        elif post:
            session.csrf = secrets.token_urlsafe(32)
        if session.stage == "login":
            if action != "login" or not form.get("username") or not form.get("password"):
                raise ValueError
            result = await self.login.primary(form)
            if isinstance(result, Response):
                return self.issue(status=result.status_code, error="Sign-in failed. Check your credentials or retry later.")
            identity, revision, factor = result
        else:
            identity = await self.service.providers.resolve(session.subject)
            revision = session.revision
            if identity is None or revision != self.login.revision(session.subject):
                self.sessions.pop(key, None)
                return self.denied(identity, action)
        actions = await self.admin.available(self.service, identity, self.policy)
        if (not actions or revision != self.login.revision(identity.subject)
                or session.expires <= monotonic()):
            self.sessions.pop(key, None)
            return self.denied(identity, action)
        if session.stage == "login" and factor != "disabled":
            image = self.login.enroll(identity, revision) if factor == "pending" else None
            return self.issue("otp", identity.subject, revision, image=image)
        if session.stage == "otp":
            if action != "otp":
                raise ValueError
            code, revision = self.login.verify(identity, revision, form.get("otp", ""))
            if code != 200:
                return self.issue(status=code, error="Verification failed. Sign in again.")
        settings = self.service.settings
        view = dict(source=source, actions=actions, username=identity.username, modules=self.modules,
                    info={"Version": version("mcp-simple-auth"), "Authentication": ", ".join(self.service.providers.configured),
                          "Authorization": self.policy.name, "Mode": "granular" if self.policy.granular else "single",
                          "Session seconds": self.config.session_seconds, "Audit": settings.audit_enabled,
                          "IP logging": settings.audit_log_ip, "Retention days": settings.audit_retention_days})
        if session.stage != "active":
            self.service.audit.record("login_success", identity, module="admin")
            return self.issue("active", identity.subject, revision, **view)
        if self.sessions.get(key) is not session:
            raise PermissionError
        if not post:
            return await self.workspace(session, identity, view, section)
        if action not in actions:
            self.sessions.pop(key, None)
            return self.denied(identity, action)
        try:
            args = _arguments(action, form, actions[action])
            result = await self.admin.execute(identity, action, confirm=form.get("confirm") == "yes", **args)
        except (ValueError, KeyError, TypeError, sqlite3.IntegrityError, PermissionError) as exc:
            message = "Check the target identifier, required fields and provider selection."
            if isinstance(exc, FormError):
                message = str(exc)
            elif isinstance(exc, PermissionError):
                message = "Permission or explicit confirmation required."
            elif isinstance(exc, sqlite3.IntegrityError):
                message = "Entry already exists or the selected target is unavailable."
            elif action == "audit":
                message = "Check the IP address, positive hours and limit (1–100)."
            return await self.workspace(session, identity, view, section, action,
                                        status=403 if isinstance(exc, PermissionError) else 400, error=f"{_TITLES[action]} failed. {message}")
        if action in {"disable_user", "delete_user", "set_password", "update_user",
                      "totp_enable", "totp_reset", "totp_disable"}:
            for k, s in list(self.sessions.items()):
                if s.subject == args["subject"]:
                    del self.sessions[k]
        if key not in self.sessions or self.login.revision(identity.subject) != revision:
            self.sessions.pop(key, None)
            return self.issue(message="Account changed. Sign in again.")
        if action == "mappings" and form.get("selected_external"):
            args["selected_external"] = form["selected_external"]
        if action in _SECTIONS["Groups"] or action in _SECTIONS["Roles"] or action in _SECTIONS["Permissions"]:
            if action not in _READ:
                view["actions"] = await self.admin.available(self.service, identity, self.policy)
        return await self.workspace(session, identity, view, section, action, args, result)


def create_admin_app(settings, public_url, *, config=AdminWebConfig(), modules=(),
                     auth_providers=(), authorization_provider=None):
    """Standalone ASGI application. The host chooses the listener and runs lifespan."""
    parsed = urlsplit(public_url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None or (
            parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("Expected HTTPS origin")
    origin = str(AnyHttpUrl(public_url)).rstrip("/")
    security = policy(settings, origin, parsed.port or 443)
    service = _open(settings, auth_providers)
    try:
        console = Console(service, origin, config, modules, auth_providers, authorization_provider)
    except Exception:
        service.db.close()
        raise

    @asynccontextmanager
    async def lifespan(app):
        try:
            yield
        finally:
            console.sessions.clear()
            service.db.close()

    app = Starlette(routes=[Route(config.path, console.endpoint, methods=["GET", "POST"])], lifespan=lifespan)
    app.add_middleware(AuditIPMiddleware, settings=settings)
    app.add_middleware(AuthorityGuard, security=security)
    return app
