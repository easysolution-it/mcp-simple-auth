"""Single-port ASGI application for the personal MCP server."""
import re
from collections.abc import Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from pydantic import AnyHttpUrl
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.applications import Starlette

from mcp.server import MCPServer
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.shared.auth_utils import check_resource_allowed

from .authorization import Authorization, AuthorizationProvider, configured_authorization
from .admin_web import AdminWebConfig, Console
from .mcp_policy import NoBackChannel, Policy
from .auth_server import authorization_routes
from .server import create_resource_server
from .providers import AuthProvider
from .audit_ip import AuditIPMiddleware
from .simple_auth_provider import SimpleAuthSettings, SimpleOAuthProvider
from .modules import DiagnosticsModule, MCPModule
from .modules.base import validate_modules
from .transport import AuthorityGuard, policy


class DirectTokenVerifier(TokenVerifier):
    def __init__(self, provider: SimpleOAuthProvider, resource_url: str, authorization: Authorization):
        self.authorization = authorization
        self.provider = provider
        self.resource_url = resource_url

    async def verify_token(self, token: str) -> AccessToken | None:
        access = await self.provider.load_access_token(token)
        if access and access.resource and check_resource_allowed(self.resource_url, access.resource):
            identity = access._identity
            if identity and (await self.authorization.check(
                    identity=identity, permission="mcp.access", enforce_unconstrained=True)).allowed:
                return access
        return None


def create_app(auth_settings: SimpleAuthSettings, public_url: str,
               base_path: str = "", port: int = 8890, *,
               admin_web: AdminWebConfig | None = None,
               auth_providers: tuple[AuthProvider, ...] = (),
               authorization_provider: AuthorizationProvider | None = None,
               authorization_timeout: float = 3.0,
               mcp_permissions: Mapping[str, str] | None = None,
               modules: Sequence[MCPModule] | None = None,
               configure_mcp: Callable[[MCPServer], None] | None = None,
               register_tools: Callable[[MCPServer], None] | None = None) -> Starlette:
    """Build an authenticated ASGI app. Register tools synchronously before startup."""
    auth = configured_authorization(auth_settings, authorization_provider, authorization_timeout)
    selected = (DiagnosticsModule(),) if modules is None else tuple(modules)
    validate_modules(selected)
    active = tuple(m for m in selected if auth_settings.dev_mode or not isinstance(m, DiagnosticsModule))
    active_ids = tuple(m.id for m in active)
    public = urlsplit(public_url)
    if (public.scheme not in ("http", "https") or not public.hostname
            or public.username or public.password or public.path not in ("", "/")
            or public.query or public.fragment):
        raise ValueError("PUBLIC_URL must be an origin (scheme and hostname, optional port)")
    origin = str(AnyHttpUrl(public_url)).rstrip("/")
    prefix = base_path.rstrip("/")
    if prefix and (not re.fullmatch(r"/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*", prefix)
                   or any(part in (".", "..") for part in prefix.split("/"))
                   or prefix.startswith("/.well-known")):
        raise ValueError("BASE_PATH must be an absolute path prefix without dot segments")
    if not 1 <= port <= 65535:
        raise ValueError("PORT must be between 1 and 65535")
    issuer = AnyHttpUrl(origin + prefix)
    resource = AnyHttpUrl(origin + prefix + "/mcp")
    security = policy(auth_settings, origin, port)
    provider = SimpleOAuthProvider(auth_settings, origin + prefix + "/login", str(issuer), auth_providers=auth_providers)
    auth.audit = provider.audit
    provider.resource_url = str(resource)
    mcp = create_resource_server(
        auth_settings, issuer, resource,
        token_verifier=DirectTokenVerifier(provider, str(resource), auth), granular=auth.granular,
    )

    def totp_status(subject):
        row = provider.db.execute("SELECT status FROM totp WHERE account=?", (subject,)).fetchone()
        return row[0] if row else None

    guard = Policy(mcp, auth, totp_status, dev_mode=auth_settings.dev_mode)
    try:
        for module in active:
            if isinstance(module, DiagnosticsModule):
                module = module._bind(provider, active_ids, guard, security, admin_web)
            module.register(mcp)
            guard.capture(module.id, getattr(module, "permissions", {}))
        for callback in (register_tools, configure_mcp):
            if callback is not None:
                callback(mcp)
                guard.capture("application", mcp_permissions or {})
        mcp.middleware.append(guard)
    except Exception:
        provider.db.close()
        raise

    app = mcp.streamable_http_app(
        json_response=auth.granular,
        streamable_http_path=prefix + "/mcp", transport_security=security,
    )
    if auth.granular:
        endpoint = next(route for route in app.routes if route.path == prefix + "/mcp")
        endpoint.app = NoBackChannel(endpoint.app)
    app.add_middleware(AuditIPMiddleware, settings=auth_settings)
    app.add_middleware(AuthorityGuard, security=security)
    for route in authorization_routes(issuer, provider):
        if route.path == "/.well-known/oauth-authorization-server":
            path = route.path + prefix  # RFC 8414: insert well-known before issuer path.
        else:
            path = prefix + route.path
        app.router.routes.append(Route(path, route.endpoint, methods=route.methods, name=route.name))

    async def health(request):
        return JSONResponse({"status": "ok"})

    app.router.routes.append(Route("/health", health, methods=["GET"]))

    console = None
    if admin_web is not None:
        try:
            path = prefix + admin_web.path
            if any(path == route.path or path.startswith(route.path + "/") for route in app.routes):
                raise ValueError("Console path overlaps an existing route")
            console = Console(provider, origin, admin_web, active, auth_providers,
                              authorization_provider, authorization_timeout)
            for feature in guard.features.values():
                if feature.module == "application" and feature.permission:
                    console.modules.setdefault("application", {})[feature.name] = feature.permission
            app.router.routes.append(Route(path, console.endpoint, methods=["GET", "POST"]))
        except Exception:
            provider.db.close()
            raise

    sdk_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(app):
        try:
            async with sdk_lifespan(app) as state:
                yield state
        finally:
            if console is not None:
                console.sessions.clear()
            provider.db.close()

    app.router.lifespan_context = lifespan
    return app
