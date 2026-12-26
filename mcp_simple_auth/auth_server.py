"""OAuth routes used by the unified ASGI application."""
from pydantic import AnyHttpUrl
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from mcp.server.transport_security import DEFAULT_MAX_REQUEST_BODY_SIZE, RequestBodyLimitMiddleware
from mcp.server.auth.handlers.token import TokenErrorResponse, TokenHandler
from mcp.server.auth.middleware.client_auth import ClientAuthenticator
from mcp.server.auth.routes import cors_middleware, create_auth_routes
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions

from .simple_auth_provider import SimpleOAuthProvider, requested_resource


def authorization_routes(issuer: AnyHttpUrl, oauth_provider: SimpleOAuthProvider):
    auth_settings = oauth_provider.settings
    mcp_auth_settings = AuthSettings(
        issuer_url=issuer,
        client_registration_options=ClientRegistrationOptions(
            enabled=True,
            valid_scopes=[auth_settings.mcp_scope],
            default_scopes=[auth_settings.mcp_scope],
        ),
        required_scopes=[auth_settings.mcp_scope],
        resource_server_url=None,
    )

    # Create OAuth routes
    routes = create_auth_routes(
        provider=oauth_provider,
        issuer_url=mcp_auth_settings.issuer_url,
        service_documentation_url=mcp_auth_settings.service_documentation_url,
        client_registration_options=mcp_auth_settings.client_registration_options,
        revocation_options=mcp_auth_settings.revocation_options,
    )

    # SDK 2.4.1 parses resource but omits it from both provider exchange calls.
    handler = TokenHandler(oauth_provider, ClientAuthenticator(oauth_provider))

    async def token_endpoint(request: Request) -> Response:
        form = await request.form()
        response = await handle_token(request, form)
        # Includes rejections before the SDK invokes the provider.
        if response.status_code >= 400 and "refresh_token" in form.getlist("grant_type"):
            oauth_provider.audit.record("refresh_failed", reason="request_rejected")
        return response

    async def handle_token(request: Request, form) -> Response:
        if (any(len(form.getlist(k)) > 1 for k in form)
                or ("scope" in form and not form["scope"])):
            return handler.response(TokenErrorResponse(error="invalid_request"))
        resource = form.get("resource")
        if resource is not None and not isinstance(resource, str):
            return handler.response(TokenErrorResponse(error="invalid_request"))
        context = requested_resource.set(resource)
        try:
            return await handler.handle(request)
        finally:
            requested_resource.reset(context)

    for index, route in enumerate(routes):
        if route.path == "/token":
            methods = ["POST", "OPTIONS"]
            endpoint = RequestBodyLimitMiddleware(
                cors_middleware(token_endpoint, methods), DEFAULT_MAX_REQUEST_BODY_SIZE
            )
            routes[index] = Route("/token", endpoint, methods=methods)

    # Add login page route (GET)
    async def login_page_handler(request: Request) -> Response:
        """Show login form."""
        state = request.query_params.get("state")
        if not state:
            raise HTTPException(400, "Missing state parameter")
        return await oauth_provider.get_login_page(state)

    routes.append(Route("/login", endpoint=login_page_handler, methods=["GET"]))

    # Add login callback route (POST)
    async def login_callback_handler(request: Request) -> Response:
        """Handle simple authentication callback."""
        return await oauth_provider.handle_login_callback(request)

    routes.append(Route("/login/callback", endpoint=login_callback_handler, methods=["POST"]))

    routes.append(Route("/login/totp", endpoint=oauth_provider.verify_factor, methods=["POST"]))

    return routes
