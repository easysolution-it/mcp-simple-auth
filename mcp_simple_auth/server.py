"""MCP resource configuration for direct verification."""
from pydantic import AnyHttpUrl

from mcp.server import MCPServer
from mcp.server.auth.provider import TokenVerifier
from mcp.server.auth.settings import AuthSettings

from .simple_auth_provider import SimpleAuthSettings


def create_resource_server(
    settings: SimpleAuthSettings, issuer: AnyHttpUrl, resource: AnyHttpUrl,
    token_verifier: TokenVerifier, *, granular: bool = False,
) -> MCPServer:
    return MCPServer(
        name=settings.server_name,
        version=settings.server_version,
        instructions=settings.server_instructions,
        debug=False,
        subscriptions=False if granular else None,
        token_verifier=token_verifier,
        auth=AuthSettings(
            issuer_url=issuer,
            required_scopes=[settings.mcp_scope],
            resource_server_url=resource,
            validate_token_resource=True,
        ),
    )
