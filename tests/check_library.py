"""T02. Run outside the checkout against an installed distribution."""
import secrets
from tempfile import TemporaryDirectory

from starlette.testclient import TestClient

from mcp_simple_auth.api import (AdminWebConfig, AuthConfig, MCPServer, create_admin_app,
                                 create_app, hash_password)

ORIGIN = "https://mcp.example.com"


def register(server: MCPServer):
    @server.tool()
    async def greet(name: str) -> str:
        return f"Hello {name}"


def check(directory):
    settings = AuthConfig(username="tester", password_hash=hash_password(secrets.token_urlsafe()),
                          db_path=directory + "/auth.db")
    app = create_app(settings, ORIGIN, register_tools=register, admin_web=AdminWebConfig())
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.get("/health").status_code == 200
        discovery = client.get("/.well-known/oauth-authorization-server").json()
        assert discovery["issuer"].rstrip("/") == ORIGIN
        assert discovery["token_endpoint"] == ORIGIN + "/token"
        assert "introspection_endpoint" not in discovery
        assert client.get("/.well-known/oauth-protected-resource/mcp").json()["resource"] == ORIGIN + "/mcp"
        assert client.post("/mcp", json={}).status_code == 401
        assert client.post("/introspect").status_code == 404
        assert 'name="password"' in client.get("/admin").text
    with TestClient(create_admin_app(settings, ORIGIN), base_url=ORIGIN) as client:
        assert 'name="password"' in client.get("/admin").text
        assert client.post("/introspect").status_code == 404
        assert client.get("/mcp").status_code == 404


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        check(directory)
    print("T02 PASS")
