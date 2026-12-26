# Getting started

[Documentation index](../README.md#documentation) · MCP Simple Auth 0.9.1

## Install the library

Use Python 3.11 or later in a virtual environment. Choose one installation method.

```bash
pip install .                                      # local checkout
pip install -e .                                   # editable checkout
pip install "mcp-simple-auth @ git+https://github.com/boboao81/mcp-simple-auth.git@main"
# Private repository, with an authorized GitHub SSH key:
pip install "mcp-simple-auth @ git+ssh://git@github.com/boboao81/mcp-simple-auth.git@main"
```

For private HTTPS access use a Git credential helper. Keep credentials out
of installation URLs. To pin an audited commit from a synchronized checkout,
replace the branch with its full commit ID. For example, in a POSIX shell:

```bash
revision=$(git rev-parse HEAD)
python -m pip install "mcp-simple-auth @ git+ssh://git@github.com/boboao81/mcp-simple-auth.git@${revision}"
```

## Public Python API

Import from `mcp_simple_auth.api`. This example runs from an external project
without an environment file. It prompts for local credentials at startup.
For a persistent service, supply a stable username and a stored password hash
from your secret store.

```python
from getpass import getpass

import uvicorn
from mcp_simple_auth.api import AuthConfig, MCPServer, create_app, hash_password


def register_tools(server: MCPServer) -> None:
    @server.tool()
    async def greet(name: str) -> str:
        """Greet the caller by name."""
        return f"Hello, {name}!"


if __name__ == "__main__":
    username = input("Username: ").strip()
    password = getpass("Password: ")
    if not password:
        raise SystemExit("A password is required")
    config = AuthConfig(username=username, password_hash=hash_password(password),
                        db_path="auth.db", dev_mode=False)
    app = create_app(config, "http://localhost:8890", register_tools=register_tools)
    uvicorn.run(app, host="127.0.0.1", port=8890, access_log=False, proxy_headers=False)
```

- `AuthConfig` uses explicit Python settings and field defaults, not environment variables or `.env`. The factory requires `username` and `password_hash` when `single` authentication is selected. Authentication (`providers`) and authorization (`authorization_provider`) are separate settings. Other settings cover database, OAuth scope, TOTP, audit, rate limits and transport policy; see the full [configuration reference](deployment.md#configuration). Unlike `AuthConfig`, the demo reads its listener, origin and prefix from environment variables.
- `EnvironmentSettings()` loads the demo configuration from the environment
  and `.env`. The demo passes the public origin, path prefix and port separately.
- `create_app(auth_settings, public_url, base_path="", port=8890, *, admin_web=None, auth_providers=(), authorization_provider=None, authorization_timeout=3.0, mcp_permissions=None, modules=None, configure_mcp=None, register_tools=None)`
  returns a Starlette ASGI application. Run it with lifespan enabled and one
  worker. Match the port to the listener and use HTTPS for non-local access. Registration is synchronous during construction.
  Native SDK handlers may be asynchronous.
- `create_admin_app(settings, public_url, *, config=AdminWebConfig(), modules=(), auth_providers=(), authorization_provider=None)`
  returns a standalone Starlette app. Use a file-backed database, an HTTPS origin and one worker. Neither factory starts a listener.
- `OperatorAdmin(settings, *, auth_providers=(), authorization_provider=None, authorization_timeout=3.0)`
  checks operations for an already authenticated identity. It requires a file-backed database, re-resolves the actor and checks the configured policy for each operation.
- `hash_password` creates a salted Argon2id PHC hash. For TOTP administration, point
  the CLI at the same database, account and encryption key as the application.

## Library and demo layout

- `mcp_simple_auth/api.py` exports the public interface. `unified.py` combines
  the authorization routes in `auth_server.py` with the protected server in
  `server.py` and closes the database on shutdown.
- `simple_auth_provider.py` manages OAuth state and grants. `providers.py`,
  `totp.py` and `audit.py` handle identities, second factors and access events.
- `demo.py` starts Uvicorn and selects the built-ins from `modules/demo.py`
  and `modules/diagnostics.py`. The protocol is in `modules/base.py`.

For deployment options, environment variables and reverse proxies, see [Deployment](deployment.md). For the complete exported surface, see [API reference](api-reference.md).
