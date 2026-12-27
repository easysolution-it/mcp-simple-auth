# Deployment and configuration

[Documentation index](../README.md#documentation) · MCP Simple Auth 0.9.3

## Server identity and transport

Pass these optional keyword arguments to `AuthConfig`. The demo reads the
corresponding variables through `EnvironmentSettings`.

| Python field | Demo variable | Default |
| --- | --- | --- |
| `server_name` | `AUTH_SERVER_NAME` | MCP Resource Server |
| `server_version` | `AUTH_SERVER_VERSION` | SDK default (empty constructor argument) |
| `server_instructions` | `AUTH_SERVER_INSTRUCTIONS` | MCP server with direct OAuth token verification |
| `allowed_hosts` | `AUTH_ALLOWED_HOSTS` | Public authority and local authorities |
| `allowed_origins` | `AUTH_ALLOWED_ORIGINS` | Public origin and local HTTP origins |
| `allow_loopback` | `AUTH_ALLOW_LOOPBACK` | true |

The SDK returns the server name and version in `initialize.result.serverInfo`
and instructions in `initialize.result.instructions`. Package and protocol
versions are independent of this identity.

Each explicit list replaces its defaults completely. Use Python lists or JSON
arrays in the environment. Entries must match the request exactly, including
any port. Origins require an HTTP or HTTPS scheme and no path or trailing slash.
An empty list permits no values. Configure at least one Host for health checks.

```ini
PUBLIC_URL=https://mcp.example.com
AUTH_ALLOWED_HOSTS='["mcp.example.com"]'
AUTH_ALLOWED_ORIGINS='["https://mcp.example.com"]'
AUTH_ALLOW_LOOPBACK=false
```

Local defaults are localhost and 127.0.0.1 with the listening port. Disabling
loopback removes these defaults and rejects loopback entries. The proxy must
preserve the authorized Host. The Docker probe connects locally with the first
allowed Host. All HTTP routes require one allowed Host (421 on rejection).
The global transport guard permits absent Origin headers. The web console separately requires exactly its configured origin on POST and rejects an incorrect origin on GET. Duplicate, malformed or unlisted origins receive 403,
including on CORS preflight. There are no wildcard or forwarded-header
exceptions. The SDK also enforces DNS rebinding protection on MCP.

## External ASGI middleware

Wrap the returned application before passing it to Uvicorn. Forward the
original receive and send callables to preserve streaming. Pass lifespan and
other non-HTTP scopes through to the SDK and database shutdown handler.

```python
class Observe:
    def __init__(self, app):
        self.app = app
        self.requests = 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        self.requests += 1
        await self.app(scope, receive, send)


wrapped = Observe(app)
uvicorn.run(wrapped, host="127.0.0.1", port=8890, proxy_headers=False)
```

To inspect the actual TCP peer via `scope["client"]`, set
`proxy_headers=False` or use `--no-proxy-headers`. Behind a reverse proxy the
peer is the proxy. The library does not use forwarded addresses for access control.

## Docker demo (Linux)

Requires Docker and Docker Compose v2. The service and container are named
`mcp-simple-auth`. The image is `mcp-simple-auth:0.9.3`.

When upgrading an existing deployment, keep its Compose project name.
If the directory changes, set `COMPOSE_PROJECT_NAME` to the previous project
name before running Compose. Compare the volume mounted at `/data` with
the resolved `volumes.auth-data.name` in the Compose configuration.
Keep configuration output private. Stop the previous service
before starting the renamed service. Never start two writers against the
same database. Remove only the obsolete container after verifying the new
service. Keep the existing volume and configuration.

```bash
cp -n .env.example .env
chmod 600 .env
docker compose build
docker run --rm -it mcp-simple-auth:0.9.3 python -m mcp_simple_auth.passwords
```

Set `AUTH_USERNAME` and `AUTH_PASSWORD_HASH` in `.env` using the generated hash.
Enclose the entire PHC value in single quotes to preserve literal dollar signs
in Docker Compose. Keep the output private. The utility prompts twice and
prints only the hash. It uses Cryptography's native Argon2id PHC functions,
a random 16-byte salt, a 32-byte output and the
[OWASP Argon2id baseline](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id)
of 19 MiB, two iterations and one lane. Allow for this memory cost per
concurrent password verification. Existing PBKDF2-SHA256 hashes with
600,000 iterations remain valid. There is no automatic rehash or credential
migration. To opt in, generate a new hash explicitly and recreate the container.

The installed package includes Jinja2 templates for login, provider selection,
TOTP challenge and QR enrollment. HTML autoescaping is enabled for the templates, including the optional web console.
No default credentials. Do not commit the environment file or database.

```bash
docker compose up -d --no-build
docker compose ps
docker compose logs -f
```

With defaults, connect to `http://localhost:8890/mcp`.
The service uses Docker bridge networking and publishes only one port.
By default it is reachable on the Docker host's loopback interface.

## Configuration

| Variable | Purpose | Default |
| --- | --- | --- |
| PORT | HTTP port (container and host) | 8890 |
| HOST | Demo listener address | 127.0.0.1 (native); 0.0.0.0 (Compose) |
| BIND_IP | Host address for Docker port publishing | 127.0.0.1 |
| PUBLIC_URL | Public origin, no path or query | http://localhost:PORT |
| AUTHORIZATION_PROVIDER | MCP and operator authorization policy | single |
| AUTH_SINGLE_ADMIN_AUDIT | Global MCP diagnostic audit visibility for the built-in single identity | false |
| AUTH_MCP_SCOPE | Required and default OAuth scope | user |
| AUTH_PROVIDERS | Enabled primary authentication providers | single |
| AUDIT_LOG_IP | Record request IP data for new events | true |
| TRUSTED_PROXIES | JSON array of trusted IPs and CIDRs | [] |
| AUDIT_ENABLED | Record access events independently of diagnostic tools | true |
| AUDIT_RETENTION_DAYS | Positive number of days to retain events | 30 |
| MCP_MODULES | Built-in modules selected by the demo | demo,diagnostics |
| ADMIN_WEB_ENABLED | Demo only. Enable the HTTPS administration page at BASE_PATH/admin | false |
| DEV_MODE | Allow authenticated diagnostic tools | false |
| BASE_PATH | Optional path prefix, e.g. /services/ai | empty |
| AUTH_USERNAME | Built-in login username | required when single is selected |
| AUTH_PROVIDER_TIMEOUT | Seconds per authentication provider operation | 3 |
| AUTH_PASSWORD_HASH | Built-in password hash | required when single is selected |
| TOTP_ISSUER | Service name in the authenticator QR | MCP Simple Auth |
| AUTH_TOTP_ENCRYPTION_KEY | Local Fernet key for optional TOTP | empty |
| AUTH_DB_PATH | SQLite location | auth.db (native); /data/auth.db (fixed by Compose) |
| AUTH_LOGIN_MAX_ATTEMPTS | Global primary login failure limit | 5 |
| AUTH_LOGIN_ACCOUNT_MAX_ATTEMPTS | Per-provider/login-name failure limit | 5 |
| AUTH_LOGIN_WINDOW_SECONDS | Primary failure window in seconds | 300 |
| AUTH_TOTP_MAX_ATTEMPTS | Per-subject TOTP failure limit | 5 |
| AUTH_TOTP_WINDOW_SECONDS | TOTP failure window in seconds | 300 |

For Python settings, use the corresponding lower-case field names without the `AUTH_` prefix (for example `single_admin_audit` and `mcp_scope`); `BIND_IP`, `HOST`, `PORT`, `PUBLIC_URL`, `BASE_PATH`, `MCP_MODULES` and `ADMIN_WEB_ENABLED` are launcher or Compose settings, not `AuthConfig` fields. The six server identity and transport settings are listed [above](#server-identity-and-transport). Configure the authorization timeout via the `create_app` or `OperatorAdmin` keyword argument; it is not an environment field. The standalone console factory uses its default timeout.

For a native Python installation, `HOST` also controls the listen address
(default 127.0.0.1); Compose sets it to 0.0.0.0 inside the container.

The database is created on startup. The existing named volume remains mounted
at /data, so ordinary container recreation does not remove OAuth state.
Access tokens still expire after one hour; login state and codes after five minutes.
Deleting the volume (including `docker compose down -v`) removes the database.

### Reverse proxy and path prefixes

Example: a single TLS-terminating reverse proxy at `https://mcp.example.com`:

```ini
PORT=8890
BIND_IP=127.0.0.1
PUBLIC_URL=https://mcp.example.com
BASE_PATH=/services/ai
```

| Public path | Function |
| --- | --- |
| /services/ai/mcp | MCP endpoint |
| /services/ai/admin | Optional integrated web console (HTTPS only) |
| /health | Unprefixed local health endpoint |
| /services/ai/authorize | OAuth authorization |
| /services/ai/register | Client registration |
| /services/ai/token | Token endpoint |
| /services/ai/login | Login form |
| /services/ai/login/callback | Login callback |
| /services/ai/login/totp | Second-factor verification (POST) |
| /.well-known/oauth-authorization-server/services/ai | OAuth issuer metadata (RFC 8414) |
| /.well-known/oauth-protected-resource/services/ai/mcp | Protected resource metadata (RFC 9728) |

All go to the same backend port; expose the health and administrative routes through the proxy only when needed. The proxy must preserve the full request
path and public Host header, including the two root-level well-known paths;
do not strip BASE_PATH. It must support Streamable HTTP streaming without
buffering. When BASE_PATH is empty, the normal paths are /mcp, /authorize,
and the corresponding well-known paths without the prefix.

If the proxy runs on another machine, set BIND_IP to the server's LAN address
and restrict access to the backend port to the proxy. Use HTTPS at the public
endpoint. This configuration does not by itself make the server production-ready.

## Historical upgrade notes

Back up the matching database and secrets before upgrades. The following notes describe specific older transitions; also review the [token-storage migration](security.md#token-storage-and-upgrades-to-062) if upgrading across 0.6.2.

### Upgrade from 0.2.0

From the same Compose project directory (or with the same project name):

```bash
git pull --ff-only
docker compose down --remove-orphans
docker compose build
docker compose up -d --no-build
```

Do not use -v when stopping. Update .env with PORT, PUBLIC_URL and BASE_PATH.
AUTH_PORT and MCP_PORT are no longer used by Compose. The old SQLite volume
is reused; tokens bound to a previous resource URL require a new OAuth login
when that URL changes. MCP transport sessions are always recreated after restart.

### Upgrade from 0.3.1

Back up SQLite before replacing the container. Keep the Compose project,
volume, credentials, public origin and prefix unchanged. SDK 2.4.1 reads
the existing refresh token resource field directly. The database schema
and token lifetimes are unchanged. Reconnect transport sessions after restart.
The token endpoint still checks the requested resource because the SDK
does not forward that parameter to the provider during a refresh.

## Native Python

Requires Python 3.11 or later. The Docker image uses Python 3.12.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
cp -n .env.example .env
chmod 600 .env
python -m mcp_simple_auth.passwords
```

Configure the credentials and run `mcp-simple-auth` (or `python -m mcp_simple_auth`).

For TOTP setup, token storage and audit configuration, see [Security](security.md). For standalone or integrated administration, see [Web console](web-console.md).
