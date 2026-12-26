# Public API reference

[Documentation index](../README.md#documentation) · MCP Simple Auth 0.9.1

The supported import path is `mcp_simple_auth.api`. Importing implementation modules is not required for normal application or plugin integration. See the [versioning policy](../README.md#versioning). The API surface is still in 0.x development.

| Area | Public exports | Details |
| --- | --- | --- |
| Configuration and ASGI | AuthConfig, EnvironmentSettings, create_app | [Getting started](getting-started.md) |
| Primary authentication | AuthProvider, Identity, IdentityDisabled, ProviderUnavailable, SingleProvider | [Authentication providers](authentication-providers.md) |
| Authorization | Authorization, AuthorizationProvider, AuthorizationRequest, Decision, SingleAuthorizationProvider, SQLiteAuthorizationProvider | [Authorization providers](authorization-providers.md) |
| Request-local identity and checks | current_subject, AuthorizationContext, current_authorization, RequestContext, get_request_context | [MCP modules](mcp-modules.md#request-context-for-external-modules) |
| MCP registration | MCPServer, MCPModule, DemoModule, DiagnosticsModule | [MCP modules](mcp-modules.md) |
| RBAC | Rule, EffectivePermissions, RBACAdmin, rbac_admin | [Authorization providers](authorization-providers.md#sqlite-authorization) |
| Administration | AccountAdmin, account_admin, OperatorAdmin, AuthProviderAdmin, AuthorizationProviderAdmin | [Administration](administration.md) |
| Web | AdminWebConfig, create_admin_app | [Web console](web-console.md) |
| Passwords | hash_password, verify_password | Generate Argon2id PHC hash and verify supported encoded hashes |

## Factory and configuration signatures

- `AuthConfig(**kwargs)`: explicit Python settings only; rejects unknown fields. `EnvironmentSettings()` reads environment and .env for the optional launcher.
- `create_app(auth_settings, public_url, base_path="", port=8890, *, admin_web=None, auth_providers=(), authorization_provider=None, authorization_timeout=3.0, mcp_permissions=None, modules=None, configure_mcp=None, register_tools=None)`: returns a Starlette ASGI app. Pass explicit plugin instances; module registration is synchronous. Choose the listener and lifespan in the host.
- `create_admin_app(settings, public_url, *, config=AdminWebConfig(), modules=(), auth_providers=(), authorization_provider=None)`: returns a standalone administration ASGI app using an HTTPS origin and a file-backed database.
- `AdminWebConfig(path="/admin", session_seconds=1800)`: console settings; leave `admin_web=None` to omit the console from the MCP application.
- `account_admin(settings, *, auth_providers=())` and `rbac_admin(settings, *, actor=None)`: privileged, trusted local context managers. They are not authorization boundaries.
- `OperatorAdmin(settings, *, auth_providers=(), authorization_provider=None, authorization_timeout=3.0)`: operator service. Await `execute(actor, operation, *, auth_provider=None, confirm=False, **params)` with a verified identity.
- `hash_password(password)` and `verify_password(password, encoded)`: password hash generation and verification. Never store or log plaintext passwords.

## Request context

`get_request_context()` exposes a read-only request handle with identity, subject, username, groups, authentication/authorization provider, mode, TOTP configuration status and optional client/peer IP attribution. It is valid only during the matching authenticated MCP dispatch; use outside that scope raises LookupError. Do not retain it in background jobs.

- `await ctx.has_permission(permission, *, module=None, feature=None, resource_type=None, resource_id=None, context=None)`: bool, fail closed for unhandled constraints.
- `await ctx.require_permission(permission, **selectors)`: raises PermissionError on denial.
- `await ctx.effective_permissions()`: native SQLite snapshot or None for other policies.
- `current_authorization()`: lower-level context for trusted custom checks. Returned constraints must be enforced or the operation denied.
- `current_subject(ctx) -> str`: verified subject from the SDK request context; raises `ValueError` if an authenticated subject is absent.

## Provider and permission data contracts

- `Identity(provider, username, user_id=None, groups=())`: immutable identity; external providers require a stable `user_id`. `subject` is derived from these fields.
- `AuthProvider.authenticate(username, password)` and `AuthProvider.resolve(subject)`: return an `Identity` or `None`, synchronously or asynchronously.
- `AuthorizationRequest(identity, permission, module=None, feature=None, resource_type=None, resource_id=None, context=None, discovery=False)` and `Decision(allowed, reason=None, constraints=None)`: policy request and result. See the [policy contract](authorization-providers.md#contract-reference).
- `SingleAuthorizationProvider()` allows only the built-in identity; `SQLiteAuthorizationProvider(path)` uses the file-backed RBAC policy. See [SQLite authorization](authorization-providers.md#sqlite-authorization) for `Rule`, `EffectivePermissions` and `RBACAdmin`.
- `Authorization(provider, *, timeout=3.0, audit=None)` and `AuthorizationContext(authorization, identity)`: lower-level policy wrapper and identity binding; use `get_request_context()` for application permission checks.

## Contracts and compatibility

Provider and module protocols are structural: inheritance is optional. Configure explicit instances, not dynamic import paths. Use the pinned MCP SDK version for native registration. The application owns plugin resources and their lifecycle. No separate plugin SDK, automatic discovery or hot reload is provided.

## Optional authenticated diagnostics

Include `diagnostics` in `MCP_MODULES`, set `DEV_MODE=true` in the local .env and recreate the container to register
the six read-only tools below in the demo. All require OAuth and applicable MCP/module/feature authorization. Only the audit tool takes optional client arguments. With the default demo module list and development mode off, only `get_time` is registered; granular policy may hide or deny even that tool. In the library, `modules=None` selects only the optional diagnostics module, not the demo module.

| Tool | Response |
| --- | --- |
| `get_authorization_info` | Current subject, authentication and authorization providers, mode and effective permissions (`["*"]` for single, null if not enumerable), plus SQLite roles, wildcard grants, denials and conditional rules when available |
| `get_auth_info` | Current request's `provider`, stable `subject`, `username` and `totp_enabled` |
| `get_providers` | Provider names grouped into `implemented`, `configured` and `active` |
| `get_server_info` | `app_version`, `python_version`, `mcp_sdk_version` and process `uptime_seconds` on Linux, plus `modules` IDs visible to the caller under the current policy |
| `get_audit_log` | Access events within the authenticated account’s audit scope |
| `get_token_info` | Current bearer timing and TOTP status as detailed below |

| Field | Meaning |
| --- | --- |
| `server_time` | Current UTC time |
| `access_token_issued_at` | Current access token expiry minus its fixed 3600-second lifetime |
| `access_token_expires_at` | Expiry of the bearer authenticated for this request |
| `access_token_remaining_seconds` | Whole seconds left for this access token |
| `refresh_token_expires_at` | Expiry of its paired refresh token |
| `refresh_token_remaining_seconds` | Whole seconds left for that refresh token |
| `totp_enabled` | Whether the authenticated account has completed TOTP enrollment |

Dates use ISO 8601 UTC. Remaining seconds never go below zero. Unknown values
are null. While diagnostics are enabled, each new pair gets a shared random
identifier stored only in its two SQLite JSON records. OAuth responses and
the database schema are unchanged. Both refresh fields are null for pairs
issued without this metadata, after their refresh token rotates, or when
there is no unique match. A normal refresh creates a new linked pair.
No client identifiers, token values or pairing identifiers are returned.
