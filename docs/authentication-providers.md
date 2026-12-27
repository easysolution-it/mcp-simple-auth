# Authentication providers

[Documentation index](../README.md#documentation) · MCP Simple Auth 0.9.3

## Authentication providers

`AUTH_PROVIDERS` defaults to the built-in `single` provider. Applications can
pass a tuple of external providers to `create_app(..., auth_providers=...)`.
Select their names with the comma-separated `providers` configuration.
The core binds grants, TOTP and audit events to a verified subject. For
external accounts this is `provider:user_id`, independent of display names.
Use `current_subject(ctx)` from the public API in authenticated tools.

The bearer verifier resolves the current identity once for each authenticated
MCP HTTP request. The SDK request carries it privately through authorization
and diagnostics. No identity snapshot is stored in the OAuth grant or reused
across requests. OAuth exchanges and refresh still check account status.

### Provider contract

Import `AuthProvider`, `Identity`, `IdentityDisabled` and `ProviderUnavailable`
from `mcp_simple_auth.api`. A trusted adapter implements two methods and a
unique, immutable `name` matching `[a-z][a-z0-9_-]{0,31}`. The name `single`
is reserved. No plugin discovery or dynamic loading is required.

- `authenticate(username, password)` verifies credentials. Return
  `Identity(provider, username, user_id, groups=())` on success or `None` on rejection. `provider` must equal the adapter's name, `username` is the canonical login name and `user_id` is the permanent external ID.
- `resolve(subject)` receives the complete subject and returns the current
  active identity or `None` for an unknown account. The core checks the
  provider and subject during login, second factor, token use and renewal.
- Return the public `Identity` value itself. The boundary rejects subclasses
  and unrelated objects. Pass groups as a tuple of nonempty strings. A
  successful credential check triggers a fresh resolution of its subject.
  The resolved identity supplies the current username and groups. Losing
  the account between those calls prevents login.
- Raise `IdentityDisabled` for a disabled identity or `ProviderUnavailable`
  for an unavailable backend. Primary login returns 401 for invalid credentials,
  403 for disabled accounts and 503 for backend errors. Unexpected exceptions
  also deny access. Token checks fail closed.
- Both methods can be asynchronous or thread-safe synchronous functions.
  The core awaits native coroutines and runs synchronous methods in worker
  threads outside SQLite transactions. Each authenticate or resolve call has
  an independent AnyIO timeout of 3 seconds by default. Configure a positive
  finite number of seconds with `AUTH_PROVIDER_TIMEOUT` or `provider_timeout`
  in Python. Late results are discarded even if the adapter catches cancellation. Expiry means provider unavailable and denies access. A synchronous
  worker may continue after timeout. Set timeouts in the backend too. Async
  adapters must avoid blocking I/O. Local administration runs synchronously
  outside the ASGI loop and needs adapters usable from a fresh event loop.
- Choose an opaque, permanent, never reassigned `user_id` of 1–128 ASCII
  letters, digits or `._~-`. Avoid secrets and personal data in IDs. The
  subject appears in authenticated diagnostics and audit. A future database,
  LDAP, RADIUS or PAM adapter needs a stable identifier and a way to recheck
  account status. OAuth, TOTP, throttling and audit stay in the core.

An application can supply its own adapter without configuring single credentials.

```python
from mcp_simple_auth.api import AuthConfig, AuthProvider, create_app


def build_app(adapter: AuthProvider):
    config = AuthConfig(providers=adapter.name, db_path="auth.db",
                        authorization_provider="sqlite")
    return create_app(config, "https://mcp.example.com", auth_providers=(adapter,))
```

This selects SQLite authorization, which starts without implicit grants. Provision the verified external subject with the necessary permissions using [SQLite authorization](authorization-providers.md#sqlite-authorization). The default `single` authorization policy does not grant MCP access to external identities.

For multiple adapters, pass their tuple and list all enabled names in
`providers`. Include `single` and its credentials only when needed. Login
requires an explicit selection when multiple providers are active. A failed
attempt is never retried against another provider.

The built-in account binds its initial subject to the SQLite database. On
first upgrade keep the existing username. Later username changes rename
that same owner and retain grants, TOTP and history. Never reassign the
database to a different person. A colon is reserved for external subjects.

### Adapter responsibilities and integration boundaries

- `name` is a stable provider identifier, not the user display name. Return the public `Identity` type with provider, username, permanent user ID and an optional tuple of group names. The core validates the provider and subject on resolution.
- Authentication and resolution have different purposes: an existing grant is not a password verification, but resolution must still detect disabled, deleted or unknown identities. A provider that can validate credentials but cannot resolve identities safely is not sufficient on its own.
- A provider may expose the optional administration contract described in [Administration](administration.md). That contract is independent of signing in.
- The application creates and passes trusted plugin instances. It owns their configuration, credentials, connection pools and shutdown. The current protocols have no automatic plugin startup/shutdown callbacks. Close resources using the embedding application's lifespan when needed.
- The core handles OAuth, TOTP, rate limiting, token state and audit. Do not duplicate these services in an adapter. The current primary authentication contract is username/password plus identity resolution; it does not implement a federated browser redirect protocol such as SAML or OIDC.

External adapters can be distributed independently of this package. The demo's environment-only launcher does not import arbitrary plugin code.
