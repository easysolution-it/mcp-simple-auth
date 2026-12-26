# Web console

[Documentation index](../README.md#documentation) · MCP Simple Auth 0.9.1

## Optional administration console

The console is off by default. The library accepts Python configuration
without reading environment variables. Only the demo reads
`ADMIN_WEB_ENABLED=true`. With an empty base path, open `/admin` over HTTPS.
Use a trusted HTTPS origin and a file-backed SQLite database, and restrict network access to intended operators.
The proxy must preserve the public Host and browser Origin. Disable automatic
proxy header rewriting as described under audit IP addresses.

### Integrated application

```python
from mcp_simple_auth.api import AdminWebConfig, AuthConfig, create_app


def integrated(settings: AuthConfig, modules):
    return create_app(settings, "https://mcp.example.com", base_path="/service",
                      modules=modules, admin_web=AdminWebConfig(session_seconds=1800))
```

This serves `/service/admin` on the existing listener. The console uses the
same identity providers, authentication service, rate limits, TOTP records,
authorization policy configuration and audit. Only active modules are listed.
Omit `admin_web` to remove the route. Choose a distinct path via
`AdminWebConfig(path="/operations")`.

### Standalone ASGI application

```python
from mcp_simple_auth.api import AdminWebConfig, AuthConfig, create_admin_app


def standalone(settings: AuthConfig, modules=()):
    return create_admin_app(settings, "https://ops.example.com",
                            config=AdminWebConfig(path="/console"),
                            modules=modules)
```

The host chooses the ASGI listener, port and TLS termination. The example
serves `/console` with no MCP or OAuth endpoints. The optional module list
supplies metadata only. For external providers pass the same trusted
`auth_providers` and `authorization_provider` as the application. Use the same
file-backed database and credentials when administering an existing service.
The standalone factory owns its authentication connection. Integrated mode
shares the parent connection. Operator actions use short-lived connections.
Run ASGI lifespan for startup and shutdown, including the child's lifespan
when mounted by another application. Use one worker and one process per
SQLite deployment. A separate listener can run in that process. There is
no cross-process session store or coordination.

### Access and security

The browser uses the normal password provider and TOTP, including QR enrollment
for pending accounts. At least one supported administrative action must be
authorized. The menu follows provider capabilities and the [permission table](administration.md#authenticated-operator-api). Single authentication and single authorization give the configured
owner access. Provision granular access locally first. No bootstrap privileges
are granted by the console. Operators with role management can delegate roles.

The console sends `Referrer-Policy: same-origin` so browser form submissions
to the same origin retain their Origin header. Missing, null and foreign
origins remain forbidden on POST. Avoid overriding this policy at the proxy.

The console checks Host, requires a matching Origin on form submissions and
uses a session-bound CSRF value, escaped templates, no-store responses and
a restrictive Content Security Policy. The Secure, HttpOnly, SameSite=Strict
cookie contains an opaque random identifier rotated at login and OTP steps.
Active sessions have a fixed lifetime of 30 minutes by default, measured from issuance, not extended by activity. Login and OTP stages each have a five-minute lifetime. Sign-out or process restart clears the applicable sessions. CSRF values rotate on active-session POST requests.
Credentials, bearer grants and encryption keys are never returned by the
administrative APIs. Protect the enrollment QR like a password. It is shown
only during pending enrollment after primary authentication.

Identity, policy and TOTP revision are checked on subsequent requests.
Successful console operations to disable, delete or update a user, set a password, or enable, reset or disable TOTP invalidate that subject's sessions in this console process. External providers
must report disabled or deleted accounts during resolution and use stable,
non-recycled subjects. Changes outside this process that do not change
identity status or TOTP revision may require a restart to clear sessions.

Use a canonical subject for TOTP and OAuth operations. Grants show only
kind, client identifier and expiration (up to 100 records, including authorization codes). Signing in
and signing out do not issue or revoke MCP grants. Confirm destructive
changes explicitly. Audit results default to 20 entries over 24 hours and
accept up to 100. Roles and rules appear only for supporting providers.
Use the sidebar to choose a section. Tables offer actions for the selected
identity, role, rule or audit entry. Revocation affects all grants for the
displayed subject. Audit filters combine actor, event, period, IP and limit.

In **Permissions → Add Rule**, choose exactly one role, user or group, select
Allow or Deny and choose a declared module or administrative permission.
Select Custom for another permission or a wildcard such as `documents.*`.
Advanced constraints accept module, feature, resource type and ID, discovery
visibility and an optional JSON object for context. Confirm before saving.
The user picker requests up to 100 identities per searchable provider.
Use an unlisted identifier for accounts outside the list. When enumeration
is unavailable, enter a known identifier directly. Lists and row actions
follow the same operator permissions and provider capabilities as the forms.

The configuration view exposes
only selected non-sensitive settings. No web configuration editor is included.

See [Administration](administration.md) for the provider capability contract and the operator permission checks. See [Security](security.md#audit-ip-addresses-and-reverse-proxies) for proxy trust.
