# Validation and test history

[Documentation index](../README.md#documentation) · MCP Simple Auth 0.9.3

## Scope of this record

This page preserves the recorded isolated tests and live observations for their respective development milestones. The following independent results were supplied by the operator.

## Independent integration through 0.9.24

The operator installed the library from Git with pip in an independent
Python virtual environment. The separate mcp-demo application ran under
Uvicorn without Docker behind an HTTPS reverse proxy. Its synchronous
and asynchronous tools (`echo`, `get_hostname`, `get_disk_usage`) used
public APIs without editing library source.

Live checks passed for startup, OAuth, TOTP, automatic OAuth refresh,
SQLite persistence, integrated Web Admin, access auditing and proxy IP
attribution including repeated X-Forwarded-For fields. Server discovery
negotiation, selective discovery and synchronous and asynchronous calls
worked with ChatGPT.

The external authentication provider `demo` coexisted with `single`.
User search, group mapping, inherited roles, granular Allow/Deny rules,
dynamic changes and restoration, and the server, module and feature
permission gates were verified. One external user authenticated through
OAuth and executed tools through ChatGPT. The second user's permissions
were simulated without another OAuth login.

Live testing of an external AuthorizationProvider and independent testing
of the standalone console were deferred. This campaign did not directly
verify session or token revocation. These limits are separate from earlier
automated results below.

## Operational validation — 0.9.3

On 27 December 2026, the operator reported successful targeted checks for
administrative diagnostics and data integrity, security and authorization,
and Docker build, startup and health. All twelve registered MCP tools were
then discovered and called successfully through ChatGPT using an authenticated
administrative identity with TOTP and SQLite RBAC. The five new administrative
read tools returned RBAC configuration, user permissions, MCP feature
requirements, non-sensitive authentication settings and OAuth grant metadata.
An access token issued before deployment remained usable. No credential or
secret values were observed in the returned diagnostic data. Access denial and
DEV_MODE restrictions were verified in the targeted automated checks, not
with a second live identity in this final session.

## Validation status — 0.5.4

Validated on 25 December 2026 with a real ChatGPT MCP client over HTTPS:

| Check | Result |
| --- | --- |
| OAuth authorization and authenticated MCP tool call | Pass |
| Browser-based TOTP enrollment and QR confirmation | Pass |
| Subsequent login with password and TOTP, without a new QR | Pass |
| Container updates preserving SQLite state and existing grants | Pass |
| Optional `get_token_info` tool in development mode | Pass |
| Automatic OAuth refresh after access token expiry, with TOTP enabled | Pass |
| New access/refresh pair with 1-hour and 30-day lifetimes | Pass |
| No interactive password or OTP prompt during refresh | Pass |

The live diagnostic check first reported the existing access token and null
refresh metadata (a pair issued before diagnostics were enabled). After expiry,
a subsequent call succeeded without interactive authentication and reported
a newly issued access token and its linked refresh token, with TOTP still enabled.

Refresh-token rotation and rejection of the previous token are covered by
automated tests; the live check did not independently attempt replay of
the previous refresh token.

This is a validated personal-use development milestone, not a production
security certification.

## Validation status — 0.6.0 and 0.6.1

Validated with a real ChatGPT MCP client over HTTPS on 25 December 2026.

| Check | Result |
| --- | --- |
| 0.6.0 authenticated MCP calls after upgrade, using existing authorization | Pass |
| Active, configured and implemented provider reported as `single` | Pass |
| Request-scoped identity and enabled TOTP status | Pass |
| Server version, Python/SDK versions and process uptime diagnostics | Pass |
| Existing access and refresh token expiry preserved across the updates | Pass |
| 0.6.1 automatic OAuth refresh after access token expiry, with TOTP enabled | Pass |
| Audit enabled and `get_audit_log` callable with existing authorization | Pass |
| Successful refresh recorded as `refresh_success` | Pass |
| Event filters return the matching refresh and an empty TOTP failure result | Pass |

The new access token had a one-hour lifetime and the new refresh token had
a 30-day lifetime. The audit timestamp matched the new token's issuance time.
No interactive login or TOTP challenge was needed for the observed refresh.
No credential or token values were returned by the diagnostic tools.

The 0.6.0 deployment report records five passing test groups (provider
authentication, refresh, SQLite persistence, diagnostics and Docker).
The 0.6.1 deployment report records four passing test groups (audit event
recording, persistence/retention/disable, diagnostic access and filtering,
and Docker startup/healthcheck). These are isolated-environment tests;
the live client check above verified refresh and audit reads, not a new
browser login, failed credentials, TOTP enrollment or revocation on 0.6.1.
Replay rejection was tested in isolation, not attempted against live grants.

The audit starts recording new events after installation; it does not
reconstruct historical activity. These early records predate optional request IP logging. This remains a personal-use development
baseline, not a production security certification.

## Validation status — 0.6.2

Validated with a real ChatGPT MCP client over HTTPS on 25 December 2026,
after completing the one-time conversion of existing access and refresh
tokens to SHA-256 digests.

| Check | Result |
| --- | --- |
| Deployment reports successful token migration and SQLite integrity | Pass |
| Authenticated MCP calls on 0.6.2 using the existing authorization | Pass |
| Existing access and refresh token expiry preserved after migration | Pass |
| Server, token and audit diagnostics remain callable | Pass |
| Automatic refresh using the migrated refresh token after access token expiry | Pass |
| New access/refresh pair with one-hour and 30-day lifetimes | Pass |
| TOTP remains enabled without a new interactive challenge | Pass |
| Audit records the successful refresh with the matching issuance timestamp | Pass |

The deployment report records three passing isolated test groups: token
issuance/verification/refresh/revocation, SHA-256 storage and diagnostics,
and Docker startup/healthcheck. It also confirms successful atomic conversion
of existing grants, removal of plaintext token remnants from operational
SQLite storage and deletion of the identified old database backups.
This is not a claim of forensic erasure from all storage media or copies.

The live check first used the existing access token after migration. After
expiry, an authenticated call succeeded using the migrated refresh token,
and diagnostics showed a new token pair and a matching audit event. No new
interactive login was needed. Storage contents were verified on the host;
the remote MCP calls verified functionality, not the contents of SQLite.
Replay and revocation tests were performed in isolation, not repeated against
live grants. This remains a personal-use development baseline, not a production
security certification.

## Validation status — 0.7.0

The reusable library and the Docker demo were validated on 25 December 2026.
The deployment report records three passing isolated test groups:

| Test group | Result |
| --- | --- |
| T01 — Package installation, public Python API and external tool registration | Pass |
| T02 — OAuth login, browser TOTP enrollment, authenticated MCP and refresh | Pass |
| T03 — Docker build/startup, healthcheck, discovery and six demo/diagnostic tools | Pass |

A separate live check with the ChatGPT MCP client over HTTPS confirmed all
six tools on the deployed version:

| Tool | Observed result |
| --- | --- |
| `get_time` | Authenticated call returned the server time in UTC |
| `get_server_info` | Application 0.7.0, MCP SDK 2.4.1, Python 3.12.16 and process uptime |
| `get_auth_info` | Current identity, single provider and enabled TOTP |
| `get_providers` | `single` implemented, configured and active |
| `get_token_info` | Linked access/refresh expiry metadata and enabled TOTP |
| `get_audit_log` | Audit enabled; successful enrollment/login and earlier rejected authentication attempts visible |

For this deployment, credentials and authorization state were deliberately
reset for a fresh enrollment. After an initial unsuccessful reconnection
attempt, TOTP was reset again and the connector was reconnected. The subsequent
browser enrollment and OAuth login succeeded, as confirmed by the audit.
This operational reset was a test choice, not a requirement of the library
refactor. The exact cause of the earlier reconnection failure was not established.

The live diagnostics confirmed a one-hour access token and a 30-day paired
refresh token. Automatic refresh after access token expiry on **0.7.0**
remains to be verified with the real ChatGPT client. Refresh was covered
by T02 in isolation; successful live refresh on earlier releases is
documented above. The live test does not constitute a production security
certification.

## Subsequent deployment observations

The HTTPS reverse proxy served the administrative login page. After the
0.8.81 fix the public response returned HTTP 200 and a single
`Referrer-Policy: same-origin` header. The isolated browser-form test
completed login and TOTP and rejected null and missing origins. The public
page check alone does not establish a successful operator login.

The deployed IP audit configuration enabled recording with an explicit
trusted peer. Direct, forwarded and invalid chains were checked in isolation.
The proxy probe did not independently verify the original client address.
Historical rows retain null address fields.

## Operational validation — 0.8.81, 0.9.0 and 0.9.1

Real client checks in a personal-use deployment on 26 December 2026 confirmed the following. Operational identifiers, IP addresses, endpoint names and credential material are deliberately omitted.

| Check | Observed result |
| --- | --- |
| 0.8.81 administrative browser login after the Referrer-Policy correction | Pass; the operator confirmed login and audit recorded login_success and totp_success with module=admin |
| Administrative login independent of OAuth grants | Pass; the existing MCP token pair remained unchanged |
| 0.9.0 MCP tools after packaging consolidation | Pass; all seven tools callable |
| OAuth automatic refresh with TOTP enabled | Pass; matching refresh_success and new access/refresh expiry metadata; no new login |
| Original client IP attributed via trusted reverse proxy | Pass; live audit distinguished client_ip from peer_ip and reported trusted_proxy |
| Single authentication + SQLite authorization | Pass; administrator wildcard grant, existing OAuth session preserved |
| 0.9.1 MCP diagnostics and console login | Pass; seven tools and administrative TOTP before the rule test |
| Add deny for demo.time.read through web console | Pass; authorization_changed recorded and get_time denied with JSON-RPC -32003 despite wildcard allow |
| Other selected diagnostic calls while deny active | Pass; server and authorization diagnostics and audit remained accessible |
| Remove deny through web console | Pass; authorization_changed recorded and get_time restored under the same token pair without restart or re-login |

The deployment reports for 0.9.0 also record successful wheel/sdist builds and isolated installations, external application integration and Docker startup. The 0.9.1 report records successful rendering/forms, isolated rule creation/removal and Docker startup. These are reported automated checks, not independent reruns in the live test. The prior proxy observation above predates the subsequent successful live attribution. Live tests did not independently verify forged forwarding headers or token replay. Public multi-user security, real external provider integration, and a live administrative logout/revocation sequence are not certified by these observations.

## Tests

For 0.9.3 run `python tests/check_093.py` for T01 (administrative
diagnostic projections) and T02 (access controls and confidentiality).
The tests use disposable SQLite files and simulated bearer identities.
T03 covers Docker build, startup, health and logs.

For 0.9.2, T01 covers the public exports and contracts, with focused checks for late authentication and policy results. T02 covers the distribution build, isolated installation and pip check. T03 covers the Docker build, startup, health and logs. Independent integration testing belongs to 0.9.2x.

For 0.9.1 run `python tests/check_console_ui.py` with temporary databases for T01 and T02. T03 covers the Docker build, startup and health check.

For 0.9.0 build a wheel and source distribution with `python -m build` after installing the separate `build` package in an isolated development environment (it is not in the declared dev dependency group).
Inspect both archives, install each into a clean virtual environment and
run `python -m pip check` and import the public API (T01). Run
`python tests/check_library.py` against the installed package for T02.
T03 covers the Docker demo build, startup and health check. Historical
checks below are independent and describe the relevant milestone procedures; the current scripts can evolve. Install the project and its development dependencies in the isolated environment; scripts importing HTTPX need `httpx` from the dev group. Test against disposable databases and never reuse live credentials or grants.


For 0.8.8 run `python tests/check_admin_web.py` with the installed package
for T01–T03 using temporary databases. T04 covers Docker build, startup and health.

For 0.8.7 run `python tests/check_admin.py` with an installed package for
T01–T02. It uses temporary databases. T03 covers Docker build, startup and health.

For 0.8.6 run `python tests/check_request_context.py` in isolation for T01–T02.
T03 covers Docker build, startup and health.

For 0.8.52 run `python tests/check_audit_ip.py` in isolation for T01–T02.
T03 covers Docker build, startup and health.


For 0.8.51 run `python tests/check_consolidation.py` in an isolated installation
for T01–T03. T04 covers Docker build, startup and health only.


For 0.8.5 run `python tests/check_rbac.py` against the installed package for
T01–T03 with temporary databases. Run `python tests/check_authorization.py docker`
for T04 in the disposable single-authentication, single-authorization demo.


For 0.8.4 run `python tests/check_authorization.py` with an isolated installation
for T01–T03. For T04 run `python tests/check_authorization.py docker` in the
disposable Docker setup below using the default module list and single policy.


For 0.8.3 run `python tests/check_modules.py` against the installed package
for T01 (selection and development mode) and T02 (external SDK module).
For T03 run `python tests/check_modules.py docker` against the disposable
Docker setup described below for 0.8.0, using the default module list. Run Docker-mode scripts from a development checkout with their dependencies installed.


For 0.8.2 run `python tests/check_identity.py` (T01/T03) and
`python tests/test_plugins.py` (T02/T04) with the installed package in
isolation. T05 covers package installation and Docker startup and health.


For 0.8.0 run `python tests/check_080.py` in an isolated installation for
T01–T03. For T04 use a disposable Docker demo on loopback port 18980 with
`PUBLIC_URL=https://mcp.example.com`, `AUTH_ALLOWED_HOSTS` containing only `mcp.example.com`, `AUTH_ALLOWED_ORIGINS` containing only `https://mcp.example.com`, and `AUTH_ALLOW_LOOPBACK=false` (see [transport settings](deployment.md#server-identity-and-transport)). Enable development mode and use test username `tester` with a temporary password hash. Set the
server name to `Example`, version to `2.1` and instructions to
`Example instructions`. Pipe the temporary password to
`python tests/check_080.py docker` from the host checkout with the development dependencies installed. The script connects to host loopback port 18980; the standard runtime image does not include the test scripts or dev dependencies.


```bash
python3 tests/test_configure.py
python tests/test_diagnostics.py
python tests/test_token_storage.py
python tests/test_providers.py
python tests/test_audit.py
python tests/test_oauth.py
python tests/test_unified.py
python tests/test_totp.py
python tests/live_oauth.py
```

The TOTP tests cover browser enrollment, interrupted setup, concurrent
confirmation, administrative changes and migration from 0.5.1.
The unified tests cover discovery with and without a prefix, registration, PKCE,
login, tool calls, wrong audience rejection and SQLite persistence across app
restarts. They also simulate access and refresh expiry, race two refresh
requests and check client, scope, resource and replay rejection. The live test uses a real Uvicorn process on loopback port 19000.
Docker and reverse-proxy/client integration are tested separately. See the
validation status above for the completed real-client checks.
