# Security and audit

[Documentation index](../README.md#documentation) · MCP Simple Auth 0.9.3

## Authentication limits

| Python field | Demo variable | Default |
| --- | --- | --- |
| `login_max_attempts` | `AUTH_LOGIN_MAX_ATTEMPTS` | 5 |
| `login_account_max_attempts` | `AUTH_LOGIN_ACCOUNT_MAX_ATTEMPTS` | 5 |
| `login_window_seconds` | `AUTH_LOGIN_WINDOW_SECONDS` | 300 |
| `totp_max_attempts` | `AUTH_TOTP_MAX_ATTEMPTS` | 5 |
| `totp_window_seconds` | `AUTH_TOTP_WINDOW_SECONDS` | 300 |

Use positive integers. Password and TOTP failures have separate rolling
SQLite windows, persistent across restarts even with auditing disabled. All
usernames and providers share the global primary limit. A second limit applies per provider
and normalized login name (`AUTH_LOGIN_ACCOUNT_MAX_ATTEMPTS`, Python
`login_account_max_attempts`, default 5). TOTP failures are scoped by subject. After the configured
number of failures, further attempts return HTTP 429 until a failure expires.
Blocked requests do not extend the window. An attacker can temporarily block
new logins. Existing grants and refresh remain available. When enabled, audit
records `login_failed` or `totp_failed` with reason `rate_limited`.

## Access audit

`AUDIT_ENABLED` defaults to true and accepts true or false. Recording is
independent of `DEV_MODE`. SQLite stores events in a separate `access_audit`
table in the same volume. `AUDIT_RETENTION_DAYS` must be a positive integer
(default 30). Records older than this window are removed at startup and on
event insertion. Reads never delete rows. There is no background worker.
Disabling recording hides existing events without immediately clearing the retained history; startup retention still applies. Schema migrations preserve existing rows during the migration itself.

| Event | When it is recorded |
| --- | --- |
| `login_success` | An authorization code is exchanged for a token pair, or an administrative login completes |
| `login_failed` | Primary credentials are rejected |
| `totp_enrolled` | The initial code confirms enrollment |
| `totp_success` | An already enrolled factor passes verification (OAuth or console) |
| `totp_failed` | Verification fails, including expired sessions and rate limits |
| `refresh_success` | A refresh token is exchanged for a new pair |
| `refresh_failed` | The token endpoint rejects a refresh request |
| `authorization_changed` | RBAC change |
| `admin_changed` | TOTP or external provider change |
| `admin_denied` | Rejected or failed administration attempt |
| `authorization_denied` | MCP policy denied access or visibility |
| `authorization_revoked` | An explicit revocation removes grants or pending authorizations |

For administrative events, identity identifies the verified operator when
available. Trusted local actions can have a null identity. The feature field
names the operation and target identifies the affected subject or item.
Historical targets remain null. Existing IP and retention settings apply.

Routine MCP calls, token expiry and normal rotation do not generate revocation
events. The record contains UTC time, event, provider, identity and username
when known, outcome and a controlled failure reason. Unverified input is never
used as an identity. Protect the volume because the log includes account names.

With diagnostics selected, `DEV_MODE=true` and the required MCP permissions, an authenticated account can call
`get_audit_log(limit=20, event=null, hours=24, ip=null)`. Use an integer limit of
1–100, a positive integer number of hours and, optionally, one exact event
name from the table. The tool returns `enabled` and an `events` list, newest
first, with ISO 8601 UTC timestamps. An empty list with `enabled: false`
means recording is disabled. By default each account sees only events linked to its subject.
Only the built-in single account may opt into global visibility through
`AUTH_SINGLE_ADMIN_AUDIT=true` (Python `single_admin_audit`, default false).
This includes unattributed failures. Recording still requires `AUDIT_ENABLED=true`. The separate operator API's `admin.audit.read` permission can authorize broader reads independently of this diagnostic setting.

### Audit IP addresses and reverse proxies

```ini
AUDIT_LOG_IP=true
TRUSTED_PROXIES=[]
```

Set `audit_log_ip` and `trusted_proxies` in Python. The optional `ip` filter
matches the normalized `client_ip` exactly and accepts a plain IPv4 or IPv6
address. IPv4-mapped IPv6 addresses use IPv4 form. Filters combine with the
existing identity, event, time and result limits. The additive migration
leaves all historical records intact, including expired rows on the migration
itself. Normal retention applies on subsequent writes and startups.

| ip_source | peer_ip | client_ip |
| --- | --- | --- |
| `direct` | TCP peer outside the trust list | Observed peer only. It may be an unconfigured proxy or NAT. |
| `trusted_proxy` | Trusted TCP peer | First untrusted hop scanning X-Forwarded-For from right to left |
| `peer_only` | Trusted TCP peer | Null when the chain cannot establish a client |
| Null | Null | Null for historical or local events, unavailable peer or disabled IP logging |

With IP auditing and `DEV_MODE=true`, enable INFO logging for
`mcp_simple_auth.audit_ip` to see why a trusted peer produced `peer_only`.
The fixed reasons are `xff_empty` (missing or blank),
`xff_limit` (more than 1024 bytes or more than 16 hops), `xff_invalid`, `xff_excluded`
(unspecified or multicast) and `xff_all_trusted`. No header values or
addresses are included in these messages. Check header handling at the
trusted boundary before changing proxy configuration. A rewritten ASGI
client alone cannot establish which condition occurred.


Only trust exact IPs or narrowly scoped CIDRs of verified proxies. For example,
`TRUSTED_PROXIES='["192.0.2.10","2001:db8:1::/64"]'` uses documentation
addresses. Wildcards and networks covering an entire address family are
rejected. Restrict backend access so an unrelated sender cannot share a
trusted peer address. Configure the edge proxy to replace inbound XFF with
the observed address and each subsequent trusted hop to append its peer.
Verify the actual TCP source and XFF handling before enabling trust.
A forwarded address identifies a network hop, never an authenticated user.

Only a trusted original TCP peer can supply X-Forwarded-For. Repeated
fields are joined in arrival order with a comma. The entire chain must fit
within 1024 bytes (including joining commas) and 16 plain IP literals.
Every element is validated before scanning from right to left past trusted
hops. Invalid entries, scoped addresses, ports, empty fields or elements,
and all-trusted chains produce no forwarded client. Other
forwarding headers are ignored. Raw headers are never copied to the audit.
See the [X-Forwarded-For trust model](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For).
Restrict audit access and choose an appropriate retention period for IP data.

**Embedding contract.** Keep Uvicorn `proxy_headers=False` as in the demo.
The application reads the original ASGI `scope["client"]` once for audit
without rewriting it. Uvicorn proxy rewriting would discard this distinction.
If an upstream layer rewrites the client, capture the socket tuple **before**
rewriting and pass it as `scope["mcp_auth.original_peer"]` along with the
unaltered XFF header. If the socket tuple was lost, explicitly set this key
to `None` or disable IP logging. Do not populate this key from HTTP headers.
A zero client port is treated as an unavailable original peer. Other prior
rewrites cannot reliably be detected by the application.

For an external Uvicorn launch use `--no-proxy-headers --no-access-log`
or `proxy_headers=False, access_log=False` in Python. Set
`AuthConfig(audit_log_ip=True, trusted_proxies=["192.0.2.10"], ...)`
with the actual verified socket peers in place of the documentation address.
Python configuration ignores dotenv. Uvicorn's `forwarded_allow_ips` does
not configure library trust. Adding a trusted network after Uvicorn has
replaced the peer cannot recover it. If other middleware requires rewriting,
disable server-level rewriting and capture the peer in a trusted outer ASGI
wrapper before running that middleware. Preserve the original XFF unchanged.

The audit middleware binds attribution to each HTTP scope. MCP dispatch
restores it for the individual message. With a rewritten client at port
zero and no preserved peer, all three address fields stay null. A nonzero
port alone does not establish provenance. Local events can also be null.

### OAuth forms and audit interpretation

Both login and second-factor forms use `Referrer-Policy: same-origin` so
same-origin form POSTs can carry the expected Origin. Null, foreign and
duplicate origins remain forbidden. Keep query strings, Referer, cookies
and request bodies out of access logs because an internal Referer may
include OAuth state.

In granular mode a standalone GET or HEAD rejected with 405 stops before
MCP dispatch. For dispatch denials with reason `unsupported`, the feature
label distinguishes `unknown_feature:<method>` (no matching entry, including
invalid references) from `unsupported:<method>` (unsupported operation).
Only fixed method names are retained. Other names use `unsupported:other`
or `unsupported:notification`. Normal policy denials keep the registered
feature, permission and provider reason. Historical generic events cannot
identify a specific method from HTTP timestamps alone.

## Optional two-factor authentication

TOTP is disabled by default. Upgrading from 0.5.1 adds one status column
to SQLite on startup. Existing encrypted factors remain enabled with the
same secret and replay counter. Password-only accounts remain disabled.
Keep the same volume, Compose project, username, public URL and encryption key.

### Set up the encryption key

Run the standalone utility on the Linux host from the project directory.
It uses only the Python standard library (Python 3.11 or later). It works
without Docker or the MCP service.

```bash
python3 configure.py totp-key
```

If .env is absent, the utility starts from .env.example. It fills an empty
or missing `AUTH_TOTP_ENCRYPTION_KEY` with 32 cryptographically random bytes
encoded as URL-safe Base64. It writes the file atomically with mode 600.
Keep one single-line assignment for this variable. No key is printed.

For a nonempty key the utility checks the format, not whether the key
decrypts your database. Press Enter to keep it. Only typing `yes` confirms
replacement. The utility first saves a private, mode-600 copy of the complete
old .env in `~/.mcp-simple-auth-backups/` outside the repository. Treat that copy
as sensitive. Keep the existing key for ordinary upgrades.

**Replacing the key makes the previous TOTP secret unreadable with the new
key. Existing TOTP users must enroll again.** Recreate the container after
any key change. If TOTP was enabled or pending, reset it from the host after
recreation. Skip the reset if TOTP is disabled.

```bash
docker compose up -d --force-recreate
docker compose exec mcp-simple-auth mcp-simple-auth-totp status
# Only for enabled or pending accounts after replacement:
docker compose exec mcp-simple-auth mcp-simple-auth-totp reset
```

The administrative reset revokes existing grants. Start a new OAuth login,
scan the new QR and verify the code. The configuration utility itself never
opens SQLite, revokes grants or changes enrollment state.

### Choose the authenticator label

Set `TOTP_ISSUER="Example Service"` in the local `.env` before starting the
container, or omit it to use `MCP Simple Auth`. The value must not be empty or
whitespace-only and cannot contain a colon or control characters. Use plain
text. PyOTP encodes the issuer in both the QR label and the URI query.
The account label uses the current verified identity's username (`AUTH_USERNAME` for single authentication). This setting has no effect on
the OAuth issuer, token validation or existing authenticator entries.
After an environment change, recreate the container to load it. Only new
enrollment and reset QR codes use the updated label.

### Browser enrollment and sign-in

| State | After a correct password |
| --- | --- |
| `disabled` | Complete OAuth without a second factor. |
| `pending` | Scan the QR in the browser and confirm a six-digit code to complete OAuth. |
| `enabled` | Enter a fresh six-digit code. No QR appears. |

On the trusted Docker host, check the status and require enrollment:

```bash
docker compose exec mcp-simple-auth mcp-simple-auth-totp status
docker compose exec mcp-simple-auth mcp-simple-auth-totp enable
```

Enable only works from disabled. It immediately changes the status to
pending. The CLI never displays a QR or requests an OTP. Start a new OAuth
login using HTTPS and first-party cookies. After verifying the password,
the server generates the QR locally and embeds it in a non-cacheable page.
Scan it with Google Authenticator, Proton Authenticator or Microsoft
Authenticator. Do not copy or share the QR. Enter the code in the browser.

If interrupted or rejected, restart sign-in. While pending, the same encrypted
secret is reused after password verification. The first valid confirmation
enables TOTP, consumes the time step and closes all other enrollment forms.
Wait for the next code before signing in again. The server uses RFC 6238
with HMAC-SHA1, 30-second steps and one adjacent step in either direction.
Keep both clocks synchronized. Finish within the original five-minute login
window. By default, five failures across sessions in a rolling five-minute window block
verification until a failure expires.

**Confirmed enable, reset and disable revoke the selected account’s access tokens,
refresh tokens, authorization codes and pending second factors immediately.**
The state change and revocation commit together. Registered OAuth clients
remain. Sign in again after these commands. Normal refresh after login
does not prompt for TOTP.

### Recovery and backups

Use the host CLI for single or the local administration API for external identities. There are no recovery codes.

```bash
docker compose exec mcp-simple-auth mcp-simple-auth-totp reset
docker compose exec mcp-simple-auth mcp-simple-auth-totp disable
```

Reset immediately discards the previous secret and returns enabled or
pending accounts to pending. Enroll again at the next browser login.
Use disable and confirm its prompt to return to password-only login.

The TOTP secret is encrypted with Fernet. Keep the key outside SQLite.
Use SQLite's online backup API and verify the copy with `PRAGMA integrity_check`.
Protect backups with restrictive permissions and keep an encrypted offline
backup of .env separate from the database. Missing or incorrect keys block
second-factor verification. Restore the matching key and recreate the container.
If the key is lost, provision a new key, recreate the container and use reset.
Restoring an old database can restore revoked grants and earlier replay state.

## Token storage and upgrades to 0.6.2

The server issues random opaque access and refresh tokens. SQLite stores only
their SHA-256 digests as lookup keys and omits the bearer values from JSON. This does not apply to authorization codes, client metadata or other OAuth state.
The server hashes the presented value on each lookup, rotation and revocation.
A stored digest cannot be used directly as a bearer. Expiry times, scopes,
resource checks and the diagnostic pairing identifier are unchanged.

Upgrades from versions that store plaintext access and refresh tokens require
a one-time offline conversion before starting 0.6.2 or later. Replace each token key with its lowercase
SHA-256 hex digest and remove the token field from its JSON in one transaction.
If conversion is not possible, invalidate the affected grants and sign in again.
Remove obsolete token-keyed user data, compact SQLite and check for old journals
and plaintext database copies. The application has no legacy lookup path.
Other OAuth metadata and client registrations still require protected storage.

## Refresh tokens

Send the MCP resource URL at authorization. After login, store both tokens
securely. Access tokens last 3600 seconds. To renew, POST form data to the
discovered token endpoint with grant_type=refresh_token, refresh_token and
client_id, using the registered client authentication method. Omit scope and
resource or repeat their original values exactly. Serialize renewals per client.
Each successful exchange atomically consumes the refresh token and returns
a new pair. Each new refresh token lasts 30 days. Replace the saved pair
immediately. A lost response after commit or an expired refresh token requires
a new login. Existing access tokens remain usable until expiry or revocation.
Use the exact issuer advertised by protected resource discovery, including
the trailing slash for an origin without a path prefix.

## Current limitations

Personal-use development baseline. The SQLite file is not encrypted as a whole. Protect the volume and backups. Do not expose the HTTP listener directly to
the Internet. Public deployment needs separate security review, including rate
limiting and OAuth hardening. The HTTPS integration has been validated for personal use; production security
and public multi-user deployment have not been validated.

## Trust boundaries

- Use a trusted HTTPS termination or another suitable TLS deployment; certificate issuance and network binding are the host application's responsibilities. The library does not manage certificates, proxies or Docker.
- Plugins are trusted, in-process code. The policy enforcement boundary is MCP dispatch and the operator API, not arbitrary application routes or direct Python calls.
- Do not use an audit IP, configured TOTP status or unvalidated tool argument as authentication proof. The IP attribution records the observed network path, not the person's identity.
- Keep OAuth token values, password hashes, encryption keys, SQLite files and logged identity/IP data private. Scope access and retention appropriately.
- Production multi-user and multiprocess deployments require separate assessment. No penetration test or security certification is claimed. See [Validation](validation.md) and the [security policy](../SECURITY.md) for vulnerability reporting.
