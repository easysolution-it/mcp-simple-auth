# Administration

[Documentation index](../README.md#documentation) · MCP Simple Auth 0.9.3

## In-process administration

### Trusted local maintenance

`account_admin` and `rbac_admin` are synchronous, privileged Python context
managers for a trusted host with the shared database file. Use the latter
for initial RBAC provisioning. Its optional actor attributes changes only.
Neither API verifies operator permissions. Never expose them to request
handlers. Run the entire local unit in a worker thread if needed.

```python
from mcp_simple_auth.api import account_admin

with account_admin(config, auth_providers=plugins) as admin:
    status = admin.totp(subject, "status")
    # Only after explicit approval by the local operator
    admin.revoke(subject, confirm=True)
```

TOTP enable, reset and disable require `confirm=True` and revoke the subject's
grants, codes and pending second factors. Direct revocation works even after
deactivation. Client registrations and other accounts remain intact. Pre-login
requests have no verified owner. The CLI prompts for confirmation; Python callers supply the explicit confirmation argument.

`AccountAdmin.single_subject()` returns the stable local subject when active.
`totp(subject, operation, *, confirm=False)` returns `disabled`, `pending` or
`enabled`. `revoke(subject, *, confirm=False)` returns the deleted row count.
Missing confirmation raises `PermissionError`. Invalid transitions and unknown
TOTP subjects raise `ValueError`. A missing RBAC entry can raise `KeyError`,
and uniqueness or foreign key violations can raise `sqlite3.IntegrityError`.
Let failures leave the trusted RBAC context to abort the batch.

### Authenticated operator API

`OperatorAdmin` adds no HTTP routes, web UI or MCP tools. The embedding host
must authenticate the operator and supply the verified Identity from its
own trusted session. Never build the actor from request arguments. The
backend resolves the actor again and checks the configured Authorization
policy for each call. A capability describes support only. No granular
administrator is created automatically. Missing grants, failures and
unhandled constraints deny access.

```python
from mcp_simple_auth.api import OperatorAdmin

async def inspect_account(config, actor, subject):
    admin = OperatorAdmin(config)
    capabilities = await admin.execute(actor, "capabilities")
    user = await admin.execute(actor, "get_user", subject=subject)
    return capabilities, user
```

Pass the same `auth_providers` and optional external `authorization_provider`
as the application. Each call requires a file-backed database and uses a separate connection. Synchronous I/O
runs in worker threads. Pass `auth_provider` to select an authentication
backend, defaulting to the actor's provider. Use canonical subjects. Every
operator mutation requires `confirm=True`. The host must collect that
confirmation separately. Unsupported operations raise `NotImplementedError`
after permission checks. Denials raise `PermissionError`.

| Permission | Operations |
| --- | --- |
| admin.users.read | capabilities, get_user, search_users, groups |
| admin.users.manage | create_user, update_user, delete_user, enable_user, disable_user, set_password |
| admin.totp.manage | totp_status, totp_enable, totp_reset, totp_disable |
| admin.oauth.revoke | grants, revoke |
| admin.roles.manage | roles, create_role, rename_role, delete_role, assignments, assign, unassign, mappings, map_group, unmap_group |
| admin.permissions.manage | rules, add_rule, remove_rule, effective |
| admin.audit.read | audit with optional subject, event, ip, hours and limit |

Role assignment can confer administrative privileges. Delegate it only to
trusted administrators. SQLite operations follow RBACAdmin keyword arguments.
For `effective`, supply a subject so the backend resolves current groups.

### Optional provider contracts

`AuthProviderAdmin` and `AuthorizationProviderAdmin` are independent structural
protocols. A provider can declare `admin_capabilities` as a frozenset of
supported operation names and implement sync or async
`admin_execute(operation, **params)`. Absent capabilities mean no support.
Authentication adapters return an Identity or None for `get_user`, a list
of identities for `search_users(query=..., limit=...)` and group names for
`groups`. Apply the limit at the source (default 20, range 1–100).
Never return credentials. User writes take a subject except for creation.
The built-in single authentication provider supports only `get_user` and `search_users`; its credentials are set in configuration, not via this API.
Single authorization has no management operations. SQLite uses RBACAdmin.
TOTP, selective revocation and audit are core operations. `admin.audit.read` grants operator audit access, including other subjects when no subject filter is supplied; this is distinct from the caller-scoped MCP diagnostic tool.

Native SQLite RBAC and TOTP changes commit together with their successful audit entries. A failed native transaction rolls back its changes before the denial is recorded. An external
provider and local audit cannot share a distributed transaction. Reconcile
external state before retrying an ambiguous failure.

## Provider administration operation reference

These are the standard operation names and keyword arguments used by the current operator API and console. Implement only supported operations. The core checks capabilities and operator permissions before dispatch. The provider must validate its own semantics and never return secrets. The following tables describe the implemented conventions, not a new schema or new API.

### Authentication provider operations

| Operation | Arguments | Provider result |
| --- | --- | --- |
| get_user | subject | Identity or None |
| search_users | query (optional), limit (default 20, 1–100) | List of Identity objects belonging to this provider |
| groups | limit (default 20, 1–100) | List of group-name strings |
| create_user | username, password | Mutation; no result exposed to operator |
| update_user | subject, username | Mutation |
| enable_user / disable_user / delete_user | subject | Mutation |
| set_password | subject, password | Mutation |

Use a canonical subject for existing users. Authenticate and resolve identities independently of administration. Do not reuse IDs when deleting and recreating an account. Apply search limits at the source. User writes are subject to the backend's own validation and permission model. `OperatorAdmin.execute` takes the optional `auth_provider` selector separately; it is not an implicit target identity.

### Authorization provider operations

| Operation | Arguments | Read result / mutation |
| --- | --- | --- |
| roles | None | List of role names |
| create_role / delete_role | name | Mutation |
| rename_role | name, new_name | Mutation |
| assignments | exactly one of subject, group | List of assigned role names |
| assign / unassign | role, exactly one of subject, group | Mutation |
| mappings | provider | List of external/local group pairs |
| map_group / unmap_group | provider, external, group | Mutation |
| rules | exactly one of role, subject, group | Mapping of rule IDs to Rule objects (native RBAC convention) |
| add_rule | rule (Rule), exactly one of role, subject, group | Mutation |
| remove_rule | rule_id | Mutation |
| effective | subject at operator API; resolved identity at provider dispatch | EffectivePermissions snapshot (native RBAC convention) |

The native `RBACAdmin.add_rule` returns the new integer ID in trusted local use. The native SQLite operator dispatch also returns the result of its RBAC operation (including the new rule ID). External provider mutation results are discarded; do not rely on them. Use supported structured results to allow the console to render them. The console is not a generic UI for arbitrary plugin-specific operations.

### Core operations

| Operation | Arguments | Result |
| --- | --- | --- |
| capabilities | None | Supported authentication and authorization operations |
| totp_status | subject | Current TOTP configuration |
| totp_enable / totp_reset / totp_disable | subject | Updated TOTP configuration and selective grant revocation |
| grants | subject | Up to 100 grant metadata records (kind, client_id, expires_at) |
| revoke | subject | Selective grant revocation count |
| audit | optional subject, event, ip, hours, limit | enabled flag and matching events |

The caller must supply explicit `confirm=True` to operator mutations, and the host must obtain confirmation from the authenticated operator. Do not construct that operator from arbitrary request fields or expose trusted local maintenance APIs to remote callers.

### Timeouts and lifecycle

Authentication/identity resolution and policy checks use their configured core timeouts. The current external administrative `admin_execute` dispatch does not enforce a separate core timeout; adapters must bound their own I/O and avoid blocking an async event loop. There is no automatic plugin lifecycle hook. External changes and local audit cannot be made atomic across independent systems. A timeout or ambiguous error from a backend requires checking its state before retrying.

See [Authorization providers](authorization-providers.md#sqlite-authorization) for native RBAC semantics and [Web console](web-console.md) for UI integration.
