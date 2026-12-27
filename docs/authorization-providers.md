# Authorization providers

[Documentation index](../README.md#documentation) · MCP Simple Auth 0.9.3

## MCP authorization

`AUTHORIZATION_PROVIDER=single` is the default. Only the authenticated
built-in single identity can use MCP in this mode. Its access covers all
registered features, subject to development mode, OAuth and audit scope.
Other authentication providers require SQLite grants or an external policy.
Authentication providers can coexist. Each application has one authorization
provider. The factory rejects a missing, mismatched or reserved provider.
No environment string loads executable code.

An independent package can implement the public `AuthorizationProvider`
protocol. Give it a unique lower-case `name` matching `[a-z][a-z0-9_-]{0,31}` and a synchronous or asynchronous
`check(request: AuthorizationRequest) -> Decision` method. Pass its instance
and the matching configuration name to the factory.

```python
from mcp_simple_auth.api import AuthConfig, AuthorizationProvider, create_app


def build(config: AuthConfig, policy: AuthorizationProvider, modules, providers):
    settings = AuthConfig(**{**config.model_dump(), "authorization_provider": policy.name})
    return create_app(settings, "https://mcp.example.com", modules=modules,
                      auth_providers=providers, authorization_provider=policy,
                      authorization_timeout=3.0)
```

The immutable `AuthorizationRequest(identity, permission, module=None, feature=None, resource_type=None, resource_id=None, context=None, discovery=False)` carries a verified `identity` (including stable
`subject`), `permission`, optional `module`, `feature`, `resource_type`,
`resource_id` and application `context`. Return `Decision(True)` or
`Decision(False, "denied")`. A constrained allow can carry a `constraints`
mapping. The automatic MCP and operator checks reject constrained grants they cannot enforce. A trusted lower-level caller must enforce every applicable constraint before acting.

### Contract reference

| Member | Contract |
| --- | --- |
| `name` | Unique configured policy name; `single` and native `sqlite` are reserved. |
| `check(request)` | Synchronous or async; accepts `AuthorizationRequest`, returns `Decision`. |
| `request.identity` | Verified `Identity` with subject and provider groups. |
| `request.permission` | Dotted permission identifier. |
| `request.module`, `feature` | Optional module and feature selectors. |
| `request.resource_type`, `resource_id` | Optional resource selectors. |
| `request.context` | Optional trusted application context mapping. |
| `request.discovery` | True for visibility checks, false for execution. |
| `Decision.allowed` | Boolean outcome. |
| `Decision.reason` | Optional controlled denial reason: denied, disabled, missing_permission, unavailable, timeout, provider_error, unsupported or constraints. |
| `Decision.constraints` | Optional mapping; the caller must enforce every applicable constraint, otherwise deny. |

A decision must not be cached in a bearer grant. The core validates decisions and denies on timeout, exception or malformed output. By default the authorization timeout is three seconds (set `authorization_timeout` when creating the app). The external policy may also implement the optional [administrative contract](administration.md#optional-provider-contracts). Exactly one authorization provider is active per application. Its lifecycle remains owned by the embedding application.

Use `await authorization.check(identity=..., permission=..., **selectors)`
for low-level checks. The remaining keywords match `AuthorizationRequest`,
plus `enforce_unconstrained=False`. Return an exact `Decision` with a real
boolean and no reason on success. A provider exception yields a denial.
Each check has its own deadline. Late results are discarded, including
when a coroutine suppresses cancellation. Blocking workers may continue.
Use backend deadlines and keep checks free of side effects.

The request dataclass is frozen but nested mappings are not deep copies.
Treat inputs as read-only. `RequestContext.has_permission` and
`require_permission` reject every nonempty constraint mapping. To apply
SQLite context alternatives, use the lower-level decision through
`current_authorization()` and enforce them before accessing data.

See [MCP modules](mcp-modules.md#request-context-for-external-modules) for application checks, request context and SDK limitations.

## SQLite authorization

Select `AUTHORIZATION_PROVIDER=sqlite` (Python `authorization_provider="sqlite"`)
to enable granular mode with the existing file-backed application database.
Leave `AUTH_PROVIDERS` independent. SQLite here manages permissions only.
The factory creates the native provider, so omit the provider object.
The default single policy does not initialize RBAC tables. There is no bootstrap grant
or implicit administrator. Provision access from trusted Python code first.

```python
from mcp_simple_auth.api import Rule, rbac_admin

# config selects SQLite. subject comes from a verified identity.
with rbac_admin(config) as admin:
    admin.create_role("reader")
    admin.assign("reader", subject=subject)
    for permission in ("mcp.access", "demo.access", "demo.time.read"):
        admin.add_rule(Rule(permission=permission), role="reader")
    admin.map_group("directory", "operators", "support")
    admin.assign("reader", group="support")
    admin.add_rule(Rule(permission="diagnostics.*"), group="support")
    admin.add_rule(Rule(permission="diagnostics.audit.read", effect="deny"),
                   subject=subject)
    rule_id = admin.add_rule(Rule(permission="library.item.read",
                                  visibility_only=True), subject=subject)
    admin.add_rule(Rule(permission="library.item.read", module="library",
                        feature="item", resource_type="uri",
                        resource_id="example://local/item/abc"), subject=subject)
```

The example is a one-time transaction. Use `rbac_admin(config, actor=identity)`
to attribute trusted changes. Exceptions abort the whole batch including its
audit events. Keep transactions short and local. `rbac_admin` itself has no HTTP, MCP or CLI administration surface; open it only from trusted code. For an authenticated operator, use the separate [operator API](administration.md#authenticated-operator-api) or optional [web console](web-console.md).

- Use `roles()`, `create_role`, `rename_role` and `delete_role`. Foreign keys
  propagate renames and delete dependent assignments and rules.
- Use `assign`, `unassign` and `assignments` with exactly one `subject` or
  local `group`. `map_group(provider, external, group)` and `unmap_group`
  manage explicit links. `mappings(provider)` lists those links.
- Use `add_rule` and `rules` with exactly one `subject`, `group` or `role`.
  `rules` returns a mapping from integer IDs to rules. Use `remove_rule(id)`
  and add a replacement in the same transaction to edit a rule.
- `admin.effective(identity)` and `SQLiteAuthorizationProvider(path).effective(identity)`
  describe access for a current trusted identity. `get_authorization_info`
  only reports the authenticated caller. It separates directly assigned
  roles from effective roles, exact unconditional permissions from wildcard
  grants, unconditional denials and conditional rules. The exact permission
  list conservatively omits entries with possible denial exceptions.
  Wildcards and conditional grants are subject to all applicable denials.
  Use non-secret identifiers and context values visible to the affected user.

**Evaluation order**

1. Resolve the current identity. Use its stable subject for assignments and
   its provider name plus each exact entry in `Identity.groups` (a tuple of
   strings) for group mapping. Auth adapters own membership refresh and
   invalidation. An identical group name from another provider has no effect.
2. Combine direct, mapped group and inherited role rules in a single SQLite
   snapshot per check. No decision cache or OAuth token claim is involved.
   Each check after a committed edit sees the new policy.
3. Match exact dotted permissions, a trailing segment wildcard such as
   `library.*`, or `*`. A prefix wildcard requires a following segment.
   All supplied selectors use case-sensitive equality and combine with AND.
   A visibility-only rule applies to list requests (`discovery=True`).
   It never grants execution. A general grant applies to both discovery and
   execution, so use a separate visibility-only rule for restricted templates.
4. Missing required input cannot satisfy a grant. Resource-type grants
   require a concrete resource ID. A deny with missing input applies
   conservatively unless another known selector excludes it. Any matching
   deny overrides every allow, regardless of source or specificity. Otherwise
   one matching allow suffices. With no matching grant, access is denied.
5. For application checks, use `get_request_context()` as described in [MCP modules](mcp-modules.md#request-context-for-external-modules).
   Provide trusted string context, for example `context={"area": "public"}`.
   Equality constraints must match before access is granted. If every matching
   allow requires context, `decision.constraints["any_of"]` contains the
   matching alternatives. Each dictionary is a conjunction. Enforce these
   filters in the module or deny the operation. Never apply them as a blanket
   grant to other objects. The core supplies the concrete URI for native
   resource reads. A template listing carries no concrete URI.

The four tables `rbac_roles`, `rbac_assignments`, `rbac_groups` and
`rbac_rules` are initialized only by SQLite policy use or administration.
Rules store typed selectors as JSON. With auditing enabled, changes record
the operation and optional verified actor without storing policy payloads.
