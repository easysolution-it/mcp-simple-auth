# MCP modules

[Documentation index](../README.md#documentation) · MCP Simple Auth 0.9.3

## MCP modules

Import `MCPModule`, `DemoModule` and `DiagnosticsModule` from
`mcp_simple_auth.api`. A module supplies a stable unique `id` matching
`[a-z][a-z0-9_-]*`, a declarative `permissions` mapping and a synchronous
`register(server)` method. Pass configuration to its constructor. The method
receives the native SDK 2.4.1 server with its full API, including tools,
resources, resource templates, prompts and completions.

```python
from mcp_simple_auth.api import DemoModule, DiagnosticsModule, MCPModule, MCPServer, create_app


class Greeting:
    id = "greeting"
    permissions = {"welcome": "greeting.welcome.read"}

    def __init__(self, message: str):
        self.message = message

    def register(self, server: MCPServer) -> None:
        @server.tool()
        async def welcome() -> str:
            return self.message


custom: MCPModule = Greeting("Welcome")
app = create_app(config, "http://localhost:8890",
                 modules=[DemoModule(), DiagnosticsModule(), custom])
```

A separate Python distribution can depend on `mcp-simple-auth` and export its own
module classes. Install the distribution into the application environment,
import the trusted class and pass an instance. Modules execute in process.
Registration follows list order, then `register_tools`, then `configure_mcp`.
Both optional callbacks receive the same native server. Use `configure_mcp`
for general SDK setup. Callback registrations are tracked under the synthetic module `application` for authorization; use `mcp_permissions` to declare their feature permissions.

In library code, omitting `modules` preserves automatic development diagnostics.
An explicit list replaces that default, including `[]` for no selected modules (callbacks may still register features). The library does not automatically add `DemoModule`.
The standalone demo reads `MCP_MODULES=demo,diagnostics` by default. It accepts
only these built-in names. Unknown, empty and duplicate entries fail startup.
No environment value imports Python code. Selecting diagnostics always requires
development mode for activation. The demo module independently adds `get_time`.

### Request context for external modules

Pass an instance in `create_app(settings, public_url, modules=[Documents()])`.
Declare the tool permission and check each object before loading it.

```python
from mcp_simple_auth.api import MCPServer, get_request_context


class Documents:
    id = "documents"
    permissions = {"document_reader": "documents.reader.read"}

    def register(self, server: MCPServer) -> None:
        @server.tool()
        async def document_reader(document_id: str) -> str:
            request = get_request_context()
            await request.require_permission(
                "documents.item.read", module="documents", feature="document_reader",
                resource_type="document", resource_id=document_id,
                context={"operation": "read"})
            return request.subject  # Example for a per-user document store
```

`get_request_context()` returns a read-only `RequestContext` for one MCP
message. Calling it outside dispatch or using a saved handle after dispatch
or in a different request raises `LookupError`. Do not retain it in background jobs.

- `identity` is the verified Identity. Shortcuts include `subject`, `username`,
  `groups`, `authentication_provider`, `authorization_provider` and `mode`
  (`single` or `granular`).
- `client_ip`, `peer_ip` and `ip_source` follow the audit IP policy and may
  be None. Never use these fields as proof of identity.
- `totp_status` reads account configuration on first access (`disabled`,
  `pending`, `enabled` or None if unavailable). It does not show whether an
  OTP was verified for this session.
- `await request.has_permission(...)` takes the same arguments and returns a
  boolean. `require_permission` raises `PermissionError` on denial. Both reject
  provider errors and grants with unenforced constraints.
- `await request.effective_permissions()` returns the existing SQLite RBAC
  snapshot including effective roles and permissions, or None for Single and
  external providers. Use permission checks for decisions, even with a snapshot.
  The lower-level `current_authorization()` remains available.

Use the request identity from the core. Never accept an identity from tool
arguments. External synchronous checks run in a worker thread. Use bounded
backend timeouts because abandoned threads can continue running. Async checks
must yield cooperatively. Timeouts, `ProviderUnavailable`, exceptions and
malformed decisions deny access. No policy decision is stored in a grant.

### Enforcement and SDK limits

- Each authenticated MCP HTTP request requires `mcp.access`. List entries and
  direct invocations independently require `<module>.access` and the feature
  permission. For example, `demo.time.read` protects `get_time`.
- Module `permissions` keys are SDK feature names. A typed key such as
  `tool:read`, `resource:document`, `template:item` or `prompt:summary`
  takes precedence. Give names distinct permissions where appropriate.
  Use `mcp_permissions` for direct registrations through either callback
  under the synthetic module `application`. Missing or malformed permissions
  deny access in granular mode. Annotations confer no access.
- Resource reads prefer exact static URIs, then SDK template matches in
  registration order. Concrete URIs are passed to the policy. Encoded
  aliases of static resources are denied in granular mode. Completion
  requires both `completion:complete` (or `complete`) on the handler and the
  referenced prompt or template permission.
- This integration targets the unified `create_app` HTTP service and pins
  SDK 2.4.1. The inbound middleware interface is provisional. Registration
  inventory uses private SDK managers because no public synchronous observer
  covers every decorator. Review these integrations before changing SDKs.
  Granular mode requires startup-only registration and rejects custom SDK
  middleware and custom routes. Unknown operations are denied. Modules and
  callbacks are trusted Python code. Direct in-process function calls and
  arbitrary application routes are outside the MCP dispatch boundary.
- SDK 2.4.1 has no per-recipient authorization hook for outgoing resource
  events. Granular mode disables subscriptions, rejects standalone GET
  streams and uses JSON responses for POST. Resource pushes and server
  back-channel requests are unavailable. Single mode retains normal streaming.
- The existing audit table gains nullable authorization provider, module,
  feature and permission columns. Denials use controlled reasons and omit
  arguments, object IDs and responses. Access remains subject to audit scope.

### Session and revocation boundaries

The supported transport is Streamable HTTP through `create_app()`. SDK 2.4.1
compares the session owner with the authenticated principal (client ID,
issuer when supplied, and subject). A session ID alone confers no authority.
The policy binds the verified HTTP identity to the current MCP message and
invalidates its request handle on exit, including copies inherited by child
tasks. Extracted identity values are snapshots. Never reuse them as credentials.

A fresh HTTP request verifies the token and resolves the identity again.
Committed policy changes apply on the next check, including direct calls
after discovery. A visible template alone cannot authorize a concrete URI.
The core does not cancel work already admitted or retract responses already
delivered. Check application-specific objects immediately before use.
The SDK control messages for initialization, ping, progress, cancellation
and log level do not invoke application features. The granular dispatch
policy covers list and execution requests described above. Other transports
and custom routes do not inherit these guarantees.

### Lifecycle and trust

Registration is synchronous and takes place during application construction; handlers can be asynchronous. There is no plugin hot-loading or automatic plugin shutdown hook. The embedding application should create resources explicitly, manage their lifespan and pass them to module instances. A module is trusted in-process Python code, not a sandbox. Never treat a registered permission or client-supplied argument as proof of the caller's identity. Use the request context and enforce application-object restrictions before accessing data.

See [Authorization providers](authorization-providers.md) for policy decisions and SQLite RBAC.

### Protocol negotiation

After authentication and the unconstrained `mcp.access` check, the SDK
2.4.1 handler for `server/discover` advertises versions, capabilities and
server instructions. Keep instructions suitable for all admitted users.
Feature lists and execution still use their own permission checks.
With `DEV_MODE=true`, the `mcp_simple_auth.mcp_policy` INFO message
`MCP negotiation method=server/discover` identifies this dispatch independently
of IP attribution. Earlier generic unsupported events cannot identify the
original request retroactively.
