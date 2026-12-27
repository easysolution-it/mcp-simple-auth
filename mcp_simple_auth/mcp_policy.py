"""MCP SDK 2.4.1 registration inventory and per-message enforcement."""
import logging
from dataclasses import dataclass

from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.shared.exceptions import MCPError
from starlette.responses import Response

from .audit_ip import AddressInfo, SCOPE_KEY, current_address
from .authorization import (AuthorizationContext, AuthorizationRequest, PERMISSION,
                            _bind_request)

logger = logging.getLogger(__name__)
LISTS = {
    "tools/list": ("tool", "tools"),
    "prompts/list": ("prompt", "prompts"),
    "resources/list": ("resource", "resources"),
    "resources/templates/list": ("template", "resourceTemplates"),
}
CONTROL = {"initialize", "ping", "notifications/initialized", "notifications/progress",
           "notifications/cancelled", "logging/setLevel"}


# Never persist arbitrary JSON-RPC method names, target names or arguments.
_LOOKUP_METHODS = {"tools/call", "prompts/get", "resources/read", "completion/complete"}
_UNSUPPORTED_METHODS = {
    "resources/subscribe", "resources/unsubscribe", "resources/directory/read",
    "subscriptions/listen", "notifications/roots/list_changed", "roots/list",
    "tasks/get", "tasks/list", "tasks/result", "tasks/cancel",
}


def _audit_feature(method):
    if method in _LOOKUP_METHODS:
        return "unknown_feature:" + method
    if method in _UNSUPPORTED_METHODS:
        return "unsupported:" + method
    return "unsupported:notification" if method.startswith("notifications/") else "unsupported:other"


@dataclass(frozen=True)
class Feature:
    module: str
    name: str
    permission: str | None


def key(kind, item):
    if kind == "resource":
        return str(item.uri)
    if kind == "template":
        return item.uri_template
    return item.name


def inventory(server):
    # The high-level SDK has no public synchronous registration observer.
    groups = {"tool": server._tool_manager.list_tools(),
              "prompt": server._prompt_manager.list_prompts(),
              "resource": server._resource_manager.list_resources(),
              "template": server._resource_manager.list_templates()}
    entries = {(kind, key(kind, item)): item for kind, group in groups.items() for item in group}
    completion = server._lowlevel_server.get_request_handler("completion/complete")
    if completion is not None:
        entries["completion", "complete"] = completion
    return entries


class Policy:
    def __init__(self, server, auth, read_status, *, dev_mode=False):
        self.dev_mode = dev_mode
        self.read_status = read_status
        self.server = server
        self.auth = auth
        self.entries = {}
        self.features = {}
        self.middleware = tuple(server.middleware)

    def capture(self, module, permissions):
        entries = inventory(self.server)
        if self.auth.granular and (self.server._custom_starlette_routes
                                   or tuple(self.server.middleware) != self.middleware):
            raise ValueError("Custom routes and SDK middleware are unavailable in granular mode")
        for index, item in entries.items():
            if self.entries.get(index) is item:
                continue
            kind, identifier = index
            name = "complete" if kind == "completion" else item.name
            permission = permissions.get(f"{kind}:{name}", permissions.get(name))
            if not isinstance(permission, str) or not PERMISSION.fullmatch(permission):
                permission = None
            self.features[index] = Feature(module, name, permission)
        self.entries = entries

    async def allowed(self, identity, index, *, uri=None, discovery=False):
        feature = self.features.get(index)
        if feature is None or index not in self.entries:
            return False
        options = dict(identity=identity, module=feature.module, feature=feature.name,
                       discovery=discovery, enforce_unconstrained=True)
        if not (await self.auth.check(permission=feature.module + ".access", **options)).allowed:
            return False
        if not feature.permission:
            if not self.auth.granular:
                return True
            self.auth.deny(AuthorizationRequest(identity, "undeclared", feature.module, feature.name),
                           "missing_permission")
            return False
        return (await self.auth.check(permission=feature.permission,
                                     resource_type="uri" if uri else None, resource_id=uri,
                                     **options)).allowed

    def resource(self, uri):
        if not isinstance(uri, str):
            return None
        if ("resource", uri) in self.entries:
            return "resource", uri
        # Reject aliases rather than risk authorizing a different SDK target.
        if uri in self.server._resource_manager._encoded_uris:
            return None
        for index, item in self.entries.items():
            if index[0] == "template":
                try:
                    if item.matches(uri) is not None:
                        return index
                except Exception:
                    return None
        return None

    async def __call__(self, ctx, call_next):
        user = ctx.request.scope.get("user") if ctx.request is not None else None
        if not isinstance(user, AuthenticatedUser):
            raise MCPError(code=-32003, message="Access denied")
        identity = getattr(user.access_token, "_identity", None)
        if identity is None or identity.subject != user.access_token.subject:
            raise MCPError(code=-32003, message="Access denied")
        # SDK sessions can dispatch later messages in the first request's task context.
        address_token = current_address.set(ctx.request.scope.get(SCOPE_KEY, AddressInfo()))
        try:
            with _bind_request(AuthorizationContext(self.auth, identity), self.read_status):
                return await self.dispatch(ctx, call_next, identity)
        finally:
            current_address.reset(address_token)

    async def dispatch(self, ctx, call_next, identity):
        method = ctx.method
        params = ctx.params or {}
        if self.auth.granular:
            current = inventory(self.server)
            if (current.keys() != self.entries.keys() or
                    any(self.entries[k] is not v for k, v in current.items())):
                raise MCPError(code=-32003, message="Registration changed")
        if method == "server/discover":
            # DirectTokenVerifier already checked mcp.access. The SDK returns
            # protocol metadata, never the filtered feature inventory.
            if self.dev_mode:
                logger.info("MCP negotiation method=server/discover")
            return await call_next(ctx)
        if method in CONTROL:
            return await call_next(ctx)
        if method in LISTS:
            kind, field = LISTS[method]
            result = await call_next(ctx)
            visible = []
            # SDK 2.4.1 serializes inside call_next, before unwinding middleware.
            selector = {"resource": "uri", "template": "uriTemplate"}.get(kind, "name")
            for item in result[field]:
                target = item[selector]
                if await self.allowed(identity, (kind, target), discovery=True, uri=target if kind == "resource" else None):
                    visible.append(item)
            return {**result, field: visible}

        uri = None
        index = None
        if method in ("tools/call", "prompts/get"):
            if isinstance(params.get("name"), str):
                index = ("tool" if method == "tools/call" else "prompt", params["name"])
        elif method == "resources/read":
            uri = params.get("uri")
            index = self.resource(uri)
        elif method == "completion/complete":
            ref = params.get("ref")
            if isinstance(ref, dict):
                if ref.get("type") == "ref/prompt" and isinstance(ref.get("name"), str):
                    index = ("prompt", ref["name"])
                elif ref.get("type") == "ref/resource" and isinstance(ref.get("uri"), str):
                    index = ("template", ref["uri"])
                if index and not await self.allowed(identity, ("completion", "complete")):
                    raise MCPError(code=-32003, message="Access denied")
        if index in self.entries:
            if await self.allowed(identity, index, uri=uri):
                if self.auth.granular and inventory(self.server).get(index) is not self.entries[index]:
                    raise MCPError(code=-32003, message="Registration changed")
                return await call_next(ctx)
        elif not self.auth.granular:
            return await call_next(ctx)
        else:
            self.auth.deny(AuthorizationRequest(identity, "mcp.access", feature=_audit_feature(method)), "unsupported")
        raise MCPError(code=-32003, message="Access denied")


class NoBackChannel:
    """No standalone session notifications without recipient authorization."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["method"] in ("GET", "HEAD"):
            return await Response(status_code=405, headers={"Allow": "POST, DELETE"})(scope, receive, send)
        await self.app(scope, receive, send)
