"""0.8.6 focused checks. No operational configuration or storage."""
import asyncio
from contextvars import copy_context
from unittest import TestCase

from starlette.testclient import TestClient

from check_modules import ORIGIN, config, connect, rpc
from mcp_simple_auth.api import (Authorization, AuthorizationContext, Decision, Identity,
                                 create_app, current_authorization, get_request_context)
from mcp_simple_auth.authorization import _bind_request

raises = TestCase().assertRaises


class External:
    id = "external"
    permissions = {"inspect_request": "external.inspect"}

    def register(self, server):
        @server.tool()
        async def inspect_request() -> str:
            r = get_request_context()
            self.saved = r
            self.copied = copy_context()
            assert r.identity is current_authorization().identity
            assert (r.username, r.subject, r.groups) == ("tester", "tester", ())
            assert r.authentication_provider == r.authorization_provider == r.mode == "single"
            assert (r.client_ip, r.peer_ip, r.ip_source) == ("2001:db8::1", "192.0.2.1", "trusted_proxy")
            assert r.totp_status == "disabled"
            assert await r.effective_permissions() is None
            with raises(AttributeError):
                r.username = "other"
            return "ok"


def t01():
    with raises(LookupError):
        get_request_context()
    module = External()
    app = create_app(config(trusted_proxies=["192.0.2.1"]), ORIGIN, modules=[module])

    async def transport(scope, receive, send):
        if scope["type"] == "http":
            scope["client"] = ("192.0.2.1", 1234)
        await app(scope, receive, send)

    with TestClient(transport, base_url=ORIGIN, follow_redirects=False) as c:
        headers = connect(c)
        headers["X-Forwarded-For"] = "2001:db8::1"
        result = rpc(c, headers, "tools/call", {"name": "inspect_request", "arguments": {}})
        assert not result.get("isError") and result["content"][0]["text"] == "ok"
        with raises(LookupError):
            module.copied.run(get_request_context)
        with raises(LookupError):
            _ = module.saved.identity
    print("T01 PASS")


class Rules:
    name = "fixture"

    async def check(self, req):
        await asyncio.sleep(0)
        if req.resource_id == "error":
            raise RuntimeError()
        if req.resource_id == "restricted":
            return Decision(True, constraints={"limit": 1})
        return Decision(req.permission == "example.read" and req.module == "example"
                        and req.feature == "read" and req.resource_type == "document"
                        and req.resource_id == req.identity.subject and req.context == {"tenant": "own"})


async def t02():
    auth = Authorization(Rules())
    handles = {}

    async def run(name, other):
        identity = Identity("fixture", name, name, (name,))
        with _bind_request(AuthorizationContext(auth, identity), lambda subject: "pending"):
            r = handles[name] = get_request_context()
            options = dict(module="example", feature="read", resource_type="document",
                           context={"tenant": "own"})
            await r.require_permission("example.read", resource_id=identity.subject, **options)
            assert r.identity == identity and r.groups == (name,) and r.mode == "granular"
            assert r.totp_status == "pending" and await r.effective_permissions() is None
            with raises(LookupError):
                _ = handles[other].subject
            for key in ("fixture:" + other, "restricted", "error"):
                assert not await r.has_permission("example.read", resource_id=key, **options)
                with raises(PermissionError):
                    await r.require_permission("example.read", resource_id=key, **options)
            options["context"] = {"tenant": "foreign"}
            assert not await r.has_permission("example.read", resource_id=identity.subject, **options)

    await asyncio.gather(run("a", "b"), run("b", "a"))
    print("T02 PASS")


if __name__ == "__main__":
    t01()
    asyncio.run(t02())
