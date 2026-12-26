"""T01–T04. Run docker mode only in the isolated demo."""
import asyncio
import re
import sqlite3
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

import anyio
import pyotp
from cryptography.fernet import Fernet
from starlette.testclient import TestClient

from check_080 import ORIGIN, config, docker, exchange, login
from test_diagnostics import register, rpc, session
from test_plugins import Fake
from mcp_simple_auth.api import (AuthConfig, Authorization, Decision, Identity,
                                 ProviderUnavailable, account_admin, create_app)
from mcp_simple_auth.demo import create_demo_app


def client(app):
    return TestClient(app, base_url=ORIGIN, follow_redirects=False)


def single(path):
    settings = config(db_path=path, dev_mode=True, totp_encryption_key=Fernet.generate_key().decode())
    with account_admin(settings) as admin:
        admin.totp("tester", "enable", confirm=True)
    with client(create_demo_app(settings, ORIGIN)) as c:
        cid = register(c)
        seed = pyotp.random_base32()
        with patch("mcp_simple_auth.totp.pyotp.random_base32", return_value=seed):
            page = login(c, cid)
        state = re.search('name="state" value="([^"]+)"', page.text)[1]
        pair = exchange(c, cid, c.post("/login/totp", data=dict(state=state, otp=pyotp.TOTP(seed).now())))
        headers = session(c, pair["access_token"])
        names = {t["name"] for t in rpc(c, headers, "tools/list", {})["tools"]}
        assert names == {"get_time", "get_server_info", "get_providers", "get_auth_info",
                         "get_authorization_info", "get_audit_log", "get_token_info"}
        for name in sorted(names):
            result = rpc(c, headers, "tools/call", {"name": name, "arguments": {}})
            assert not result.get("isError"), name
            if name == "get_authorization_info":
                info = result["structuredContent"]
                assert info["subject"] == "tester" and info["authorization_provider"] == "single"
    fake = Fake(path)
    settings = AuthConfig(providers="fixture", db_path=path)
    with client(create_app(settings, ORIGIN, auth_providers=(fake,))) as c:
        cid = register(c)
        pair = exchange(c, cid, login(c, cid, "alice", fake.password))
        assert c.post("/mcp", headers={"Authorization": "Bearer " + pair["access_token"]},
                      json={}).status_code == 401
    print("T01 PASS")


class Rules:
    name = "fixture_policy"

    def __init__(self):
        self.hidden = set()

    async def check(self, request):
        if request.permission == "example.item.read":
            if request.resource_id == "timeout":
                await anyio.sleep_forever()
            if request.resource_id == "offline":
                raise ProviderUnavailable()
            if request.resource_id == "error":
                raise RuntimeError("private detail")
            if request.context == {"tenant": "own"}:
                return Decision(True, constraints={"read_only": True})
            return Decision(False)
        if request.permission == "mcp.access":
            return Decision(True)
        return Decision(request.identity.subject == "fixture:0" and request.permission not in self.hidden)


async def boundary():
    user = Identity("single", "tester")
    policy = Authorization(Rules(), timeout=0.1)
    for resource, reason in [("timeout", "timeout"), ("offline", "unavailable"),
                             ("error", "provider_error"), ("foreign", "denied")]:
        result = await policy.check(identity=user, permission="example.item.read", resource_id=resource)
        assert not result.allowed and result.reason == reason
    result = await policy.check(identity=user, permission="example.item.read", resource_id="1",
                                resource_type="document", context={"tenant": "own"})
    assert result.allowed and result.constraints == {"read_only": True}

    class Sync:
        name = "sync"

        def check(self, request):
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                return Decision(True)
            raise AssertionError("Blocking call")

    assert (await Authorization(Sync()).check(identity=user, permission="mcp.access")).allowed
    for name in ["unknown", "single,other"]:
        try:
            create_app(config(authorization_provider=name), ORIGIN)
        except ValueError:
            continue
        raise AssertionError("Unknown provider accepted")
    print("T02 PASS")


class DispatchRules(Rules):
    def __init__(self):
        super().__init__()
        self.readable = {"example://local/item/abc"}

    async def check(self, request):
        if request.permission != "example.item.read":
            return await super().check(request)
        if request.identity.subject != "fixture:0":
            return Decision(False)
        if request.resource_type is None and request.resource_id is None:
            return Decision(True)  # Template discovery only.
        return Decision(request.resource_type == "uri" and request.resource_id in self.readable)


class Example:
    id = "example"
    permissions = {n: "example." + n + ".read" for n in ("echo", "fixed", "item", "ask", "complete")}

    def register(self, server):
        @server.tool()
        def echo() -> str:
            return "visible"

        @server.resource("example://local/fixed", name="fixed")
        def fixed() -> str:
            self.reads.append("fixed")
            return "fixed"

        @server.resource("example://local/item/{key}", name="item")
        def item(key: str) -> str:
            self.reads.append(key)
            return key

        @server.prompt()
        def ask(topic: str) -> str:
            return topic

        @server.completion()
        async def complete(ref, argument, context):
            return {"values": ["answer"]}


def dispatch(path):
    fake = Fake(path)
    rules = DispatchRules()
    example = Example()
    example.reads = []
    settings = AuthConfig(db_path=path, providers=fake.name, authorization_provider=rules.name)
    calls = []

    def legacy(server):
        @server.tool()
        def undeclared() -> str:
            calls.append(1)
            return "unexpected"

    def configure(server):
        def direct() -> str:
            return "direct"
        server.add_tool(direct)

    app = create_app(settings, ORIGIN, auth_providers=(fake,), authorization_provider=rules,
                     register_tools=legacy, configure_mcp=configure, modules=[example],
                     mcp_permissions={"tool:direct": "application.direct.read"})
    with client(app) as c:
        cid = register(c)

        def connect(name):
            pair = exchange(c, cid, login(c, cid, name, fake.password))
            return session(c, pair["access_token"])

        alice, bob = connect("alice"), connect("bob")

        def denied(headers, method, params):
            r = c.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 5,
                       "method": method, "params": params})
            assert r.json()["error"]["code"] == -32003, method

        for method, field, names in [
            ("tools/list", "tools", {"echo", "direct"}),
            ("resources/list", "resources", {"fixed"}),
            ("resources/templates/list", "resourceTemplates", {"item"}),
            ("prompts/list", "prompts", {"ask"}),
        ]:
            assert {i["name"] for i in rpc(c, alice, method, {})[field]} == names
            assert not rpc(c, bob, method, {})[field]
        for method, params in [
            ("tools/call", {"name": "echo", "arguments": {}}),
            ("tools/call", {"name": "direct", "arguments": {}}),
            ("resources/read", {"uri": "example://local/fixed"}),
            ("resources/read", {"uri": "example://local/item/abc"}),
            ("prompts/get", {"name": "ask", "arguments": {"topic": "question"}}),
            ("completion/complete", {"ref": {"type": "ref/prompt", "name": "ask"},
                                     "argument": {"name": "topic", "value": "a"}}),
        ]:
            denied(bob, method, params)
            assert rpc(c, alice, method, params)
        assert example.reads == ["fixed", "abc"]
        denied(alice, "resources/read", {"uri": "example://local/item/private"})
        rules.readable.clear()
        rules.hidden.add("example.fixed.read")
        templates = rpc(c, alice, "resources/templates/list", {})["resourceTemplates"]
        assert [t["name"] for t in templates] == ["item"]
        for uri in ("example://local/item/abc", "example://local/fixed", "example://local/unknown"):
            denied(alice, "resources/read", {"uri": uri})
        assert example.reads == ["fixed", "abc"]  # No denied read reached a handler.
        denied(alice, "tools/call", {"name": "undeclared"})
        assert not calls
        rules.hidden.add("example.echo.read")
        denied(alice, "tools/call", {"name": "echo"})
        assert [t["name"] for t in rpc(c, alice, "tools/list", {})["tools"]] == ["direct"]
        rules.hidden.add("example.access")
        denied(alice, "prompts/get", {"name": "ask"})
        for method in ["resources/subscribe", "resources/unsubscribe", "subscriptions/listen"]:
            denied(alice, method, {"uri": "example://local/fixed"})
        assert c.get("/mcp", headers=alice).status_code == 405
        with sqlite3.connect(path) as db:
            assert db.execute("""SELECT 1 FROM access_audit WHERE event='authorization_denied'
                AND identity='fixture:0' AND provider='fixture' AND authorization_provider='fixture_policy'
                AND module='example' AND feature='echo' AND permission='example.echo.read'
                AND reason='denied'""").fetchone()
    print("T03 PASS")


if __name__ == "__main__":
    if sys.argv[1:] == ["docker"]:
        docker("T04")
    else:
        with TemporaryDirectory() as tmp:
            single(tmp + "/single.db")
            anyio.run(boundary)
            dispatch(tmp + "/dispatch.db")
