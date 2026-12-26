"""Focused 0.8.3 checks against an installed package, with disposable state."""
import os
import sys
from unittest.mock import patch

from starlette.testclient import TestClient

from check_080 import ORIGIN, config, docker, exchange, login
from test_diagnostics import register, rpc, session
from mcp_simple_auth.api import DemoModule, DiagnosticsModule, MCPModule, MCPServer, create_app
from mcp_simple_auth.demo import create_demo_app


def connect(c):
    client = register(c)
    pair = exchange(c, client, login(c, client))
    return session(c, pair["access_token"])


def selection():
    for value in ("", "demo,", "unknown", "example.module", "demo,demo", "diagnostics,diagnostics"):
        with patch.dict(os.environ, MCP_MODULES=value):
            try:
                create_demo_app(config(), ORIGIN)
            except ValueError:
                continue
            raise AssertionError("Invalid module configuration accepted")
    for value, dev, expected in [
        ("demo", True, ["demo"]),
        ("diagnostics", True, ["diagnostics"]),
        ("diagnostics", False, []),
        ("demo,diagnostics", False, ["demo"]),
        ("demo,diagnostics", True, ["demo", "diagnostics"]),
    ]:
        with patch.dict(os.environ, MCP_MODULES=value):
            app = create_demo_app(config(dev_mode=dev), ORIGIN)
        with TestClient(app, base_url=ORIGIN, follow_redirects=False) as c:
            headers = connect(c)
            names = {t["name"] for t in rpc(c, headers, "tools/list", {})["tools"]}
            declared = {name for mod in (DemoModule(), DiagnosticsModule())
                        if mod.id in expected for name in mod.permissions}
            assert names == declared
            if "diagnostics" in expected:
                info = rpc(c, headers, "tools/call", {"name": "get_server_info", "arguments": {}})
                assert info["structuredContent"]["modules"] == expected
    print("T01 PASS")


class Example:
    id = "example"
    permissions = {"hello": "example.hello.read", "message": "example.message.read",
                   "question": "example.question.read"}

    def __init__(self, value):
        self.value = value

    def register(self, server: MCPServer) -> None:
        @server.tool()
        async def hello() -> str:
            return self.value

        @server.resource("example://local/message", name="message")
        def message() -> str:
            return self.value

        @server.prompt()
        def question() -> str:
            return self.value


def external():
    module: MCPModule = Example("test message")
    seen = []
    app = create_app(config(dev_mode=True), ORIGIN, modules=[module],
                     register_tools=seen.append, configure_mcp=seen.append)
    assert len(seen) == 2 and seen[0] is seen[1] and isinstance(seen[0], MCPServer)
    with TestClient(app, base_url=ORIGIN, follow_redirects=False) as c:
        headers = connect(c)
        for group, name in [("tools", "hello"), ("resources", "message"), ("prompts", "question")]:
            entries = rpc(c, headers, group + "/list", {})[group]
            assert [item["name"] for item in entries] == [name]
    print("T02 PASS")


if __name__ == "__main__":
    if sys.argv[1:] == ["docker"]:
        docker("T03")
    else:
        selection()
        external()
