"""Focused 0.8.0 checks. Run docker mode only against a disposable demo."""
import json
import re
import secrets
import sqlite3
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import httpx
import pyotp
from cryptography.fernet import Fernet
from starlette.testclient import TestClient

from mcp_simple_auth.api import AuthConfig, create_app, hash_password
from test_diagnostics import register, rpc
from test_unified import ORIGIN, REDIRECT, VERIFIER, CHALLENGE

PASSWORD = secrets.token_urlsafe()
HASH = hash_password(PASSWORD)
RESOURCE = ORIGIN + "/mcp"
HOST = urlsplit(ORIGIN).netloc


def config(**kwargs):
    return AuthConfig(username="tester", password_hash=HASH,
                      db_path=kwargs.pop("db_path", ":memory:"), **kwargs)


def login(c, client, username="tester", password=PASSWORD):
    r = c.get("/authorize", params=dict(client_id=client, redirect_uri=REDIRECT,
              response_type="code", code_challenge=CHALLENGE, code_challenge_method="S256",
              scope="user", state="test", resource=RESOURCE))
    url = urlsplit(r.headers["location"])
    assert c.get(url.path + "?" + url.query).status_code == 200
    return c.post("/login/callback", data=dict(username=username, password=password,
                  state=parse_qs(url.query)["state"][0]))


def exchange(c, client, response):
    code = parse_qs(urlsplit(response.headers["location"]).query)["code"][0]
    r = c.post("/token", data=dict(grant_type="authorization_code", client_id=client,
               code=code, code_verifier=VERIFIER, redirect_uri=REDIRECT, resource=RESOURCE))
    assert r.status_code == 200
    return r.json()


def initialize(c, pair):
    headers = {"Authorization": "Bearer " + pair["access_token"],
               "Accept": "application/json, text/event-stream"}
    response = c.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1,
        "method": "initialize", "params": {"protocolVersion": "2025-11-25",
        "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}})
    assert response.status_code == 200
    data = next((line[5:] for line in response.text.splitlines() if line.startswith("data:")), response.text)
    result = json.loads(data)["result"]
    assert result["serverInfo"]["name"] == "Example"
    assert result["serverInfo"]["version"] == "2.1"
    assert result["instructions"] == "Example instructions"
    headers["Mcp-Session-Id"] = response.headers["mcp-session-id"]
    headers["MCP-Protocol-Version"] = "2025-11-25"
    assert c.post("/mcp", headers=headers, json={"jsonrpc": "2.0",
                  "method": "notifications/initialized"}).status_code == 202
    return headers


def api():
    seen = set()

    def tools(server):
        @server.tool()
        async def hello() -> str:
            return "hello"

    app = create_app(config(server_name="Example", server_version="2.1",
                            server_instructions="Example instructions"), ORIGIN, register_tools=tools)

    async def wrapper(scope, receive, send):
        if scope["type"] == "http":
            seen.add(scope["path"])
        await app(scope, receive, send)
        if scope["type"] == "lifespan":
            seen.add("closed")

    with TestClient(wrapper, base_url=ORIGIN, follow_redirects=False) as c:
        assert c.get("/health").status_code == 200
        assert c.get("/.well-known/oauth-authorization-server").status_code == 200
        client = register(c)
        headers = initialize(c, exchange(c, client, login(c, client)))
        assert rpc(c, headers, "tools/call", {"name": "hello", "arguments": {}})["content"][0]["text"] == "hello"
    assert {"closed", "/health", "/register", "/login", "/token", "/mcp",
            "/.well-known/oauth-authorization-server"} <= seen
    print("T01 PASS")


def transport():
    options = dict(allowed_hosts=["gateway.example.com"], allowed_origins=["https://ui.example.com"],
                   allow_loopback=False)
    for invalid in [dict(allowed_hosts=["localhost:8890"]), dict(allowed_hosts=["[::1]"]),
                    dict(allowed_origins=["http://127.0.0.1"]), dict(allowed_origins=["https://*"])]:
        try:
            create_app(config(**(options | invalid)), ORIGIN)
        except ValueError:
            continue
        raise AssertionError("Invalid policy accepted")
    app = create_app(config(**options), ORIGIN, "/api")
    async def simulate_missing_host(scope, receive, send):
        # TestClient always supplies a Host, so remove it at the ASGI boundary.
        if scope["type"] == "http" and scope["query_string"] == b"missing":
            scope["headers"] = [(k, v) for k, v in scope["headers"] if k != b"host"]
        await app(scope, receive, send)

    with TestClient(simulate_missing_host, base_url="https://gateway.example.com", follow_redirects=False) as c:
        for path, status in [("/api/mcp", 401), ("/api/login", 400), ("/health", 200),
                             ("/.well-known/oauth-authorization-server/api", 200),
                             ("/.well-known/oauth-protected-resource/api/mcp", 200)]:
            for headers in [{}, {"origin": "https://ui.example.com"}]:
                assert c.get(path, headers=headers).status_code == status
            for host in [HOST, "localhost:8890", "127.0.0.1:8890"]:
                assert c.get(path, headers={"host": host, "x-forwarded-host": "gateway.example.com"}).status_code == 421
            for origin in [ORIGIN, "null", "https://ui.example.com/", "http://localhost:8890"]:
                assert c.get(path, headers={"origin": origin}).status_code == 403
            for key, value, code in [("host", "gateway.example.com", 421),
                                     ("origin", "https://ui.example.com", 403)]:
                assert c.get(path, headers=[(key, value)] * 2).status_code == code
            assert c.get(path + "?missing").status_code == 421
        assert c.options("/api/token", headers={"origin": "https://ui.example.com",
                         "access-control-request-method": "POST"}).status_code == 200
    print("T02 PASS")


def limits(path, audit):
    key = Fernet.generate_key()
    seed = pyotp.random_base32()
    clock = int(time.time())
    settings = config(db_path=path, audit_enabled=audit, totp_encryption_key=key.decode(),
                      login_max_attempts=2, login_window_seconds=10,
                      totp_max_attempts=1, totp_window_seconds=20)

    def start():
        return TestClient(create_app(settings, ORIGIN), base_url=ORIGIN, follow_redirects=False)

    def otp(value):
        page = login(c, client)
        assert page.status_code == 200
        state = re.search('name="state" value="([^"]+)"', page.text)[1]
        return c.post("/login/totp", data=dict(state=state, otp=value))

    with patch("mcp_simple_auth.totp.now", side_effect=lambda: clock), patch(
            "mcp_simple_auth.simple_auth_provider.time") as timer:
        timer.time.side_effect = lambda: clock
        with start() as c:
            db = sqlite3.connect(path)
            client = register(c)
            with db:
                db.execute("UPDATE totp SET status='pending',encrypted=?",
                           (Fernet(key).encrypt(json.dumps(["tester", seed]).encode()),))
            pair = exchange(c, client, otp(pyotp.TOTP(seed).at(clock)))
            assert otp("bad").status_code == 401
            assert login(c, client, username="unknown").status_code == 401
            assert login(c, client, password="wrong").status_code == 401
        clock += 9
        with start() as c:
            assert login(c, client).status_code == 429
            r = c.post("/token", data=dict(grant_type="refresh_token", client_id=client,
                       refresh_token=pair["refresh_token"], resource=RESOURCE))
            assert r.status_code == 200 and r.json()["refresh_token"] != pair["refresh_token"]
            clock += 1
            assert otp("bad").status_code == 429
            clock += 10
            assert otp("bad").status_code == 401
            rows = db.execute("SELECT event,reason,username FROM access_audit").fetchall()
            assert all(name != "unknown" for _, _, name in rows)
            if audit:
                assert {e for e, reason, _ in rows if reason == "rate_limited"} == {"login_failed", "totp_failed"}
            else:
                assert not rows
            db.close()


def docker(label="T04"):
    with httpx.Client(base_url="http://127.0.0.1:18980", headers={"Host": HOST}, trust_env=False) as c:
        assert c.get("/health").json()["status"] == "ok"
        assert c.get("/.well-known/oauth-authorization-server").json()["token_endpoint"] == ORIGIN + "/token"
        assert c.get("/.well-known/oauth-protected-resource/mcp").json()["resource"] == RESOURCE
        client = register(c)
        headers = initialize(c, exchange(c, client, login(c, client, password=sys.stdin.readline().strip())))
        tools = rpc(c, headers, "tools/list", {})["tools"]
        assert sorted(t["name"] for t in tools) == [
            "get_audit_log", "get_auth_info", "get_authorization_info", "get_providers", "get_server_info", "get_time", "get_token_info"]
    print(f"{label} PASS")


if __name__ == "__main__":
    if sys.argv[1:] == ["docker"]:
        docker()
    else:
        api()
        transport()
        with TemporaryDirectory() as temp:
            for enabled in (True, False):
                limits(str(Path(temp) / f"{enabled}.db"), enabled)
        print("T03 PASS")
