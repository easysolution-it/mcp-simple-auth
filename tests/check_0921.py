"""Focused 0.9.21 checks with temporary SQLite databases and ASGI clients."""
import asyncio
from contextlib import closing
from pathlib import Path
import re
import secrets
import sqlite3
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from cryptography.fernet import Fernet
import pyotp
from starlette.testclient import TestClient
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from mcp_simple_auth.api import (AuthConfig, DemoModule, Rule, account_admin, create_app,
                                 hash_password, rbac_admin)
from mcp_simple_auth.audit import AuditLog
from mcp_simple_auth.audit_ip import AuditIPMiddleware
from test_diagnostics import register, session
from test_unified import ORIGIN, REDIRECT, CHALLENGE, issue_token

PEER = "192.0.2.10"
CLIENT = "198.51.100.21"


def t01(path):
    password = secrets.token_urlsafe()
    cfg = AuthConfig(db_path=path, username="tester", password_hash=hash_password(password),
                     totp_encryption_key=Fernet.generate_key().decode())
    with account_admin(cfg) as admin:
        admin.totp("tester", "enable", confirm=True)
    with TestClient(create_app(cfg, ORIGIN), base_url=ORIGIN, follow_redirects=False) as c:
        params = dict(client_id=register(c), redirect_uri=REDIRECT, response_type="code",
                      code_challenge=CHALLENGE, code_challenge_method="S256", scope="user",
                      state="test", resource=ORIGIN + "/mcp")
        url = c.get("/authorize", params=params).headers["location"]
        login = c.get(url)

        def submit(page, endpoint, data):
            assert page.status_code == 200 and page.headers["referrer-policy"] == "same-origin"
            assert page.headers["cache-control"] == "no-store"
            assert all(x in page.headers["set-cookie"].lower() for x in ("httponly", "secure", "samesite=strict"))
            for origin in [["null"], ["https://other.example"], [ORIGIN, ORIGIN]]:
                assert c.post(endpoint, data=data, headers=[("origin", x) for x in origin]).status_code == 403
            return c.post(endpoint, data=data, headers={"origin": ORIGIN})

        seed = pyotp.random_base32()
        with patch("mcp_simple_auth.totp.pyotp.random_base32", return_value=seed):
            challenge = submit(login, "/login/callback", dict(username="tester", password=password,
                               state=parse_qs(urlsplit(url).query)["state"][0]))
        assert "frame-ancestors 'none'" in challenge.headers["content-security-policy"]
        state = re.search('name="state" value="([^"]+)"', challenge.text)[1]
        assert submit(challenge, "/login/totp", dict(state=state, otp=pyotp.TOTP(seed).now())).status_code == 302
    print("T01 PASS")


def t02(path):
    cfg = AuthConfig(db_path=path, username="test", password_hash=hash_password("test-password"),
                     authorization_provider="sqlite", trusted_proxies=[PEER])
    with rbac_admin(cfg) as admin:
        for perm in ("mcp.access", "demo.access"):
            admin.add_rule(Rule(permission=perm), subject="test")
    app = create_app(cfg, ORIGIN, modules=[DemoModule()])
    with TestClient(app, base_url=ORIGIN, follow_redirects=False, client=(PEER, 4321)) as c, closing(sqlite3.connect(path)) as db:
        pair = issue_token(c, c.get("/.well-known/oauth-authorization-server").json(), register(c), ORIGIN + "/mcp")
        headers = session(c, pair["access_token"])
        headers["X-Forwarded-For"] = CLIENT

        def events():
            return db.execute("""SELECT feature,reason,permission,client_ip,peer_ip,ip_source
                                FROM access_audit WHERE event='authorization_denied' ORDER BY rowid""").fetchall()

        previous = events()
        assert c.get("/mcp", headers=headers).status_code == 405 and events() == previous
        cases = [
            ("resources/subscribe", {"uri": "example://private/item"}, "unsupported:resources/subscribe", "unsupported", "mcp.access"),
            ("tools/call", {"name": "unregistered", "arguments": {}}, "unknown_feature:tools/call", "unsupported", "mcp.access"),
            ("tools/call", {"name": "get_time", "arguments": {}}, "get_time", "denied", "demo.time.read"),
        ]
        for number, (method, params, label, reason, permission) in enumerate(cases, 10):
            response = c.post("/mcp", headers=headers, json=dict(jsonrpc="2.0", id=number, method=method, params=params))
            assert response.json()["error"]["code"] == -32003
            previous.append((label, reason, permission, CLIENT, PEER, "trusted_proxy"))
            assert events() == previous
    print("T02 PASS")


async def t03():
    with closing(sqlite3.connect(":memory:")) as db:
        audit = AuditLog(db, None, True, 30)
        cfg = AuthConfig(trusted_proxies=[PEER])

        async def record(scope, receive, send):
            audit.record("login_success")

        app = AuditIPMiddleware(record, cfg)
        proxy = ProxyHeadersMiddleware(app, trusted_hosts=[PEER])

        async def check(handler, peer, expected, **extra):
            scope = dict(type="http", scheme="http", client=peer,
                         headers=[(b"x-forwarded-for", CLIENT.encode())], **extra)
            await handler(scope, None, None)
            assert db.execute("SELECT client_ip,peer_ip,ip_source FROM access_audit ORDER BY rowid DESC LIMIT 1").fetchone() == expected
            return scope

        direct = ("203.0.113.1", 1234)
        trusted = (PEER, 1234)
        unknown = (None, None, None)
        await check(app, direct, (direct[0], direct[0], "direct"))
        await check(proxy, direct, (direct[0], direct[0], "direct"))
        await check(app, trusted, (CLIENT, PEER, "trusted_proxy"))
        rewritten = await check(proxy, trusted, unknown)
        assert rewritten["client"] == (CLIENT, 0)
        await check(app, (CLIENT, 0), unknown)
        await check(proxy, trusted, (CLIENT, PEER, "trusted_proxy"), **{"mcp_auth.original_peer": trusted})
        await check(app, direct, unknown, **{"mcp_auth.original_peer": None})
        audit.record("login_success")
        assert db.execute("SELECT client_ip,peer_ip,ip_source FROM access_audit ORDER BY rowid DESC LIMIT 1").fetchone() == unknown
    print("T03 PASS")


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        t01(str(Path(tmp) / "login.db"))
        t02(str(Path(tmp) / "policy.db"))
        asyncio.run(t03())
