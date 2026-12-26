"""T01–T04 for the unified server, using only temporary credentials and SQLite."""
import hashlib
from importlib.metadata import version as installed_version
import json
import os
import platform
import re
import secrets
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import pyotp
from cryptography.fernet import Fernet
from starlette.testclient import TestClient

from mcp_simple_auth.passwords import hash_password
from mcp_simple_auth.simple_auth_provider import SimpleAuthSettings
from mcp_simple_auth.demo import create_demo_app as create_app
from test_diagnostics import RESOURCE, register, rpc, session
from test_unified import ORIGIN, REDIRECT, CHALLENGE, VERIFIER, call_tool, expire

TOOLS = {"get_auth_info", "get_authorization_info", "get_providers", "get_server_info", "get_token_info"}


def diagnostic(c, headers, name):
    result = rpc(c, headers, "tools/call", {"name": name, "arguments": {}})
    assert not result.get("isError")
    data = result["structuredContent"]
    assert len(result["content"]) == 1 and json.loads(result["content"][0]["text"]) == data
    return data


def exercise(path):
    username = "fixture"
    password = secrets.token_urlsafe()
    key = Fernet.generate_key()
    seed = pyotp.random_base32()
    options = dict(_env_file=None, db_path=str(path), username=username,
                   password_hash=hash_password(password), totp_encryption_key=key.decode())

    def app(dev=True):
        settings = SimpleAuthSettings(**options, DEV_MODE=dev)
        return TestClient(create_app(settings, ORIGIN), base_url=ORIGIN, follow_redirects=False)

    with patch.dict(os.environ, AUTH_PROVIDERS="single,unknown"):
        try:
            create_app(SimpleAuthSettings(**options), ORIGIN)
        except ValueError as exc:
            assert "AUTH_PROVIDERS" in str(exc)
        else:
            raise AssertionError("Unknown provider accepted")
    with patch.dict(os.environ):
        os.environ.pop("AUTH_PROVIDERS", None)
        assert SimpleAuthSettings(**options).providers == "single"

    with app() as c:
        db = sqlite3.connect(path)
        payload = Fernet(key).encrypt(json.dumps([username, seed]).encode())
        with db:
            db.execute("UPDATE totp SET status='enabled', encrypted=?, last_step=0 WHERE account=?",
                       (payload, username))
        client = register(c)
        r = c.get("/authorize", params=dict(client_id=client, redirect_uri=REDIRECT,
                  response_type="code", code_challenge=CHALLENGE, code_challenge_method="S256",
                  scope="user", state="test", resource=RESOURCE))
        login = r.headers["location"]
        page = c.get(login)
        assert page.status_code == 200 and 'name="provider"' not in page.text
        state = parse_qs(urlparse(login).query)["state"][0]
        form = dict(username=username, password=password, state=state)
        assert c.post("/login/callback", data={**form, "password": "wrong"}).status_code == 401
        challenge = c.post("/login/callback", data=form)
        assert challenge.status_code == 200 and "<img" not in challenge.text
        assert not db.execute("SELECT 1 FROM oauth_state WHERE namespace='auth_codes'").fetchone()
        state = re.search('name="state" value="([^"]+)"', challenge.text)[1]
        r = c.post("/login/totp", data=dict(state=state, otp=pyotp.TOTP(seed).now()))
        assert r.status_code == 302
        code = parse_qs(urlparse(r.headers["location"]).query)["code"][0]
        pair = c.post("/token", data=dict(grant_type="authorization_code", client_id=client,
                      code=code, code_verifier=VERIFIER, redirect_uri=REDIRECT, resource=RESOURCE)).json()
        call_tool(c, "/mcp", pair["access_token"])
        print("T01 PASS")

        factor = db.execute("SELECT * FROM totp").fetchone()
        expire(path, "tokens", pair["access_token"], 3600)
        assert c.post("/mcp", headers={"Authorization": "Bearer " + pair["access_token"]}, json={}).status_code == 401
        fresh = c.post("/token", data=dict(grant_type="refresh_token", client_id=client,
                       refresh_token=pair["refresh_token"], resource=RESOURCE)).json()
        assert fresh["expires_in"] == 3600 and fresh["refresh_token"] != pair["refresh_token"]
        assert db.execute("SELECT * FROM totp").fetchone() == factor
        call_tool(c, "/mcp", fresh["access_token"])
        print("T02 PASS")

    with app() as c:
        headers = session(c, fresh["access_token"])
        expected = dict(provider="single", subject=username, username=username, totp_enabled=True)
        assert diagnostic(c, headers, "get_auth_info") == expected
        assert db.execute("SELECT * FROM totp").fetchone() == factor
        for ns, token in [("tokens", fresh["access_token"]), ("refresh_tokens", fresh["refresh_token"])]:
            row = db.execute("SELECT value FROM oauth_state WHERE namespace=? AND key=?", (ns, hashlib.sha256(token.encode()).hexdigest())).fetchone()
            assert json.loads(row[0])["subject"] == username
        print("T03 PASS")

        version = db.execute("PRAGMA data_version").fetchone()
        tools = {t["name"]: t for t in rpc(c, headers, "tools/list", {})["tools"]}
        assert set(tools) == TOOLS | {"get_time", "get_audit_log"}
        for name in TOOLS:
            assert not tools[name]["inputSchema"].get("properties") and tools[name]["annotations"]["readOnlyHint"]
            assert c.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                          "params": {"name": name, "arguments": {}}}).status_code == 401
        assert diagnostic(c, headers, "get_auth_info") == expected
        assert diagnostic(c, headers, "get_providers") == {
            k: ["single"] for k in ("implemented", "configured", "active")}
        info = diagnostic(c, headers, "get_server_info")
        uptime = info.pop("uptime_seconds")
        assert type(uptime) is int and uptime >= 0
        assert info == dict(modules=["demo", "diagnostics"], app_version=installed_version("mcp-simple-auth"), python_version=platform.python_version(), mcp_sdk_version="2.4.1")
        assert diagnostic(c, headers, "get_token_info")["totp_enabled"] is True
        assert db.execute("PRAGMA data_version").fetchone() == version
    with app(False) as c:
        headers = session(c, fresh["access_token"])
        assert [t["name"] for t in rpc(c, headers, "tools/list", {})["tools"]] == ["get_time"]
    db.close()
    print("T04 PASS")


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        exercise(Path(directory) / "auth.db")
