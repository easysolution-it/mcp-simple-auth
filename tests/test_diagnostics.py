"""T01–T03: real MCP requests against isolated SQLite databases."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch

from starlette.testclient import TestClient

from mcp_simple_auth.passwords import hash_password
from mcp_simple_auth.simple_auth_provider import SimpleAuthSettings
from mcp_simple_auth.demo import create_demo_app as create_app
from test_unified import ORIGIN, REDIRECT, issue_token

RESOURCE = ORIGIN + "/mcp"
CALL = {"name": "get_token_info", "arguments": {}}


def rpc(c, headers, method, params):
    r = c.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": method, "params": params})
    assert r.status_code == 200
    if r.headers["content-type"].startswith("application/json"):
        return r.json()["result"]
    return next(json.loads(line[5:])["result"] for line in r.text.splitlines() if line.startswith("data:"))


def session(c, token):
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream"}
    r = c.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}})
    headers["Mcp-Session-Id"] = r.headers["mcp-session-id"]
    headers["MCP-Protocol-Version"] = "2025-11-25"
    assert c.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "method": "notifications/initialized"}).status_code == 202
    return headers


def register(c):
    return c.post("/register", json={"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none",
                  "grant_types": ["authorization_code", "refresh_token"], "scope": "user"}).json()["client_id"]


def record(db, namespace, key):
    return json.loads(db.execute("SELECT value FROM oauth_state WHERE namespace=? AND key=?", (namespace, hashlib.sha256(key.encode()).hexdigest())).fetchone()[0])


def update(db, namespace, key, **values):
    data = record(db, namespace, key)
    data.update(values)
    with db:
        db.execute("UPDATE oauth_state SET value=? WHERE namespace=? AND key=?", (json.dumps(data), namespace, hashlib.sha256(key.encode()).hexdigest()))


def check(c, db, headers, pair, enabled, linked=True):
    headers = {**headers, "Authorization": "Bearer " + pair["access_token"]}
    access = record(db, "tokens", pair["access_token"])
    expiry = access["expires_at"]
    refresh = record(db, "refresh_tokens", pair["refresh_token"])["expires_at"] if linked else None
    version = db.execute("PRAGMA data_version").fetchone()
    start = int(time.time())
    result = rpc(c, headers, "tools/call", CALL)
    assert db.execute("PRAGMA data_version").fetchone() == version
    assert not result.get("isError")
    info = result["structuredContent"]
    now = int(datetime.fromisoformat(info["server_time"]).timestamp())
    assert start <= now <= int(time.time())

    def iso(t):
        return datetime.fromtimestamp(t, timezone.utc).isoformat()

    assert info == dict(server_time=iso(now), access_token_issued_at=iso(expiry - 3600),
                        access_token_expires_at=iso(expiry), access_token_remaining_seconds=expiry - now,
                        refresh_token_expires_at=iso(refresh) if linked else None,
                        refresh_token_remaining_seconds=refresh - now if linked else None, totp_enabled=enabled)
    assert len(result["content"]) == 1 and json.loads(result["content"][0]["text"]) == info
    for secret in (pair["access_token"], pair["refresh_token"], access["client_id"], access["pair_id"]):
        assert secret not in json.dumps(result)


def exercise(mode, path):
    with patch.dict(os.environ):
        os.environ.pop("DEV_MODE", None)
        if mode is not None:
            os.environ["DEV_MODE"] = mode
        settings = SimpleAuthSettings(_env_file=None, username="test", password_hash=hash_password("test-password"),
                                      db_path=str(path))
    with TestClient(create_app(settings, ORIGIN), base_url=ORIGIN, follow_redirects=False) as c:
        metadata = c.get("/.well-known/oauth-authorization-server").json()
        client = register(c)
        pair = issue_token(c, metadata, client, RESOURCE)
        headers = session(c, pair["access_token"])
        tools = {t["name"]: t for t in rpc(c, headers, "tools/list", {})["tools"]}
        assert "get_time" in tools
        if mode != "true":
            assert "get_token_info" not in tools
            return
        tool = tools["get_token_info"]
        assert not tool["inputSchema"].get("properties") and tool["annotations"]["readOnlyHint"]
        assert c.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": CALL}).status_code == 401
        print("T01 PASS")
        db = sqlite3.connect(path)
        check(c, db, headers, pair, False)
        other = issue_token(c, metadata, register(c), RESOURCE)
        second = issue_token(c, metadata, client, RESOURCE)
        # Simulate another client and a second grant with identical timestamps.
        stamp = int(time.time()) - 120
        for current in (second, other):
            update(db, "tokens", current["access_token"], expires_at=stamp + 3600)
            update(db, "refresh_tokens", current["refresh_token"], expires_at=stamp + 30 * 86400)
        with db:
            db.execute("UPDATE totp SET status='enabled'")
        check(c, db, headers, second, True)
        check(c, db, headers, pair, True)
        update(db, "refresh_tokens", second["refresh_token"], pair_id=None)
        check(c, db, headers, second, True, linked=False)
        print("T02 PASS")
        update(db, "tokens", second["access_token"], expires_at=int(time.time()) - 1)
        r = c.post("/token", data={"grant_type": "refresh_token", "client_id": client,
                                   "refresh_token": second["refresh_token"], "resource": RESOURCE})
        assert r.status_code == 200
        fresh = r.json()
        assert fresh["access_token"] != second["access_token"] and fresh["refresh_token"] != second["refresh_token"]
        check(c, db, headers, fresh, True)
        assert not db.execute("SELECT 1 FROM oauth_state WHERE namespace='refresh_tokens' AND key=?",
                              (hashlib.sha256(second["refresh_token"].encode()).hexdigest(),)).fetchone()
        db.close()
        print("T03 PASS")


if __name__ == "__main__":
    for value in (None, "false", "true"):
        with TemporaryDirectory() as directory:
            exercise(value, Path(directory) / "test.db")
