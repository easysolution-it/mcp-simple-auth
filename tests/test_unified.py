"""Integration tests for single-port OAuth, MCP and SQLite restart."""
import base64
import hashlib
import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlparse

from starlette.testclient import TestClient

from mcp_simple_auth.passwords import hash_password
from mcp_simple_auth.simple_auth_provider import SimpleAuthSettings
from mcp_simple_auth.demo import create_demo_app as create_app

ORIGIN = "https://mcp.example.com"
REDIRECT = "http://localhost:8765/callback"
VERIFIER = "a" * 43
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")


def issue_token(c, metadata, client_id, resource, *, reject=False):
    r = c.get(metadata["authorization_endpoint"], params={
        "client_id": client_id, "redirect_uri": REDIRECT, "response_type": "code",
        "code_challenge": CHALLENGE, "code_challenge_method": "S256",
        "scope": "user", "state": "test", "resource": resource,
    })
    assert r.status_code == 302, r.text
    login = r.headers["location"]
    state = parse_qs(urlparse(login).query)["state"][0]
    page = c.get(login)
    assert page.status_code == 200 and metadata["issuer"].rstrip("/") + "/login/callback" in page.text
    callback = metadata["issuer"].rstrip("/") + "/login/callback"
    assert c.post(callback, data={"username": "test", "password": "wrong", "state": state}).status_code == 401
    r = c.post(callback, data={"username": "test", "password": "test-password", "state": state})
    assert r.status_code == 302, r.text
    code = parse_qs(urlparse(r.headers["location"]).query)["code"][0]
    r = c.post(metadata["token_endpoint"], data={
        "grant_type": "authorization_code", "client_id": client_id, "code": code,
        "code_verifier": VERIFIER, "redirect_uri": REDIRECT, "resource": resource,
    })
    if reject:
        assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
        return
    assert r.status_code == 200
    pair = r.json()
    assert pair["access_token"] and pair["refresh_token"] and pair["expires_in"] == 3600
    return pair


def expire(db_path, namespace, key, ttl):
    db = sqlite3.connect(db_path)
    try:
        with db:
            args = (namespace, hashlib.sha256(key.encode()).hexdigest())
            row = db.execute("SELECT value FROM oauth_state WHERE namespace=? AND key=?", args).fetchone()
            grant = json.loads(row[0])
            assert ttl - 60 < grant["expires_at"] - time.time() <= ttl
            grant["expires_at"] = int(time.time()) - 1
            db.execute("UPDATE oauth_state SET value=? WHERE namespace=? AND key=?", (json.dumps(grant), *args))
    finally:
        db.close()


def call_tool(c, path, token):
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream"}
    r = c.post(path, headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}})
    assert r.status_code == 200, r.text
    headers["Mcp-Session-Id"] = r.headers["mcp-session-id"]
    headers["MCP-Protocol-Version"] = "2025-11-25"
    assert c.post(path, headers=headers, json={"jsonrpc": "2.0", "method": "notifications/initialized"}).status_code == 202
    r = c.post(path, headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": "get_time", "arguments": {}}})
    assert r.status_code == 200 and "current_time" in r.text, r.text


def exercise(prefix):
    with TemporaryDirectory() as tmp:
        settings = SimpleAuthSettings(username="test", password_hash=hash_password("test-password"),
                                      db_path=str(Path(tmp) / "auth.db"))
        path = prefix + "/mcp"
        discovery = "/.well-known/oauth-protected-resource" + path
        with TestClient(create_app(settings, ORIGIN, prefix), base_url=ORIGIN, follow_redirects=False) as c:
            r = c.post(path, json={})
            assert r.status_code == 401 and ORIGIN + discovery in r.headers["www-authenticate"]
            resource_metadata = c.get(discovery).json()
            assert resource_metadata["resource"] == ORIGIN + path
            metadata = c.get("/.well-known/oauth-authorization-server" + prefix).json()
            assert metadata["issuer"] == ORIGIN + (prefix or "/")
            assert "refresh_token" in metadata["grant_types_supported"]
            assert resource_metadata["authorization_servers"] == [metadata["issuer"]]
            assert metadata["authorization_endpoint"] == ORIGIN + prefix + "/authorize"
            assert c.get("/health").status_code == 200
            assert c.post(prefix + "/introspect").status_code == 404
            r = c.post(metadata["registration_endpoint"], json={
                "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], "scope": "user",
            })
            assert r.status_code == 201, r.text
            client_id = r.json()["client_id"]
            resource = ORIGIN + path
            pair = issue_token(c, metadata, client_id, resource)
            call_tool(c, path, pair["access_token"])
            issue_token(c, metadata, client_id, ORIGIN + "/other", reject=True)

            def renew(token, **params):
                data = {"grant_type": "refresh_token", "client_id": client_id, "refresh_token": token}
                return c.post(metadata["token_endpoint"], data={**data, **params})

            other = c.post(metadata["registration_endpoint"], json={
                "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"], "scope": "user",
            }).json()["client_id"]
            old = pair["refresh_token"]
            for change in ({"client_id": other}, {"resource": resource + "/other"},
                           {"scope": "admin"}, {"scope": "user user"}, {"scope": ""}):
                assert renew(old, **change).status_code == 400
            assert renew("invalid").status_code == 400
            expire(settings.db_path, "tokens", pair["access_token"], 3600)
            headers = {"Authorization": "Bearer " + pair["access_token"]}
            assert c.post(path, headers=headers, json={}).status_code == 401
            updated = renew(old, resource=resource, scope="user").json()
            assert updated["access_token"] != pair["access_token"] and updated["expires_in"] == 3600
            assert updated["refresh_token"] != old and updated["scope"] == "user"
            assert renew(old).status_code == 400
            call_tool(c, path, updated["access_token"])

            barrier = Barrier(2)

            def race(_):
                barrier.wait(timeout=5)
                return renew(updated["refresh_token"])

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(race, range(2)))
            assert sorted(r.status_code for r in results) == [200, 400]
            winner = next(r.json() for r in results if r.status_code == 200)

        with TestClient(create_app(settings, ORIGIN, prefix), base_url=ORIGIN, follow_redirects=False) as c:
            call_tool(c, path, winner["access_token"])
            assert renew(updated["refresh_token"]).status_code == 400
            fresh = renew(winner["refresh_token"]).json()
            call_tool(c, path, fresh["access_token"])
            expire(settings.db_path, "refresh_tokens", fresh["refresh_token"], 30 * 86400)
            assert renew(fresh["refresh_token"]).status_code == 400
    print("PASS unified OAuth, discovery, MCP, audience rejection, restart:", prefix or "/")


def test_root():
    exercise("")


def test_prefix():
    exercise("/services/ai")


if __name__ == "__main__":
    test_root()
    test_prefix()
