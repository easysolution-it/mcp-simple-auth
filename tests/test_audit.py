"""Access audit tests with an isolated account, credentials and SQLite file."""
from datetime import datetime
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import pyotp
from click.testing import CliRunner
from cryptography.fernet import Fernet
from pydantic import ValidationError
from starlette.testclient import TestClient

from mcp_simple_auth import totp
from mcp_simple_auth.passwords import hash_password
from mcp_simple_auth.simple_auth_provider import SimpleAuthSettings
from mcp_simple_auth.demo import create_demo_app as create_app
from test_diagnostics import RESOURCE, register, rpc, session
from test_unified import ORIGIN, CHALLENGE, REDIRECT, VERIFIER


def exercise(path):
    password = secrets.token_urlsafe()
    seed = pyotp.random_base32()
    now = int(time.time())
    env = dict(AUTH_USERNAME="tester", AUTH_PASSWORD_HASH=hash_password(password),
               AUTH_TOTP_ENCRYPTION_KEY=Fernet.generate_key().decode(), AUTH_DB_PATH=str(path))

    def app(dev=True, **options):
        settings = SimpleAuthSettings(_env_file=None, DEV_MODE=dev, **options)
        return TestClient(create_app(settings, ORIGIN), base_url=ORIGIN, follow_redirects=False)

    def events():
        return [r[0] for r in db.execute("SELECT event FROM access_audit ORDER BY rowid")]

    def begin():
        r = c.get("/authorize", params=dict(client_id=client, redirect_uri=REDIRECT,
                  response_type="code", code_challenge=CHALLENGE, code_challenge_method="S256",
                  scope="user", state="test", resource=RESOURCE))
        login = r.headers["location"]
        assert c.get(login).status_code == 200
        return parse_qs(urlparse(login).query)["state"][0]

    def primary():
        return c.post("/login/callback", data=dict(username="tester", password=password, state=begin()))

    def otp(value):
        challenge = primary()
        state = re.search('name="state" value="([^"]+)"', challenge.text)[1]
        return c.post("/login/totp", data=dict(otp=value, state=state))

    def exchange(response):
        code = parse_qs(urlparse(response.headers["location"]).query)["code"][0]
        r = c.post("/token", data=dict(grant_type="authorization_code", client_id=client,
                   code=code, code_verifier=VERIFIER, redirect_uri=REDIRECT, resource=RESOURCE))
        assert r.status_code == 200
        return r.json()

    def renew(pair):
        return c.post("/token", data=dict(grant_type="refresh_token", client_id=client,
                      refresh_token=pair["refresh_token"], resource=RESOURCE))

    def read(**args):
        result = rpc(c, headers, "tools/call", {"name": "get_audit_log", "arguments": args})
        assert not result.get("isError")
        assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
        return result["structuredContent"]

    with patch.dict(os.environ, env), patch.object(totp, "now", side_effect=lambda: now):
        for name in ("AUDIT_ENABLED", "AUDIT_RETENTION_DAYS"):
            os.environ.pop(name, None)
        with app(False) as c:
            db = sqlite3.connect(path)
            client = register(c)
            unknown = secrets.token_urlsafe()
            assert c.post("/login/callback", data=dict(username=unknown, password=password,
                          state=begin())).status_code == 401
            response = primary()
            assert events() == ["login_failed"]
            assert db.execute("SELECT identity,username,reason FROM access_audit").fetchone() == (
                None, None, "invalid_credentials")
            old = exchange(response)
            assert CliRunner().invoke(totp.main, ["enable"], input="y\n").exit_code == 0
            assert renew(old).status_code == 400
            with patch.object(pyotp, "random_base32", return_value=seed):
                assert otp("invalid").status_code == 401
            enrolled = otp(pyotp.TOTP(seed).at(now))
            assert events()[-1] == "totp_enrolled"
            exchange(enrolled)
            now += 60
            pair = exchange(otp(pyotp.TOTP(seed).at(now)))
            fresh = renew(pair).json()
            assert renew(pair).status_code == 400
            expected = ["login_failed", "login_success", "authorization_revoked", "admin_changed", "refresh_failed",
                        "totp_failed", "totp_enrolled", "login_success", "totp_success",
                        "login_success", "refresh_success", "refresh_failed"]
            assert events() == expected
            headers = session(c, fresh["access_token"])
            assert "get_audit_log" not in {t["name"] for t in rpc(c, headers, "tools/list", {})["tools"]}
            print("T01 PASS")

        for options in ({"AUDIT_ENABLED": "maybe"}, {"AUDIT_RETENTION_DAYS": "0"}):
            try:
                SimpleAuthSettings(_env_file=None, **options)
            except ValidationError:
                pass
            else:
                raise AssertionError("Invalid audit configuration accepted")
        with db:
            db.execute("UPDATE access_audit SET timestamp=0 WHERE rowid=1")
        with app(AUDIT_RETENTION_DAYS=2) as c:
            assert events() == expected[1:]
            with db:
                db.execute("UPDATE access_audit SET timestamp=0 WHERE rowid=2")
            assert renew(pair).status_code == 400
            assert events() == expected[2:] + ["refresh_failed"]
        with app(AUDIT_ENABLED=False) as c:
            saved = events()
            assert renew(pair).status_code == 400 and events() == saved
            headers = session(c, fresh["access_token"])
            assert read() == {"enabled": False, "events": []}
            print("T02 PASS")

        with app() as c:
            headers = session(c, fresh["access_token"])
            tool = next(t for t in rpc(c, headers, "tools/list", {})["tools"] if t["name"] == "get_audit_log")
            assert tool["annotations"]["readOnlyHint"]
            assert c.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                          "params": {"name": "get_audit_log", "arguments": {}}}).status_code == 401
            with db:
                db.execute("UPDATE access_audit SET timestamp=? WHERE event='totp_success'", (int(time.time()) - 90000,))
            version = db.execute("PRAGMA data_version").fetchone()
            assert read(event="totp_success") == {"enabled": True, "events": []}
            assert len(read(event="totp_success", hours=26)["events"]) == 1
            rows = read(limit=100, hours=48)["events"]
            assert rows[-1]["event"] == "totp_success"
            assert read(limit=2)["events"] == rows[:2]
            assert [r["event"] for r in rows[:-1]] == [e for e in reversed(saved) if e not in ("totp_success", "refresh_failed", "authorization_revoked", "admin_changed")]
            for row in rows:
                assert set(row) == {"timestamp", "event", "provider", "identity", "username", "outcome", "reason", "client_ip", "peer_ip", "ip_source"}
                assert datetime.fromisoformat(row["timestamp"]).utcoffset().total_seconds() == 0
                assert row["provider"] == "single" and row["identity"] == row["username"]
                assert row["username"] == "tester"
                assert row["outcome"] == ("failure" if row["event"].endswith("_failed") else "success")
            for sensitive in [unknown, seed, password, client, env["AUTH_PASSWORD_HASH"],
                              env["AUTH_TOTP_ENCRYPTION_KEY"], fresh["access_token"], fresh["refresh_token"]]:
                assert sensitive not in json.dumps(rows)
            for args in ({"limit": 0}, {"limit": 101}, {"hours": -1}, {"event": "unknown"}):
                result = c.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 4,
                                "method": "tools/call", "params": {"name": "get_audit_log", "arguments": args}})
                assert '"isError":true' in result.text.replace(" ", "") or '"error":' in result.text
            assert db.execute("PRAGMA data_version").fetchone() == version
            with db:
                db.executemany("INSERT INTO access_audit(timestamp,event,provider,outcome,identity) VALUES(?,?,?,?,?)",
                               [(int(time.time()), "login_success", "single", "success", "tester")] * 101)
            assert len(read()["events"]) == 20
            assert len(read(limit=100)["events"]) == 100
            print("T03 PASS")
        db.close()


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        exercise(Path(directory) / "audit.db")
