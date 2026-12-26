"""Integration with an in-memory test double, never a deployment backend."""

import asyncio
import sqlite3
import re
import secrets
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pyotp
from cryptography.fernet import Fernet
from starlette.testclient import TestClient

from check_080 import login, exchange, ORIGIN, RESOURCE, REDIRECT, CHALLENGE, HASH
from test_diagnostics import register, session, rpc
from mcp_simple_auth.api import IdentityDisabled, Identity, AuthConfig, create_app, account_admin


class Fake:
    name = "fixture"

    def __init__(self, path):
        self.path = path
        self.error = None
        self.password = secrets.token_urlsafe()
        self.users = {
            f"fixture:{i}": Identity(self.name, name, str(i))
            for i, name in enumerate(["alice", "bob"])
        }
        self.calls = 0

    def authenticate(self, username, password):
        # A synchronous adapter must be off the ASGI loop.
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise AssertionError("Blocking provider called on event loop")
        self.calls += 1
        if password == self.password:
            return next(
                (u for u in self.users.values() if u.username == username), None
            )

    async def resolve(self, subject):
        await asyncio.sleep(0)
        # Another connection must be free to write while resolution runs.
        db = sqlite3.connect(self.path, timeout=0)
        try:
            db.execute("BEGIN IMMEDIATE")
            db.rollback()
        finally:
            db.close()
        if self.error:
            raise self.error
        return self.users.get(subject)


def exercise(path):
    plugin = Fake(path)
    plugins = (plugin,)
    config = AuthConfig(
        providers="fixture",
        db_path=path,
        dev_mode=True,
        single_admin_audit=True,
        login_account_max_attempts=1,
        login_max_attempts=6,
        totp_encryption_key=Fernet.generate_key().decode(),
    )

    def start():
        return TestClient(
            create_app(config, ORIGIN, auth_providers=plugins),
            base_url=ORIGIN,
            follow_redirects=False,
        )

    def issue(user):
        return exchange(c, client, login(c, client, user, plugin.password))

    def refresh(pair):
        return c.post(
            "/token",
            data=dict(
                grant_type="refresh_token",
                client_id=client,
                refresh_token=pair["refresh_token"],
                resource=RESOURCE,
            ),
        )

    def rejected(pair):
        assert (
            c.post(
                "/mcp",
                headers={"Authorization": "Bearer " + pair["access_token"]},
                json={},
            ).status_code
            == 401
        )
        assert refresh(pair).status_code == 400

    with start() as c:
        client = register(c)
        a, b = issue("alice"), issue("bob")
        headers = session(c, b["access_token"])
        different = dict(headers, Authorization="Bearer " + a["access_token"])
        assert c.post(
            "/mcp",
            headers=different,
            json={"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {}},
        ).status_code in (403, 404)
        events = rpc(
            c, headers, "tools/call", {"name": "get_audit_log", "arguments": {}}
        )["structuredContent"]["events"]
        assert events and {e["identity"] for e in events} == {"fixture:1"}
        assert login(c, client, "bob", "bad").status_code == 401
        before = plugin.calls
        assert login(c, client, "BOB", plugin.password).status_code == 429
        assert plugin.calls == before
        print("T04 rate limited: HTTP 429")
        with account_admin(config, auth_providers=plugins) as admin:
            assert admin.totp("fixture:0", "enable", confirm=True) == "pending"
            assert admin.totp("fixture:1", "status") == "disabled"
        rejected(a)
        seed = pyotp.random_base32()
        with patch("mcp_simple_auth.totp.pyotp.random_base32", return_value=seed):
            page = login(c, client, "alice", plugin.password)
        assert page.status_code == 200 and "<img" in page.text
        state = re.search('name="state" value="([^"]+)"', page.text)[1]
        a = exchange(
            c,
            client,
            c.post("/login/totp", data=dict(state=state, otp=pyotp.TOTP(seed).now())),
        )
        session(c, b["access_token"])
    with start() as c:
        plugin.users["fixture:0"] = Identity("fixture", "renamed", "0")
        session(c, a["access_token"])
        for error, status in [(IdentityDisabled(), 403), (RuntimeError("private detail"), 503)]:
            plugin.error = error
            rejected(a)
            # Separate databases isolate both account and global failure windows.
            isolated = config.model_copy(update={"db_path": f"{path}.{status}"})
            backend = Fake(isolated.db_path)
            backend.error = error
            app = create_app(isolated, ORIGIN, auth_providers=(backend,))
            with TestClient(app, base_url=ORIGIN, follow_redirects=False) as probe:
                response = login(probe, register(probe), "alice", backend.password)
                assert backend.calls == 1
                assert response.status_code == status and "private detail" not in response.text
                print(f"T04 {type(error).__name__}: HTTP {response.status_code}")
        plugin.error = None
        del plugin.users["fixture:0"]
        rejected(a)
        with account_admin(config, auth_providers=plugins) as admin:
            assert admin.revoke("fixture:0", confirm=True) > 0
        fresh = refresh(b)
        assert fresh.status_code == 200
        assert fresh.json()["refresh_token"] != b["refresh_token"]
        session(c, fresh.json()["access_token"])
        print("T02 PASS")

    config = AuthConfig(
        providers="single,fixture", username="bob", password_hash=HASH, db_path=path
    )
    for invalid in [(), (plugin, plugin)]:
        try:
            create_app(config, ORIGIN, auth_providers=invalid)
        except ValueError:
            pass
        else:
            raise AssertionError("Missing or duplicate backend accepted")
    with start() as c:
        client = register(c)
        url = c.get(
            "/authorize",
            params=dict(
                client_id=client,
                redirect_uri=REDIRECT,
                response_type="code",
                code_challenge=CHALLENGE,
                code_challenge_method="S256",
                scope="user",
                state="test",
                resource=RESOURCE,
            ),
        ).headers["location"]
        assert 'name="provider"' in c.get(url).text
        data = dict(
            state=parse_qs(urlsplit(url).query)["state"][0],
            username="bob",
            password=plugin.password,
        )
        before = plugin.calls
        assert c.post("/login/callback", data=data).status_code == 400
        assert (
            c.post("/login/callback", data=dict(data, provider="single")).status_code
            == 401
        )
        assert plugin.calls == before
        assert (
            c.post("/login/callback", data=dict(data, provider="fixture")).status_code
            == 302
        )
        assert plugin.calls == before + 1
        print("T04 PASS")


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        exercise(directory + "/auth.db")
    print(
        "PASS plugin routing, limits, MFA, audit, restart, rename, disable and revocation"
    )
