"""T01 and T02: synthetic OAuth grants in a temporary SQLite directory."""
import asyncio
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from starlette.testclient import TestClient

from mcp_simple_auth.passwords import hash_password
from mcp_simple_auth.simple_auth_provider import SimpleAuthSettings, SimpleOAuthProvider
from mcp_simple_auth.demo import create_demo_app as create_app
from test_diagnostics import RESOURCE, check, register, session
from test_unified import ORIGIN, issue_token


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def exercise(path):
    settings = SimpleAuthSettings(_env_file=None, db_path=str(path), username="test",
                                  password_hash=hash_password("test-password"), DEV_MODE=True)
    provider = SimpleOAuthProvider(settings, ORIGIN + "/login", ORIGIN)
    db = provider.db
    db.execute("PRAGMA journal_mode=WAL")
    values = []

    def inspect(pair):
        for ns, name in (("tokens", "access_token"), ("refresh_tokens", "refresh_token")):
            raw = pair[name]
            values.append(raw.encode())
            row = db.execute("SELECT value FROM oauth_state WHERE namespace=? AND key=?",
                             (ns, digest(raw))).fetchone()
            assert row and "token" not in json.loads(row[0])
        for file in path.parent.glob(path.name + "*"):
            data = file.read_bytes()
            assert all(value not in data for value in values)

    with TestClient(create_app(settings, ORIGIN), base_url=ORIGIN, follow_redirects=False) as c:
        metadata = c.get("/.well-known/oauth-authorization-server").json()
        client = register(c)
        pair = issue_token(c, metadata, client, RESOURCE)
        inspect(pair)
        headers = session(c, pair["access_token"])
        check(c, db, headers, pair, False)
        assert c.post("/mcp", headers={"Authorization": "Bearer " + digest(pair["access_token"])},
                      json={}).status_code == 401

        def renew(value):
            return c.post("/token", data=dict(grant_type="refresh_token", client_id=client,
                          refresh_token=value, resource=RESOURCE))

        assert renew(digest(pair["refresh_token"])).status_code == 400
        refreshed = renew(pair["refresh_token"])
        assert refreshed.status_code == 200 and renew(pair["refresh_token"]).status_code == 400
        fresh = refreshed.json()
        inspect(fresh)
        check(c, db, headers, pair, False, linked=False)
        check(c, db, headers, fresh, False)
        print("T02 PASS")

        access = asyncio.run(provider.load_access_token(fresh["access_token"]))
        owner = asyncio.run(provider.get_client(client))
        refresh = asyncio.run(provider.load_refresh_token(owner, fresh["refresh_token"]))
        assert access and refresh
        asyncio.run(provider.revoke_token(access))
        asyncio.run(provider.revoke_token(refresh))
        assert asyncio.run(provider.load_access_token(fresh["access_token"])) is None
        assert renew(fresh["refresh_token"]).status_code == 400
        assert asyncio.run(provider.load_access_token(pair["access_token"]))
        print("T01 PASS")
    db.close()


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        exercise(Path(directory) / "auth.db")
