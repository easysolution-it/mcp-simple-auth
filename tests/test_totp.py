"""Run inside the isolated test container with the tests directory on sys.path."""
import base64
import json
import os
import re
import secrets
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch
from urllib.parse import parse_qs, quote, urlparse

from pydantic import ValidationError

import pyotp
from click.testing import CliRunner
from cryptography.fernet import Fernet
from starlette.testclient import TestClient

from mcp_simple_auth import totp
from mcp_simple_auth.demo import create_demo_app as create_app
from mcp_simple_auth.simple_auth_provider import SimpleAuthSettings
from mcp_simple_auth.passwords import hash_password
from test_unified import ORIGIN, REDIRECT, CHALLENGE, VERIFIER, call_tool


def check_provisioning():
    # RFC 6238 Appendix B, SHA-1 at 59 seconds, truncated to six digits.
    seed = base64.b32encode(b"1234567890" * 2).decode()
    assert totp.generator(seed).at(59) == "287082"
    for invalid in ("", "   ", "a:b", "a\nb", "a\rb", "a\tb", "a\x00b", "a\x7fb", "a\x85b"):
        try:
            SimpleAuthSettings(_env_file=None, username="tester", password_hash="unused", TOTP_ISSUER=invalid)
        except ValidationError as error:
            assert any(item["loc"] == ("TOTP_ISSUER",) for item in error.errors())
        else:
            raise AssertionError("Invalid issuer accepted")


def check_uri(data, seed, issuer):
    uri = urlparse(data)
    encoded = quote(issuer, safe="")
    assert uri.path == "/" + encoded + ":tester"
    assert "issuer=" + encoded in uri.query.split("&")
    params = parse_qs(uri.query)
    assert (uri.scheme, uri.netloc) == ("otpauth", "totp")
    assert params["issuer"] == [issuer] and params["secret"] == [seed]
    assert params.get("algorithm", ["SHA1"]) == ["SHA1"]
    assert params.get("digits", ["6"]) == ["6"] and params.get("period", ["30"]) == ["30"]


def exercise(prefix, directory):
    path = prefix + "/mcp"
    resource = ORIGIN + path
    password = secrets.token_urlsafe()
    key = Fernet.generate_key().decode()
    db_path = directory + "/auth.db"
    env = dict(AUTH_USERNAME="tester", AUTH_PASSWORD_HASH=hash_password(password),
               AUTH_TOTP_ENCRYPTION_KEY=key, AUTH_DB_PATH=db_path)
    issuer = "Café & Co / A+B? #1" if prefix else "MCP Simple Auth"
    if prefix:
        env["TOTP_ISSUER"] = issuer
    secret = pyotp.random_base32()
    clock = int(time.time())

    def code(offset=0, seed=secret):
        return pyotp.TOTP(seed).at(clock + offset * 30)

    def cli(action, valid=True):
        with patch.object(pyotp, "random_base32") as generate, patch.object(totp.qrcode, "make") as qr:
            result = CliRunner().invoke(totp.main, [action], input="y\n" if action != "status" else "")
            assert not generate.called and not qr.called
        assert (result.exit_code == 0) == valid
        assert "otpauth" not in result.output and "Authenticator code" not in result.output
        return result.output

    def app():
        return TestClient(create_app(SimpleAuthSettings(), ORIGIN, prefix),
                          base_url=ORIGIN, follow_redirects=False)

    def begin():
        r = c.get(prefix + "/authorize", params=dict(client_id=client, redirect_uri=REDIRECT,
                  response_type="code", code_challenge=CHALLENGE, code_challenge_method="S256",
                  scope="user", state="test", resource=resource))
        login = r.headers["location"]
        assert c.get(login).status_code == 200
        return parse_qs(urlparse(login).query)["state"][0]

    def primary(state):
        return c.post(prefix + "/login/callback", data=dict(username="tester", password=password, state=state))

    def challenge(enroll=None):
        initial = begin()
        with patch.object(pyotp, "random_base32", return_value=enroll) as generate, \
                patch.object(totp.qrcode, "make", wraps=totp.qrcode.make) as qr:
            page = primary(initial)
        assert page.status_code == 200 and prefix + "/login/totp" in page.text
        assert page.headers["cache-control"] == "no-store"
        assert "otpauth://" not in page.text
        if enroll:
            check_uri(qr.call_args.args[0], enroll, issuer)
            image = re.search('data:image/svg\\+xml;base64,([^"]+)', page.text)[1]
            assert b"<svg" in base64.b64decode(image) and enroll not in page.text
        else:
            assert not generate.called and not qr.called and "<img" not in page.text
        replay = primary(initial)
        assert replay.status_code == 400 and "<img" not in replay.text
        state = re.search('name="state" value="([^"]+)"', page.text)[1]
        return state, page.cookies["factor"]

    def verify(ch, otp):
        return c.post(prefix + "/login/totp", data=dict(state=ch[0], otp=otp),
                      headers={"Cookie": "factor=" + ch[1]})

    def exchange(response):
        assert response.status_code == 302
        grant = parse_qs(urlparse(response.headers["location"]).query)["code"][0]
        r = c.post(prefix + "/token", data=dict(grant_type="authorization_code", client_id=client,
                   code=grant, code_verifier=VERIFIER, redirect_uri=REDIRECT, resource=resource))
        assert r.status_code == 200
        return r.json()

    def renew(pair):
        return c.post(prefix + "/token", data=dict(grant_type="refresh_token", client_id=client,
                      refresh_token=pair["refresh_token"], resource=resource))

    def revoked(pair):
        assert renew(pair).status_code == 400
        assert c.post(path, headers={"Authorization": "Bearer " + pair["access_token"]}, json={}).status_code == 401
        assert db.execute("SELECT count(*) FROM oauth_state WHERE namespace IN "
                          "('tokens','refresh_tokens','auth_codes','totp_pending')").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM oauth_state WHERE namespace='clients'").fetchone()[0] == 1

    with patch.dict(os.environ, env), patch.object(totp, "now", side_effect=lambda: clock):
        if not prefix:
            os.environ.pop("TOTP_ISSUER", None)
        with app() as c:
            db = sqlite3.connect(db_path)
            client = c.post(prefix + "/register", json=dict(redirect_uris=[REDIRECT],
                            token_endpoint_auth_method="none", grant_types=["authorization_code", "refresh_token"],
                            response_types=["code"], scope="user")).json()["client_id"]
            pair = exchange(primary(begin()))
            call_tool(c, path, pair["access_token"])
            assert "disabled" in cli("status")
            primary(begin())
            begin()
            cli("enable")
            assert "pending" in cli("status")
            revoked(pair)
            cli("enable", valid=False)
            assert c.get(prefix + "/login/totp").status_code == 405
            assert c.get(prefix + "/login/qr").status_code == 404
            initial = begin()
            with patch.object(pyotp, "random_base32") as generate, patch.object(totp.qrcode, "make") as qr:
                bad = c.post(prefix + "/login/callback", data=dict(username="tester", password="wrong", state=initial))
                assert bad.status_code == 401 and "<img" not in bad.text
                c.cookies.clear()
                assert primary(initial).status_code == 403
                assert not generate.called and not qr.called
            assert db.execute("SELECT encrypted FROM totp").fetchone()[0] is None
            first = challenge(secret)
            assert verify((first[0], "invalid"), code()).status_code == 403
            wrong = next(f"{i:06d}" for i in range(10) if f"{i:06d}" not in {code(-1), code(), code(1)})
            assert verify(first, wrong).status_code == 401
            assert "pending" in cli("status")
            abandoned = challenge(secret)
            payload = db.execute("SELECT encrypted FROM totp").fetchone()[0]
            assert secret.encode() not in payload and secret.encode() in Fernet(key).decrypt(payload)
            assert db.execute("SELECT count(*) FROM oauth_state WHERE namespace='auth_codes'").fetchone()[0] == 0
        with app() as c:
            assert "pending" in cli("status")
            clock += 301
            expired = challenge(secret)
            with db:
                db.execute("UPDATE oauth_state SET value=json_set(value,'$.expires_at',0) WHERE key=?", (expired[0],))
            assert verify(expired, code()).status_code == 400
            forms = [challenge(secret), challenge(secret)]
            assert db.execute("SELECT encrypted FROM totp").fetchone()[0] == payload
            gate = Barrier(2)

            def confirm(form):
                gate.wait(timeout=5)
                return verify(form, code())

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(confirm, forms))
            assert sorted(r.status_code for r in results) == [302, 400]
            pair = exchange(next(r for r in results if r.status_code == 302))
            assert verify(abandoned, code()).status_code == 400
            assert "enabled" in cli("status")
            cli("enable", valid=False)
            call_tool(c, path, pair["access_token"])
            print("T01 PASS")
            clock += 30
            ch = challenge()
            assert verify(("invalid", ch[1]), code()).status_code == 400
            assert verify((ch[0], "invalid"), code()).status_code == 403
            assert db.execute("SELECT count(*) FROM oauth_state WHERE namespace='auth_codes'").fetchone()[0] == 0
            pair = exchange(verify(ch, code()))
            assert verify(ch, code()).status_code == 400
            call_tool(c, path, pair["access_token"])
            print("T02 PASS")
            refreshed = renew(pair).json()
            assert refreshed["refresh_token"] != pair["refresh_token"] and renew(pair).status_code == 400
            call_tool(c, path, refreshed["access_token"])
            print("T04 PASS")
            encrypted = db.execute("SELECT encrypted FROM totp").fetchone()[0]
            assert secret.encode() not in encrypted and secret.encode() in Fernet(key).decrypt(encrypted)

        for bad in ("", "invalid", Fernet.generate_key().decode()):
            with patch.dict(os.environ, AUTH_TOTP_ENCRYPTION_KEY=bad), app() as c:
                assert verify(challenge(), code(1)).status_code == 503
        with app() as c:
            assert verify(challenge(), code()).status_code == 401
            print("T05 PASS")
            clock += 90
            expired = challenge()
            with db:
                db.execute("UPDATE oauth_state SET value=json_set(value,'$.expires_at',0) WHERE namespace='totp_pending'")
            assert verify(expired, code()).status_code == 400
            wrong = next(f"{i:06d}" for i in range(10) if f"{i:06d}" not in {code(-1), code(), code(1)})
            for bad in (code(-3), code(3), wrong, wrong):
                assert verify(challenge(), bad).status_code == 401
        with app() as c:
            assert verify(challenge(), code()).status_code == 429
            clock += 301
            assert verify(challenge(), code(-1)).status_code == 302
            clock += 60
            challenges = [challenge(), challenge()]
            barrier = Barrier(2)

            def race(ch):
                barrier.wait(timeout=5)
                return verify(ch, code(1))

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(race, challenges))
            assert sorted(r.status_code for r in results) == [302, 401]
            print("T03 PASS")
            next_secret = pyotp.random_base32()
            pair = renew(refreshed).json()
            old_form = challenge()
            begin()
            cli("reset")
            revoked(pair)
            assert verify(old_form, code()).status_code == 400
            assert "pending" in cli("status")
            assert db.execute("SELECT encrypted FROM totp").fetchone()[0] is None
            clock += 60
            while code() in {code(i, next_secret) for i in (-1, 0, 1)}:
                clock += 30
            assert verify(challenge(next_secret), code()).status_code == 401
            assert "pending" in cli("status")
            pair = exchange(verify(challenge(next_secret), code(seed=next_secret)))
            old_form = challenge()
            begin()
            cli("disable")
            revoked(pair)
            assert verify(old_form, code(seed=next_secret)).status_code == 400
            assert "disabled" in cli("status")
            exchange(primary(begin()))
            print("T06 PASS")
            db.close()


def check_migration():
    from pydantic import SecretStr

    key = Fernet.generate_key()
    seed = pyotp.random_base32()
    encrypted = Fernet(key).encrypt(json.dumps(["existing", seed]).encode())
    db = sqlite3.connect(":memory:")
    with db:
        db.execute("""CREATE TABLE totp (account TEXT PRIMARY KEY, encrypted BLOB,
                   last_step INTEGER, failures TEXT NOT NULL DEFAULT '[]',
                   revision INTEGER NOT NULL DEFAULT 0)""")
        db.execute("INSERT INTO totp(account,encrypted,last_step) VALUES('existing',?,1)", (encrypted,))
        db.execute("INSERT INTO totp(account) VALUES('plain')")
    active = totp.Factor(db, "existing", SecretStr(key.decode()))
    assert active.state().status == "enabled" and active.state().encrypted == encrypted
    assert totp.Factor(db, "plain", None).state().status == "disabled"
    with db:
        db.execute("BEGIN IMMEDIATE")
        assert active.verify(totp.generator(seed).now()) == 200
    db.close()
    print("0.5.1 migration PASS")


if __name__ == "__main__":
    check_migration()
    check_provisioning()
    for prefix in ("", "/services/ai"):
        with TemporaryDirectory() as directory:
            exercise(prefix, directory)
