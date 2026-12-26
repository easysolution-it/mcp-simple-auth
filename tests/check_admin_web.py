"""0.8.8 console checks using disposable SQLite files and HTTPS ASGI clients."""
from contextlib import closing
import json
import re
import sqlite3
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography.fernet import Fernet
import pyotp
from starlette.testclient import TestClient

from check_080 import ORIGIN, PASSWORD, config
from mcp_simple_auth.api import (AdminWebConfig, DemoModule, Rule, account_admin,
                                 create_admin_app, create_app, rbac_admin)


def post(client, page, action, path="/admin", **params):
    csrf = re.search('name="csrf" value="([^"]+)"', page.text)[1]
    return client.post(path, headers={"Origin": ORIGIN}, data=dict(csrf=csrf, action=action, **params))


def signin(client, path="/admin"):
    return post(client, client.get(path), "login", path, username="tester", password=PASSWORD)


def seed(db):
    with db:
        for subject in ("tester", "other"):
            db.execute("INSERT INTO oauth_state VALUES('tokens',?,?)",
                       ("private-key-" + subject, json.dumps(dict(subject=subject, client_id="sample-client"))))


def t01(path):
    cfg = config(db_path=path, totp_encryption_key=Fernet.generate_key().decode())
    with account_admin(cfg) as admin:
        admin.totp("tester", "enable", confirm=True)
    secret = pyotp.random_base32()
    with closing(sqlite3.connect(path)) as db, TestClient(create_admin_app(cfg, ORIGIN), base_url=ORIGIN) as c:
        seed(db)
        before = db.execute("SELECT * FROM oauth_state ORDER BY key").fetchall()
        page = c.get("/admin")
        assert "no-store" in page.headers["cache-control"] and "frame-ancestors" in page.headers["content-security-policy"]
        assert all(flag in page.headers["set-cookie"].lower() for flag in ("secure", "httponly", "samesite=strict"))
        assert c.get("/admin", headers={"host": "other.example"}).status_code == 421
        assert c.post("/admin", headers={"origin": "https://other.example"}, data={"action":"login"}).status_code == 403
        assert c.post("/admin", headers={"origin": ORIGIN}, data={"csrf":"invalid"}).status_code == 403
        assert page.headers["referrer-policy"] == "same-origin"
        csrf = re.search('name="csrf" value="([^"]+)"', page.text)[1]
        credentials = dict(action="login", username="tester", password=PASSWORD, csrf=csrf)
        for headers in ({}, {"origin": "null"}):
            assert c.post("/admin", headers=headers, data=credentials).status_code == 403
        first = dict(c.cookies)
        with patch("mcp_simple_auth.totp.pyotp.random_base32", return_value=secret):
            otp = post(c, page, "login", username="tester", password=PASSWORD)
        assert "Authenticator setup QR" in otp.text and secret not in otp.text and first != dict(c.cookies)
        challenge = dict(c.cookies)
        home = post(c, otp, "otp", otp=pyotp.TOTP(secret).now())
        assert "Dashboard" in home.text and challenge != dict(c.cookies)
        active = dict(c.cookies)
        assert "Dashboard" in c.get("/admin").text
        assert "Signed out" in post(c, home, "logout").text
        c.cookies.clear()
        c.cookies.update(active)
        assert "Dashboard" not in c.get("/admin").text
        assert db.execute("SELECT * FROM oauth_state ORDER BY key").fetchall() == before
    print("T01 PASS")


def t02(path):
    cfg = config(db_path=path, authorization_provider="sqlite")
    with rbac_admin(cfg) as local:
        for permission in ("admin.roles.manage", "admin.oauth.revoke", "admin.users.read", "admin.audit.read"):
            local.add_rule(Rule(permission=permission), subject="tester")
    with TestClient(create_admin_app(cfg, ORIGIN), base_url=ORIGIN) as c, closing(sqlite3.connect(path)) as db:
        seed(db)
        page = signin(c)
        assert "Dashboard" in page.text and "?section=Users" in page.text
        assert "Set Password" not in page.text and "Add Rule" not in page.text
        page = post(c, page, "create_role", name="reader", confirm="yes")
        page = post(c, page, "roles")
        assert "reader" in page.text
        page = post(c, page, "grants", subject="tester")
        assert "sample-client" in page.text and "private-key" not in page.text
        page = post(c, page, "revoke", subject="tester")
        assert page.status_code == 403 and db.execute("SELECT count(*) FROM oauth_state").fetchone()[0] == 2
        page = post(c, page, "revoke", subject="tester", confirm="yes")
        assert db.execute("SELECT key FROM oauth_state").fetchall() == [("private-key-other",)]
        page = post(c, page, "audit", event="authorization_revoked", subject="tester", limit="10", hours="1")
        assert "authorization_revoked" in page.text
        assert post(c, page, "add_rule", confirm="yes").status_code == 403
        assert db.execute("SELECT count(*) FROM access_audit WHERE event='admin_denied' AND feature='add_rule'").fetchone()[0]
        with rbac_admin(cfg) as local:
            local.add_rule(Rule(permission="admin.*", effect="deny"), subject="tester")
        assert signin(c).status_code == 403
    print("T02 PASS")


def t03(path):
    cfg = config(db_path=path)
    with TestClient(create_app(cfg, ORIGIN), base_url=ORIGIN) as c:
        assert c.get("/admin").status_code == 404
    web = AdminWebConfig(path="/ops")
    app = create_app(cfg, ORIGIN, "/team", admin_web=web, modules=[DemoModule()])
    separate = create_admin_app(cfg, ORIGIN)
    for application, route in [(app, "/team/ops"), (separate, "/admin")]:
        console = next(r.endpoint.__self__ for r in application.routes if r.path == route)
        with TestClient(application, base_url=ORIGIN) as c:
            page = signin(c, route)
            assert "Dashboard" in page.text
            if application is app:
                assert "demo.time.read" in page.text
            else:
                assert c.get("/mcp").status_code == 404
        assert not console.sessions
        try:
            console.service.db.execute("SELECT 1")
        except sqlite3.ProgrammingError:
            continue
        raise AssertionError("Database still open")
    print("T03 PASS")


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        for test in (t01, t02, t03):
            test(tmp + "/" + test.__name__ + ".db")
