"""Focused console UI checks with temporary SQLite state."""
import re
import secrets
from tempfile import TemporaryDirectory

from starlette.testclient import TestClient
from mcp_simple_auth.api import AuthConfig, DemoModule, Rule, create_admin_app, hash_password, rbac_admin

ORIGIN = "https://mcp.example.com"
PASSWORD = secrets.token_urlsafe()


def post(client, page, action, **params):
    csrf = re.search('name="csrf" value="([^"]+)"', page.text)[1]
    return client.post("/admin", headers={"Origin": ORIGIN}, data=dict(csrf=csrf, action=action, **params))


def signin(client):
    return post(client, client.get("/admin"), "login", username="tester", password=PASSWORD)


def settings(path, permissions):
    cfg = AuthConfig(db_path=path, authorization_provider="sqlite", username="tester",
                     password_hash=hash_password(PASSWORD))
    with rbac_admin(cfg) as admin:
        admin.create_role("reader")
        for permission in permissions:
            admin.add_rule(Rule(permission=permission), subject="tester")
    return cfg


def client(cfg):
    return TestClient(create_admin_app(cfg, ORIGIN, modules=[DemoModule()]), base_url=ORIGIN)


def t01(directory):
    cfg = settings(directory + "/limited.db", ["admin.permissions.manage"])
    with client(cfg) as c:
        home = signin(c)
        assert "?section=Permissions" in home.text and "?section=Users" not in home.text
        page = c.get("/admin?section=Permissions")
        assert 'option value="reader"' not in page.text and 'option value="tester"' not in page.text
        assert 'name="subject"' in page.text and 'name="role"' in page.text
    cfg = settings(directory + "/full.db", ["admin.*"])
    with client(cfg) as c:
        home = signin(c)
        assert "<aside>" in home.text and "Dashboard" in home.text
        for section, markers in {
            "Users": ["<table>", 'select name="auth_provider"', "tester"],
            "Roles": ["<table>", 'select name="role"', "reader", "Assign Roles to Users or Groups"],
            "Groups": ['select name="provider"', "Map External Groups to Local Groups"],
            "Settings": ["Read-only Configuration", "demo.time.read"],
            "OAuth": ['select name="subject"', "Revoke"],
            "TOTP": ['select name="subject"', "Reset"],
            "Audit": ["<table>", 'select name="event"', 'select name="hours"', "Same actor"],
            "Permissions": ['select name="effect"', 'select name="permission"', 'value="demo.time.read"',
                            'value="admin.audit.read"', 'value="reader"', 'value="tester"', 'name="context"'],
        }.items():
            page = c.get("/admin?section=" + section)
            assert page.status_code == 200 and all(m in page.text for m in markers), section
    print("T01 PASS")
    return cfg


def t02(cfg):
    with client(cfg) as c:
        signin(c)
        page = c.get("/admin?section=Permissions")
        for effect, permission in [("allow", "demo.time.read"), ("deny", "custom")]:
            extra = dict(custom_permission="example.*", resource_type="document", resource_id="123") if effect == "deny" else {}
            page = post(c, page, "add_rule", role="reader", effect=effect, permission=permission, confirm="yes", **extra)
            assert page.status_code == 200 and "Remove rule" in page.text
            rule_id = int(re.search('name="rule_id" value="([0-9]+)"', page.text)[1])
            with rbac_admin(cfg) as admin:
                rule = admin.rules(role="reader")[rule_id]
                assert rule.effect == effect and rule.permission == extra.get("custom_permission", permission)
                assert rule.resource_id == extra.get("resource_id")
            page = post(c, page, "remove_rule", rule_id=str(rule_id), confirm="yes")
            assert page.status_code == 200
            with rbac_admin(cfg) as admin:
                assert not admin.rules(role="reader")
    print("T02 PASS")


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        t02(t01(directory))
