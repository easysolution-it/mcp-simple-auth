"""T01–T03 use temporary databases only."""
from dataclasses import replace
import sqlite3
from tempfile import TemporaryDirectory

from check_080 import ORIGIN, exchange, login
from check_authorization import Example, client
from test_diagnostics import register, rpc, session
from test_plugins import Fake
from mcp_simple_auth.api import (AuthConfig, AuthorizationRequest, DiagnosticsModule,
                                 Identity, Rule, SQLiteAuthorizationProvider, create_app,
                                 rbac_admin)


def settings(path):
    return AuthConfig(db_path=path, providers="fixture", dev_mode=True, authorization_provider="sqlite")


def policy_test(path):
    cfg = settings(path)
    provider = SQLiteAuthorizationProvider(path)
    alice = Identity("fixture", "display", "1", groups=("staff",))
    other = Identity("other", "display", "1", groups=("staff",))
    bob = Identity("fixture", "display", "2")

    def check(user, key, **kwargs):
        return provider.check(AuthorizationRequest(user, key, **kwargs))

    assert not check(alice, "mcp.access").allowed
    with rbac_admin(cfg) as admin:
        for role in ("reader", "writer", "team"):
            admin.create_role(role)
        admin.assign("reader", subject=alice.subject)
        admin.assign("writer", subject=alice.subject)
        admin.assign("team", group="local")
        admin.map_group("fixture", "staff", "local")
        admin.add_rule(Rule(permission="mcp.access"), role="reader")
        admin.add_rule(Rule(permission="example.*"), role="writer")
        admin.add_rule(Rule(permission="team.read"), role="team")
        admin.add_rule(Rule(permission="team.write"), group="local")
        admin.add_rule(Rule(permission="example.secret.read", effect="deny"), group="local")
        admin.add_rule(Rule(permission="example.secret.read"), subject=alice.subject)
        admin.add_rule(Rule(permission="private.read"), subject=alice.subject)
        admin.add_rule(Rule(permission="private.*", effect="deny"), role="reader")
        admin.add_rule(Rule(permission="direct.read"), subject=alice.subject)
        admin.add_rule(Rule(permission="record.view", module="records", feature="view",
                            resource_type="document", resource_id="1", context={"area": "own"}),
                       subject=alice.subject)
    for key in ["mcp.access", "example.file.read", "team.read", "team.write", "direct.read"]:
        assert check(replace(alice, username="renamed"), key).allowed
        assert not check(other, key).allowed and not check(bob, key).allowed
    for key in ["example.secret.read", "private.read", "examples.read", "unknown.read"]:
        assert not check(alice, key).allowed
    options = dict(module="records", feature="view", resource_type="document",
                   resource_id="1", context={"area": "own"})
    decision = check(alice, "record.view", **options)
    assert decision.allowed and decision.constraints == {"any_of": [{"area": "own"}]}
    for field in options:
        assert not check(alice, "record.view", **(options | {field: None})).allowed
    assert not check(alice, "record.view", **(options | {"context": {"area": "other"}})).allowed
    with rbac_admin(cfg) as admin:
        admin.unmap_group("fixture", "staff", "local")
        admin.unassign("writer", subject=alice.subject)
    assert not check(alice, "team.read").allowed and not check(alice, "example.file.read").allowed
    print("T01 PASS")


def integration(path):
    cfg = settings(path)
    fake = Fake(path)
    alice = replace(fake.users["fixture:0"], groups=("staff",))
    fake.users[alice.subject] = alice
    example = Example()
    example.reads = []
    with rbac_admin(cfg) as admin:
        admin.create_role("base")
        admin.create_role("extra")
        admin.assign("base", subject=alice.subject)
        admin.map_group(fake.name, "staff", "team")
        admin.assign("extra", group="team")
        for permission in ("mcp.access", "diagnostics.access", "diagnostics.authorization.read"):
            admin.add_rule(Rule(permission=permission), role="base")
        admin.add_rule(Rule(permission="example.access"), role="extra")
        admin.add_rule(Rule(permission="example.item.read", visibility_only=True), role="extra")
        read = admin.add_rule(Rule(permission="example.item.read", resource_type="uri",
                                   resource_id="example://local/item/abc"), subject=alice.subject)
        admin.add_rule(Rule(permission="example.fixed.read", effect="deny"), subject=alice.subject)
        admin.add_rule(Rule(permission="other.secret"), subject="fixture:1")
        echo = admin.add_rule(Rule(permission="example.echo.read"), role="extra")
    app = create_app(cfg, ORIGIN, auth_providers=(fake,), modules=[example, DiagnosticsModule()])
    with client(app) as c:
        cid = register(c)
        pair = exchange(c, cid, login(c, cid, "alice", fake.password))
        headers = session(c, pair["access_token"])

        def denied(method, params):
            r = c.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 8,
                       "method": method, "params": params})
            assert r.json()["error"]["code"] == -32003

        def tools():
            return {t["name"] for t in rpc(c, headers, "tools/list", {})["tools"]}

        assert tools() == {"echo", "get_authorization_info"}
        assert rpc(c, headers, "tools/call", {"name": "echo"})
        denied("tools/call", {"name": "get_audit_log"})
        templates = rpc(c, headers, "resources/templates/list", {})["resourceTemplates"]
        assert [t["name"] for t in templates] == ["item"]
        resource = {"uri": "example://local/item/abc"}
        assert rpc(c, headers, "resources/read", resource)["contents"]
        denied("resources/read", {"uri": "example://local/item/other"})
        denied("resources/read", {"uri": "example://local/fixed"})
        assert example.reads == ["abc"]
        print("T02 PASS")

        try:
            with rbac_admin(cfg) as admin:
                admin.create_role("partial")
                admin.assign("absent", subject=alice.subject)
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("Invalid role accepted")
        with rbac_admin(cfg, actor=alice) as admin:
            assert admin.roles() == ["base", "extra"]
            admin.rename_role("extra", "renamed")
            assert admin.assignments(group="team") == ["renamed"]
            assert echo in admin.rules(role="renamed")
            assert admin.effective(alice).effective_roles == ["base", "renamed"]
            admin.remove_rule(echo)
            admin.remove_rule(read)
        assert tools() == {"get_authorization_info"}
        denied("tools/call", {"name": "echo"})
        denied("resources/read", resource)
        assert example.reads == ["abc"]
        info = rpc(c, headers, "tools/call", {"name": "get_authorization_info"})["structuredContent"]
        assert info["authorization_provider"] == "sqlite" and info["subject"] == alice.subject
        assert info["assigned_roles"] == ["base"] and info["effective_roles"] == ["base", "renamed"]
        assert info["denials"] == ["example.fixed.read"]
        assert "example.item.read" not in info["effective_permissions"]
        assert info["conditional_rules"][0]["visibility_only"] and "other.secret" not in str(info)
        with rbac_admin(cfg) as admin:
            admin.delete_role("renamed")
            assert admin.effective(alice).effective_roles == ["base"]
        with sqlite3.connect(path) as db:
            events = db.execute("SELECT feature FROM access_audit WHERE event='authorization_changed'").fetchall()
            assert events.count(("create_role",)) == 2 and events.count(("remove_rule",)) == 2
            assert db.execute("SELECT 1 FROM access_audit WHERE event='authorization_denied'").fetchone()
        print("T03 PASS")


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        policy_test(tmp + "/policy.db")
        integration(tmp + "/service.db")
