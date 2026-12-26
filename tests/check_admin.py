"""0.8.7 in-process administration checks with disposable databases."""
import asyncio
from contextlib import closing
import json
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase

from cryptography.fernet import Fernet

from check_080 import config
from test_plugins import Fake
from mcp_simple_auth.api import (AuthProviderAdmin, AuthorizationProviderAdmin, Identity,
                                 OperatorAdmin, Rule, account_admin, rbac_admin)

raises = TestCase().assertRaises
owner = Identity("single", "tester")


class Directory(Fake):
    admin_capabilities = frozenset({"search_users", "groups", "set_password"})

    async def admin_execute(self, operation, **params):
        await asyncio.sleep(0)
        if operation == "search_users":
            return list(self.users.values())[:params["limit"]]
        if operation == "groups":
            return ["staff"]
        if operation == "set_password":
            self.changed = params["subject"]
            return
        raise AssertionError("Undeclared capability invoked")


async def t01(path):
    cfg = config(db_path=path)
    admin = OperatorAdmin(cfg)
    caps = await admin.execute(owner, "capabilities")
    assert caps["authentication"]["single"] == {"get_user", "search_users"}
    assert not caps["authorization"]
    assert (await admin.execute(owner, "get_user", subject="tester")).subject == "tester"
    assert not await admin.execute(owner, "search_users", query="missing")
    with raises(NotImplementedError):
        await admin.execute(owner, "roles")
    with raises(NotImplementedError):
        await admin.execute(owner, "delete_user", subject="tester", confirm=True)
    directory: AuthProviderAdmin = Directory(path)
    admin = OperatorAdmin(config(db_path=path, providers="single,fixture"), auth_providers=(directory,))
    assert len(await admin.execute(owner, "search_users", auth_provider="fixture", limit=1)) == 1
    assert await admin.execute(owner, "groups", auth_provider="fixture") == ["staff"]
    with raises(ValueError):
        await admin.execute(owner, "search_users", auth_provider="fixture", limit=101)
    await admin.execute(owner, "set_password", auth_provider="fixture", subject="fixture:1",
                        password=directory.password, confirm=True)
    assert directory.changed == "fixture:1"
    assert directory.password not in json.dumps(await admin.execute(owner, "audit"))
    print("T01 PASS")


async def t02(cfg, directory):
    admin = OperatorAdmin(cfg, auth_providers=(directory,))
    alice, bob = directory.users.values()
    caps = await admin.execute(owner, "capabilities")
    assert {"roles", "rules", "effective"} <= caps["authorization"]
    with raises(PermissionError):
        await admin.execute(bob, "create_role", name="forbidden", confirm=True)
    await admin.execute(owner, "create_role", name="reader", confirm=True)
    await admin.execute(owner, "assign", role="reader", subject=bob.subject, confirm=True)
    await admin.execute(owner, "add_rule", role="reader", rule=Rule(permission="example.read"), confirm=True)
    assert (await admin.execute(owner, "effective", subject=bob.subject)).effective_permissions == ["example.read"]
    with raises(PermissionError):
        await admin.execute(bob, "audit")
    with raises(PermissionError):
        await admin.execute(owner, "totp_enable", subject=alice.subject)
    with closing(sqlite3.connect(cfg.db_path)) as db:
        with db:
            for user in (alice, bob):
                for ns in ("tokens", "refresh_tokens", "auth_codes", "totp_pending"):
                    db.execute("INSERT INTO oauth_state VALUES(?,?,?)",
                               (ns, user.subject, json.dumps({"subject":user.subject, "username":user.subject})))
            db.execute("""CREATE TRIGGER reject_change BEFORE INSERT ON access_audit
                        WHEN NEW.event='admin_changed' BEGIN SELECT RAISE(ABORT,'audit failure'); END""")
        with raises(sqlite3.IntegrityError):
            await admin.execute(owner, "totp_enable", subject=alice.subject, confirm=True)
        assert db.execute("SELECT COUNT(*) FROM oauth_state").fetchone()[0] == 8
        assert await admin.execute(owner, "totp_status", subject=alice.subject) == "disabled"
        db.execute("DROP TRIGGER reject_change")
        assert await admin.execute(owner, "totp_enable", subject=alice.subject, confirm=True) == "pending"
        assert db.execute("SELECT key FROM oauth_state").fetchall() == [(bob.subject,)] * 4
        with raises(PermissionError):
            await admin.execute(bob, "revoke", subject=alice.subject, confirm=True)
        assert await admin.execute(owner, "revoke", subject=bob.subject, confirm=True) == 4
        assert await admin.execute(owner, "totp_reset", subject=alice.subject, confirm=True) == "pending"
        assert await admin.execute(owner, "totp_disable", subject=alice.subject, confirm=True) == "disabled"
    rows = (await admin.execute(owner, "audit", limit=100))["events"]
    assert any(r["identity"] == bob.subject and r.get("target") == alice.subject
               and r["event"] == "admin_denied" and r["feature"] == "revoke" for r in rows)
    assert sum(r["identity"] == owner.subject and r.get("target") == alice.subject
               and r["event"] == "admin_changed" and r["feature"] == "totp_enable" for r in rows) == 1
    print("T02 PASS")


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        path = tmp + "/single.db"
        with account_admin(config(db_path=path)) as local:
            assert local.totp("tester", "status") == "disabled"
        asyncio.run(t01(path))
        cfg = config(db_path=tmp + "/rbac.db", providers="single,fixture",
                     authorization_provider="sqlite", totp_encryption_key=Fernet.generate_key().decode())
        with rbac_admin(cfg) as bootstrap:
            adapter: AuthorizationProviderAdmin = bootstrap
            assert "assign" in adapter.admin_capabilities
            bootstrap.add_rule(Rule(permission="admin.*"), subject=owner.subject)
        asyncio.run(t02(cfg, Directory(cfg.db_path)))
