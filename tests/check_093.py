"""Administrative diagnostics over isolated SDK transport, without OAuth login."""
from contextlib import closing, contextmanager
import json
import secrets
import sqlite3
import time
from tempfile import TemporaryDirectory
from unittest.mock import patch

import mcp_types as types
from mcp_types.version import LATEST_MODERN_VERSION as VERSION
from starlette.testclient import TestClient

from mcp_simple_auth.api import (AdminWebConfig, AuthConfig, DemoModule, DiagnosticsModule,
                                 Identity, Rule, create_app, hash_password, rbac_admin)
from mcp_simple_auth.modules._admin_diagnostics import PERMISSIONS
from mcp_simple_auth.simple_auth_provider import RequestAccess, SimpleOAuthProvider

ORIGIN = "https://mcp.example.com"


@contextmanager
def fixture(path, dev=True, diagnostics=True):
    marker = secrets.token_urlsafe()
    cfg = AuthConfig(db_path=path, dev_mode=dev, username="tester", authorization_provider="sqlite",
                     password_hash=hash_password(marker))
    with rbac_admin(cfg) as admin:
        admin.add_rule(Rule(permission="*"), subject="tester")
        admin.add_rule(Rule(permission="*"), subject="unrestricted")
        admin.create_role("reader")
        admin.assign("reader", subject="tester")
        admin.map_group("single", "remote", "local")
        admin.add_rule(Rule(permission="demo.*", effect="deny", context={"tenant": marker}), role="reader")
        for perm in ("mcp.access", "diagnostics.access"):
            admin.add_rule(Rule(permission=perm), subject="limited")
        admin.add_rule(Rule(permission=PERMISSIONS["get_oauth_sessions"]), subject="limited")
    modules = [DemoModule()] + ([DiagnosticsModule()] if diagnostics else [])
    original = cfg.model_copy(deep=True)
    app = create_app(cfg, ORIGIN, modules=modules, admin_web=AdminWebConfig())
    access = RequestAccess(token=secrets.token_urlsafe(), client_id="sample", scopes=[cfg.mcp_scope],
                           subject="tester", resource=ORIGIN + "/mcp")
    with (patch.object(SimpleOAuthProvider, "load_access_token", return_value=access) as lookup,
          TestClient(app, base_url=ORIGIN) as client, closing(sqlite3.connect(path)) as db):
        with db:
            for ns, key, expiry in (("clients", "sample", None), ("tokens", marker, 1),
                                    ("refresh_tokens", marker, 4102444800)):
                db.execute("INSERT INTO oauth_state VALUES(?,?,?)", (ns, key, json.dumps(dict(
                    client_id="sample", subject="tester", expires_at=expiry, client_secret=marker, pair_id=marker))))

        def rpc(name=None, actor="tester", **arguments):
            lookup.return_value = access.model_copy(update={"subject": actor})
            lookup.return_value._identity = Identity("single", actor)
            method = "tools/call" if name else "tools/list"
            headers = {"Authorization": "Bearer " + access.token, "Mcp-Method": method,
                       "Mcp-Protocol-Version": VERSION, "Accept": "application/json, text/event-stream"}
            params = {"_meta": {types.PROTOCOL_VERSION_META_KEY: VERSION,
                                types.CLIENT_INFO_META_KEY: {"name": "test", "version": "1"},
                                types.CLIENT_CAPABILITIES_META_KEY: {}}}
            if name:
                headers["Mcp-Name"] = name
                params.update(name=name, arguments=arguments)
            response = client.post("/mcp", headers=headers, json=dict(
                jsonrpc="2.0", id=1, method=method, params=params))
            for private in (marker, access.token, cfg.password_hash.get_secret_value(), "client_secret", "pair_id"):
                assert private not in response.text
            return response.json()

        yield rpc, db
        assert cfg == original, "Configuration changed"


def snapshot(db):
    schema = db.execute("SELECT * FROM sqlite_schema ORDER BY type, name").fetchall()
    tables = {"sqlite_schema": schema}
    for kind, name, *_ in schema:
        if kind == "table":
            quoted = name.replace('"', '""')
            tables[name] = db.execute(f'SELECT rowid,* FROM "{quoted}" ORDER BY rowid').fetchall()
    return tables


def t01(directory):
    with fixture(directory + "/data.db") as (rpc, db):
        def checked(name=None, **args):
            before = snapshot(db)
            start = int(time.time())
            response = rpc(name, **args)
            after = snapshot(db)
            if name is None and args.get("actor") == "tester":
                assert len(after["access_audit"]) == len(before["access_audit"]) + 1
                row = after["access_audit"][-1]
                assert start <= row[1] <= int(time.time())
                assert row[2:] == ("authorization_denied", "single", "tester", "tester",
                                   "failure", "denied", "sqlite", "demo", "get_time",
                                   "demo.access", None, None, None, None)
                before["access_audit"].append(row)
            changed = [t for t in before.keys() | after.keys() if before.get(t) != after.get(t)]
            assert not changed, (name or "tools/list", changed)
            return response

        def call(name, **args):
            result = checked(name, **args)["result"]
            assert not result.get("isError"), name
            return result["structuredContent"]

        expected = {"get_time", *DiagnosticsModule.permissions}
        catalog = call("get_mcp_permissions")["features"]
        registered = {item["name"] for item in catalog if item["kind"] == "tool"}
        assert registered == expected and len(registered) == 12
        full = checked(actor="unrestricted")["result"]["tools"]
        assert len(full) == 12 and {tool["name"] for tool in full} == registered
        # A missing tenant cannot override the reader role's conditional demo.* deny.
        restricted = checked(actor="tester")["result"]["tools"]
        assert {tool["name"] for tool in restricted} == registered - {"get_time"}
        data = call("get_rbac_configuration", provider="single", query="test")
        assert data["directories"]["single"]["users"][0]["subject"] == "tester"
        assert data["directories"]["single"]["external_groups"] is None
        assert data["local_rbac"]["groups"] == ["local"]
        assert data["local_rbac"]["mappings"][0]["external"] == "remote"
        assert data["local_rbac"]["assignments"][0]["role"] == "reader"
        info = call("get_user_permissions", provider="single", subject="tester")
        assert info["assigned_roles"] == ["reader"] and info["wildcard_grants"] == ["*"]
        assert info["conditional_rules"][0]["effect"] == "deny"
        assert info["conditional_rules"][0]["context_keys"] == ["tenant"]
        assert not call("get_user_permissions", provider="other", subject="tester")["available"]
        inv = call("get_mcp_permissions", module="diagnostics", limit=2)
        assert inv["total"] == 11 and len(inv["features"]) == 2
        assert inv["server_permission"] == "mcp.access"
        assert inv["features"][0]["module_permission"] == "diagnostics.access"
        config = call("get_auth_configuration")
        assert config["web_admin"] and config["authorization"] == "sqlite"
        assert ORIGIN in config["allowed_origins"] and config["access_seconds"] == 3600
        data = call("get_oauth_sessions", subject="tester")
        assert data["clients"] == ["sample"]
        assert {g["status"] for g in data["grants"]} == {"expired", "unexpired"}
        assert not call("get_oauth_sessions", client_id="other")["grants"]
        assert len(call("get_oauth_sessions", offset=1, limit=1)["grants"]) == 1
    print("T01 PASS")


def t02(directory):
    def visible(rpc, actor):
        return {t["name"] for t in rpc(actor=actor)["result"]["tools"]}

    for dev, active in ((False, True), (True, False)):
        with fixture(directory + f"/demo-{dev}.db", dev, active) as (rpc, db):
            assert visible(rpc, "unrestricted") == {"get_time"}

    with fixture(directory + "/full.db") as (rpc, db):
        tools = visible(rpc, "unrestricted")
        assert len(tools) == 12 and tools == {"get_time", *DiagnosticsModule.permissions}
        invalid = rpc("get_oauth_sessions", actor="unrestricted", limit=101)
        assert "error" in invalid or invalid["result"].get("isError")

    with fixture(directory + "/limited.db") as (rpc, db):
        for tool in PERMISSIONS:
            args = dict(provider="single", subject="tester") if tool == "get_user_permissions" else {}
            result = rpc(tool, actor="limited", **args)
            if tool == "get_oauth_sessions":
                # The feature grant alone cannot bypass the administrative grants check.
                assert "error" in result or result["result"].get("isError")
                assert db.execute("SELECT permission FROM access_audit WHERE identity='limited' "
                                  "AND event='authorization_denied' ORDER BY rowid DESC LIMIT 1").fetchone() == (
                                      "admin.oauth.revoke",)
            else:
                assert result["error"]["code"] == -32003, tool
        assert rpc("get_auth_configuration", actor="unrestricted")["result"]["structuredContent"]["dev_mode"]

    with fixture(directory + "/denied.db") as (rpc, db):
        assert visible(rpc, "tester") == set(DiagnosticsModule.permissions)
        assert rpc("get_time", actor="tester")["error"]["code"] == -32003
    print("T02 PASS")


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        t01(directory)
        t02(directory)
