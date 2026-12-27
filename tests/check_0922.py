"""Focused negotiation and IP attribution checks without OAuth exchanges."""
from contextlib import closing
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
from unittest.mock import patch

import mcp_types as types
from mcp_types.version import LATEST_MODERN_VERSION as VERSION
from starlette.testclient import TestClient

from mcp_simple_auth.api import (AuthConfig, DemoModule, Identity, Rule, create_app,
                                 hash_password, rbac_admin)
from mcp_simple_auth.audit_ip import attribution, networks
from mcp_simple_auth.simple_auth_provider import RequestAccess, SimpleOAuthProvider

ORIGIN = "https://mcp.example.com"


def t01(path):
    cfg = AuthConfig(db_path=str(path), username="tester", dev_mode=True,
                     password_hash=hash_password(secrets.token_urlsafe()),
                     authorization_provider="sqlite")
    with rbac_admin(cfg) as admin:
        for permission in ("mcp.access", "demo.access"):
            admin.add_rule(Rule(permission=permission), subject="tester")
    app = create_app(cfg, ORIGIN, modules=[DemoModule()])
    access = RequestAccess(token=secrets.token_urlsafe(), client_id="test", scopes=[cfg.mcp_scope],
                           subject="tester", resource=ORIGIN + "/mcp")
    access._identity = Identity("single", "tester")
    with (patch.object(SimpleOAuthProvider, "load_access_token", return_value=access),
          TestClient(app, base_url=ORIGIN) as client, closing(sqlite3.connect(path)) as db,
          patch("mcp_simple_auth.mcp_policy.logger.info") as log):
        def rpc(method, **params):
            headers = {"Authorization": "Bearer " + access.token, "Mcp-Method": method,
                       "Mcp-Protocol-Version": VERSION, "Accept": "application/json, text/event-stream"}
            if "name" in params:
                headers["Mcp-Name"] = params["name"]
            params["_meta"] = {types.PROTOCOL_VERSION_META_KEY: VERSION,
                               types.CLIENT_INFO_META_KEY: {"name": "test", "version": "1"},
                               types.CLIENT_CAPABILITIES_META_KEY: {}}
            return client.post("/mcp", headers=headers, json=dict(
                jsonrpc="2.0", id=1, method=method, params=params)).json()

        def last():
            return db.execute("""SELECT feature, reason FROM access_audit
                WHERE event='authorization_denied' ORDER BY rowid DESC LIMIT 1""").fetchone()

        probe = rpc("server/discover")
        assert "result" in probe, probe
        result = types.DiscoverResult.model_validate(probe["result"])
        assert VERSION in result.supported_versions and "get_time" not in str(probe)
        log.assert_called_once_with("MCP negotiation method=server/discover")
        assert last() is None
        listing = rpc("tools/list")
        assert listing["result"]["tools"] == [], listing
        assert rpc("tools/call", name="get_time", arguments={})["error"]["code"] == -32003
        assert last() == ("get_time", "denied")
        assert rpc("custom/unknown")["error"]["code"] == -32003
        assert last() == ("unsupported:other", "unsupported")
    print("T01 PASS")


def t02():
    peer, client = "192.0.2.10", "198.51.100.21"
    trusted = networks([peer])
    with patch("mcp_simple_auth.audit_ip.logger.info") as log:
        def check(*values, host=peer, dev=True):
            log.reset_mock()
            scope = dict(client=(host, 4567), headers=[(b"x-forwarded-for", v) for v in values])
            return attribution(scope, trusted, dev_mode=dev)

        for values, reason in [
            ([], "empty"), ([b" "], "empty"), ([b"a", b"b"], "invalid"),
            ([b"x" * 1025], "limit"), ([b"," * 16], "limit"),
            ([b"bad," + client.encode()], "invalid"), ([b"0.0.0.0"], "excluded"),
            ([peer.encode()], "all_trusted"),
        ]:
            assert check(*values) == (None, peer, "peer_only")
            log.assert_called_once_with("peer_only reason=%s", "xff_" + reason)
        assert check(dev=False) == (None, peer, "peer_only")
        log.assert_not_called()
        assert check(client.encode()) == (client, peer, "trusted_proxy")
        assert check(b"invalid", host=client) == (client, client, "direct")
        log.assert_not_called()
    print("T02 PASS")


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        t01(Path(directory) / "auth.db")
    t02()
