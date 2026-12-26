"""T01 and T03 with temporary credentials, SQLite and an isolated authenticator."""
import re
from tempfile import TemporaryDirectory
from unittest.mock import patch

import pyotp
from cryptography.fernet import Fernet
from starlette.testclient import TestClient

from check_080 import ORIGIN, config, login, exchange
from mcp_simple_auth.api import account_admin
from mcp_simple_auth.demo import create_demo_app
from test_diagnostics import register, rpc, session


def check(path):
    settings = config(db_path=path, dev_mode=True, totp_encryption_key=Fernet.generate_key().decode())
    assert settings.single_admin_audit is False
    with account_admin(settings) as admin:
        assert admin.totp("tester", "enable", confirm=True) == "pending"
    with TestClient(create_demo_app(settings, ORIGIN), base_url=ORIGIN, follow_redirects=False) as c:
        client = register(c)
        assert login(c, client, "unknown").status_code == 401
        seed = pyotp.random_base32()
        with patch("mcp_simple_auth.totp.pyotp.random_base32", return_value=seed):
            page = login(c, client)
        assert "<img" in page.text
        state = re.search('name="state" value="([^"]+)"', page.text)[1]
        pair = exchange(c, client, c.post("/login/totp", data=dict(state=state, otp=pyotp.TOTP(seed).now())))
        headers = session(c, pair["access_token"])
        assert "current_time" in str(rpc(c, headers, "tools/call", {"name": "get_time", "arguments": {}}))
    print("T01 PASS")
    for enabled in (False, True):
        settings.single_admin_audit = enabled
        with TestClient(create_demo_app(settings, ORIGIN), base_url=ORIGIN) as c:
            headers = session(c, pair["access_token"])
            rows = rpc(c, headers, "tools/call", {"name": "get_audit_log", "arguments": {}})["structuredContent"]["events"]
            assert rows and any(e["identity"] is None and e["event"] == "login_failed" for e in rows) == enabled
            assert enabled or all(e["identity"] == "tester" for e in rows)
    settings.username = "renamed"
    with TestClient(create_demo_app(settings, ORIGIN), base_url=ORIGIN) as c:
        headers = session(c, pair["access_token"])
        info = rpc(c, headers, "tools/call", {"name": "get_auth_info", "arguments": {}})["structuredContent"]
        assert info == dict(provider="single", username="renamed", subject="tester", totp_enabled=True)
    print("T03 PASS")


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        check(tmp + "/auth.db")
