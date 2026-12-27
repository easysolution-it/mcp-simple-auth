"""Focused 0.8.51 checks using disposable credentials and databases."""
import asyncio
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
from importlib.metadata import distribution
import re
import secrets
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from cryptography.fernet import Fernet
import pyotp

from check_080 import CHALLENGE, ORIGIN, PASSWORD, REDIRECT, config, exchange, login
from check_authorization import client
from test_diagnostics import register, rpc, session
from test_plugins import Fake
from mcp_simple_auth.api import (AuthConfig, Decision, account_admin, create_app,
                                 hash_password, verify_password)
from mcp_simple_auth.simple_auth_provider import _login, _totp


def passwords():
    password = secrets.token_urlsafe()
    phc = hash_password(password)
    assert phc.startswith("$argon2id$v=19$m=19456,t=2,p=1$")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
    legacy = f"pbkdf2_sha256:600000:{salt.hex()}:{digest.hex()}"
    for encoded in (phc, legacy):
        assert verify_password(password, encoded)
        assert not verify_password(password + "x", encoded)
    print("T01 PASS")


def templates(path):
    files = {str(f) for f in distribution("mcp-simple-auth").files}
    for page in ("login", "totp"):
        assert f"mcp_simple_auth/templates/{page}.html" in files
    unsafe = '"><script>alert(1)</script>'
    for page in (_login, _totp):
        rendered = page.render(action=unsafe, providers=["single", unsafe], state=unsafe, image=unsafe)
        assert "<script>" not in rendered and "&lt;script&gt;" in rendered

    def protected(response):
        assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
        assert response.headers["referrer-policy"] == "same-origin"
        cookie = response.headers["set-cookie"].lower()
        assert all(v in cookie for v in ("httponly", "samesite=strict", "secure", "path=/base/login"))

    def begin():
        r = c.get("/base/authorize", params=dict(client_id=cid, redirect_uri=REDIRECT,
                  response_type="code", code_challenge=CHALLENGE, code_challenge_method="S256",
                  scope="user", state="test", resource=ORIGIN + "/base/mcp"))
        url = r.headers["location"]
        page = c.get(url)
        protected(page)
        assert 'name="provider"' in page.text and ORIGIN + "/base/login/callback" in page.text
        return dict(username="tester", password=PASSWORD, provider="single",
                    state=parse_qs(urlsplit(url).query)["state"][0])

    fake = Fake(path)
    cfg = config(db_path=path, providers="single,fixture", totp_encryption_key=Fernet.generate_key().decode())
    with account_admin(cfg, auth_providers=(fake,)) as admin:
        admin.totp("tester", "enable", confirm=True)
    with client(create_app(cfg, ORIGIN, "/base", auth_providers=(fake,))) as c:
        cid = c.post("/base/register", json=dict(redirect_uris=[REDIRECT], scope="user",
            token_endpoint_auth_method="none", grant_types=["authorization_code", "refresh_token"])).json()["client_id"]
        data = begin()
        c.cookies.clear()
        assert c.post("/base/login/callback", data=data).status_code == 403
        seed = pyotp.random_base32()
        with patch("mcp_simple_auth.totp.pyotp.random_base32", return_value=seed):
            page = c.post("/base/login/callback", data=begin())
        protected(page)
        assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
        assert "data:image/svg+xml;base64," in page.text and seed not in page.text
        assert ORIGIN + "/base/login/totp" in page.text
        state = re.search('name="state" value="([^"]+)"', page.text)[1]
        assert c.post("/base/login/totp", data=dict(state=state, otp=pyotp.TOTP(seed).now())).status_code == 302
        page = c.post("/base/login/callback", data=begin())
        protected(page)
        assert "Enter your authenticator code" in page.text and "<img" not in page.text
    print("T02 PASS")


class Allow:
    name = "fixture_policy"

    def check(self, request):
        return Decision(True)


class Counting(Fake):
    slow = False
    overlap = False

    def authenticate(self, username, password):
        if self.slow:
            time.sleep(0.5)
        return super().authenticate(username, password)

    async def resolve(self, subject):
        self.counts[subject] += 1
        if self.slow:
            await asyncio.sleep(0.5)
        if self.overlap:
            if len(self.counts) == 2:
                self.ready.set()
            await self.ready.wait()
        return self.users.get(subject)


def requests(path):
    fake = Counting(path)
    fake.counts = Counter()
    cfg = AuthConfig(db_path=path, providers=fake.name, dev_mode=True,
                     provider_timeout=0.25, authorization_provider=Allow.name)
    app = create_app(cfg, ORIGIN, auth_providers=(fake,), authorization_provider=Allow())
    with client(app) as c:
        cid = register(c)

        def connect(name):
            pair = exchange(c, cid, login(c, cid, name, fake.password))
            return session(c, pair["access_token"])

        headers = [connect("alice"), connect("bob")]

        def info(h):
            return rpc(c, h, "tools/call", {"name": "get_auth_info", "arguments": {}})["structuredContent"]["subject"]

        fake.counts.clear()
        fake.ready = asyncio.Event()
        fake.overlap = True
        with ThreadPoolExecutor(2) as pool:
            assert list(pool.map(info, headers)) == ["fixture:0", "fixture:1"]
        assert fake.counts == {"fixture:0": 1, "fixture:1": 1}
        fake.overlap = False
        assert info(headers[0]) == "fixture:0" and fake.counts["fixture:0"] == 2
        fake.slow = True
        assert login(c, cid, "alice", fake.password).status_code == 503
        assert c.post("/mcp", headers=headers[1], json={}).status_code == 401
    print("T03 PASS")


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        passwords()
        templates(tmp + "/templates.db")
        requests(tmp + "/requests.db")
