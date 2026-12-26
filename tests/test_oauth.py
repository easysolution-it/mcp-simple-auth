import base64
import hashlib
from urllib.parse import parse_qs, urlparse
from starlette.testclient import TestClient
from mcp_simple_auth.api import AuthConfig, create_app, hash_password, verify_password

def test_hash():
    h=hash_password("test-password")
    assert verify_password("test-password", h)
    assert not verify_password("incorrect", h)
    assert not verify_password("test-password", "invalid")

def test_oauth():
    origin = "https://mcp.example.com"
    settings = AuthConfig(username="test-user", password_hash=hash_password("test-password"), db_path=":memory:")
    with TestClient(create_app(settings, origin), base_url=origin, follow_redirects=False) as c:
        assert c.get("/.well-known/oauth-authorization-server").status_code==200
        redirect="http://localhost:8765/callback"
        reg=c.post("/register",json={"redirect_uris":[redirect],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"],"scope":"user"})
        assert reg.status_code==201,reg.text
        client_id=reg.json()["client_id"]
        verifier="a"*43
        challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        resource=origin + "/mcp"
        params={"client_id":client_id,"redirect_uri":redirect,"response_type":"code","code_challenge":challenge,"code_challenge_method":"S256","scope":"user","state":"client-state","resource":resource}
        auth=c.get("/authorize",params=params)
        assert auth.status_code in (302,303,307),auth.text
        login=auth.headers["location"]
        state=parse_qs(urlparse(login).query)["state"][0]
        assert state!="client-state"
        page=c.get(login)
        assert page.status_code==200 and "test-password" not in page.text
        assert c.post("/login/callback",data={"username":"test-user","password":"wrong","state":state}).status_code==401
        result=c.post("/login/callback",data={"username":"test-user","password":"test-password","state":state})
        assert result.status_code==302,result.text
        query=parse_qs(urlparse(result.headers["location"]).query)
        assert query["state"]==["client-state"]
        token=c.post("/token",data={"grant_type":"authorization_code","client_id":client_id,"code":query["code"][0],"code_verifier":verifier,"redirect_uri":redirect,"resource":resource})
        assert token.status_code==200,token.text
        assert token.json()["access_token"]
        assert c.post("/introspect").status_code == 404
        assert c.get("/.well-known/oauth-protected-resource/mcp").status_code==200
        assert c.post("/mcp",json={"jsonrpc":"2.0","id":1,"method":"tools/list"}).status_code==401

if __name__=="__main__":
    for name in sorted(globals().copy()):
        if name.startswith("test_"):
            globals()[name]()
            print("PASS",name)
