"""Live integration test of the single-port ASGI server on loopback."""
import os
import subprocess
import sys
import time
import httpx
import base64
import hashlib
from urllib.parse import urlparse, parse_qs
from mcp_simple_auth.passwords import hash_password

def main():
    env=dict(os.environ, AUTH_USERNAME="integration-test", AUTH_PASSWORD_HASH=hash_password("test-only-password"), AUTH_DB_PATH=":memory:", HOST="127.0.0.1", PORT="19000", PUBLIC_URL="http://localhost:19000", BASE_PATH="/test")
    ps=[]
    try:
        for module,args in [("demo",[])]:
            ps.append(subprocess.Popen([sys.executable,"-m","mcp_simple_auth."+module,*args],env=env))
        with httpx.Client(timeout=5,trust_env=False) as c:
            auth="http://localhost:19000/test"
            rs=auth+"/mcp"
            for _ in range(25):
                try:
                    if c.get("http://localhost:19000/.well-known/oauth-authorization-server/test").status_code==200 and c.get("http://localhost:19000/.well-known/oauth-protected-resource/test/mcp").status_code==200:
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(.2)
            else:
                raise RuntimeError("Servers not listening")
            redirect="http://localhost:18765/callback"
            r=c.post(auth+"/register",json={"redirect_uris":[redirect],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"],"scope":"user"})
            r.raise_for_status()
            client=r.json()["client_id"]
            v="a"*43
            ch=base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip("=")
            r=c.get(auth+"/authorize",params={"client_id":client,"redirect_uri":redirect,"response_type":"code","code_challenge":ch,"code_challenge_method":"S256","scope":"user","state":"test","resource":rs})
            state=parse_qs(urlparse(r.headers["location"]).query)["state"][0]
            r=c.post(auth+"/login/callback",data={"username":"integration-test","password":"test-only-password","state":state})
            code=parse_qs(urlparse(r.headers["location"]).query)["code"][0]
            r=c.post(auth+"/token",data={"grant_type":"authorization_code","client_id":client,"code":code,"code_verifier":v,"redirect_uri":redirect,"resource":rs})
            r.raise_for_status()
            h={"Authorization":"Bearer "+r.json()["access_token"],"Accept":"application/json, text/event-stream"}
            r=c.post(rs,headers=h,json={"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}})
            r.raise_for_status()
            h["Mcp-Session-Id"]=r.headers["mcp-session-id"]
            h["MCP-Protocol-Version"]="2025-11-25"
            c.post(rs,headers=h,json={"jsonrpc":"2.0","method":"notifications/initialized"}).raise_for_status()
            r=c.post(rs,headers=h,json={"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_time","arguments":{}}})
            r.raise_for_status()
            assert "current_time" in r.text,r.text
            print("PASS live unified OAuth + MCP get_time")
    finally:
        for p in ps:
            p.terminate()
        for p in ps:
            p.wait(timeout=10)

if __name__=="__main__":
    main()
