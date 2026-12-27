"""Focused audit address checks with documentation addresses and in-memory SQLite."""
import asyncio
import sqlite3

from check_080 import config
from mcp_simple_auth.audit import AuditLog
from mcp_simple_auth.audit_ip import AddressInfo, AuditIPMiddleware, attribution, networks

PEER = "192.0.2.1"
CLIENT = "2001:db8::1"
PROXIES = [PEER, "2001:db8:1::/64"]


def scope(*values):
    return {"type": "http", "client": (PEER, 1234),
            "headers": [(b"x-forwarded-for", v.encode()) for v in values]}


def t01():
    trusted = networks(PROXIES)
    assert attribution(scope(), ()) == (PEER, PEER, "direct")
    assert attribution(scope(CLIENT), ()) == (PEER, PEER, "direct")
    assert attribution(scope(CLIENT), trusted) == (CLIENT, PEER, "trusted_proxy")
    fields = ("203.0.113.1", "198.51.100.2, " + CLIENT, PEER)
    assert attribution(scope(*fields), ()) == (PEER, PEER, "direct")
    assert attribution(scope(*fields), trusted) == attribution(scope(",".join(fields)), trusted)
    assert attribution(scope(*fields), trusted) == (CLIENT, PEER, "trusted_proxy")
    assert attribution(scope(*reversed(fields)), trusted).client_ip == "203.0.113.1"
    padded = CLIENT.ljust(1024 - len(PEER) - 1)
    assert attribution(scope(padded, PEER), trusted).client_ip == CLIENT
    assert attribution(scope(padded + " ", PEER), trusted).ip_source == "peer_only"
    tail = ",".join([PEER] * 15)
    assert attribution(scope(CLIENT, tail), trusted).client_ip == CLIENT
    assert attribution(scope(CLIENT, tail, PEER), trusted).ip_source == "peer_only"
    chain = scope("203.0.113.1, ::ffff:198.51.100.2, 2001:db8:1::2")
    chain["client"] = ("2001:db8:1::3", 443)
    assert attribution(chain, trusted) == ("198.51.100.2", "2001:db8:1::3", "trusted_proxy")
    chain["mcp_auth.original_peer"] = None
    assert attribution(chain, trusted) == AddressInfo()
    for values in [(), (PEER,), (CLIENT, ""), ("bad", CLIENT), ("bad," + CLIENT,), (CLIENT + ",",),
                   ("192.0.2.2:80",), (" " * 1024 + CLIENT,), (",".join([CLIENT]*17),)]:
        assert attribution(scope(*values), trusted) == (None, PEER, "peer_only")
    for invalid in [["*"], ["::/0"], ["0.0.0.0/1", "128.0.0.0/1"], ["bad"]]:
        try:
            config(trusted_proxies=invalid)
        except ValueError:
            continue
        raise AssertionError("Invalid trust accepted")
    print("T01 PASS")


async def t02():
    db = sqlite3.connect(":memory:")
    db.execute("""CREATE TABLE access_audit(timestamp INTEGER,event TEXT,provider TEXT,
        identity TEXT,username TEXT,outcome TEXT,reason TEXT,authorization_provider TEXT,
        module TEXT,feature TEXT,permission TEXT)""")
    db.execute("INSERT INTO access_audit(timestamp,event,outcome) VALUES(1,'login_success','success')")
    old = db.execute("SELECT * FROM access_audit").fetchone()
    audit = AuditLog(db, None, True, 30)
    assert db.execute("SELECT * FROM access_audit").fetchone() == old + (None,)*4

    async def record(request, receive, send):
        await asyncio.sleep(0)
        audit.record(request["event"])

    middleware = AuditIPMiddleware(record, config(trusted_proxies=PROXIES))
    await asyncio.gather(middleware(dict(scope(CLIENT), event="login_success"), None, None),
                         middleware(dict(scope("198.51.100.1"), event="refresh_success"), None, None))
    audit.record("authorization_revoked")
    disabled = AuditIPMiddleware(record, config(audit_log_ip=False))
    await disabled(dict(scope(CLIENT), event="totp_success"), None, None)

    def events(ip=None):
        return audit.read(10, None, 24, subject=None, ip=ip)["events"]

    row, = events("2001:db8:0::1")
    assert (row["event"], row["peer_ip"], row["ip_source"]) == ("login_success", PEER, "trusted_proxy")
    assert [r["event"] for r in events("198.51.100.1")] == ["refresh_success"]
    assert not events(PEER)
    assert all(r[k] is None for r in events()[:2] for k in AddressInfo._fields)
    try:
        events("invalid")
    except ValueError:
        pass
    else:
        raise AssertionError("Invalid IP accepted")
    db.close()
    print("T02 PASS")


if __name__ == "__main__":
    t01()
    asyncio.run(t02())
