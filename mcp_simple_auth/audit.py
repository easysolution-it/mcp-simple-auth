"""Access events only. No raw request values or exception text."""
from contextlib import nullcontext
from datetime import datetime, timezone
import sqlite3
import time
from typing import Literal, get_args

from .audit_ip import address, current_address
from .authorization import Reason
from .providers import Identity, ProviderManager

Event = Literal["login_success", "login_failed", "totp_success", "totp_failed",
                "totp_enrolled", "refresh_success", "refresh_failed", "authorization_revoked", "authorization_denied",
                "authorization_changed", "admin_changed", "admin_denied"]
REASONS = {
    "admin_denied": ("denied", "unsupported", "unconfirmed", "failed"),
    "authorization_denied": get_args(Reason),
    "login_failed": ("invalid_credentials", "rate_limited", "disabled", "unavailable"),
    "totp_failed": ("invalid_code", "rate_limited", "invalid_session", "unavailable"),
    "refresh_failed": ("request_rejected",),
}


class AuditLog:
    def __init__(self, db: sqlite3.Connection, providers: ProviderManager | None, enabled: bool, days: int):
        self.db = db
        self.providers = providers
        self.enabled = enabled
        self.retention = days * 86400
        with db:
            if not db.in_transaction:
                db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS access_audit (
                timestamp INTEGER NOT NULL, event TEXT NOT NULL, provider TEXT,
                identity TEXT, username TEXT, outcome TEXT NOT NULL, reason TEXT
            )""")
            columns = {row[1] for row in db.execute("PRAGMA table_info(access_audit)")}
            for field in ("authorization_provider", "module", "feature", "permission",
                          "client_ip", "peer_ip", "ip_source", "target"):
                if field not in columns:
                    db.execute(f"ALTER TABLE access_audit ADD COLUMN {field} TEXT")
            db.execute("CREATE INDEX IF NOT EXISTS audit_time ON access_audit(timestamp)")
            # Preserve every existing row on the migration itself.
            if "target" in columns:
                db.execute("DELETE FROM access_audit WHERE timestamp < ?", (int(time.time()) - self.retention,))

    def record(self, event: Event, identity: Identity | None = None, reason: str | None = None, *,
               authorization_provider=None, module=None, feature=None, permission=None, target=None):
        if not self.enabled:
            return
        if event not in get_args(Event) or reason not in REASONS.get(event, (None,)):
            raise ValueError("Invalid audit event")
        provider = identity.provider if identity else None
        if not identity and target is None and self.providers is not None and len(self.providers.active) == 1:
            provider = self.providers.configured[0]
        now = int(time.time())
        # Join the caller's transaction without committing its changes early.
        with nullcontext() if self.db.in_transaction else self.db:
            self.db.execute("""INSERT INTO access_audit
                (timestamp,event,provider,identity,username,outcome,reason,authorization_provider,module,feature,permission,
                 client_ip,peer_ip,ip_source,target) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (now, event, provider, identity.subject if identity else None,
                 identity.username if identity else None, "failure" if reason else "success", reason,
                 authorization_provider, module, feature, permission, *current_address.get(), target))
            self.db.execute("DELETE FROM access_audit WHERE timestamp < ?", (now - self.retention,))

    def read(self, limit: int, event: Event | None, hours: int, *, subject: str | None, ip: str | None = None) -> dict:
        if ip is not None:
            ip = str(address(ip))
        if not self.enabled:
            return {"enabled": False, "events": []}
        cutoff = int(time.time()) - min(self.retention, hours * 3600)
        rows = self.db.execute("""
            SELECT timestamp,event,provider,identity,username,outcome,reason,
                   authorization_provider,module,feature,permission,client_ip,peer_ip,ip_source,target FROM access_audit
            WHERE (? IS NULL OR identity = ?) AND timestamp >= ? AND (? IS NULL OR event = ?)
            AND (? IS NULL OR client_ip = ?)
            ORDER BY timestamp DESC, rowid DESC LIMIT ?
        """, (subject, subject, cutoff, event, event, ip, ip, limit))
        fields = [col[0] for col in rows.description]
        events = []
        for row in rows:
            item = {k: v for k, v in zip(fields, row) if k in fields[:7] or k in ("client_ip", "peer_ip", "ip_source") or v is not None}
            item["timestamp"] = datetime.fromtimestamp(row[0], timezone.utc).isoformat()
            events.append(item)
        return {"enabled": True, "events": events}
