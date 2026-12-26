"""Per-account TOTP state and local terminal administration."""
import base64
import hashlib
import json
import re
import secrets
import sqlite3
import time
from typing import NamedTuple

from contextlib import nullcontext
import click
import pyotp
import qrcode
from qrcode.image.svg import SvgPathFillImage
from cryptography.fernet import Fernet, InvalidToken



def now():
    return time.time()


def generator(secret):
    return pyotp.TOTP(secret, digits=6, digest=hashlib.sha1, interval=30)


def match(secret, code, timestamp):
    if not re.fullmatch(r"[0-9]{6}", code):
        return None
    otp = generator(secret)
    step = int(timestamp // 30)
    for candidate in (step, step - 1, step + 1):
        if secrets.compare_digest(otp.at(candidate * 30), code):
            return candidate
    return None


class FactorState(NamedTuple):
    status: str
    encrypted: bytes | None
    last_step: int | None
    failures: str
    revision: int


class Factor:
    def __init__(self, db, account, key):
        self.db = db
        self.account = account
        self.key = key
        with nullcontext() if db.in_transaction else db:
            if not db.in_transaction:
                db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS totp (
                account TEXT PRIMARY KEY, encrypted BLOB, last_step INTEGER,
                failures TEXT NOT NULL DEFAULT '[]', revision INTEGER NOT NULL DEFAULT 0
            )""")
            if "status" not in {row[1] for row in db.execute("PRAGMA table_info(totp)")}:
                db.execute("ALTER TABLE totp ADD COLUMN status TEXT NOT NULL DEFAULT 'disabled' "
                           "CHECK(status IN ('disabled','pending','enabled'))")
                db.execute("UPDATE totp SET status='enabled' WHERE encrypted IS NOT NULL")
            if account is not None:
                db.execute("INSERT OR IGNORE INTO totp(account) VALUES(?)", (account,))

    def state(self):
        row = self.db.execute(
            "SELECT status,encrypted,last_step,failures,revision FROM totp WHERE account=?", (self.account,)
        ).fetchone()
        if row is None:
            raise sqlite3.DatabaseError("Missing factor configuration")
        return FactorState(*row)

    def cipher(self):
        if not self.key:
            raise ValueError("Missing key")
        return Fernet(self.key.get_secret_value().encode())

    def secret(self, encrypted):
        owner, secret = json.loads(self.cipher().decrypt(encrypted))
        if owner != self.account:
            raise InvalidToken
        return secret

    def enrollment_image(self, issuer, username):
        """Called only inside the password callback's SQLite writer transaction."""
        state = self.state()
        if not self.db.in_transaction or state.status != "pending":
            raise ValueError("Enrollment unavailable")
        if state.encrypted is None:
            cipher = self.cipher()
            secret = pyotp.random_base32()
            payload = cipher.encrypt(json.dumps([self.account, secret]).encode())
            self.db.execute("UPDATE totp SET encrypted=? WHERE account=?", (payload, self.account))
        else:
            secret = self.secret(state.encrypted)
        uri = generator(secret).provisioning_uri(name=username, issuer_name=issuer)
        image = qrcode.make(uri, image_factory=SvgPathFillImage)
        return base64.b64encode(image.to_string()).decode("ascii")

    def verify(self, code, *, max_attempts=5, window_seconds=300):
        # The caller also consumes the challenge and issues the authorization
        # code under this same writer lock. Commit failed attempts too.
        if not self.db.in_transaction:
            raise RuntimeError("Verification requires a transaction")
        status, encrypted, last, failures, _ = self.state()
        timestamp = now()
        recent = [t for t in json.loads(failures) if t > timestamp - window_seconds]
        if len(recent) >= max_attempts:
            return 429
        if status == "disabled" or encrypted is None or (status == "enabled" and last is None):
            return 403
        step = match(self.secret(encrypted), code, timestamp)
        if step is None or (last is not None and step <= last):
            recent.append(timestamp)
            self.db.execute("UPDATE totp SET failures=? WHERE account=?",
                            (json.dumps(recent), self.account))
            return 401
        if status == "pending":
            # Other password-verified enrollment forms must not become OTP sessions.
            self.db.execute("DELETE FROM oauth_state WHERE namespace='totp_pending' AND json_extract(value,'$.username')=?", (self.account,))
            self.db.execute("UPDATE totp SET status='enabled',revision=revision+1 WHERE account=?",
                            (self.account,))
        self.db.execute("UPDATE totp SET last_step=? WHERE account=?", (step, self.account))
        return 200

    def configure(self, operation, *, confirm=False):
        """Apply a confirmed change inside the caller's audit transaction."""
        state = self.state()
        if not self.db.in_transaction or confirm is not True:
            raise PermissionError("Explicit confirmation and transaction required")
        if operation not in {"enable", "disable", "reset"} or (
                (operation == "enable") != (state.status == "disabled")):
            raise ValueError("Invalid TOTP transition")
        target = "disabled" if operation == "disable" else "pending"
        if target == "pending":
            self.cipher()
        changed = self.db.execute(
            "UPDATE totp SET status=?,encrypted=NULL,last_step=NULL,failures='[]',revision=revision+1 "
            "WHERE account=? AND revision=?", (target, self.account, state.revision)
        )
        if changed.rowcount != 1:
            raise ValueError("Configuration changed")
        return target, revoke_subject(self.db, self.account).rowcount


def revoke_subject(db, subject):
    # Pre-login state has no owner and never authorizes a client by itself.
    return db.execute("""DELETE FROM oauth_state WHERE
        (namespace IN ('tokens','refresh_tokens','auth_codes') AND json_extract(value,'$.subject')=?)
        OR (namespace='totp_pending' AND json_extract(value,'$.username')=?)""", (subject, subject))


@click.command()
@click.argument("operation", type=click.Choice(["enable", "disable", "reset", "status"]))
def main(operation):
    from .admin import account_admin
    from .simple_auth_provider import SimpleAuthSettings

    try:
        with account_admin(SimpleAuthSettings()) as admin:
            subject = admin.single_subject()
            confirm = operation == "status" or click.confirm(
                f"{operation.upper()} TOTP and revoke current grants?", default=False)
            status = admin.totp(subject, operation, confirm=confirm)
            click.echo(f"TOTP {status}")
    except PermissionError:
        raise click.Abort() from None
    except (ValueError, sqlite3.Error, InvalidToken):
        raise click.ClickException("Check the account, TOTP status, database and encryption key.") from None
