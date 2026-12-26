"""Host-side configuration commands for MCP Simple Auth (standard library only)."""
import argparse
import base64
import binascii
import fcntl
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
NAME = b"AUTH_TOTP_ENCRYPTION_KEY"
ENTRY = re.compile(
    rb"""(?m)^[ \t]*(?:export[ \t]+)?(?:AUTH_TOTP_ENCRYPTION_KEY|'AUTH_TOTP_ENCRYPTION_KEY'|"AUTH_TOTP_ENCRYPTION_KEY")[ \t]*=[ \t]*(?P<value>[^\r\n]*)"""
)


def valid_key(value):
    try:
        raw = base64.b64decode(value, altchars=b"-_", validate=True)
    except binascii.Error:
        return False
    return len(raw) == 32 and base64.urlsafe_b64encode(raw) == value


def key_slot(data):
    """Return the original value and the byte range to replace."""
    matches = list(ENTRY.finditer(data))
    if len(matches) > 1:
        raise ValueError("Duplicate key settings. Resolve them before continuing.")
    if not matches:
        return None
    match = matches[0]
    value = match["value"]
    start = match.start("value")
    if value.startswith((b"'", b'"')):
        end = value.find(value[:1], 1)
        if end < 0 or not re.fullmatch(rb"[ \t]*(?:#.*)?", value[end + 1:]):
            raise ValueError("Unsupported quoted key setting. No changes made.")
        return value[1:end], start + 1, start + end
    if value.startswith(b"#") and data[start - 1:start] in (b" ", b"\t"):
        # Keep whitespace before a comment on an otherwise empty setting.
        return b"", start - 1, start - 1
    value = re.split(rb"[ \t]+#", value, maxsplit=1)[0].rstrip(b" \t")
    return value, start, start + len(value)


def protected_file(directory, prefix, data):
    with tempfile.NamedTemporaryFile(dir=directory, prefix=prefix, delete=False) as out:
        path = Path(out.name)
        try:
            os.fchmod(out.fileno(), 0o600)
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise
    return path


def backup(data):
    directory = Path.home() / ".mcp-simple-auth-backups"
    if directory.is_symlink() or directory.resolve().is_relative_to(ROOT):
        raise ValueError("A backup directory outside the repository is required.")
    directory.mkdir(mode=0o700, exist_ok=True)
    if directory.stat().st_uid != os.getuid() or directory.stat().st_mode & 0o077:
        raise ValueError("The backup directory must be private and owned by this user.")
    return protected_file(directory, "env-", data)


def totp_key():
    path = ROOT / ".env"
    if path.is_symlink():
        raise ValueError("Refusing to replace a symbolic link.")
    exists = path.exists()
    data = (path if exists else ROOT / ".env.example").read_bytes()
    slot = key_slot(data)
    if slot and slot[0]:
        print("Existing key format:", "valid." if valid_key(slot[0]) else "invalid.")
        print("WARNING: The new key cannot decrypt the previous TOTP secret. "
              "You must reset TOTP and enroll again if it was configured.")
        try:
            answer = input("Replace the key? Type yes to confirm [default: no]: ")
        except EOFError:
            answer = ""
        if answer.strip().lower() != "yes":
            print("No changes made.")
            return
        if exists:
            print("Protected backup:", backup(data))

    key = base64.urlsafe_b64encode(secrets.token_bytes(32))
    if slot:
        _, start, end = slot
        updated = data[:start] + key + data[end:]
    else:
        newline = b"\r\n" if b"\r\n" in data else b"\n"
        separator = newline if data and not data.endswith(b"\n") else b""
        updated = data + separator + NAME + b"=" + key + newline

    temp = protected_file(ROOT, ".env.tmp-", updated)
    try:
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)
    print("Updated .env. Recreate the container with docker compose up -d --force-recreate.")
    if slot and slot[0]:
        print("For existing TOTP, run docker compose exec mcp-simple-auth mcp-simple-auth-totp reset "
              "and enroll at the next OAuth login.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    commands.add_parser("totp-key", help="Initialize or reset the TOTP encryption key").set_defaults(run=totp_key)
    args = parser.parse_args()
    try:
        # Serialize utility runs without creating a lock file on refusal.
        directory = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX)
            args.run()
        finally:
            os.close(directory)
    except ValueError as exc:
        sys.exit(str(exc))
    except OSError:
        sys.exit("Cannot read or safely update configuration. Check files and permissions.")
    except KeyboardInterrupt:
        sys.exit("Interrupted.")


if __name__ == "__main__":
    main()
