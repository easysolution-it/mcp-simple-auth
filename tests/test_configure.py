"""T01–T03 use a disposable host directory and an isolated HOME."""
import base64
import os
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


NAME = b"AUTH_TOTP_ENCRYPTION_KEY="


class ConfigurationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = self.home = Path(temp.name)
        self.root = home / "repo"
        self.root.mkdir()
        shutil.copyfile(Path(__file__).resolve().parents[1] / "configure.py", self.root / "configure.py")
        self.env = self.root / ".env"
        self.backups = home / ".mcp-simple-auth-backups"

    def invoke(self, answer=b""):
        return subprocess.run(
            [sys.executable, "-IB", "configure.py", "totp-key"], cwd=self.root,
            env={"HOME": str(self.home)}, input=answer, capture_output=True, check=True
        ).stdout

    def check_key(self, value):
        raw = base64.b64decode(value, altchars=b"-_", validate=True)
        self.assertTrue(len(raw) == 32 and base64.urlsafe_b64encode(raw) == value)
        self.assertEqual(stat.S_IMODE(self.env.stat().st_mode), 0o600)

    def test_T01_initialization(self):
        template = self.root / ".env.example"
        for original in (b"# setup\n" + NAME + b"\n", b"# setup"):
            template.write_bytes(original)
            output = self.invoke()
            key = self.env.read_bytes().split(NAME)[1].strip()
            self.check_key(key)
            self.assertTrue(key not in output and b"recreate" in output)
            self.assertTrue(template.read_bytes() == original and not self.backups.exists())
            self.env.unlink()

    def test_T02_existing_key(self):
        old = base64.urlsafe_b64encode(os.urandom(32))
        original = NAME + old + b"\n"
        self.env.write_bytes(original)
        before = self.env.stat()
        for answer in (b"", b"\n", b"no\n"):
            output = self.invoke(answer)
            self.assertTrue(b"format: valid." in output and b"cannot decrypt" in output)
            self.assertTrue(b"enroll again" in output and old not in output)
            self.assertTrue(self.env.read_bytes() == original and not self.backups.exists())
            self.assertEqual(self.env.stat().st_ino, before.st_ino)
            self.assertEqual(self.env.stat().st_mtime_ns, before.st_mtime_ns)
        output = self.invoke(b"yes\n")
        new = self.env.read_bytes()[len(NAME):].strip()
        self.check_key(new)
        self.assertTrue(old != new and old not in output and new not in output)
        self.assertTrue(b"mcp-simple-auth-totp reset" in output)

    def test_T03_integrity(self):
        prefix = b"# comment\r\nOTHER='keep # this'\r\nexport AUTH_TOTP_ENCRYPTION_KEY = \""
        suffix = b'"  # keep\r\nLAST=unchanged'
        original = prefix + b"malformed" + suffix
        self.env.write_bytes(original)
        self.env.chmod(0o644)
        inode = self.env.stat().st_ino
        output = self.invoke(b"yes\n")
        self.assertTrue(b"format: invalid." in output and b"malformed" not in output)
        data = self.env.read_bytes()
        self.assertTrue(data.startswith(prefix) and data.endswith(suffix))
        self.check_key(data[len(prefix):-len(suffix)])
        self.assertNotEqual(self.env.stat().st_ino, inode)
        backup, = self.backups.iterdir()
        self.assertTrue(backup.read_bytes() == original and not backup.is_relative_to(self.root))
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
        # Simulate a failed final rename. Nothing should truncate the original.
        self.env.write_bytes(prefix + suffix)
        module = runpy.run_path(str(self.root / "configure.py"))
        with patch("os.replace", side_effect=OSError), self.assertRaises(OSError):
            module["totp_key"]()
        self.assertTrue(self.env.read_bytes() == prefix + suffix)
        self.assertFalse(list(self.root.glob(".env.tmp-*")))
        self.invoke()
        self.check_key(self.env.read_bytes()[len(prefix):-len(suffix)])


if __name__ == "__main__":
    unittest.main(verbosity=2)
