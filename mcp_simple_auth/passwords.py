"""Generate Argon2id PHC hashes and verify both Argon2id and existing PBKDF2 hashes."""
import getpass
import hashlib
import hmac
import secrets

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

ITERATIONS = 600_000


def hash_password(password: str) -> str:
    kdf = Argon2id(salt=secrets.token_bytes(16), length=32, iterations=2,
                   lanes=1, memory_cost=19 * 1024)
    return kdf.derive_phc_encoded(password.encode())


def verify_password(password: str, encoded: str) -> bool:
    try:
        if encoded.startswith("$argon2id$"):
            Argon2id.verify_phc_encoded(password.encode(), encoded)
            return True
        algorithm, rounds, salt, digest = encoded.split(":")
        if algorithm != "pbkdf2_sha256" or int(rounds) != ITERATIONS:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ITERATIONS)
        return hmac.compare_digest(actual, bytes.fromhex(digest))
    except (InvalidKey, ValueError, TypeError):
        return False


def main() -> None:
    password = getpass.getpass("Password: ")
    if not password or password != getpass.getpass("Repeat password: "):
        raise SystemExit("Empty or mismatched password")
    print(hash_password(password))

if __name__ == "__main__":
    main()
