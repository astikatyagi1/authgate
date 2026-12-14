"""Password hashing, PKCE checks, and opaque token helpers (standard library only)."""
import base64
import hashlib
import hmac
import secrets

_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}


def hash_password(password: str) -> str:
    """Hash a password with scrypt and a random salt. Format: scrypt$<salt>$<hash>."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)
    return "scrypt${}${}".format(salt.hex(), digest.hex())


def verify_password(password: str, stored: str) -> bool:
    """Constant-time check of a password against a stored scrypt hash."""
    try:
        scheme, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    if scheme != "scrypt":
        return False
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), **_SCRYPT)
    return hmac.compare_digest(digest.hex(), digest_hex)


def new_token(nbytes: int = 32) -> str:
    """Random URL-safe token for authorization codes, refresh tokens and client secrets."""
    return secrets.token_urlsafe(nbytes)


def sha256_hex(value: str) -> str:
    """Opaque tokens are stored hashed, so a database leak does not leak live tokens."""
    return hashlib.sha256(value.encode()).hexdigest()


def pkce_s256(code_verifier: str) -> str:
    """Compute the S256 code_challenge for a code_verifier (RFC 7636)."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def verify_pkce(code_verifier: str, code_challenge: str) -> bool:
    if not code_verifier or not (43 <= len(code_verifier) <= 128):
        return False
    return hmac.compare_digest(pkce_s256(code_verifier), code_challenge)
