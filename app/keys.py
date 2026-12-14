"""RSA signing key management, JWT issuing and verification, and the public JWKS."""
import os
import time
import uuid

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from .config import settings


class KeyManager:
    def __init__(self, key_path: str):
        if os.path.exists(key_path):
            with open(key_path, "rb") as f:
                self._private = serialization.load_pem_private_key(f.read(), password=None)
        else:
            self._private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            pem = self._private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(pem)
        self.public = self._private.public_key()
        der = self.public.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        # Key ID derived from the public key, so it changes when the key is rotated.
        self.kid = uuid.uuid5(uuid.NAMESPACE_OID, der.hex()).hex[:16]

    def jwks(self) -> dict:
        jwk = RSAAlgorithm.to_jwk(self.public, as_dict=True)
        jwk.update({"kid": self.kid, "use": "sig", "alg": "RS256"})
        return {"keys": [jwk]}

    def sign(self, claims: dict, ttl: int, typ: str = "JWT") -> str:
        now = int(time.time())
        payload = {"iss": settings.issuer, "iat": now, "exp": now + ttl, "jti": uuid.uuid4().hex}
        payload.update(claims)
        return jwt.encode(
            payload, self._private, algorithm="RS256", headers={"kid": self.kid, "typ": typ}
        )

    def verify(self, token: str, audience: str | None = None, typ: str | None = None) -> dict:
        """Verify signature, issuer, expiry, audience and token type. Raises jwt.PyJWTError.

        Checking `typ` stops an ID token from being replayed as an access token (RFC 9068).
        """
        if typ is not None and jwt.get_unverified_header(token).get("typ") != typ:
            raise jwt.InvalidTokenError("wrong token type")
        options = {"require": ["exp", "iat", "iss", "sub"], "verify_aud": audience is not None}
        return jwt.decode(
            token,
            self.public,
            algorithms=["RS256"],  # pinned: never trust the alg in the token header
            issuer=settings.issuer,
            audience=audience,
            options=options,
        )
