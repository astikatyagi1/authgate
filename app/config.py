"""Runtime settings, read from environment variables with safe defaults."""
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    issuer: str = os.getenv("AUTHGATE_ISSUER", "http://localhost:8000")
    db_path: str = os.getenv("AUTHGATE_DB", "authgate.db")
    key_path: str = os.getenv("AUTHGATE_KEY", "signing_key.pem")
    access_token_ttl: int = int(os.getenv("AUTHGATE_ACCESS_TTL", "900"))            # 15 min
    refresh_token_ttl: int = int(os.getenv("AUTHGATE_REFRESH_TTL", str(14 * 86400)))  # 14 days
    auth_code_ttl: int = int(os.getenv("AUTHGATE_CODE_TTL", "60"))                  # 1 min
    max_failed_logins: int = int(os.getenv("AUTHGATE_MAX_FAILED", "5"))
    lockout_seconds: int = int(os.getenv("AUTHGATE_LOCKOUT", "900"))


settings = Settings()
