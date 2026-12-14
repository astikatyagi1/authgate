"""Application factory. Run with: uvicorn app.main:create_app --factory"""
from fastapi import FastAPI

from . import oauth, scim
from .config import settings
from .db import Store
from .keys import KeyManager


def create_app(db_path: str | None = None, key_path: str | None = None) -> FastAPI:
    app = FastAPI(title="AuthGate", version="1.0.0",
                  description="A small OAuth 2.0 / OpenID Connect server with SCIM 2.0 provisioning.")
    app.state.store = Store(db_path or settings.db_path)
    app.state.keys = KeyManager(key_path or settings.key_path)
    app.include_router(oauth.router)
    app.include_router(scim.router)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    return app

