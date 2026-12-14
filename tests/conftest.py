import base64
import hashlib
import secrets
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.security import hash_password, sha256_hex

REDIRECT = "https://app.example.com/callback"
SCIM_SECRET = "provisioner-secret"


@pytest.fixture()
def app(tmp_path):
    app = create_app(db_path=str(tmp_path / "test.db"), key_path=str(tmp_path / "key.pem"))
    store = app.state.store
    store.create_client("spa", "Demo SPA", [REDIRECT], "openid profile email")
    store.create_client("provisioner", "SCIM client", [], "scim:read scim:write",
                        secret_hash=sha256_hex(SCIM_SECRET))
    store.create_client("reader", "Read-only SCIM", [], "scim:read",
                        secret_hash=sha256_hex("reader-secret"))
    store.create_user("alice", password_hash=hash_password("correct horse"), email="alice@example.com",
                      given_name="Alice", family_name="Smith")
    return app


@pytest.fixture()
def client(app):
    return TestClient(app, follow_redirects=False)


def make_pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def authorize_params(challenge, scope="openid profile email", **extra):
    params = {"client_id": "spa", "redirect_uri": REDIRECT, "response_type": "code",
              "scope": scope, "state": "xyz", "nonce": "n-123",
              "code_challenge": challenge, "code_challenge_method": "S256"}
    params.update(extra)
    return params


def login(client, challenge, username="alice", password="correct horse", **extra):
    """Submit the login form and return the HTTP response."""
    data = authorize_params(challenge, **extra)
    data.update(username=username, password=password)
    return client.post("/authorize", data=data)


def get_code(client, challenge, **extra):
    resp = login(client, challenge, **extra)
    assert resp.status_code == 302, resp.text
    query = parse_qs(urlparse(resp.headers["location"]).query)
    assert query["state"] == ["xyz"]
    return query["code"][0]


def exchange(client, code, verifier):
    return client.post("/token", data={"grant_type": "authorization_code", "code": code,
                                       "redirect_uri": REDIRECT, "client_id": "spa",
                                       "code_verifier": verifier})


def scim_token(client, scope="scim:read scim:write", client_id="provisioner", secret=SCIM_SECRET):
    resp = client.post("/token", data={"grant_type": "client_credentials", "scope": scope},
                       auth=(client_id, secret))
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]
