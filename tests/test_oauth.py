import time
from urllib.parse import parse_qs, urlparse

import jwt

from app.oauth import API_AUDIENCE
from .conftest import REDIRECT, authorize_params, exchange, get_code, login, make_pkce


def test_discovery_and_jwks(client):
    conf = client.get("/.well-known/openid-configuration").json()
    assert conf["code_challenge_methods_supported"] == ["S256"]
    keys = client.get("/jwks.json").json()["keys"]
    assert keys[0]["kty"] == "RSA" and keys[0]["alg"] == "RS256"


def test_full_authorization_code_flow_with_pkce(client, app):
    verifier, challenge = make_pkce()
    page = client.get("/authorize", params=authorize_params(challenge))
    assert page.status_code == 200 and "Sign in" in page.text

    code = get_code(client, challenge)
    resp = exchange(client, code, verifier)
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"] == "no-store"
    tokens = resp.json()

    keys = app.state.keys
    access = keys.verify(tokens["access_token"], audience=API_AUDIENCE, typ="at+jwt")
    assert access["scope"] == "openid profile email"
    id_token = keys.verify(tokens["id_token"], audience="spa")
    assert id_token["nonce"] == "n-123" and id_token["email"] == "alice@example.com"

    info = client.get("/userinfo", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert info.json()["preferred_username"] == "alice"


def test_wrong_pkce_verifier_is_rejected(client):
    _, challenge = make_pkce()
    other_verifier, _ = make_pkce()
    code = get_code(client, challenge)
    resp = exchange(client, code, other_verifier)
    assert resp.status_code == 400 and resp.json()["error"] == "invalid_grant"


def test_pkce_is_required(client):
    params = authorize_params("x", code_challenge_method="plain")
    resp = client.get("/authorize", params=params)
    assert resp.status_code == 302
    assert "error=invalid_request" in resp.headers["location"]


def test_unregistered_redirect_uri_does_not_redirect(client):
    _, challenge = make_pkce()
    resp = client.get("/authorize", params=authorize_params(challenge, redirect_uri="https://evil.example/cb"))
    assert resp.status_code == 400  # shown an error page, never redirected to the attacker


def test_scope_outside_client_allowlist_is_rejected(client):
    _, challenge = make_pkce()
    resp = client.get("/authorize", params=authorize_params(challenge, scope="openid scim:write"))
    assert "error=invalid_scope" in resp.headers["location"]


def test_authorization_code_cannot_be_replayed(client):
    verifier, challenge = make_pkce()
    code = get_code(client, challenge)
    first = exchange(client, code, verifier)
    assert first.status_code == 200
    second = exchange(client, code, verifier)
    assert second.status_code == 400
    # The replay also revokes the refresh token issued by the first exchange.
    refresh = client.post("/token", data={"grant_type": "refresh_token", "client_id": "spa",
                                          "refresh_token": first.json()["refresh_token"]})
    assert refresh.status_code == 400


def test_expired_code_is_rejected(client, app, monkeypatch):
    verifier, challenge = make_pkce()
    code = get_code(client, challenge)
    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() + 3600)
    assert exchange(client, code, verifier).json()["error"] == "invalid_grant"


def test_refresh_rotation_and_reuse_detection(client):
    verifier, challenge = make_pkce()
    tokens = exchange(client, get_code(client, challenge), verifier).json()

    def refresh(tok):
        return client.post("/token", data={"grant_type": "refresh_token", "client_id": "spa",
                                           "refresh_token": tok})

    r1 = refresh(tokens["refresh_token"])
    assert r1.status_code == 200
    new_refresh = r1.json()["refresh_token"]
    assert new_refresh != tokens["refresh_token"]

    # Replaying the old (rotated) token is treated as theft ...
    assert refresh(tokens["refresh_token"]).json()["error"] == "invalid_grant"
    # ... so the whole family is revoked, including the newest token.
    assert refresh(new_refresh).status_code == 400


def test_wrong_password_gives_generic_error_and_locks_account(client):
    _, challenge = make_pkce()
    for _ in range(5):
        resp = login(client, challenge, password="wrong")
        assert resp.status_code == 401
        assert "Invalid username or password" in resp.text
    locked = login(client, challenge)  # correct password, but now locked
    assert locked.status_code == 423


def test_unknown_user_gets_same_error_as_wrong_password(client):
    _, challenge = make_pkce()
    resp = login(client, challenge, username="nobody")
    assert resp.status_code == 401 and "Invalid username or password" in resp.text


def test_id_token_cannot_be_used_as_access_token(client):
    verifier, challenge = make_pkce()
    tokens = exchange(client, get_code(client, challenge), verifier).json()
    resp = client.get("/userinfo", headers={"Authorization": f"Bearer {tokens['id_token']}"})
    assert resp.status_code == 401


def test_tampered_token_is_rejected(client):
    verifier, challenge = make_pkce()
    tokens = exchange(client, get_code(client, challenge), verifier).json()
    header, payload, sig = tokens["access_token"].split(".")
    forged = f"{header}.{payload}.{sig[:-4]}AAAA"
    assert client.get("/userinfo", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_alg_none_token_is_rejected(client):
    forged = jwt.encode({"sub": "x", "iss": "http://localhost:8000", "aud": API_AUDIENCE,
                         "scope": "openid", "iat": 0, "exp": 9999999999},
                        key=None, algorithm="none", headers={"typ": "at+jwt"})
    assert client.get("/userinfo", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_revoke_endpoint(client):
    verifier, challenge = make_pkce()
    tokens = exchange(client, get_code(client, challenge), verifier).json()
    assert client.post("/revoke", data={"token": tokens["refresh_token"], "client_id": "spa"}).status_code == 200
    resp = client.post("/token", data={"grant_type": "refresh_token", "client_id": "spa",
                                       "refresh_token": tokens["refresh_token"]})
    assert resp.status_code == 400


def test_client_credentials_requires_valid_secret(client):
    resp = client.post("/token", data={"grant_type": "client_credentials", "scope": "scim:read"},
                       auth=("provisioner", "wrong"))
    assert resp.status_code == 401 and resp.json()["error"] == "invalid_client"


def test_public_client_cannot_use_client_credentials(client):
    resp = client.post("/token", data={"grant_type": "client_credentials", "client_id": "spa",
                                       "scope": "openid"})
    assert resp.json()["error"] == "unauthorized_client"


def test_state_is_returned_unchanged(client):
    _, challenge = make_pkce()
    resp = login(client, challenge)
    query = parse_qs(urlparse(resp.headers["location"]).query)
    assert resp.headers["location"].startswith(REDIRECT) and query["state"] == ["xyz"]
