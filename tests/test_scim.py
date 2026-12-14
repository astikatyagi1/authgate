from .conftest import exchange, get_code, login, make_pkce, scim_token

SCIM = "application/scim+json"


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def new_user(client, token, username="bob", password="s3cret-pass", active=True):
    body = {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": username,
            "name": {"givenName": "Bob", "familyName": "Lee"},
            "emails": [{"value": f"{username}@example.com", "primary": True}],
            "password": password, "active": active}
    return client.post("/scim/v2/Users", json=body, headers=auth(token))


def test_create_get_and_filter_user(client):
    token = scim_token(client)
    created = new_user(client, token)
    assert created.status_code == 201
    assert created.headers["content-type"].startswith(SCIM)
    user = created.json()
    assert "password" not in user and user["emails"][0]["value"] == "bob@example.com"
    assert created.headers["location"].endswith(user["id"])

    assert client.get(f"/scim/v2/Users/{user['id']}", headers=auth(token)).json()["userName"] == "bob"
    found = client.get("/scim/v2/Users", params={"filter": 'userName eq "bob"'}, headers=auth(token)).json()
    assert found["totalResults"] == 1 and found["Resources"][0]["id"] == user["id"]


def test_duplicate_username_conflicts(client):
    token = scim_token(client)
    assert new_user(client, token).status_code == 201
    dup = new_user(client, token)
    assert dup.status_code == 409 and dup.json()["scimType"] == "uniqueness"


def test_scim_requires_token_and_write_scope(client):
    assert client.get("/scim/v2/Users").status_code == 401
    read_only = scim_token(client, scope="scim:read", client_id="reader", secret="reader-secret")
    assert client.get("/scim/v2/Users", headers=auth(read_only)).status_code == 200
    assert new_user(client, read_only).status_code == 403


def test_user_token_cannot_call_scim(client):
    verifier, challenge = make_pkce()
    tokens = exchange(client, get_code(client, challenge), verifier).json()
    assert client.get("/scim/v2/Users", headers=auth(tokens["access_token"])).status_code == 403


def test_unsupported_filter_is_rejected(client):
    token = scim_token(client)
    resp = client.get("/scim/v2/Users", params={"filter": 'userName co "b"'}, headers=auth(token))
    assert resp.status_code == 400 and resp.json()["scimType"] == "invalidFilter"


def test_deactivation_blocks_login_and_revokes_sessions(client):
    token = scim_token(client)
    user = new_user(client, token).json()

    # Bob signs in and gets a refresh token.
    verifier, challenge = make_pkce()
    tokens = exchange(client, get_code(client, challenge, username="bob", password="s3cret-pass"), verifier).json()

    # The identity provider deactivates Bob (Okta-style PatchOp).
    patch = {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
             "Operations": [{"op": "replace", "value": {"active": False}}]}
    resp = client.patch(f"/scim/v2/Users/{user['id']}", json=patch, headers=auth(token))
    assert resp.status_code == 200 and resp.json()["active"] is False

    # His existing refresh token stops working immediately ...
    refresh = client.post("/token", data={"grant_type": "refresh_token", "client_id": "spa",
                                          "refresh_token": tokens["refresh_token"]})
    assert refresh.status_code == 400
    # ... and he can no longer sign in.
    _, challenge2 = make_pkce()
    assert login(client, challenge2, username="bob", password="s3cret-pass").status_code == 401


def test_patch_with_path_form(client):
    token = scim_token(client)
    user = new_user(client, token).json()
    patch = {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
             "Operations": [{"op": "Replace", "path": "name.givenName", "value": "Robert"}]}
    resp = client.patch(f"/scim/v2/Users/{user['id']}", json=patch, headers=auth(token))
    assert resp.json()["name"]["givenName"] == "Robert"


def test_delete_user(client):
    token = scim_token(client)
    user = new_user(client, token).json()
    assert client.delete(f"/scim/v2/Users/{user['id']}", headers=auth(token)).status_code == 204
    assert client.get(f"/scim/v2/Users/{user['id']}", headers=auth(token)).status_code == 404


def test_pagination(client):
    token = scim_token(client)
    for i in range(3):
        new_user(client, token, username=f"user{i}")
    page = client.get("/scim/v2/Users", params={"startIndex": 2, "count": 2}, headers=auth(token)).json()
    assert page["totalResults"] == 4 and page["itemsPerPage"] == 2 and page["startIndex"] == 2
