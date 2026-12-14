"""OAuth 2.0 / OpenID Connect endpoints.

Supported flows:
  * Authorization Code + PKCE (S256 only, PKCE is mandatory for every client)
  * Refresh tokens with rotation and reuse detection
  * Client Credentials (machine-to-machine, used by the SCIM provisioning client)
"""
import base64
import html
import secrets
import time
import uuid
from urllib.parse import urlencode

import jwt
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .config import settings
from .security import new_token, sha256_hex, verify_password, verify_pkce

API_AUDIENCE = "authgate-api"
ACCESS_TOKEN_TYP = "at+jwt"
router = APIRouter()


def oauth_error(error: str, description: str, status: int = 400) -> JSONResponse:
    headers = {"Cache-Control": "no-store"}
    if status == 401:
        headers["WWW-Authenticate"] = 'Basic realm="authgate"'
    return JSONResponse({"error": error, "error_description": description}, status, headers=headers)


def token_response(body: dict) -> JSONResponse:
    return JSONResponse(body, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


# ---------------------------------------------------------------- discovery

@router.get("/.well-known/openid-configuration")
def discovery():
    iss = settings.issuer
    return {
        "issuer": iss,
        "authorization_endpoint": f"{iss}/authorize",
        "token_endpoint": f"{iss}/token",
        "userinfo_endpoint": f"{iss}/userinfo",
        "revocation_endpoint": f"{iss}/revoke",
        "jwks_uri": f"{iss}/jwks.json",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "scopes_supported": ["openid", "profile", "email", "scim:read", "scim:write"],
    }


@router.get("/jwks.json")
def jwks(request: Request):
    return request.app.state.keys.jwks()


# ---------------------------------------------------------------- /authorize

def _validate_authorize(store, params: dict):
    """Returns (client, error). Errors about client_id/redirect_uri must NOT redirect,
    otherwise the server becomes an open redirector."""
    client = store.get_client(params.get("client_id", ""))
    if client is None:
        return None, "unknown client_id"
    if params.get("redirect_uri") not in client["redirect_uris"]:
        return None, "redirect_uri is not registered for this client"
    return client, None


def _redirect_error(redirect_uri: str, error: str, state: str | None) -> RedirectResponse:
    query = {"error": error}
    if state:
        query["state"] = state
    return RedirectResponse(f"{redirect_uri}?{urlencode(query)}", status_code=302)


def _check_request(client, params: dict):
    """Validate response_type, PKCE and scope. Returns an error code or None."""
    if params.get("response_type") != "code":
        return "unsupported_response_type"
    if params.get("code_challenge_method") != "S256" or not params.get("code_challenge"):
        return "invalid_request"  # PKCE with S256 is required
    requested = set(params.get("scope", "").split())
    if not requested or not requested <= client["scopes"]:
        return "invalid_scope"
    return None


def _login_page(params: dict, error: str = "") -> str:
    hidden = "".join(
        f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}">'
        for k, v in params.items()
        if k in {"client_id", "redirect_uri", "response_type", "scope", "state",
                 "nonce", "code_challenge", "code_challenge_method"}
    )
    err = f'<p role="alert" style="color:#b00020">{html.escape(error)}</p>' if error else ""
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>Sign in</title></head>
<body style="font-family:sans-serif;max-width:360px;margin:60px auto">
<h1>Sign in</h1>{err}
<form method="post" action="/authorize">{hidden}
<label>Username<br><input name="username" autocomplete="username" required></label><br><br>
<label>Password<br><input name="password" type="password" autocomplete="current-password" required></label><br><br>
<button type="submit">Sign in</button></form></body></html>"""


@router.get("/authorize", response_class=HTMLResponse)
def authorize_get(request: Request):
    params = dict(request.query_params)
    client, err = _validate_authorize(request.app.state.store, params)
    if err:
        return HTMLResponse(f"<h1>Invalid request</h1><p>{html.escape(err)}</p>", status_code=400)
    problem = _check_request(client, params)
    if problem:
        return _redirect_error(params["redirect_uri"], problem, params.get("state"))
    return HTMLResponse(_login_page(params), headers={"X-Frame-Options": "DENY"})


@router.post("/authorize")
async def authorize_post(request: Request):
    store = request.app.state.store
    form = dict(await request.form())
    client, err = _validate_authorize(store, form)
    if err:
        return HTMLResponse(f"<h1>Invalid request</h1><p>{html.escape(err)}</p>", status_code=400)
    problem = _check_request(client, form)
    if problem:
        return _redirect_error(form["redirect_uri"], problem, form.get("state"))

    user = store.get_user_by_username(form.get("username", ""))
    generic = "Invalid username or password."  # same message whether or not the user exists
    if user is None or not user["password_hash"]:
        return HTMLResponse(_login_page(form, generic), status_code=401)
    if user["locked_until"] > time.time():
        return HTMLResponse(_login_page(form, "Account temporarily locked. Try again later."), status_code=423)
    if not verify_password(form.get("password", ""), user["password_hash"]):
        store.record_failed_login(user["id"], settings.max_failed_logins, settings.lockout_seconds)
        return HTMLResponse(_login_page(form, generic), status_code=401)
    if not user["active"]:
        return HTMLResponse(_login_page(form, generic), status_code=401)
    store.reset_failed_logins(user["id"])

    code = new_token()
    store.save_code(sha256_hex(code), client["client_id"], user["id"], form["redirect_uri"],
                    form["scope"], form["code_challenge"], form.get("nonce"), settings.auth_code_ttl)
    query = {"code": code}
    if form.get("state"):
        query["state"] = form["state"]
    return RedirectResponse(f"{form['redirect_uri']}?{urlencode(query)}", status_code=302)


# ---------------------------------------------------------------- /token

def _client_auth(store, request: Request, form: dict):
    """Authenticate the client (Basic header or form fields). Returns (client, error_response)."""
    client_id, secret = form.get("client_id"), form.get("client_secret")
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth[6:]).decode()
            client_id, secret = decoded.split(":", 1)
        except Exception:
            return None, oauth_error("invalid_client", "malformed Basic credentials", 401)
    client = store.get_client(client_id or "")
    if client is None:
        return None, oauth_error("invalid_client", "unknown client", 401)
    if client["secret_hash"]:  # confidential client must prove its secret
        if not secret or not secrets.compare_digest(sha256_hex(secret), client["secret_hash"]):
            return None, oauth_error("invalid_client", "client authentication failed", 401)
    return client, None


def _issue_tokens(request: Request, user, client, scope: str, nonce=None, family_id=None) -> dict:
    keys, store = request.app.state.keys, request.app.state.store
    access = keys.sign(
        {"sub": user["id"], "aud": API_AUDIENCE, "client_id": client["client_id"], "scope": scope},
        settings.access_token_ttl, typ=ACCESS_TOKEN_TYP,
    )
    body = {"access_token": access, "token_type": "Bearer",
            "expires_in": settings.access_token_ttl, "scope": scope}
    scopes = scope.split()
    if "openid" in scopes:
        claims = {"sub": user["id"], "aud": client["client_id"], "auth_time": int(time.time())}
        if nonce:
            claims["nonce"] = nonce
        if "email" in scopes and user["email"]:
            claims["email"] = user["email"]
        body["id_token"] = keys.sign(claims, settings.access_token_ttl)
    refresh = new_token()
    store.save_refresh(sha256_hex(refresh), family_id or uuid.uuid4().hex, user["id"],
                       client["client_id"], scope, settings.refresh_token_ttl)
    body["refresh_token"] = refresh
    return body


@router.post("/token")
async def token(request: Request):
    store = request.app.state.store
    form = dict(await request.form())
    client, err = _client_auth(store, request, form)
    if err:
        return err
    grant = form.get("grant_type")

    if grant == "authorization_code":
        row, already_used = store.consume_code(sha256_hex(form.get("code", "")))
        if row is None:
            return oauth_error("invalid_grant", "unknown authorization code")
        if already_used:
            # A code replayed means it may have been stolen: kill everything it produced.
            store.revoke_user_tokens(row["user_id"])
            return oauth_error("invalid_grant", "authorization code already used")
        if row["expires_at"] < time.time():
            return oauth_error("invalid_grant", "authorization code expired")
        if row["client_id"] != client["client_id"] or row["redirect_uri"] != form.get("redirect_uri"):
            return oauth_error("invalid_grant", "client or redirect_uri mismatch")
        if not verify_pkce(form.get("code_verifier", ""), row["code_challenge"]):
            return oauth_error("invalid_grant", "PKCE verification failed")
        user = store.get_user(row["user_id"])
        if user is None or not user["active"]:
            return oauth_error("invalid_grant", "user is not active")
        return token_response(_issue_tokens(request, user, client, row["scope"], row["nonce"]))

    if grant == "refresh_token":
        row = store.get_refresh(sha256_hex(form.get("refresh_token", "")))
        if row is None or row["client_id"] != client["client_id"]:
            return oauth_error("invalid_grant", "unknown refresh token")
        if row["revoked"]:
            # Reuse of a rotated token: assume theft and revoke the whole family.
            store.revoke_family(row["family_id"])
            return oauth_error("invalid_grant", "refresh token reuse detected")
        if row["expires_at"] < time.time():
            return oauth_error("invalid_grant", "refresh token expired")
        user = store.get_user(row["user_id"])
        if user is None or not user["active"]:
            store.revoke_family(row["family_id"])
            return oauth_error("invalid_grant", "user is not active")
        store.revoke_refresh(row["token_hash"])  # rotation: each refresh token works once
        return token_response(_issue_tokens(request, user, client, row["scope"],
                                            family_id=row["family_id"]))

    if grant == "client_credentials":
        if not client["secret_hash"]:
            return oauth_error("unauthorized_client", "public clients cannot use client_credentials")
        requested = set(form.get("scope", "").split())
        if not requested or not requested <= client["scopes"]:
            return oauth_error("invalid_scope", "scope not allowed for this client")
        scope = " ".join(sorted(requested))
        access = request.app.state.keys.sign(
            {"sub": client["client_id"], "aud": API_AUDIENCE, "client_id": client["client_id"],
             "scope": scope},
            settings.access_token_ttl, typ=ACCESS_TOKEN_TYP,
        )
        return token_response({"access_token": access, "token_type": "Bearer",
                               "expires_in": settings.access_token_ttl, "scope": scope})

    return oauth_error("unsupported_grant_type", f"grant_type {grant!r} is not supported")


# ---------------------------------------------------------------- bearer tokens

def bearer_claims(request: Request, required_scope: str):
    """Validate a Bearer access token and its scope. Returns (claims, error_response)."""
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return None, JSONResponse({"error": "invalid_token"}, 401,
                                  headers={"WWW-Authenticate": "Bearer"})
    try:
        claims = request.app.state.keys.verify(auth[7:], audience=API_AUDIENCE, typ=ACCESS_TOKEN_TYP)
    except jwt.PyJWTError as exc:
        return None, JSONResponse({"error": "invalid_token", "error_description": str(exc)}, 401,
                                  headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
    if required_scope not in claims.get("scope", "").split():
        return None, JSONResponse({"error": "insufficient_scope"}, 403,
                                  headers={"WWW-Authenticate": f'Bearer error="insufficient_scope", scope="{required_scope}"'})
    return claims, None


@router.get("/userinfo")
def userinfo(request: Request):
    claims, err = bearer_claims(request, "openid")
    if err:
        return err
    user = request.app.state.store.get_user(claims["sub"])
    if user is None or not user["active"]:
        return JSONResponse({"error": "invalid_token"}, 401, headers={"WWW-Authenticate": "Bearer"})
    scopes = claims["scope"].split()
    body = {"sub": user["id"]}
    if "profile" in scopes:
        body.update(preferred_username=user["username"], given_name=user["given_name"],
                    family_name=user["family_name"])
    if "email" in scopes:
        body["email"] = user["email"]
    return body


@router.post("/revoke")
async def revoke(request: Request):
    """RFC 7009: always returns 200 so callers cannot probe which tokens exist."""
    store = request.app.state.store
    form = dict(await request.form())
    client, err = _client_auth(store, request, form)
    if err:
        return err
    row = store.get_refresh(sha256_hex(form.get("token", "")))
    if row is not None and row["client_id"] == client["client_id"]:
        store.revoke_family(row["family_id"])
    return JSONResponse({}, 200)
