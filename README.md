# AuthGate

A small **OAuth 2.0 / OpenID Connect** authorization server with **SCIM 2.0** user provisioning, written in Python (FastAPI). I built it to learn how identity systems work end to end: how a user signs in to an app, how tokens are issued and checked, and how an identity provider such as Okta or Entra ID creates and removes users in an application.

![CI](https://github.com/astikatyagi1/authgate/actions/workflows/ci.yml/badge.svg)

## What it does

| Area | Details |
|---|---|
| **Sign-in** | Authorization Code flow with **PKCE (S256, required for every client)**, OpenID Connect ID tokens with `nonce`, `/userinfo` |
| **Tokens** | RS256-signed **JWTs**, public keys at `/jwks.json`, discovery at `/.well-known/openid-configuration` |
| **Sessions** | Refresh tokens with **rotation and reuse detection**; revocation endpoint (RFC 7009) |
| **Machine access** | Client Credentials grant with scoped access (`scim:read`, `scim:write`) |
| **Provisioning** | **SCIM 2.0** `/Users`: create, read, filter (`userName eq`), paginate, PATCH, delete |
| **Deprovisioning** | Deactivating or deleting a user through SCIM **revokes their sessions immediately** |

## Security decisions

These are the parts I spent the most time on, and each one has a test.

- **PKCE is mandatory, S256 only.** `plain` is refused, so an intercepted authorization code is useless without the original verifier.
- **Exact redirect URI matching.** An unregistered `redirect_uri` gets an error page, never a redirect, so the server cannot be used as an open redirector.
- **Codes work once and expire in 60 seconds.** If a code is replayed, the tokens it already produced are revoked, since replay suggests the code was stolen.
- **Refresh token rotation with reuse detection.** Each refresh token works once. If an old one is presented again, the whole token family is revoked.
- **Algorithm pinned to RS256.** Tokens using `alg: none` or a tampered signature are rejected.
- **Typed access tokens (`typ: at+jwt`, RFC 9068).** An ID token cannot be replayed as an access token.
- **Secrets are never stored in plain text.** Passwords use scrypt with a random salt; refresh tokens, authorization codes and client secrets are stored as SHA-256 hashes.
- **No user enumeration.** A wrong password and an unknown username return the same message.
- **Account lockout** after 5 failed sign-ins (configurable).
- **`Cache-Control: no-store`** on token responses; the signing key file is created with `0600` permissions; the Docker image runs as a non-root user.

## How the sign-in flow works

```mermaid
sequenceDiagram
    participant U as User
    participant App as Client app
    participant AG as AuthGate
    App->>App: create code_verifier, code_challenge = SHA256(verifier)
    App->>AG: GET /authorize?client_id&redirect_uri&code_challenge&state&nonce
    AG->>U: sign-in form
    U->>AG: username + password
    AG->>App: 302 redirect_uri?code=...&state=...
    App->>AG: POST /token (code + code_verifier)
    AG->>AG: check PKCE, code unused and unexpired, redirect_uri matches
    AG->>App: access_token (JWT), id_token, refresh_token
    App->>AG: GET /userinfo (Bearer access_token)
```

## Run it

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -v            # 27 tests

# register a browser app and a SCIM provisioning client, then add a user
python -m app.cli add-client --id spa --name "Demo SPA" \
    --redirect http://localhost:5173/callback --scopes "openid profile email"
python -m app.cli add-client --id provisioner --name "SCIM client" \
    --scopes "scim:read scim:write" --confidential
python -m app.cli add-user --username alice --email alice@example.com

uvicorn app.main:create_app --factory --reload
```

Or with Docker:

```bash
docker build -t authgate .
docker run -p 8000:8000 -v authgate-data:/data authgate
```

### Try SCIM provisioning

```bash
TOKEN=$(curl -s -u provisioner:<client_secret> -d grant_type=client_credentials \
  -d scope="scim:read scim:write" http://localhost:8000/token | python -c "import sys,json;print(json.load(sys.stdin)['access_token'])")

curl -s -X POST http://localhost:8000/scim/v2/Users -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bob","password":"change-me","emails":[{"value":"bob@example.com","primary":true}]}'
```

## Project layout

```
app/
  main.py       application factory
  oauth.py      /authorize, /token, /userinfo, /revoke, discovery, JWKS
  scim.py       SCIM 2.0 /scim/v2/Users
  keys.py       RSA key handling, JWT signing and verification
  security.py   scrypt password hashing, PKCE, token hashing
  db.py         SQLite storage
  cli.py        admin commands
tests/          27 pytest tests covering the flows and the attacks above
```

## Limits

This is a learning project, not a production identity provider. It has no consent screen, a single signing key (no rotation schedule), SQLite storage, no rate limiting beyond account lockout, and only the `userName eq` SCIM filter. Those would be the next things to build.

## Standards referenced

OAuth 2.0 (RFC 6749), PKCE (RFC 7636), Token Revocation (RFC 7009), JWT (RFC 7519), JWT access tokens (RFC 9068), OpenID Connect Core 1.0, SCIM 2.0 (RFC 7643, RFC 7644).
