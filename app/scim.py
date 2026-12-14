"""SCIM 2.0 user provisioning (RFC 7643 / RFC 7644), the subset identity providers like
Okta and Entra ID use to create, update, deactivate and delete users.

All endpoints need a Bearer access token: scim:read to read, scim:write to change.
Deactivating or deleting a user also revokes all of their refresh tokens, so access
ends at deprovisioning instead of when old tokens happen to expire.
"""
import re
from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from .config import settings
from .oauth import bearer_claims
from .security import hash_password

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
SCIM_JSON = "application/scim+json"
FILTER_RE = re.compile(r'^\s*userName\s+eq\s+"([^"]+)"\s*$', re.IGNORECASE)

router = APIRouter(prefix="/scim/v2")


def scim_error(status: int, detail: str, scim_type: str | None = None) -> JSONResponse:
    body = {"schemas": [ERROR_SCHEMA], "status": str(status), "detail": detail}
    if scim_type:
        body["scimType"] = scim_type
    return JSONResponse(body, status, media_type=SCIM_JSON)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def to_scim(user) -> dict:
    """Serialize a user row. Passwords are never returned."""
    resource = {
        "schemas": [USER_SCHEMA],
        "id": user["id"],
        "userName": user["username"],
        "active": bool(user["active"]),
        "name": {"givenName": user["given_name"], "familyName": user["family_name"]},
        "meta": {
            "resourceType": "User",
            "created": _iso(user["created_at"]),
            "lastModified": _iso(user["updated_at"]),
            "location": f"{settings.issuer}/scim/v2/Users/{user['id']}",
        },
    }
    if user["email"]:
        resource["emails"] = [{"value": user["email"], "primary": True}]
    return resource


def _scim_json(body: dict, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status, media_type=SCIM_JSON)


def _primary_email(payload: dict):
    emails = payload.get("emails") or []
    primary = next((e for e in emails if e.get("primary")), emails[0] if emails else None)
    return primary.get("value") if primary else None


@router.get("/Users")
def list_users(request: Request, filter: str | None = None, startIndex: int = 1, count: int = 100):
    _, err = bearer_claims(request, "scim:read")
    if err:
        return err
    store = request.app.state.store
    if filter:
        match = FILTER_RE.match(filter)
        if not match:
            return scim_error(400, 'only filters of the form userName eq "value" are supported',
                              "invalidFilter")
        rows = store.list_users(username=match.group(1))
    else:
        rows = store.list_users()
    start = max(startIndex, 1)
    count = max(0, min(count, 100))
    page = rows[start - 1:start - 1 + count]
    return _scim_json({"schemas": [LIST_SCHEMA], "totalResults": len(rows), "startIndex": start,
                       "itemsPerPage": len(page), "Resources": [to_scim(u) for u in page]})


@router.get("/Users/{user_id}")
def get_user(request: Request, user_id: str):
    _, err = bearer_claims(request, "scim:read")
    if err:
        return err
    user = request.app.state.store.get_user(user_id)
    if user is None:
        return scim_error(404, "user not found")
    return _scim_json(to_scim(user))


@router.post("/Users")
async def create_user(request: Request):
    _, err = bearer_claims(request, "scim:write")
    if err:
        return err
    store = request.app.state.store
    payload = await request.json()
    username = (payload.get("userName") or "").strip()
    if not username:
        return scim_error(400, "userName is required", "invalidValue")
    if store.get_user_by_username(username):
        return scim_error(409, "userName already exists", "uniqueness")
    name = payload.get("name") or {}
    password = payload.get("password")
    user = store.create_user(
        username,
        password_hash=hash_password(password) if password else None,
        email=_primary_email(payload),
        given_name=name.get("givenName"),
        family_name=name.get("familyName"),
        active=payload.get("active", True),
    )
    resp = _scim_json(to_scim(user), 201)
    resp.headers["Location"] = to_scim(user)["meta"]["location"]
    return resp


@router.patch("/Users/{user_id}")
async def patch_user(request: Request, user_id: str):
    _, err = bearer_claims(request, "scim:write")
    if err:
        return err
    store = request.app.state.store
    if store.get_user(user_id) is None:
        return scim_error(404, "user not found")
    payload = await request.json()
    if PATCH_SCHEMA not in payload.get("schemas", []):
        return scim_error(400, "PatchOp schema required", "invalidSyntax")

    updates = {}
    for op in payload.get("Operations", []):
        if (op.get("op") or "").lower() not in {"replace", "add"}:
            return scim_error(400, f"unsupported op {op.get('op')!r}", "invalidSyntax")
        path, value = op.get("path"), op.get("value")
        # Okta/Entra send either {"path": "active", "value": false} or {"value": {"active": false}}
        items = {path: value}.items() if path else (value or {}).items()
        for key, val in items:
            if key == "active":
                updates["active"] = int(str(val).lower() in {"true", "1"} if isinstance(val, str) else bool(val))
            elif key == "name.givenName":
                updates["given_name"] = val
            elif key == "name.familyName":
                updates["family_name"] = val
            elif key == "password":
                updates["password_hash"] = hash_password(val)
            else:
                return scim_error(400, f"unsupported path {key!r}", "invalidPath")

    user = store.update_user(user_id, **updates)
    if updates.get("active") == 0:
        store.revoke_user_tokens(user_id)  # deprovisioning cuts off existing sessions
    return _scim_json(to_scim(user))


@router.delete("/Users/{user_id}")
def delete_user(request: Request, user_id: str):
    _, err = bearer_claims(request, "scim:write")
    if err:
        return err
    store = request.app.state.store
    if store.get_user(user_id) is None:
        return scim_error(404, "user not found")
    store.revoke_user_tokens(user_id)
    store.delete_user(user_id)
    return Response(status_code=204)
