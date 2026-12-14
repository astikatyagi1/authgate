"""SQLite storage for users, OAuth clients, authorization codes and refresh tokens."""
import json
import sqlite3
import threading
import time
import uuid

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT,
    email TEXT,
    given_name TEXT,
    family_name TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS clients (
    client_id TEXT PRIMARY KEY,
    secret_hash TEXT,              -- NULL for public clients (e.g. single-page apps)
    name TEXT NOT NULL,
    redirect_uris TEXT NOT NULL,   -- JSON list, matched exactly
    scopes TEXT NOT NULL           -- space-separated allow-list
);
CREATE TABLE IF NOT EXISTS auth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    nonce TEXT,
    expires_at REAL NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    family_id TEXT NOT NULL,       -- all tokens rotated from one login share a family
    user_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    expires_at REAL NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);
"""


class Store:
    def __init__(self, path: str):
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def _exec(self, sql: str, params: tuple = ()):
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur

    def _one(self, sql: str, params: tuple = ()):
        with self._lock:
            return self._conn.execute(sql, params).fetchone()

    def _all(self, sql: str, params: tuple = ()):
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    # ---- users ----
    def create_user(self, username, password_hash=None, email=None, given_name=None,
                    family_name=None, active=True) -> sqlite3.Row:
        now = time.time()
        uid = str(uuid.uuid4())
        self._exec(
            "INSERT INTO users (id, username, password_hash, email, given_name, family_name,"
            " active, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (uid, username, password_hash, email, given_name, family_name, int(active), now, now),
        )
        return self.get_user(uid)

    def get_user(self, uid):
        return self._one("SELECT * FROM users WHERE id = ?", (uid,))

    def get_user_by_username(self, username):
        return self._one("SELECT * FROM users WHERE username = ?", (username,))

    def list_users(self, username=None):
        if username is not None:
            return self._all("SELECT * FROM users WHERE username = ? ORDER BY created_at", (username,))
        return self._all("SELECT * FROM users ORDER BY created_at")

    def update_user(self, uid, **fields):
        if not fields:
            return self.get_user(uid)
        fields["updated_at"] = time.time()
        cols = ", ".join(f"{k} = ?" for k in fields)
        self._exec(f"UPDATE users SET {cols} WHERE id = ?", (*fields.values(), uid))
        return self.get_user(uid)

    def delete_user(self, uid):
        self._exec("DELETE FROM users WHERE id = ?", (uid,))

    def record_failed_login(self, uid, max_failed, lockout_seconds):
        user = self.get_user(uid)
        failures = user["failed_logins"] + 1
        locked_until = time.time() + lockout_seconds if failures >= max_failed else 0
        if locked_until:
            failures = 0
        self.update_user(uid, failed_logins=failures, locked_until=locked_until)

    def reset_failed_logins(self, uid):
        self.update_user(uid, failed_logins=0, locked_until=0)

    # ---- clients ----
    def create_client(self, client_id, name, redirect_uris, scopes, secret_hash=None):
        self._exec(
            "INSERT INTO clients (client_id, secret_hash, name, redirect_uris, scopes) VALUES (?,?,?,?,?)",
            (client_id, secret_hash, name, json.dumps(redirect_uris), scopes),
        )

    def get_client(self, client_id):
        row = self._one("SELECT * FROM clients WHERE client_id = ?", (client_id,))
        if row is None:
            return None
        client = dict(row)
        client["redirect_uris"] = json.loads(client["redirect_uris"])
        client["scopes"] = set(client["scopes"].split())
        return client

    # ---- authorization codes ----
    def save_code(self, code_hash, client_id, user_id, redirect_uri, scope, code_challenge, nonce, ttl):
        self._exec(
            "INSERT INTO auth_codes VALUES (?,?,?,?,?,?,?,?,0)",
            (code_hash, client_id, user_id, redirect_uri, scope, code_challenge, nonce, time.time() + ttl),
        )

    def consume_code(self, code_hash):
        """Mark a code as used atomically. Returns (row, already_used)."""
        with self._lock:
            row = self._conn.execute("SELECT * FROM auth_codes WHERE code_hash = ?", (code_hash,)).fetchone()
            if row is None:
                return None, False
            if row["used"]:
                return row, True
            self._conn.execute("UPDATE auth_codes SET used = 1 WHERE code_hash = ?", (code_hash,))
            self._conn.commit()
            return row, False

    # ---- refresh tokens ----
    def save_refresh(self, token_hash, family_id, user_id, client_id, scope, ttl):
        self._exec(
            "INSERT INTO refresh_tokens VALUES (?,?,?,?,?,?,0)",
            (token_hash, family_id, user_id, client_id, scope, time.time() + ttl),
        )

    def get_refresh(self, token_hash):
        return self._one("SELECT * FROM refresh_tokens WHERE token_hash = ?", (token_hash,))

    def revoke_refresh(self, token_hash):
        self._exec("UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?", (token_hash,))

    def revoke_family(self, family_id):
        self._exec("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?", (family_id,))

    def revoke_user_tokens(self, user_id):
        self._exec("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?", (user_id,))

    def active_refresh_count(self, user_id):
        row = self._one(
            "SELECT COUNT(*) AS n FROM refresh_tokens WHERE user_id = ? AND revoked = 0 AND expires_at > ?",
            (user_id, time.time()),
        )
        return row["n"]
