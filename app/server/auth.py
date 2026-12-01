"""Authentication helpers (Part 1, Q3.1): AuthKey hashing, sessions, CSRF, lockout, rate limits, TOTP."""
import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException, Request

from . import audit
from .config import settings
from .db import connect

COOKIE_NAME = "__Host-ev_session" if settings.cookie_secure else "ev_session"
hasher = PasswordHasher(time_cost=settings.server_auth_hash["t"], memory_cost=settings.server_auth_hash["m_kib"],
                        parallelism=settings.server_auth_hash["p"])
_DUMMY_HASH = hasher.hash(b"\0" * 32)  # used for unknown accounts so timing looks the same


def b64d(value, name="value", length=None):
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        raise HTTPException(400, f"{name} is not valid base64")
    if length is not None and len(raw) != length:
        raise HTTPException(400, f"{name} must be {length} bytes")
    return raw


def b64e(raw):
    return base64.b64encode(bytes(raw)).decode() if raw is not None else None


def hash_secret(raw):
    return hasher.hash(raw)


def verify_secret(stored_hash, raw):
    try:
        return hasher.verify(stored_hash or _DUMMY_HASH, raw) and stored_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def fake_salt(email):
    """Deterministic salt for unknown emails, so prelogin does not reveal which accounts exist."""
    return hmac.new(settings.fake_salt_key, email.encode(), hashlib.sha256).digest()[:16]


# ---------- rate limiting (auth endpoints) ----------
# ponytail: in-memory, per process. Use Redis or the database if the app runs as several processes.
_hits = defaultdict(deque)


def rate_limit(request: Request):
    ip = request.client.host if request.client else "?"
    now, q = time.monotonic(), _hits[ip]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= settings.ip_rate_limit_per_min:
        audit.record("RATE_LIMITED", "deny", request=request, details={"path": request.url.path})
        raise HTTPException(429, "Too many requests. Try again in a minute.")
    q.append(now)


# ---------- lockout ----------

def is_locked(user):
    return user["locked_until"] is not None and user["locked_until"] > datetime.now(timezone.utc)


def note_failure(conn, user, request):
    now = datetime.now(timezone.utc)
    window = timedelta(minutes=settings.login_failure_window_min)
    first = user["first_failure_at"]
    count = 1 if first is None or now - first > window else user["failed_logins"] + 1
    first = now if count == 1 else first
    locked_until = now + timedelta(minutes=settings.lockout_min) if count >= settings.login_max_failures else None
    conn.execute("UPDATE users SET failed_logins=?, first_failure_at=?, locked_until=? WHERE id=?",
                 (count, first, locked_until, user["id"]))
    conn.commit()   # the failure counter must survive the request's error, and the audit writer needs the lock
    if locked_until:
        audit.record("ACCOUNT_LOCKED", "deny", actor=user, request=request, target_type="user",
                     target_id=user["id"], details={"failures": count})


def clear_failures(conn, user):
    conn.execute("UPDATE users SET failed_logins=0, first_failure_at=NULL, locked_until=NULL WHERE id=?",
                 (user["id"],))


# ---------- sessions ----------

def token_hash(token):
    return hashlib.sha256(token.encode()).digest()


def session_ref(token_hash):
    """Short reference written to audit records instead of the session token."""
    return hashlib.sha256(b"ref" + bytes(token_hash)).hexdigest()[:16]


def create_session(conn, user_id):
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    conn.execute("INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, last_seen) VALUES (?, ?, ?, ?, ?)",
                 (token_hash(token), user_id, csrf, now, now))
    return token, csrf


def set_session_cookie(response, token):
    response.set_cookie(COOKIE_NAME, token, httponly=True, secure=settings.cookie_secure, samesite="strict",
                        path="/", max_age=settings.session_absolute_timeout_h * 3600)


class Session:
    def __init__(self, user, token_hash, csrf):
        self.user, self.token_hash, self.csrf = user, token_hash, csrf
        self.ref = session_ref(token_hash)


def require_session(request: Request) -> Session:
    """Identity comes only from the server-side session (Part 1, Q3.3 step 1)."""
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(401, "Not logged in")
    th = token_hash(token)
    now = datetime.now(timezone.utc)
    with connect() as conn:
        row = conn.execute(
            """SELECT s.created_at AS s_created, s.last_seen, s.csrf_token, u.* FROM sessions s
               JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?""", (th,)).fetchone()
        if row is None:
            raise HTTPException(401, "Session expired")
        idle = now - row["last_seen"] > timedelta(minutes=settings.session_idle_timeout_min)
        too_old = now - row["s_created"] > timedelta(hours=settings.session_absolute_timeout_h)
        if idle or too_old or row["status"] != "active":
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (th,))
            conn.commit()
            audit.record("SESSION_EXPIRED", "deny", actor=row, request=request, session_ref=session_ref(th),
                         details={"reason": "idle" if idle else "absolute" if too_old else "account_" + row["status"]})
            raise HTTPException(401, "Session expired")
        # Best-effort activity tracking only (used for the idle-timeout check above).
        # Two requests from the same browser can arrive close enough together that
        # SQLite's single-writer lock makes one of these UPDATEs lose the race; that
        # must never fail the actual request, so a lock timeout here is swallowed.
        try:
            conn.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now, th))
        except sqlite3.OperationalError:
            pass
    if request.method not in ("GET", "HEAD") and not hmac.compare_digest(
            request.headers.get("x-csrf-token", ""), row["csrf_token"]):
        audit.record("CSRF_REJECTED", "deny", actor=row, request=request, session_ref=session_ref(th))
        raise HTTPException(403, "Missing or wrong CSRF token")
    return Session(row, th, row["csrf_token"])


def revoke_sessions(conn, user_id, except_hash=None):
    if except_hash:
        conn.execute("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (user_id, except_hash))
    else:
        conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))


# ---------- TOTP secret at rest ----------

def encrypt_totp(secret: str) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(settings.totp_encryption_key).encrypt(nonce, secret.encode(), b"totp")


def decrypt_totp(blob) -> str:
    blob = bytes(blob)
    return AESGCM(settings.totp_encryption_key).decrypt(blob[:12], blob[12:], b"totp").decode()
