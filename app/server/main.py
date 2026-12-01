"""ExamVault API server. Run from the app folder:  python -m uvicorn server.main:app

Every document route uses Depends(doc_access(...)) from authz.py. The server only ever
handles ciphertext, wrapped keys and signatures; plaintext exists only in the browser.
"""
import base64
import hashlib
import json
import os
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal, Optional
from zoneinfo import ZoneInfo

import pyotp
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from . import audit, keys
from .auth import (COOKIE_NAME, Session, b64d, b64e, clear_failures, create_session, decrypt_totp,
                   encrypt_totp, fake_salt, hash_secret, is_locked, note_failure, rate_limit, require_session,
                   revoke_sessions, session_ref, set_session_cookie, token_hash, verify_secret)
from .authz import Access, doc_access, require_admin
from .config import settings
from .db import connect, init_db, new_id, utcnow

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")
WRAPPED_DEK_LEN = keys.RSA_BITS // 8

app = FastAPI(title="ExamVault", docs_url=None, redoc_url=None, openapi_url=None)
init_db()   # creates data/examvault.db and its tables on first start


class Strict(BaseModel):
    # Unknown fields are rejected, so a client cannot send role, owner_id or user_id (mass assignment).
    model_config = ConfigDict(extra="forbid")


# ---------- security headers (Part 1, Q4.5 and L-2.1) ----------

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    h = response.headers
    h["Content-Security-Policy"] = ("default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; "
                                    "img-src 'self' data:; object-src 'none'; base-uri 'none'; "
                                    "frame-ancestors 'none'; form-action 'self'")
    h["X-Content-Type-Options"] = "nosniff"
    h["Referrer-Policy"] = "no-referrer"
    h["X-Frame-Options"] = "DENY"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if settings.cookie_secure:
        h["Strict-Transport-Security"] = "max-age=31536000"
    if request.url.path.startswith("/api/"):
        h["Cache-Control"] = "no-store"
    return response


# ---------- helpers ----------

def norm_email(email: str) -> str:
    email = email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(400, "Invalid email address")
    return email


def check_kdf(kdf: dict):
    want = settings.client_kdf
    ok = (kdf.get("alg") == "argon2id" and isinstance(kdf.get("m_kib"), int) and isinstance(kdf.get("t"), int)
          and isinstance(kdf.get("p"), int) and kdf["m_kib"] >= want["m_kib"] and kdf["t"] >= want["t"]
          and kdf["p"] >= want["p"] and set(kdf) == {"alg", "m_kib", "t", "p"})
    if not ok:
        raise HTTPException(400, f"Key derivation parameters must be Argon2id with at least {want}")


def user_by_email(conn, email):
    return conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()


def public_user(u):
    return {"id": str(u["id"]), "email": u["email"], "role": u["role"]}


def key_bundle(u):
    return {"enc_pub": b64e(u["enc_pub"]), "sig_pub": b64e(u["sig_pub"]),
            "enc_priv_wrapped": b64e(u["enc_priv_wrapped"]), "sig_priv_wrapped": b64e(u["sig_priv_wrapped"]),
            "salt": b64e(u["salt"]), "kdf": u["kdf"]}


def check_totp(conn, user, code: Optional[str]) -> bool:
    """RFC 6238, +-1 time step, and each code is accepted only once."""
    if not code or not user["totp_secret_enc"]:
        return False
    totp = pyotp.TOTP(decrypt_totp(user["totp_secret_enc"]))
    now_step = int(time.time()) // 30
    for step in (now_step - 1, now_step, now_step + 1):
        if totp.at(step * 30) == code.strip() and step > (user["totp_last_step"] or 0):
            conn.execute("UPDATE users SET totp_last_step=? WHERE id=?", (step, user["id"]))
            return True
    return False


def mfa_required(user) -> bool:
    return user["role"] in settings.mfa_required_roles


# ---------- public config ----------

@app.get("/api/config")
def public_config():
    return {"client_kdf": settings.client_kdf, "max_upload_bytes": settings.max_upload_bytes,
            "password_min_length": settings.password_min_length,
            "revocation_mode": settings.revocation_mode, "registration_mode": settings.registration_mode,
            "share_default_expiry_h": settings.share_default_expiry_h}


# ---------- registration and login (Part 1, Q3.1) ----------

class RegisterIn(Strict):
    email: str
    salt: str
    kdf: dict
    auth_key: str
    enc_pub: str
    sig_pub: str
    enc_priv_wrapped: str
    sig_priv_wrapped: str
    enc_priv_recovery: str
    sig_priv_recovery: str
    recovery_auth: str


@app.post("/api/register", dependencies=[Depends(rate_limit)])
def register(body: RegisterIn, request: Request):
    email = norm_email(body.email)
    check_kdf(body.kdf)
    enc_pub, sig_pub = b64d(body.enc_pub, "enc_pub"), b64d(body.sig_pub, "sig_pub")
    try:
        keys.load_enc_pub(enc_pub)
        keys.load_sig_pub(sig_pub)
    except ValueError as e:
        raise HTTPException(400, str(e))
    message = {"message": "Registration received. You can log in once an administrator activates your account."}
    with connect() as conn:
        first_user = conn.execute("SELECT count(*) AS n FROM users").fetchone()["n"] == 0
        if not first_user and settings.registration_mode == "admin_only":
            raise HTTPException(403, "Registration is closed")
        if user_by_email(conn, email):
            audit.record("REGISTRATION_DUPLICATE", "deny", request=request, details={"email": email})
            return message  # same answer as a new registration: no account enumeration
        role = "admin" if first_user else "user"          # the very first account bootstraps the system
        status = "active" if first_user or settings.registration_mode == "open" else "pending"
        user = conn.execute(
            """INSERT INTO users (id, created_at, email, role, status, kdf, salt, auth_hash, enc_pub, sig_pub,
                   enc_priv_wrapped, sig_priv_wrapped, enc_priv_recovery, sig_priv_recovery, recovery_hash)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING *""",
            (new_id(), utcnow(), email, role, status, json.dumps(body.kdf), b64d(body.salt, "salt", 16),
             hash_secret(b64d(body.auth_key, "auth_key", 32)), enc_pub, sig_pub,
             b64d(body.enc_priv_wrapped, "enc_priv_wrapped"), b64d(body.sig_priv_wrapped, "sig_priv_wrapped"),
             b64d(body.enc_priv_recovery, "enc_priv_recovery"), b64d(body.sig_priv_recovery, "sig_priv_recovery"),
             hash_secret(b64d(body.recovery_auth, "recovery_auth", 32)))).fetchone()
    audit.record("USER_REGISTERED", "success", actor=user, request=request, target_type="user",
                 target_id=user["id"], details={"role": role, "status": status})
    if status == "active":
        message = {"message": "Account created. You can log in now."}
    return message


class PreloginIn(Strict):
    email: str


@app.post("/api/prelogin", dependencies=[Depends(rate_limit)])
def prelogin(body: PreloginIn):
    email = norm_email(body.email)
    with connect() as conn:
        u = user_by_email(conn, email)
    if u is None:  # deterministic fake answer (Part 1, Q3.1 step 1)
        return {"salt": b64e(fake_salt(email)), "kdf": settings.client_kdf}
    return {"salt": b64e(u["salt"]), "kdf": u["kdf"]}


class LoginIn(Strict):
    email: str
    auth_key: str
    totp: Optional[str] = None


GENERIC_LOGIN_ERROR = "Invalid email or password, or the account is temporarily locked"


@app.post("/api/login", dependencies=[Depends(rate_limit)])
def login(body: LoginIn, request: Request, response: Response):
    email = norm_email(body.email)
    auth_key = b64d(body.auth_key, "auth_key", 32)
    with connect() as conn:
        u = user_by_email(conn, email)
        if u is None:
            verify_secret(None, auth_key)  # same work as a real check
            audit.record("LOGIN_FAILURE", "deny", request=request, details={"email": email, "reason": "unknown"})
            raise HTTPException(401, GENERIC_LOGIN_ERROR)
        if is_locked(u):
            verify_secret(None, auth_key)  # same work as a real check, so a lock does not reveal the account
            audit.record("LOGIN_FAILURE", "deny", actor=u, request=request, details={"reason": "locked"})
            raise HTTPException(401, GENERIC_LOGIN_ERROR)
        if not verify_secret(u["auth_hash"], auth_key):
            note_failure(conn, u, request)
            conn.commit()
            audit.record("LOGIN_FAILURE", "deny", actor=u, request=request, details={"reason": "bad_password"})
            raise HTTPException(401, GENERIC_LOGIN_ERROR)
        if u["status"] != "active":
            audit.record("LOGIN_FAILURE", "deny", actor=u, request=request, details={"reason": u["status"]})
            raise HTTPException(403, "Your account is waiting for administrator approval"
                                if u["status"] == "pending" else "Your account is disabled")
        if u["mfa_enabled"]:
            if not body.totp:
                return {"mfa_required": True}
            if not check_totp(conn, u, body.totp):
                note_failure(conn, u, request)
                conn.commit()
                audit.record("MFA_FAILURE", "deny", actor=u, request=request)
                raise HTTPException(401, "Invalid authentication code")
        clear_failures(conn, u)
        old = request.cookies.get(COOKIE_NAME)
        if old:  # never reuse a session id across logins (session fixation)
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(old),))
        token, csrf = create_session(conn, u["id"])
    set_session_cookie(response, token)
    audit.record("LOGIN_SUCCESS", "success", actor=u, request=request, session_ref=session_ref(token_hash(token)))
    return {"user": public_user(u), "csrf": csrf, "keys": key_bundle(u),
            "mfa_setup_required": mfa_required(u) and not u["mfa_enabled"]}


@app.post("/api/logout")
def logout(request: Request, response: Response, s: Session = Depends(require_session)):
    with connect() as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash=?", (s.token_hash,))
    response.delete_cookie(COOKIE_NAME, path="/")
    audit.record("LOGOUT", "success", actor=s.user, request=request, session_ref=s.ref)
    return {"ok": True}


@app.get("/api/me")
def me(s: Session = Depends(require_session)):
    """Used after a page reload: the client asks for the password again to unlock its keys."""
    return {"user": public_user(s.user), "csrf": s.csrf, "keys": key_bundle(s.user),
            "mfa_enabled": s.user["mfa_enabled"], "mfa_setup_required": mfa_required(s.user) and not s.user["mfa_enabled"]}


# ---------- MFA ----------

@app.post("/api/mfa/setup")
def mfa_setup(s: Session = Depends(require_session)):
    if s.user["mfa_enabled"]:
        raise HTTPException(409, "MFA is already enabled")
    secret = pyotp.random_base32()
    with connect() as conn:
        conn.execute("UPDATE users SET totp_secret_enc=?, totp_last_step=NULL WHERE id=?",
                     (encrypt_totp(secret), s.user["id"]))
    uri = pyotp.TOTP(secret).provisioning_uri(name=s.user["email"], issuer_name="ExamVault")
    return {"secret": secret, "otpauth_uri": uri}


class CodeIn(Strict):
    code: str


@app.post("/api/mfa/enable")
def mfa_enable(body: CodeIn, request: Request, s: Session = Depends(require_session)):
    with connect() as conn:
        u = conn.execute("SELECT * FROM users WHERE id=?", (s.user["id"],)).fetchone()
        if not check_totp(conn, u, body.code):
            audit.record("MFA_FAILURE", "deny", actor=u, request=request, session_ref=s.ref)
            raise HTTPException(400, "Invalid code. Check the time on your phone and try again.")
        conn.execute("UPDATE users SET mfa_enabled=1 WHERE id=?", (u["id"],))
    audit.record("MFA_ENABLED", "success", actor=u, request=request, session_ref=s.ref)
    return {"ok": True}


# ---------- password change and recovery (Part 1, Q2.4) ----------

class NewSecretsIn(Strict):
    salt: str
    kdf: dict
    auth_key: str
    enc_priv_wrapped: str
    sig_priv_wrapped: str


class PasswordChangeIn(Strict):
    old_auth_key: str
    new: NewSecretsIn


def _apply_new_secrets(conn, user_id, new: NewSecretsIn):
    check_kdf(new.kdf)
    conn.execute(
        """UPDATE users SET salt=?, kdf=?, auth_hash=?, enc_priv_wrapped=?, sig_priv_wrapped=?,
               failed_logins=0, first_failure_at=NULL, locked_until=NULL WHERE id=?""",
        (b64d(new.salt, "salt", 16), json.dumps(new.kdf), hash_secret(b64d(new.auth_key, "auth_key", 32)),
         b64d(new.enc_priv_wrapped, "enc_priv_wrapped"), b64d(new.sig_priv_wrapped, "sig_priv_wrapped"), user_id))


@app.post("/api/password")
def change_password(body: PasswordChangeIn, request: Request, s: Session = Depends(require_session)):
    if not verify_secret(s.user["auth_hash"], b64d(body.old_auth_key, "old_auth_key", 32)):
        audit.record("PASSWORD_CHANGE_FAILED", "deny", actor=s.user, request=request, session_ref=s.ref)
        raise HTTPException(401, "Current password is wrong")
    with connect() as conn:
        _apply_new_secrets(conn, s.user["id"], body.new)
        revoke_sessions(conn, s.user["id"], except_hash=s.token_hash)  # other devices are logged out
    audit.record("PASSWORD_CHANGED", "success", actor=s.user, request=request, session_ref=s.ref)
    return {"ok": True}


class RecoveryIn(Strict):
    email: str
    recovery_auth: str


def _check_recovery(conn, body, request):
    u = user_by_email(conn, norm_email(body.email))
    # Always do the Argon2 work, so unknown and locked accounts take as long as real ones.
    valid = verify_secret(u["recovery_hash"] if u else None, b64d(body.recovery_auth, "recovery_auth", 32))
    ok = u is not None and not is_locked(u) and valid
    if not ok:
        if u is not None:
            note_failure(conn, u, request)
            conn.commit()
        audit.record("RECOVERY_FAILURE", "deny", actor=u, request=request, details={"email": body.email.lower()})
        raise HTTPException(401, "Invalid email or recovery code")
    return u


@app.post("/api/recovery/keys", dependencies=[Depends(rate_limit)])
def recovery_keys(body: RecoveryIn, request: Request):
    with connect() as conn:
        u = _check_recovery(conn, body, request)
    return {"enc_priv_recovery": b64e(u["enc_priv_recovery"]), "sig_priv_recovery": b64e(u["sig_priv_recovery"])}


class RecoveryResetIn(RecoveryIn):
    new: NewSecretsIn
    new_recovery_auth: str
    new_enc_priv_recovery: str
    new_sig_priv_recovery: str


@app.post("/api/recovery/reset", dependencies=[Depends(rate_limit)])
def recovery_reset(body: RecoveryResetIn, request: Request):
    with connect() as conn:
        u = _check_recovery(conn, body, request)
        _apply_new_secrets(conn, u["id"], body.new)
        conn.execute("UPDATE users SET recovery_hash=?, enc_priv_recovery=?, sig_priv_recovery=? WHERE id=?",
                     (hash_secret(b64d(body.new_recovery_auth, "new_recovery_auth", 32)),
                      b64d(body.new_enc_priv_recovery, "new_enc_priv_recovery"),
                      b64d(body.new_sig_priv_recovery, "new_sig_priv_recovery"), u["id"]))
        revoke_sessions(conn, u["id"])
    audit.record("RECOVERY_USED", "success", actor=u, request=request, target_type="user", target_id=u["id"])
    return {"ok": True}


# ---------- user directory (exact email only, Part 1 Q4.1 step 1) ----------

def _public_keys(u):
    return {"id": str(u["id"]), "email": u["email"], "enc_pub": b64e(u["enc_pub"]), "sig_pub": b64e(u["sig_pub"]),
            "fingerprint": keys.fingerprint(u["enc_pub"], u["sig_pub"])}


@app.get("/api/users/lookup")
def lookup_user(email: str, s: Session = Depends(require_session)):
    with connect() as conn:
        u = user_by_email(conn, norm_email(email))
    if u is None or u["status"] != "active":
        raise HTTPException(404, "No active user with that email")
    return _public_keys(u)


@app.get("/api/users/{user_id}/public-keys")
def user_public_keys(user_id: uuid.UUID, s: Session = Depends(require_session)):
    with connect() as conn:
        u = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if u is None:
        raise HTTPException(404, "No such user")
    return _public_keys(u)


# ---------- documents ----------

def _version_json(v, my_key):
    return {"version": v["version"], "size": v["size"], "nonce": b64e(v["nonce"]),
            "enc_metadata": b64e(v["enc_metadata"]), "signature": b64e(v["signature"]),
            "signer_id": str(v["signer_id"]), "signer_email": v.get("signer_email"),
            "ciphertext_sha256": bytes(v["ciphertext_sha256"]).hex(), "created_at": v["created_at"].isoformat(),
            "wrapped_dek": b64e(my_key) if my_key is not None else None}


@app.get("/api/documents")
def list_documents(s: Session = Depends(require_session)):
    with connect() as conn:
        rows = conn.execute(
            """SELECT d.id, d.current_version, d.needs_rotation, d.created_at, a.role, a.expires_at,
                      o.email AS owner_email, v.version, v.size, v.nonce, v.enc_metadata, v.signature, v.signer_id,
                      v.ciphertext_sha256, v.created_at AS v_created, k.wrapped_dek, su.email AS signer_email
               FROM acl a JOIN documents d ON d.id = a.doc_id JOIN users o ON o.id = d.owner_id
               LEFT JOIN document_versions v ON v.doc_id = d.id AND v.version = d.current_version
               LEFT JOIN users su ON su.id = v.signer_id
               LEFT JOIN document_keys k ON k.doc_id = d.id AND k.version = d.current_version AND k.user_id = a.user_id
               WHERE a.user_id = ? AND (a.expires_at IS NULL OR a.expires_at > ?)
               ORDER BY d.created_at DESC""", (s.user["id"], utcnow())).fetchall()
    out = []
    for r in rows:
        latest = None
        if r["version"] is not None:
            latest = _version_json({**r, "created_at": r["v_created"]}, r["wrapped_dek"])
        out.append({"id": str(r["id"]), "role": r["role"], "owner_email": r["owner_email"],
                    "current_version": r["current_version"], "created_at": r["created_at"].isoformat(),
                    "expires_at": r["expires_at"].isoformat() if r["expires_at"] else None,
                    "needs_rotation": bool(r["needs_rotation"]) and r["role"] == "owner", "latest": latest})
    return out


@app.post("/api/documents")
def create_document(request: Request, s: Session = Depends(require_session)):
    with connect() as conn:
        now = utcnow()
        doc = conn.execute("INSERT INTO documents (id, owner_id, created_at) VALUES (?,?,?) RETURNING id",
                           (new_id(), s.user["id"], now)).fetchone()
        grant = conn.execute(
            "INSERT INTO acl (id, doc_id, user_id, role, granted_by, created_at) VALUES (?,?,?,'owner',?,?) RETURNING id",
            (new_id(), doc["id"], s.user["id"], s.user["id"], now)).fetchone()
    audit.record("DOCUMENT_CREATED", "success", actor=s.user, request=request, session_ref=s.ref,
                 target_type="document", target_id=doc["id"], grant_id=grant["id"])
    return {"id": str(doc["id"])}


def _blob_path(blob_id) -> Path:
    blob_id = str(blob_id)
    return settings.blob_dir / blob_id[:2] / blob_id


def _active_members(conn, doc_id):
    return conn.execute(
        """SELECT a.user_id, a.role, a.expires_at, a.id AS grant_id, u.email, u.enc_pub, u.sig_pub
           FROM acl a JOIN users u ON u.id = a.user_id
           WHERE a.doc_id = ? AND (a.expires_at IS NULL OR a.expires_at > ?)""", (doc_id, utcnow())).fetchall()


@app.post("/api/documents/{doc_id}/versions")
async def upload_version(request: Request, file: UploadFile = File(...), meta: str = Form(...),
                         acc: Access = Depends(doc_access("upload"))):
    data = await file.read(settings.max_upload_bytes + 1)
    if len(data) > settings.max_upload_bytes:
        raise HTTPException(413, f"File is larger than {settings.max_upload_bytes // (1024 * 1024)} MB")
    try:
        m = json.loads(meta)
        version, wrapped = int(m["version"]), dict(m["wrapped_keys"])
        nonce = b64d(m["nonce"], "nonce", 12)
        enc_metadata = b64d(m["enc_metadata"], "enc_metadata")
        signature = b64d(m["signature"], "signature", 64)
    except (KeyError, TypeError, ValueError):
        raise HTTPException(400, "meta must contain version, nonce, enc_metadata, signature and wrapped_keys")
    if len(enc_metadata) < 12 + 16 or len(data) < 16:
        raise HTTPException(400, "Ciphertext is too short")
    digest = hashlib.sha256(data).digest()
    if not keys.verify_signature(acc.user["sig_pub"], signature,
                                 keys.signed_message(acc.doc_id, version, digest, enc_metadata, nonce)):
        audit.record("SIGNATURE_INVALID", "deny", actor=acc.user, request=request, session_ref=acc.session.ref,
                     target_type="document", target_id=acc.doc_id, grant_id=acc.grant["id"],
                     details={"version": version, "where": "upload"})
        raise HTTPException(400, "Signature does not match the uploaded data")
    blob_id = uuid.uuid4()
    with connect(write=True) as conn:   # write lock first: two uploads cannot both claim the same version
        doc = conn.execute("SELECT current_version FROM documents WHERE id=?", (acc.doc_id,)).fetchone()
        if version != doc["current_version"] + 1:
            raise HTTPException(409, f"Expected version {doc['current_version'] + 1}; someone else uploaded first")
        members = {str(r["user_id"]) for r in _active_members(conn, acc.doc_id)}
        if set(wrapped) != members:
            raise HTTPException(400, "A wrapped key is needed for every current member and nobody else "
                                     f"(missing {sorted(members - set(wrapped))}, extra {sorted(set(wrapped) - members)})")
        path = _blob_path(blob_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, path)
        conn.execute(
            """INSERT INTO document_versions (doc_id, version, blob_id, size, ciphertext_sha256, nonce, enc_metadata,
                   signature, signer_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (acc.doc_id, version, blob_id, len(data), digest, nonce, enc_metadata, signature, acc.user["id"], utcnow()))
        for user_id, w in wrapped.items():
            conn.execute("INSERT INTO document_keys (doc_id, version, user_id, wrapped_dek) VALUES (?,?,?,?)",
                         (acc.doc_id, version, user_id, b64d(w, "wrapped key", WRAPPED_DEK_LEN)))
        conn.execute("UPDATE documents SET current_version=?, needs_rotation=0 WHERE id=?", (version, acc.doc_id))
    audit.record("DOCUMENT_UPLOADED" if version == 1 else "VERSION_UPLOADED", "success", actor=acc.user,
                 request=request, session_ref=acc.session.ref, target_type="document", target_id=acc.doc_id,
                 grant_id=acc.grant["id"], details={"version": version, "size": len(data),
                                                    "rotation": bool(acc.doc["needs_rotation"])})
    return {"version": version, "ciphertext_sha256": digest.hex()}


@app.get("/api/documents/{doc_id}")
def get_document(acc: Access = Depends(doc_access("view"))):
    with connect() as conn:
        versions = conn.execute(
            """SELECT v.*, u.email AS signer_email, k.wrapped_dek FROM document_versions v
               JOIN users u ON u.id = v.signer_id
               LEFT JOIN document_keys k ON k.doc_id = v.doc_id AND k.version = v.version AND k.user_id = ?
               WHERE v.doc_id = ? ORDER BY v.version DESC""", (acc.user["id"], acc.doc_id)).fetchall()
        owner = conn.execute("SELECT email FROM users WHERE id=?", (acc.doc["owner_id"],)).fetchone()
    return {"id": str(acc.doc_id), "role": acc.grant["role"], "owner_email": owner["email"],
            "current_version": acc.doc["current_version"],
            "expires_at": acc.grant["expires_at"].isoformat() if acc.grant["expires_at"] else None,
            "needs_rotation": bool(acc.doc["needs_rotation"]) and acc.grant["role"] == "owner",
            "versions": [_version_json(v, v["wrapped_dek"]) for v in versions if v["wrapped_dek"] is not None]}


@app.get("/api/documents/{doc_id}/versions/{version}/content")
def download_version(version: int, request: Request, acc: Access = Depends(doc_access("download"))):
    with connect() as conn:
        v = conn.execute(
            """SELECT v.* FROM document_versions v JOIN document_keys k
                 ON k.doc_id = v.doc_id AND k.version = v.version AND k.user_id = ?
               WHERE v.doc_id = ? AND v.version = ?""", (acc.user["id"], acc.doc_id, version)).fetchone()
    if v is None:
        audit.record("ACCESS_DENIED", "deny", actor=acc.user, request=request, session_ref=acc.session.ref,
                     target_type="document", target_id=acc.doc_id, grant_id=acc.grant["id"],
                     details={"action": "download", "reason": "no_key_for_version", "version": version})
        raise HTTPException(404, "Version not found")
    path = _blob_path(v["blob_id"])
    data = path.read_bytes() if path.exists() else None
    if data is None or hashlib.sha256(data).digest() != bytes(v["ciphertext_sha256"]):
        audit.record("INTEGRITY_FAILURE", "error", actor=acc.user, request=request, session_ref=acc.session.ref,
                     target_type="document", target_id=acc.doc_id, grant_id=acc.grant["id"],
                     details={"version": version, "where": "download", "blob_missing": data is None,
                              "expected_sha256": bytes(v["ciphertext_sha256"]).hex(),
                              "actual_sha256": hashlib.sha256(data).hexdigest() if data is not None else None})
        raise HTTPException(409, "Integrity check failed: the stored file was changed outside ExamVault")
    audit.record("DOCUMENT_DOWNLOADED", "success", actor=acc.user, request=request, session_ref=acc.session.ref,
                 target_type="document", target_id=acc.doc_id, grant_id=acc.grant["id"], details={"version": version})
    # Ciphertext is fetched by script, not opened by the browser: octet-stream + nosniff, and a sandbox CSP
    # in case someone opens the URL directly. (Content-Disposition: attachment made Chrome turn the fetch
    # into a download, so it is not used here; the browser's own "Save" uses a local Blob instead.)
    return Response(data, media_type="application/octet-stream", headers={
        "Cache-Control": "no-store", "Content-Security-Policy": "sandbox; default-src 'none'"})


class IntegrityReportIn(Strict):
    version: int
    problem: Literal["signature_invalid", "decrypt_failed", "rollback", "unknown_signer"]


@app.post("/api/documents/{doc_id}/integrity-report")
def integrity_report(body: IntegrityReportIn, request: Request, acc: Access = Depends(doc_access("view"))):
    """The browser reports checks that only it can do (GCM tag, signature)."""
    action = "SIGNATURE_INVALID" if body.problem in ("signature_invalid", "unknown_signer") else "INTEGRITY_FAILURE"
    audit.record(action, "error", actor=acc.user, request=request, session_ref=acc.session.ref,
                 target_type="document", target_id=acc.doc_id, grant_id=acc.grant["id"],
                 details={"version": body.version, "problem": body.problem, "where": "client"})
    return {"ok": True}


@app.delete("/api/documents/{doc_id}")
def delete_document(request: Request, acc: Access = Depends(doc_access("delete"))):
    with connect() as conn:
        blobs = conn.execute("SELECT blob_id FROM document_versions WHERE doc_id=?", (acc.doc_id,)).fetchall()
        conn.execute("DELETE FROM documents WHERE id=?", (acc.doc_id,))  # cascades to versions, keys, acl
    for b in blobs:
        _blob_path(b["blob_id"]).unlink(missing_ok=True)
    audit.record("DOCUMENT_DELETED", "success", actor=acc.user, request=request, session_ref=acc.session.ref,
                 target_type="document", target_id=acc.doc_id, grant_id=acc.grant["id"],
                 details={"versions": len(blobs)})
    return {"ok": True}


@app.get("/api/documents/{doc_id}/members")
def list_members(acc: Access = Depends(doc_access("members"))):
    with connect() as conn:
        rows = _active_members(conn, acc.doc_id)
    return [{**_public_keys({"id": r["user_id"], "email": r["email"], "enc_pub": r["enc_pub"], "sig_pub": r["sig_pub"]}),
             "role": r["role"], "expires_at": r["expires_at"].isoformat() if r["expires_at"] else None} for r in rows]


class ShareIn(Strict):
    user_id: uuid.UUID
    role: Literal["editor", "viewer"]                 # "owner" can never be granted by sharing
    expires_at: Optional[datetime] = None
    wrapped_keys: dict[int, str] = Field(default_factory=dict)  # version -> RSA-OAEP(DEK) for the recipient


@app.post("/api/documents/{doc_id}/shares")
def share(body: ShareIn, request: Request, acc: Access = Depends(doc_access("share"))):
    if str(body.user_id) == acc.user["id"]:
        raise HTTPException(400, "You already own this document")
    expires = body.expires_at
    if expires is None and settings.share_default_expiry_h:
        expires = datetime.now(timezone.utc) + timedelta(hours=settings.share_default_expiry_h)
    if expires is not None and expires.tzinfo is None:
        raise HTTPException(400, "expires_at must include a time zone")
    if expires is not None and expires <= datetime.now(timezone.utc):
        raise HTTPException(400, "expires_at is in the past")
    with connect() as conn:
        target = conn.execute("SELECT * FROM users WHERE id=?", (body.user_id,)).fetchone()
        if target is None or target["status"] != "active":
            raise HTTPException(404, "No active user with that id")
        existing = conn.execute("SELECT * FROM acl WHERE doc_id=? AND user_id=?",
                                (acc.doc_id, body.user_id)).fetchone()
        if existing:  # change role or expiry of an existing share; keys stay as they are
            conn.execute("UPDATE acl SET role=?, expires_at=? WHERE id=?", (body.role, expires, existing["id"]))
            action, grant_id = "SHARE_ROLE_CHANGED", existing["id"]
        else:
            versions = {r["version"] for r in conn.execute(
                "SELECT version FROM document_versions WHERE doc_id=?", (acc.doc_id,)).fetchall()}
            if set(body.wrapped_keys) != versions:
                raise HTTPException(400, f"A wrapped key is needed for every version: {sorted(versions)}")
            grant_id = conn.execute(
                "INSERT INTO acl (id, doc_id, user_id, role, granted_by, expires_at, created_at) "
                "VALUES (?,?,?,?,?,?,?) RETURNING id",
                (new_id(), acc.doc_id, body.user_id, body.role, acc.user["id"], expires, utcnow())).fetchone()["id"]
            for version, w in body.wrapped_keys.items():
                conn.execute("INSERT INTO document_keys (doc_id, version, user_id, wrapped_dek) VALUES (?,?,?,?)",
                             (acc.doc_id, version, body.user_id, b64d(w, "wrapped key", WRAPPED_DEK_LEN)))
            action = "SHARE_GRANTED"
    audit.record(action, "success", actor=acc.user, request=request, session_ref=acc.session.ref,
                 target_type="document", target_id=acc.doc_id, grant_id=grant_id,
                 details={"user_id": str(body.user_id), "email": target["email"], "role": body.role,
                          "expires_at": expires.isoformat() if expires else None})
    return {"ok": True, "grant_id": str(grant_id)}


@app.delete("/api/documents/{doc_id}/shares/{user_id}")
def revoke(user_id: uuid.UUID, request: Request, acc: Access = Depends(doc_access("revoke"))):
    if str(user_id) == acc.user["id"]:
        raise HTTPException(400, "The owner cannot be removed; delete the document instead")
    with connect() as conn:
        grant = conn.execute("SELECT * FROM acl WHERE doc_id=? AND user_id=?", (acc.doc_id, user_id)).fetchone()
        if grant is None:
            raise HTTPException(404, "That user has no access")
        conn.execute("DELETE FROM document_keys WHERE doc_id=? AND user_id=?", (acc.doc_id, user_id))
        conn.execute("DELETE FROM acl WHERE id=?", (grant["id"],))
        rotate = settings.revocation_mode == "rotate"
        if rotate:
            conn.execute("UPDATE documents SET needs_rotation=1 WHERE id=?", (acc.doc_id,))
    audit.record("SHARE_REVOKED", "success", actor=acc.user, request=request, session_ref=acc.session.ref,
                 target_type="document", target_id=acc.doc_id, grant_id=grant["id"],
                 details={"user_id": str(user_id), "role": grant["role"]})
    return {"ok": True, "rotation_required": rotate}


@app.get("/api/documents/{doc_id}/history")
def document_history(acc: Access = Depends(doc_access("history"))):
    with connect() as conn:
        rows = conn.execute(
            """SELECT a.seq, a.ts, a.action, a.outcome, a.details, a.grant_id, u.email AS actor_email
               FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id
               WHERE a.target_id = ? ORDER BY a.seq""", (str(acc.doc_id),)).fetchall()
    return [{**r, "ts": r["ts"].isoformat(), "grant_id": str(r["grant_id"]) if r["grant_id"] else None} for r in rows]


# ---------- administration (Part 1, Q5.3 and Q5.4) ----------

def require_admin_mfa(request: Request, s: Session = Depends(require_admin)) -> Session:
    if mfa_required(s.user) and not s.user["mfa_enabled"]:
        raise HTTPException(403, "Set up two-factor authentication before using administrator functions")
    return s


@app.get("/api/admin/users")
def admin_users(s: Session = Depends(require_admin_mfa)):
    with connect() as conn:
        rows = conn.execute(
            """SELECT u.id, u.email, u.role, u.status, u.mfa_enabled, u.created_at, u.locked_until,
                      (SELECT count(*) FROM sessions x WHERE x.user_id = u.id) AS sessions
               FROM users u ORDER BY u.created_at""").fetchall()
    return [{**r, "id": str(r["id"]), "mfa_enabled": bool(r["mfa_enabled"]), "created_at": r["created_at"].isoformat(),
             "locked_until": r["locked_until"].isoformat() if r["locked_until"] else None} for r in rows]


class StatusIn(Strict):
    status: Literal["active", "disabled"]


class RoleIn(Strict):
    role: Literal["admin", "user"]


def _not_self(s: Session, user_id, request, action):
    if str(user_id) == s.user["id"]:
        audit.record("ACCESS_DENIED", "deny", actor=s.user, request=request, session_ref=s.ref,
                     target_type="user", target_id=user_id, details={"action": action, "reason": "self_action"})
        raise HTTPException(403, "Administrators cannot change their own account; ask another administrator")


@app.post("/api/admin/users/{user_id}/status")
def admin_set_status(user_id: uuid.UUID, body: StatusIn, request: Request, s: Session = Depends(require_admin_mfa)):
    _not_self(s, user_id, request, "set_status")
    with connect() as conn:
        u = conn.execute("UPDATE users SET status=? WHERE id=? RETURNING *", (body.status, user_id)).fetchone()
        if u is None:
            raise HTTPException(404, "No such user")
        if body.status == "disabled":
            revoke_sessions(conn, user_id)
    audit.record("USER_ACTIVATED" if body.status == "active" else "USER_DISABLED", "success", actor=s.user,
                 request=request, session_ref=s.ref, target_type="user", target_id=user_id, details={"email": u["email"]})
    return {"ok": True}


@app.post("/api/admin/users/{user_id}/role")
def admin_set_role(user_id: uuid.UUID, body: RoleIn, request: Request, s: Session = Depends(require_admin_mfa)):
    _not_self(s, user_id, request, "set_role")
    with connect() as conn:
        u = conn.execute("UPDATE users SET role=? WHERE id=? RETURNING *", (body.role, user_id)).fetchone()
        if u is None:
            raise HTTPException(404, "No such user")
        revoke_sessions(conn, user_id)  # new role takes effect at the next login
    audit.record("ROLE_CHANGED", "success", actor=s.user, request=request, session_ref=s.ref, target_type="user",
                 target_id=user_id, details={"email": u["email"], "role": body.role})
    return {"ok": True}


@app.post("/api/admin/users/{user_id}/revoke-sessions")
def admin_revoke_sessions(user_id: uuid.UUID, request: Request, s: Session = Depends(require_admin_mfa)):
    with connect() as conn:
        revoke_sessions(conn, user_id)
    audit.record("SESSIONS_REVOKED", "success", actor=s.user, request=request, session_ref=s.ref,
                 target_type="user", target_id=user_id)
    return {"ok": True}


@app.get("/api/admin/audit")
def admin_audit(s: Session = Depends(require_admin_mfa), actor: Optional[str] = None, target: Optional[str] = None,
                action: Optional[str] = None, outcome: Optional[str] = None, ip: Optional[str] = None,
                since: Optional[datetime] = None, until: Optional[datetime] = None,
                limit: int = Query(200, le=1000)):
    where, args = [], []
    for column, value in (("u.email", actor), ("a.target_id", target), ("a.action", action),
                          ("a.outcome", outcome), ("a.source_ip", ip)):
        if value:
            where.append(f"{column} = ?")
            args.append(value.lower() if column == "u.email" else value)
    if since:
        where.append("a.ts >= ?"); args.append(since)
    if until:
        where.append("a.ts <= ?"); args.append(until)
    sql = ("SELECT a.seq, a.ts, a.action, a.outcome, a.target_type, a.target_id, a.grant_id, a.source_ip, "
           "a.session_ref, a.details, u.email AS actor_email, a.actor_role FROM audit_log a "
           "LEFT JOIN users u ON u.id = a.actor_id" + (" WHERE " + " AND ".join(where) if where else "")
           + " ORDER BY a.seq DESC LIMIT ?")
    with connect() as conn:
        rows = conn.execute(sql, (*args, limit)).fetchall()
    return [{**r, "ts": r["ts"].isoformat(), "grant_id": str(r["grant_id"]) if r["grant_id"] else None} for r in rows]


@app.post("/api/admin/audit/verify")
def admin_verify_audit(request: Request, s: Session = Depends(require_admin_mfa)):
    result = audit.verify()
    audit.record("AUDIT_VERIFY_RUN", "success" if result["ok"] else "error", actor=s.user, request=request,
                 session_ref=s.ref, details={"ok": result["ok"], "first_bad_seq": result["first_bad_seq"]})
    if not result["ok"]:
        audit.record("AUDIT_CHAIN_BROKEN", "error", actor=s.user, request=request, session_ref=s.ref,
                     details={"problems": result["problems"][:20]})
    return result


@app.post("/api/admin/audit/checkpoint")
def admin_checkpoint(s: Session = Depends(require_admin_mfa)):
    cp = audit.checkpoint_now()
    return {"seq": cp["seq"] if cp else None}


@app.post("/api/admin/integrity-scan")
def admin_integrity_scan(request: Request, s: Session = Depends(require_admin_mfa)):
    """Checks every stored blob against its SHA-256, without decrypting anything."""
    with connect() as conn:
        rows = conn.execute("SELECT doc_id, version, blob_id, ciphertext_sha256 FROM document_versions").fetchall()
    bad = []
    for r in rows:
        path = _blob_path(r["blob_id"])
        if not path.exists() or hashlib.sha256(path.read_bytes()).digest() != bytes(r["ciphertext_sha256"]):
            bad.append({"doc_id": str(r["doc_id"]), "version": r["version"], "missing": not path.exists()})
            audit.record("INTEGRITY_FAILURE", "error", actor=s.user, request=request, session_ref=s.ref,
                         target_type="document", target_id=r["doc_id"],
                         details={"version": r["version"], "where": "scan", "blob_missing": not path.exists()})
    audit.record("INTEGRITY_SCAN_RUN", "success" if not bad else "error", actor=s.user, request=request,
                 session_ref=s.ref, details={"checked": len(rows), "failed": len(bad)})
    return {"checked": len(rows), "failed": bad}


@app.get("/api/admin/alerts")
def admin_alerts(s: Session = Depends(require_admin_mfa)):
    """Rule-based detection (Part 1, Q5.5). Thresholds are settings. Computed in Python over the log."""
    with connect() as conn:
        rows = conn.execute("""SELECT a.seq, a.ts, a.actor_id, a.action, a.target_id, a.source_ip, a.details,
                                      u.email AS actor_email
                               FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id ORDER BY a.seq""").fetchall()
        owners = {r["id"]: r["owner_id"] for r in conn.execute("SELECT id, owner_id FROM documents").fetchall()}
    reason = lambda r: (r["details"] or {}).get("reason")
    iso = lambda r: r["ts"].isoformat()

    def bursts(selected, n, minutes):
        """Per user: the most events inside any window of `minutes`; reported when it reaches n."""
        out, by_actor = [], {}
        for r in selected:
            by_actor.setdefault(r["actor_email"], []).append(r["ts"])
        for email, times in by_actor.items():
            best, first_hit, lo = 0, None, 0
            for hi, t in enumerate(times):
                while t - times[lo] > timedelta(minutes=minutes):
                    lo += 1
                best = max(best, hi - lo + 1)
                if first_hit is None and hi - lo + 1 >= n:
                    first_hit = t
            if first_hit:
                out.append({"actor_email": email, "first_seen": first_hit.isoformat(), "count": best})
        return out

    deny_n, deny_min = settings.alert_denials
    dl_n, dl_min = settings.alert_downloads
    night_from, night_to = settings.late_night_hours
    tz = ZoneInfo(settings.local_timezone)
    logins = [r for r in rows if r["action"] == "LOGIN_SUCCESS" and r["actor_id"]]
    failures = [r for r in rows if r["action"] == "LOGIN_FAILURE" and r["actor_id"]]
    seen_ips, new_ip = {}, []
    for r in logins:
        ips = seen_ips.setdefault(r["actor_id"], set())
        if ips and r["source_ip"] not in ips:
            new_ip.append({"actor_email": r["actor_email"], "ts": iso(r), "source_ip": r["source_ip"]})
        ips.add(r["source_ip"])
    return {
        # only probing for documents the user has no grant for; a viewer refused an edit is not guessing ids
        "id_enumeration": bursts([r for r in rows if r["action"] == "ACCESS_DENIED"
                                  and reason(r) in ("no_grant", "bad_id")], deny_n, deny_min),
        "bulk_download": bursts([r for r in rows if r["action"] == "DOCUMENT_DOWNLOADED"], dl_n, dl_min),
        "access_after_revocation": [{"actor_email": r["actor_email"], "ts": iso(r), "target_id": r["target_id"]}
                                    for r in rows if r["action"] == "ACCESS_DENIED"
                                    and reason(r) in ("revoked", "expired")],
        "login_after_failures": [{"actor_email": r["actor_email"], "ts": iso(r), "source_ip": r["source_ip"]}
                                 for r in logins if sum(1 for f in failures if f["actor_id"] == r["actor_id"]
                                                        and r["ts"] - timedelta(minutes=15) <= f["ts"] <= r["ts"]) >= 3],
        "new_ip_login": new_ip,
        "late_night_access": [{"actor_email": r["actor_email"], "ts": iso(r), "target_id": r["target_id"]}
                              for r in rows if r["action"] == "DOCUMENT_DOWNLOADED"
                              and r["actor_id"] != owners.get(r["target_id"])
                              and night_from <= r["ts"].astimezone(tz).hour < night_to],
        "tampering": [{"actor_email": r["actor_email"], "ts": iso(r), "action": r["action"],
                       "target_id": r["target_id"], "details": r["details"]} for r in rows
                      if r["action"] in ("INTEGRITY_FAILURE", "SIGNATURE_INVALID", "AUDIT_CHAIN_BROKEN")],
        "admin_self_action": [{"actor_email": r["actor_email"], "ts": iso(r), "details": r["details"]}
                              for r in rows if r["action"] == "ACCESS_DENIED" and reason(r) == "self_action"],
    }


# ---------- static client with Subresource Integrity ----------

def _sri(path: Path) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(path.read_bytes()).digest()).decode()


@app.get("/", response_class=HTMLResponse)
def index():
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    for name in re.findall(r"\{\{SRI:([\w./-]+)\}\}", html):
        html = html.replace("{{SRI:" + name + "}}", _sri(STATIC_DIR / name))
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
