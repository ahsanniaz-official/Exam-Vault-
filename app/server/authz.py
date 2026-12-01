"""The single authorisation point for documents (Part 1, Q3.2 to Q3.4).

Every route with {doc_id} in its path takes `Depends(doc_access("<action>"))`.
tests/test_authz_coverage.py fails if a document route forgets it.
"""
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request

from . import audit
from .auth import Session, require_session
from .config import settings
from .db import connect

# Permission matrix (Part 1, Q3.2). Deny unless the role is listed.
PERMISSIONS = {
    "view":     {"owner", "editor", "viewer"},
    "download": {"owner", "editor", "viewer"},
    "upload":   {"owner", "editor"},
    "members":  {"owner", "editor"},   # editors need members' public keys to wrap new versions
    "share":    {"owner"},
    "revoke":   {"owner"},
    "delete":   {"owner"},
    "history":  {"owner"},
    "rotate":   {"owner"},
}


@dataclass
class Access:
    session: Session
    doc_id: uuid.UUID
    grant: dict      # the acl row that allowed the action
    doc: dict

    @property
    def user(self):
        return self.session.user


def _deny(request, session, doc_id, action, reason, status=None):
    audit.record("ACCESS_DENIED", "deny", actor=session.user, request=request, session_ref=session.ref,
                 target_type="document", target_id=doc_id, details={"action": action, "reason": reason})
    # Same answer for "does not exist" and "not yours" (Part 1, Q3.3 step 3).
    raise HTTPException(status or settings.unauthorized_response, "Document not found"
                        if (status or settings.unauthorized_response) == 404 else "Not allowed")


def _expire_grant(row, request):
    """Lazy expiry: an expired share is removed the first time anyone touches it."""
    with connect() as conn:
        conn.execute("DELETE FROM document_keys WHERE doc_id=? AND user_id=?", (row["doc_id"], row["user_id"]))
        conn.execute("DELETE FROM acl WHERE id=?", (row["id"],))
        if settings.revocation_mode == "rotate":
            conn.execute("UPDATE documents SET needs_rotation=1 WHERE id=?", (row["doc_id"],))
    audit.record("SHARE_EXPIRED", "success", request=request, target_type="document", target_id=row["doc_id"],
                 grant_id=row["id"], details={"user_id": str(row["user_id"]), "role": row["role"]})


def _was_revoked(conn, doc_id, user_id):
    return conn.execute(
        """SELECT 1 FROM audit_log WHERE action='SHARE_REVOKED' AND target_id=?
           AND json_extract(details, '$.user_id')=? LIMIT 1""", (str(doc_id), str(user_id))).fetchone() is not None


def authorize(request: Request, session: Session, doc_id: str, action: str) -> Access:
    if action not in PERMISSIONS:
        raise ValueError(f"unknown action {action}")
    try:
        did = uuid.UUID(doc_id)
    except ValueError:
        _deny(request, session, doc_id, action, "bad_id")
    with connect() as conn:
        row = conn.execute(
            """SELECT a.*, d.owner_id, d.current_version, d.needs_rotation, d.created_at AS doc_created
               FROM documents d JOIN acl a ON a.doc_id = d.id
               WHERE d.id = ? AND a.user_id = ?""", (did, session.user["id"])).fetchone()
        revoked = row is None and _was_revoked(conn, did, session.user["id"])
    if row is None:
        _deny(request, session, did, action, "revoked" if revoked else "no_grant")
    if row["expires_at"] is not None and row["expires_at"] <= datetime.now(timezone.utc):
        _expire_grant(row, request)
        _deny(request, session, did, action, "expired")
    if row["role"] not in PERMISSIONS[action]:
        _deny(request, session, did, action, "role_insufficient", status=403)
    doc = {"id": did, "owner_id": row["owner_id"], "current_version": row["current_version"],
           "needs_rotation": row["needs_rotation"], "created_at": row["doc_created"]}
    return Access(session, did, row, doc)


def doc_access(action: str):
    def dependency(doc_id: str, request: Request, session: Session = Depends(require_session)) -> Access:
        return authorize(request, session, doc_id, action)
    dependency.authz_action = action  # read by the route-coverage test
    return dependency


def require_admin(request: Request, session: Session = Depends(require_session)) -> Session:
    if session.user["role"] != "admin":
        audit.record("ACCESS_DENIED", "deny", actor=session.user, request=request, session_ref=session.ref,
                     target_type="admin", target_id=request.url.path, details={"reason": "not_admin"})
        raise HTTPException(403, "Administrators only")
    return session
