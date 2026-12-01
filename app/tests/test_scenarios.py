"""The seven Part 3 attack scenarios, as ExamVault stories (Part 1, section 6).
Each test is one controlled attack against our own application with test data only."""
import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import sqlite3
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from server.config import settings
from tests.conftest import audit_rows, drop_audit_triggers, insider
from tests.evclient import b64, sign_raw, signed_message, unb64, wrap_dek

PAPER = b"%PDF-1.7 CS3002 Final - Q1: Explain the difference between DAC and RBAC."
NAME = "CS3002_Final_SetB_AnswerKey.pdf"


def paper(teacher, content=PAPER, name=NAME):
    doc = teacher.create_document()
    teacher.upload(doc, 1, content, name=name)
    return doc


# ---------- Scenario 1: unauthorised document access ----------

def test_s1_ta_cannot_open_paper_never_shared(exam):
    teacher, ta = exam["teacher"], exam["ta"]
    doc = paper(teacher)
    assert ta.get(f"/api/documents/{doc}").status_code == 404
    assert ta.get(f"/api/documents/{doc}/versions/1/content").status_code == 404
    assert doc not in [d["id"] for d in ta.get("/api/documents").json()]
    denied = audit_rows("ACCESS_DENIED")
    assert {d["details"]["reason"] for d in denied} == {"no_grant"}
    assert all(d["target_id"] == doc for d in denied)


# ---------- Scenario 2: identifier manipulation (IDOR) ----------

def test_s2_changing_the_id_in_the_request_reveals_nothing(exam):
    teacher, ta, admin = exam["teacher"], exam["ta"], exam["admin"]
    secret_doc = paper(teacher)
    ta_doc = paper(ta, b"TA's own grading notes", "notes.txt")
    assert ta.get(f"/api/documents/{ta_doc}").status_code == 200

    # Swap the TA's own id for the teacher's id on every document route.
    attempts = [
        ("get", f"/api/documents/{secret_doc}", {}),
        ("get", f"/api/documents/{secret_doc}/versions/1/content", {}),
        ("get", f"/api/documents/{secret_doc}/members", {}),
        ("get", f"/api/documents/{secret_doc}/history", {}),
        ("delete", f"/api/documents/{secret_doc}", {}),
        ("delete", f"/api/documents/{secret_doc}/shares/{teacher.id}", {}),
        ("post", f"/api/documents/{secret_doc}/shares",
         {"json": {"user_id": ta.id, "role": "viewer", "wrapped_keys": {}}}),
        ("post", f"/api/documents/{secret_doc}/versions",
         {"files": {"file": ("x", b"0" * 32)}, "data": {"meta": "{}"}}),
    ]
    for method, url, kw in attempts:
        r = getattr(ta, method)(url, **kw)
        assert r.status_code == 404, (url, r.status_code)

    # A forbidden document and a document that does not exist give the same answer.
    forbidden = ta.get(f"/api/documents/{secret_doc}")
    missing = ta.get(f"/api/documents/{uuid.uuid4()}")
    assert (forbidden.status_code, forbidden.json()) == (missing.status_code, missing.json())

    # The probing shows up as an enumeration alert for the investigator.
    alerts = admin.get("/api/admin/alerts").json()
    assert "ta@uni.edu" in [a["actor_email"] for a in alerts["id_enumeration"]]
    # The teacher's paper is unchanged.
    assert teacher.download(secret_doc)[0] == PAPER


# ---------- Scenario 3: storage exposure ----------

def test_s3_stolen_disk_and_database_show_no_paper_content(exam):
    teacher, hod = exam["teacher"], exam["hod"]
    doc = paper(teacher)
    teacher.share(doc, hod, role="editor")

    blobs = [p for p in settings.blob_dir.rglob("*") if p.is_file()]
    assert len(blobs) == 1
    stolen = blobs[0].read_bytes()
    assert PAPER not in stolen and b"CS3002" not in stolen and NAME.encode() not in stolen
    uuid.UUID(blobs[0].name)                      # the file name is a random UUID, not the paper's name

    with insider() as conn:                     # a full database dump
        dump = json.dumps([dict(r) for t in ("users", "documents", "document_versions", "document_keys", "acl")
                           for r in conn.execute(f"SELECT * FROM {t}").fetchall()], default=lambda b: bytes(b).hex()
                          if isinstance(b, (bytes, memoryview)) else str(b))
    for secret in (PAPER, NAME.encode(), b"CS3002", teacher.password.encode()):
        assert secret.hex() not in dump and secret.decode() not in dump

    # What the thief CAN learn: sizes, timestamps, who shares with whom (Part 1, Q1.5).
    with insider() as conn:
        row = conn.execute("SELECT size FROM document_versions").fetchone()
    assert row["size"] == len(PAPER) + 16          # ciphertext = plaintext + 16-byte GCM tag


# ---------- Scenario 4: document modification outside the application ----------

def test_s4a_edited_file_on_disk_is_detected(exam):
    teacher, admin = exam["teacher"], exam["admin"]
    doc = paper(teacher)
    blob = next(p for p in settings.blob_dir.rglob("*") if p.is_file())
    data = bytearray(blob.read_bytes())
    data[40] ^= 0x01                               # change one bit of one question
    blob.write_bytes(bytes(data))

    r = teacher.get(f"/api/documents/{doc}/versions/1/content")
    assert r.status_code == 409 and "Integrity check failed" in r.json()["detail"]
    scan = admin.post("/api/admin/integrity-scan").json()
    assert scan["failed"] == [{"doc_id": doc, "version": 1, "missing": False}]
    assert len(audit_rows("INTEGRITY_FAILURE")) == 2


def test_s4b_insider_swaps_in_a_forged_paper_and_the_signature_catches_it(exam):
    """An insider with database AND storage write access replaces the paper with a forged one,
    encrypted correctly for the HOD and with the hash updated. Only the signature exposes it."""
    teacher, hod = exam["teacher"], exam["hod"]
    doc = paper(teacher)
    teacher.share(doc, hod, role="editor")

    forged = b"%PDF-1.7 CS3002 Final - Q1: (leaked easy question)"
    dek, nonce, meta_iv = os.urandom(32), os.urandom(12), os.urandom(12)
    ct = AESGCM(dek).encrypt(nonce, forged, f"{doc}|1".encode())
    enc_meta = meta_iv + AESGCM(dek).encrypt(meta_iv, b'{"name": "x.pdf", "type": "application/pdf"}',
                                             f"{doc}|1|meta".encode())
    from cryptography.hazmat.primitives.asymmetric import ec
    insider_key = ec.generate_private_key(ec.SECP256R1())     # the insider cannot sign as the teacher
    sig = sign_raw(insider_key, signed_message(doc, 1, hashlib.sha256(ct).digest(), enc_meta, nonce))
    with insider() as conn:
        v = conn.execute("SELECT blob_id FROM document_versions WHERE doc_id=?", (doc,)).fetchone()
        conn.execute("UPDATE document_versions SET ciphertext_sha256=?, nonce=?, enc_metadata=?, signature=?, size=? "
                     "WHERE doc_id=?", (hashlib.sha256(ct).digest(), nonce, enc_meta, sig, len(ct), doc))
        conn.execute("UPDATE document_keys SET wrapped_dek=? WHERE doc_id=? AND user_id=?",
                     (wrap_dek(dek, hod.enc_pub), doc, hod.id))
    blob = next(p for p in settings.blob_dir.rglob("*") if p.name == str(v["blob_id"]))
    blob.write_bytes(ct)

    # The server's hash check passes (the insider updated the hash) ...
    assert hod.get(f"/api/documents/{doc}/versions/1/content").status_code == 200
    # ... but the HOD's client refuses: the signature does not verify with the teacher's key.
    with pytest.raises(InvalidSignature):
        hod.download(doc)
    assert hod.post(f"/api/documents/{doc}/integrity-report",
                    json={"version": 1, "problem": "signature_invalid"}).status_code == 200
    assert audit_rows("SIGNATURE_INVALID")


def test_s4c_upload_with_a_signature_that_does_not_match_is_rejected(exam):
    teacher = exam["teacher"]
    doc = teacher.create_document()
    ct, meta = teacher.encrypt_version(doc, 1, PAPER, NAME, teacher.members(doc))
    r = teacher.post(f"/api/documents/{doc}/versions", files={"file": ("b", ct + b"extra")},
                     data={"meta": json.dumps(meta)})
    assert r.status_code == 400 and "Signature" in r.json()["detail"]


# ---------- Scenario 5: privilege misuse ----------

def test_s5_roles_cannot_go_beyond_their_permissions(exam):
    teacher, hod, printer, admin, ta = exam["teacher"], exam["hod"], exam["printer"], exam["admin"], exam["ta"]
    doc = paper(teacher)
    teacher.share(doc, hod, role="editor")
    teacher.share(doc, printer, role="viewer")

    # Print office (viewer): read only.
    printer.upload(doc, 2, b"changed by print office", members=[], expect=403)
    assert printer.post(f"/api/documents/{doc}/shares",
                        json={"user_id": ta.id, "role": "viewer", "wrapped_keys": {}}).status_code == 403
    assert printer.delete(f"/api/documents/{doc}/shares/{hod.id}").status_code == 403
    assert printer.delete(f"/api/documents/{doc}").status_code == 403
    assert printer.get(f"/api/documents/{doc}/members").status_code == 403

    # HOD (editor): can upload, cannot share, revoke or delete.
    assert hod.post(f"/api/documents/{doc}/shares",
                    json={"user_id": ta.id, "role": "viewer", "wrapped_keys": {}}).status_code == 403
    assert hod.delete(f"/api/documents/{doc}").status_code == 403
    assert hod.delete(f"/api/documents/{doc}/shares/{printer.id}").status_code == 403

    # Nobody can grant "owner" through sharing.
    assert teacher.post(f"/api/documents/{doc}/shares",
                        json={"user_id": ta.id, "role": "owner", "wrapped_keys": {}}).status_code == 422

    # IT admin: manages accounts, but has no document role and no key.
    assert admin.get(f"/api/documents/{doc}").status_code == 404
    with insider() as conn:
        keys_for_admin = conn.execute("SELECT count(*) AS n FROM document_keys WHERE user_id=?", (admin.id,)).fetchone()
    assert keys_for_admin["n"] == 0
    # Even an admin who edits the ACL table directly gets ciphertext only: no wrapped key exists for them.
    with insider() as conn:
        conn.execute("INSERT INTO acl (id, doc_id, user_id, role, granted_by, created_at) "
                     "VALUES (?,?,?,'viewer',?,?)", (str(uuid.uuid4()), doc, admin.id, admin.id, datetime.now(timezone.utc)))
    assert admin.get(f"/api/documents/{doc}").json()["versions"] == []
    assert admin.get(f"/api/documents/{doc}/versions/1/content").status_code == 404

    # A normal user cannot use administrator functions, and cannot make themselves admin.
    assert ta.get("/api/admin/users").status_code == 403
    assert ta.post("/api/register", json={"email": "x@uni.edu", "role": "admin"}).status_code == 422
    reasons = {r["details"].get("reason") for r in audit_rows("ACCESS_DENIED")}
    assert {"role_insufficient", "not_admin"} <= reasons


# ---------- Scenario 6: permission revocation ----------

def test_s6_revoked_ta_loses_access_and_rotation_protects_new_versions(exam):
    teacher, ta, hod = exam["teacher"], exam["ta"], exam["hod"]
    doc = paper(teacher)
    teacher.share(doc, ta, role="viewer")
    teacher.share(doc, hod, role="editor")
    v1 = ta.get(f"/api/documents/{doc}").json()["versions"][0]
    kept_dek = ta.dek_for(v1)                      # a TA who saved the key from browser memory
    assert ta.download(doc)[0] == PAPER

    r = teacher.delete(f"/api/documents/{doc}/shares/{ta.id}")
    assert r.json() == {"ok": True, "rotation_required": True}
    assert ta.get(f"/api/documents/{doc}").status_code == 404
    assert ta.get(f"/api/documents/{doc}/versions/1/content").status_code == 404
    assert audit_rows("ACCESS_DENIED")[-1]["details"]["reason"] == "revoked"
    assert teacher.get(f"/api/documents/{doc}").json()["needs_rotation"] is True

    # Rotation: the teacher's client re-encrypts under a new key for the remaining members only.
    teacher.upload(doc, 2, PAPER)
    assert teacher.get(f"/api/documents/{doc}").json()["needs_rotation"] is False
    assert hod.download(doc)[0] == PAPER
    # Even with the new ciphertext from a storage leak, the TA's old key does not open it.
    with insider() as conn:
        v2 = conn.execute("SELECT blob_id, nonce FROM document_versions WHERE doc_id=? AND version=2", (doc,)).fetchone()
    ct2 = next(p for p in settings.blob_dir.rglob("*") if p.name == str(v2["blob_id"])).read_bytes()
    with pytest.raises(Exception):
        AESGCM(kept_dek).decrypt(bytes(v2["nonce"]), ct2, f"{doc}|2".encode())
    # Limitation (Part 1, L-4.1): the copy the TA already downloaded cannot be recalled.

    alerts = exam["admin"].get("/api/admin/alerts").json()
    assert "ta@uni.edu" in [a["actor_email"] for a in alerts["access_after_revocation"]]


def test_s6b_print_office_access_expires_after_exam_day(exam):
    teacher, printer = exam["teacher"], exam["printer"]
    doc = paper(teacher)
    teacher.share(doc, printer, role="viewer",
                  expires_at=(datetime.now(timezone.utc) + timedelta(days=1)).isoformat())
    assert printer.download(doc)[0] == PAPER
    with insider() as conn:   # simulate the clock passing the end of exam day
        conn.execute("UPDATE acl SET expires_at=? WHERE user_id=?",
                     (datetime.now(timezone.utc) - timedelta(minutes=1), printer.id))
    assert printer.get(f"/api/documents/{doc}").status_code == 404
    assert audit_rows("SHARE_EXPIRED")
    assert audit_rows("ACCESS_DENIED")[-1]["details"]["reason"] == "expired"
    assert teacher.get(f"/api/documents/{doc}").json()["needs_rotation"] is True


# ---------- Scenario 7: audit tampering ----------

def test_s7a_audit_records_cannot_be_changed_or_deleted_even_with_direct_file_access(exam):
    """SQLite has no database roles, so the append-only rule is enforced by triggers inside the file:
    they stop the application and anyone who opens the file with the sqlite3 tool."""
    with insider() as conn:
        for sql in ("UPDATE audit_log SET outcome='success'", "DELETE FROM audit_log", "DELETE FROM audit_log WHERE seq = 1"):
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                conn.execute(sql)
    assert len(audit_rows()) > 0


def test_s7b_rogue_admin_deletes_their_log_entry_and_verification_catches_it(exam):
    teacher, admin = exam["teacher"], exam["admin"]
    doc = paper(teacher)
    admin.get(f"/api/documents/{doc}")                  # the admin tries to open a paper: denied and logged
    assert admin.post("/api/admin/audit/verify").json()["ok"] is True
    evidence = audit_rows("ACCESS_DENIED")[-1]["seq"]

    with insider() as conn:                           # full database access, triggers switched off
        drop_audit_triggers(conn)
        conn.execute("DELETE FROM audit_log WHERE seq=?", (evidence,))
    result = admin.post("/api/admin/audit/verify").json()
    assert result["ok"] is False and result["first_bad_seq"] == evidence
    assert any("missing" in p for p in result["problems"])
    assert audit_rows("AUDIT_CHAIN_BROKEN")


def test_s7c_editing_a_record_is_detected(exam):
    exam["teacher"].login(password="wrong password", expect=401)
    row = audit_rows("LOGIN_FAILURE")[-1]
    with insider() as conn:
        drop_audit_triggers(conn)
        conn.execute("UPDATE audit_log SET outcome='success' WHERE seq=?", (row["seq"],))
    result = exam["admin"].post("/api/admin/audit/verify").json()
    assert result["first_bad_seq"] == row["seq"]
    assert any("modified" in p for p in result["problems"])


def test_s7d_deleting_the_newest_records_is_caught_by_the_signed_checkpoint(exam):
    admin = exam["admin"]
    cp = admin.post("/api/admin/audit/checkpoint").json()["seq"]
    with insider() as conn:   # cut off the tail: the remaining chain is still internally consistent
        drop_audit_triggers(conn)
        conn.execute("DELETE FROM audit_log WHERE seq >= ?", (cp - 2,))
    result = admin.post("/api/admin/audit/verify").json()
    assert result["ok"] is False
    assert any("truncated" in p for p in result["problems"])


def test_s7e_deleting_the_newest_record_leaves_a_gap_once_anything_new_is_logged(exam):
    """Found in Part 3: record numbers used to be max(seq)+1, so a deleted newest record was silently
    reused. They now come from a sequence, so the gap stays visible."""
    exam["ta"].get(f"/api/documents/{uuid.uuid4()}")
    tail = audit_rows()[-1]["seq"]
    with insider() as conn:
        drop_audit_triggers(conn)
        conn.execute("DELETE FROM audit_log WHERE seq=?", (tail,))
    exam["ta"].get(f"/api/documents/{uuid.uuid4()}")          # anything new
    result = exam["admin"].post("/api/admin/audit/verify").json()
    assert f"records {tail}..{tail} are missing (deleted)" in result["problems"]
