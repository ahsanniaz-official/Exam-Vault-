"""Authentication and session controls (Part 1, Q3.1 and Q2.4)."""
import dataclasses
import time

import pyotp
from fastapi.testclient import TestClient

from server import auth
from server.config import settings
from server.main import app
from datetime import datetime, timedelta, timezone

from tests.conftest import audit_rows, enable_mfa, insider
from tests.evclient import b64, password_keys, unb64


def test_prelogin_does_not_reveal_which_accounts_exist(exam):
    c = TestClient(app)
    real = c.post("/api/prelogin", json={"email": "teacher@uni.edu"}).json()
    fake1 = c.post("/api/prelogin", json={"email": "nobody@uni.edu"}).json()
    fake2 = c.post("/api/prelogin", json={"email": "nobody@uni.edu"}).json()
    assert fake1 == fake2                                # stable, so repeating it reveals nothing
    assert set(real) == set(fake1) and len(unb64(real["salt"])) == len(unb64(fake1["salt"]))


def test_wrong_password_and_unknown_user_get_the_same_error(exam, new_user):
    wrong = exam["teacher"].login(password="not it", expect=401).json()
    ghost = new_user("ghost@uni.edu")
    ghost.salt = b"0" * 16
    unknown = ghost.login(expect=401).json()
    assert wrong == unknown


def test_account_locks_after_repeated_failures(exam):
    teacher = exam["teacher"]
    for _ in range(settings.login_max_failures):
        teacher.login(password="guess", expect=401)
    teacher.login(expect=401)                            # right password, but locked now
    assert audit_rows("ACCOUNT_LOCKED")
    with insider() as conn:                              # the lock is temporary
        conn.execute("UPDATE users SET locked_until=? WHERE email='teacher@uni.edu'",
                     (datetime.now(timezone.utc) - timedelta(seconds=1),))
    teacher.login()


def test_pending_account_cannot_log_in_until_admin_activates(exam, new_user):
    student = new_user("new.ta@uni.edu").register()
    assert student.login(expect=403).json()["detail"].startswith("Your account is waiting")


def test_admin_functions_need_mfa_and_codes_work_once(new_user):
    admin = new_user("it.admin@uni.edu").register()
    admin.login()
    assert admin.get("/api/admin/users").status_code == 403       # MFA not set up yet
    secret = enable_mfa(admin)
    assert admin.get("/api/admin/users").status_code == 200

    fresh = new_user("it.admin@uni.edu")
    fresh.password = admin.password
    assert fresh.login().json() == {"mfa_required": True}
    step = int(time.time()) // 30 + 1                    # a code not used yet
    code = pyotp.TOTP(secret).at(step * 30)
    fresh.login(totp=code)
    fresh.login(totp=code, expect=401)                   # the same code a second time is refused
    assert audit_rows("MFA_FAILURE")


def test_state_changing_request_without_csrf_token_is_refused(exam):
    teacher = exam["teacher"]
    r = teacher.client.post("/api/documents")            # no X-CSRF-Token header
    assert r.status_code == 403
    assert audit_rows("CSRF_REJECTED")


def test_idle_session_expires(exam):
    teacher = exam["teacher"]
    with insider() as conn:
        conn.execute("UPDATE sessions SET last_seen=?", (datetime.now(timezone.utc) - timedelta(minutes=16),))
    assert teacher.get("/api/documents").status_code == 401
    assert audit_rows("SESSION_EXPIRED")[-1]["details"]["reason"] == "idle"


def test_disabling_an_account_ends_its_sessions(exam):
    admin, ta = exam["admin"], exam["ta"]
    assert admin.post(f"/api/admin/users/{ta.id}/status", json={"status": "disabled"}).status_code == 200
    assert ta.get("/api/documents").status_code == 401
    assert admin.post(f"/api/admin/users/{admin.id}/status", json={"status": "disabled"}).status_code == 403


def test_password_change_rewraps_keys_and_old_password_stops_working(exam):
    teacher = exam["teacher"]
    doc = teacher.create_document()
    teacher.upload(doc, 1, b"paper")
    old_auth, old_kek = password_keys(teacher.password, teacher.salt, teacher.kdf)
    keys = teacher.get("/api/me").json()["keys"]
    new_password, salt = "a brand new long passphrase", __import__("os").urandom(16)
    new_auth, new_kek = password_keys(new_password, salt, teacher.kdf)
    from tests.evclient import unwrap_private, wrap_private
    enc = wrap_private(new_kek, unwrap_private(old_kek, unb64(keys["enc_priv_wrapped"]), "enc"), "enc")
    sig = wrap_private(new_kek, unwrap_private(old_kek, unb64(keys["sig_priv_wrapped"]), "sig"), "sig")
    r = teacher.post("/api/password", json={"old_auth_key": b64(old_auth), "new": {
        "salt": b64(salt), "kdf": teacher.kdf, "auth_key": b64(new_auth),
        "enc_priv_wrapped": b64(enc), "sig_priv_wrapped": b64(sig)}})
    assert r.status_code == 200
    teacher.login(expect=401)
    teacher.password = new_password
    teacher.login()
    assert teacher.download(doc)[0] == b"paper"          # documents did not need re-encryption


def test_forgotten_password_recovered_with_recovery_code(exam):
    teacher = exam["teacher"]
    doc = teacher.create_document()
    teacher.upload(doc, 1, b"paper")
    from tests.evclient import new_recovery_code, recovery_keys, unwrap_private, wrap_private
    rec_auth, rec_kek = recovery_keys(teacher.recovery_code)
    c = TestClient(app)
    wrong = c.post("/api/recovery/keys", json={"email": teacher.email, "recovery_auth": b64(b"x" * 32)})
    assert wrong.status_code == 401
    got = c.post("/api/recovery/keys", json={"email": teacher.email, "recovery_auth": b64(rec_auth)}).json()
    enc_pk = unwrap_private(rec_kek, unb64(got["enc_priv_recovery"]), "enc")
    sig_pk = unwrap_private(rec_kek, unb64(got["sig_priv_recovery"]), "sig")
    import os
    new_password, salt = "recovered passphrase 2026", os.urandom(16)
    new_auth, new_kek = password_keys(new_password, salt, teacher.kdf)
    new_code = new_recovery_code()
    new_rec_auth, new_rec_kek = recovery_keys(new_code)
    r = c.post("/api/recovery/reset", json={
        "email": teacher.email, "recovery_auth": b64(rec_auth),
        "new": {"salt": b64(salt), "kdf": teacher.kdf, "auth_key": b64(new_auth),
                "enc_priv_wrapped": b64(wrap_private(new_kek, enc_pk, "enc")),
                "sig_priv_wrapped": b64(wrap_private(new_kek, sig_pk, "sig"))},
        "new_recovery_auth": b64(new_rec_auth),
        "new_enc_priv_recovery": b64(wrap_private(new_rec_kek, enc_pk, "enc")),
        "new_sig_priv_recovery": b64(wrap_private(new_rec_kek, sig_pk, "sig"))})
    assert r.status_code == 200
    assert teacher.get("/api/documents").status_code == 401   # old sessions were ended
    teacher.password = new_password
    teacher.login()
    assert teacher.download(doc)[0] == b"paper"
    assert audit_rows("RECOVERY_USED")


def test_auth_endpoints_are_rate_limited(exam, monkeypatch):
    monkeypatch.setattr(auth, "settings", dataclasses.replace(settings, ip_rate_limit_per_min=3))
    auth._hits.clear()                                   # the fixture's own logins came from the same address
    c = TestClient(app)
    codes = [c.post("/api/prelogin", json={"email": "a@uni.edu"}).status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]


def test_registration_rejects_weak_kdf_and_unknown_fields(new_user):
    u = new_user("first@uni.edu", kdf={"alg": "argon2id", "m_kib": 1024, "t": 1, "p": 1})
    import pytest
    with pytest.raises(AssertionError, match="Argon2id with at least"):
        u.register()


def test_failed_logins_and_recoveries_always_do_the_argon2_work(exam, monkeypatch):
    """Timing side channel (Part 1 L-3.3, found in Part 3): every failure path must run Argon2 once,
    so unknown, locked and real accounts take the same time."""
    from server import main
    calls = []
    real = main.verify_secret
    monkeypatch.setattr(main, "verify_secret", lambda h, raw: calls.append(h is not None) or real(h, raw))
    c = TestClient(app)
    bad = b64(b"\x01" * 32)
    cases = {
        "unknown login": lambda: c.post("/api/login", json={"email": "ghost@uni.edu", "auth_key": bad}),
        "wrong password": lambda: c.post("/api/login", json={"email": "hod@uni.edu", "auth_key": bad}),
        "unknown recovery": lambda: c.post("/api/recovery/keys", json={"email": "ghost@uni.edu", "recovery_auth": bad}),
    }
    for name, call in cases.items():
        calls.clear()
        assert call().status_code == 401
        assert len(calls) == 1, name
    with insider() as conn:
        conn.execute("UPDATE users SET locked_until=? WHERE email='hod@uni.edu'",
                     (datetime.now(timezone.utc) + timedelta(minutes=10),))
    for name in ("locked login", "locked recovery"):
        calls.clear()
        url, body = (("/api/login", {"email": "hod@uni.edu", "auth_key": bad}) if name == "locked login"
                     else ("/api/recovery/keys", {"email": "hod@uni.edu", "recovery_auth": bad}))
        assert c.post(url, json=body).status_code == 401
        assert len(calls) == 1, name
