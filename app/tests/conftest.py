"""Test setup. Every test gets a brand-new SQLite database file in a temporary folder, so tests
never touch the real data/examvault.db.

Tests use lighter Argon2 parameters so they run quickly; the real defaults are in server/config.py.
insider() plays the attacker who goes around the application: it opens the database file directly.
"""
import os
import shutil
import sqlite3
import tempfile
from pathlib import Path

TMP = Path(tempfile.mkdtemp(prefix="examvault-test-"))
DB = TMP / "test.db"
os.environ.update({
    "EV_DB_PATH": str(DB),
    "EV_COOKIE_SECURE": "false",
    "EV_CLIENT_KDF": '{"alg": "argon2id", "m_kib": 8192, "t": 1, "p": 1}',
    "EV_SERVER_AUTH_HASH": '{"m_kib": 8192, "t": 1, "p": 1}',
    "EV_IP_RATE_LIMIT_PER_MIN": "100000",
    "EV_BLOB_DIR": str(TMP / "blobs"),
    "EV_CHECKPOINT_FILE": str(TMP / "checkpoints.jsonl"),
    "EV_AUDIT_CHECKPOINT_EVERY": "10",
    "EV_ALERT_DENIALS": "5",
})

import pyotp  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from server import auth  # noqa: E402
from server.db import init_db  # noqa: E402
from server.main import app  # noqa: E402
from tests.evclient import User  # noqa: E402


class insider:
    """Direct access to the database file, bypassing ExamVault (an insider or a thief with the file).
    Usage: with insider() as conn: conn.execute(...). Commits each statement; closes at the end."""

    def __init__(self, path=DB):
        self.db = sqlite3.connect(path, detect_types=sqlite3.PARSE_DECLTYPES, isolation_level=None)
        self.db.row_factory = lambda c, r: {d[0]: v for d, v in zip(c.description, r)}

    def execute(self, sql, args=()):
        return self.db.execute(sql, args)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.db.close()


def drop_audit_triggers(conn):
    """What an attacker with write access to the file must do before changing audit records."""
    conn.execute("DROP TRIGGER IF EXISTS audit_no_update")
    conn.execute("DROP TRIGGER IF EXISTS audit_no_delete")


@pytest.fixture(autouse=True)
def clean_state():
    for suffix in ("", "-wal", "-shm"):
        Path(str(DB) + suffix).unlink(missing_ok=True)
    init_db(DB)
    shutil.rmtree(TMP / "blobs", ignore_errors=True)
    (TMP / "checkpoints.jsonl").unlink(missing_ok=True)
    auth._hits.clear()
    yield


@pytest.fixture
def new_user():
    def make(email, **kw):
        return User(TestClient(app), email, **kw)
    return make


def enable_mfa(user):
    secret = user.post("/api/mfa/setup").json()["secret"]
    assert user.post("/api/mfa/enable", json={"code": pyotp.TOTP(secret).now()}).status_code == 200
    user.totp_secret = secret
    return secret


@pytest.fixture
def exam(new_user):
    """The ExamVault cast: IT admin, teacher, HOD, TA, print office. All active and logged in."""
    admin = new_user("it.admin@uni.edu").register()
    admin.login()
    enable_mfa(admin)
    people = {"admin": admin}
    for key, email in (("teacher", "teacher@uni.edu"), ("hod", "hod@uni.edu"), ("ta", "ta@uni.edu"),
                       ("printer", "print.office@uni.edu")):
        u = new_user(email).register()
        uid = admin.get("/api/admin/users").json()
        uid = next(x["id"] for x in uid if x["email"] == email)
        assert admin.post(f"/api/admin/users/{uid}/status", json={"status": "active"}).status_code == 200
        u.login()
        people[key] = u
    return people


def audit_rows(action=None):
    with insider() as conn:
        if action:
            return conn.execute("SELECT * FROM audit_log WHERE action=? ORDER BY seq", (action,)).fetchall()
        return conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
