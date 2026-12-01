"""Part 3 evidence: runs the seven attack scenarios against a fresh ExamVault server and saves
HTTP transcripts, database output and browser screenshots to ../report/evidence/.

Uses its own SQLite file and data folder (data/evidence_run), so demo data is never touched.
Controlled test data only, against our own application.

    python -m tools.capture_evidence        (needs Google Chrome and playwright)
"""
import hashlib
import json
import os
import shutil
import statistics
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
OUT = APP.parent / "report" / "evidence"
RUN = APP / "data" / "evidence_run"
PORT = 8766
BASE = f"http://127.0.0.1:{PORT}"
DB_FILE = RUN / "evidence.db"   # a separate SQLite file: the real data/examvault.db is never touched
SERVER_ENV = {
    "EV_DB_PATH": str(DB_FILE),
    "EV_COOKIE_SECURE": "false",
    # Lighter client Argon2 only to keep the run short; server-side hashing keeps its production values.
    "EV_CLIENT_KDF": '{"alg": "argon2id", "m_kib": 8192, "t": 1, "p": 1}',
    "EV_BLOB_DIR": str(RUN / "blobs"),
    "EV_CHECKPOINT_FILE": str(RUN / "audit_checkpoints.jsonl"),
    "EV_ALERT_DENIALS": "5",
    "EV_AUDIT_CHECKPOINT_EVERY": "1000",
    "EV_IP_RATE_LIMIT_PER_MIN": "100000",
}

import httpx  # noqa: E402
import sqlite3  # noqa: E402
import pyotp  # noqa: E402
from argon2.low_level import Type, hash_secret_raw  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

import server.db  # noqa: E402,F401  (registers the TIMESTAMP and JSON column converters)
from tests.evclient import User, b64, sign_raw, signed_message, unb64, wrap_dek  # noqa: E402

PASSWORD = "a long demo passphrase 2026"
RESULTS = []  # (scenario, check, expected, actual, ok)


# ---------- recording ----------

class Log:
    f = None
    on = False

    def open(self, name, title):
        if self.f:
            self.f.close()
        self.f = open(OUT / name, "w", encoding="utf-8")
        self.write(f"# {title}\n# ExamVault Part 3 evidence, {datetime.now():%Y-%m-%d %H:%M}. "
                   f"Own application, controlled test accounts and data.\n")

    def write(self, text=""):
        print(text, file=self.f, flush=True)

    def hook(self, actor):
        def on_response(r):
            if not self.on:
                return
            r.read()
            ctype = r.headers.get("content-type", "")
            body = r.text[:260] if "json" in ctype else f"<{len(r.content)} bytes, {ctype or 'no type'}>"
            path = r.request.url.raw_path.decode()
            self.write(f"[{actor}] {r.request.method} {path}  ->  {r.status_code}  {body}")
        return on_response


LOG = Log()


def check(scenario, what, expected, actual):
    ok = expected == actual
    RESULTS.append({"scenario": scenario, "check": what, "expected": str(expected), "actual": str(actual), "ok": ok})
    LOG.write(f"CHECK {'PASS' if ok else 'FAIL'}: {what}: expected {expected!r}, actual {actual!r}")
    return ok


def sql(query, args=(), drop_triggers=False):
    """Direct access to the database file, bypassing ExamVault (the insider or thief in the scenarios).
    drop_triggers=True does what such an attacker must do first to change audit records."""
    conn = sqlite3.connect(DB_FILE, detect_types=sqlite3.PARSE_DECLTYPES, isolation_level=None)
    conn.row_factory = lambda c, r: {d[0]: v for d, v in zip(c.description, r)}
    try:
        if drop_triggers:
            conn.execute("DROP TRIGGER IF EXISTS audit_no_update")
            conn.execute("DROP TRIGGER IF EXISTS audit_no_delete")
        cur = conn.execute(query, args)
        return cur.fetchall() if cur.description else []
    finally:
        conn.close()


def table(rows, cols=None):
    if not rows:
        LOG.write("(no rows)")
        return
    cols = cols or list(rows[0])
    fmt = lambda v: (bytes(v).hex()[:24] + "...") if isinstance(v, (bytes, memoryview)) else str(v)[:60]
    widths = [max(len(c), *(len(fmt(r[c])) for r in rows)) for c in cols]
    LOG.write("  ".join(c.ljust(w) for c, w in zip(cols, widths)))
    for r in rows:
        LOG.write("  ".join(fmt(r[c]).ljust(w) for c, w in zip(cols, widths)))


# ---------- people ----------

_last_step = 0


def fresh_code(secret):
    """TOTP codes work once (Part 1, Q3.1), so every login needs a code from a newer time step."""
    global _last_step
    while True:
        now = int(time.time()) // 30
        for step in (now, now + 1):
            if step > _last_step:
                _last_step = step
                return pyotp.TOTP(secret).at(step * 30)
        time.sleep(1)


def person(email, name):
    return User(httpx.Client(base_url=BASE, timeout=60, event_hooks={"response": [LOG.hook(name)]}),
                email, password=PASSWORD)


def ui_login(page, email, totp_secret=None):
    page.goto(BASE)
    page.fill("#form-login [name=email]", email)
    page.fill("#form-login [name=password]", PASSWORD)
    page.click("#form-login button[type=submit]")
    if totp_secret:
        page.wait_for_selector("#totp-row:not([hidden])")
        page.fill("#form-login [name=totp]", fresh_code(totp_secret))
        page.click("#form-login button[type=submit]")
    page.wait_for_selector("#view-docs:not([hidden])", timeout=60000)


def shot(page, name, top=True):
    if top:
        page.evaluate("window.scrollTo(0, 0)")
    page.screenshot(path=str(OUT / name))
    LOG.write(f"SCREENSHOT: evidence/{name}")


def flash_text(page, expect):
    """Waits for a message containing `expect` (an earlier message may still be on screen); returns what is shown."""
    try:
        page.wait_for_selector(f"#flash:not([hidden]) >> text={expect}", timeout=60000)
    except Exception:
        pass
    return page.text_content("#flash") or ""


def open_doc(page, name):
    page.click("#btn-doc-back") if page.is_visible("#btn-doc-back") else None
    page.wait_for_selector(f"#doc-rows >> text={name}", timeout=30000)
    page.click(f"#doc-rows >> text={name}")
    page.wait_for_selector("#view-doc:not([hidden])")


def admin_panel(page):
    if page.is_visible("#btn-doc-back"):
        page.click("#btn-doc-back")
    page.click("#tab-admin")
    page.wait_for_selector("#panel-admin:not([hidden])")


# ---------- main ----------

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.iterdir():   # clear the previous run (the folder itself may be open in Explorer)
        old.unlink()
    shutil.rmtree(RUN, ignore_errors=True)
    RUN.mkdir(parents=True, exist_ok=True)   # fresh database file; the server creates the tables on start
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "server.main:app", "--port", str(PORT)], cwd=APP,
                              env={**os.environ, **SERVER_ENV}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            try:
                httpx.get(BASE + "/api/config")
                break
            except httpx.HTTPError:
                time.sleep(0.5)
        with sync_playwright() as pw:
            browser = pw.chromium.launch(channel="chrome", headless=True)
            run_all(browser)
            browser.close()
    finally:
        server.terminate()
        if LOG.f:
            LOG.f.close()
    (OUT / "results.json").write_text(json.dumps(RESULTS, indent=1), encoding="utf-8")
    failed = [r for r in RESULTS if not r["ok"]]
    print(f"{len(RESULTS)} checks, {len(failed)} failed")
    for r in failed:
        print("FAILED:", r)


def run_all(browser):
    # ----- setup: the ExamVault cast -----
    LOG.open("00_setup.txt", "Setup: test accounts and the exam paper")
    admin = person("it.admin@examvault.test", "admin").register()
    admin.login()
    admin_secret = admin.post("/api/mfa/setup").json()["secret"]
    admin.post("/api/mfa/enable", json={"code": fresh_code(admin_secret)}).raise_for_status()
    people = {"admin": admin}
    for key, email in (("teacher", "dr.teacher@examvault.test"), ("hod", "hod.cs@examvault.test"),
                       ("ta", "ta.ali@examvault.test"), ("printer", "print.office@examvault.test")):
        u = person(email, key).register()
        uid = next(x["id"] for x in admin.get("/api/admin/users").json() if x["email"] == email)
        admin.post(f"/api/admin/users/{uid}/status", json={"status": "active"}).raise_for_status()
        u.login()
        people[key] = u
    teacher, hod, ta, printer = people["teacher"], people["hod"], people["ta"], people["printer"]
    PAPER = (b"CS3002 Information Security - Final Exam, Fall 2026 (Set A)\n"
             b"Q1. Explain why AES-GCM is called authenticated encryption. (10)\n")
    NAME = "CS3002_Final_Fall2026_SetA.pdf"
    paper = teacher.create_document()
    teacher.upload(paper, 1, PAPER, name=NAME)
    teacher.share(paper, hod, role="editor")
    teacher.share(paper, printer, role="viewer",
                  expires_at=(datetime.now(timezone.utc) + timedelta(days=1)).isoformat())
    notes = ta.create_document()
    ta.upload(notes, 1, b"TA grading notes for CS3002 assignment 2", name="TA_grading_notes.txt")
    table(sql("SELECT email, role, status, mfa_enabled FROM users ORDER BY created_at"))
    table(sql("""SELECT u.email, a.role, a.expires_at FROM acl a JOIN users u ON u.id = a.user_id
                 WHERE a.doc_id = ? ORDER BY a.created_at""", (paper,)))
    LOG.write(f"Exam paper document id: {paper}\nTA's own document id: {notes}")
    LOG.on = True

    # ----- Scenario 1 -----
    LOG.open("s1_unauthorized_access.txt", "Scenario 1: a TA tries to open the exam paper that was never shared")
    r_list = ta.get("/api/documents").json()
    r_meta = ta.get(f"/api/documents/{paper}")
    r_content = ta.get(f"/api/documents/{paper}/versions/1/content")
    check(1, "TA's document list contains the paper", False, paper in [d["id"] for d in r_list])
    check(1, "metadata request status", 404, r_meta.status_code)
    check(1, "ciphertext request status", 404, r_content.status_code)
    LOG.write("\nAudit records for the attempts:")
    table(sql("""SELECT seq, ts, action, outcome, target_id, details FROM audit_log
                 WHERE action='ACCESS_DENIED' ORDER BY seq"""))
    ta_page = browser.new_context(accept_downloads=True).new_page()
    ui_login(ta_page, ta.email)
    ta_page.wait_for_selector("#doc-rows >> text=TA_grading_notes.txt")
    check(1, "paper listed in the TA's browser", False, ta_page.is_visible(f"#doc-rows >> text={NAME}"))
    shot(ta_page, "s1_ta_document_list.png")
    admin_page = browser.new_context(accept_downloads=True).new_page()
    ui_login(admin_page, admin.email, admin_secret)
    admin_panel(admin_page)
    admin_page.fill("[name=filter_action]", "ACCESS_DENIED")
    admin_page.click("#form-audit button[type=submit]")
    admin_page.wait_for_function("""() => { const rows = [...document.querySelectorAll('#audit-rows tr')];
        return rows.length > 0 && rows.every(r => r.children[3].textContent === 'ACCESS_DENIED'); }""")
    admin_page.evaluate("document.getElementById('form-audit').scrollIntoView({block: 'start'})")
    shot(admin_page, "s1_admin_audit_denied.png", top=False)
    rows = admin.get("/api/admin/audit", params={"action": "ACCESS_DENIED"}).json()
    check(1, "audit search for ACCESS_DENIED returns only those records", {"ACCESS_DENIED"}, {r["action"] for r in rows})

    # ----- Scenario 2 -----
    LOG.open("s2_identifier_manipulation.txt", "Scenario 2: the TA swaps their own document id for the paper's id")
    LOG.write("Own document first (allowed):")
    check(2, "own document", 200, ta.get(f"/api/documents/{notes}").status_code)
    LOG.write("\nSame requests with the exam paper's id:")
    attempts = [
        ("get", f"/api/documents/{paper}", {}),
        ("get", f"/api/documents/{paper}/versions/1/content", {}),
        ("get", f"/api/documents/{paper}/members", {}),
        ("get", f"/api/documents/{paper}/history", {}),
        ("post", f"/api/documents/{paper}/shares", {"json": {"user_id": ta.id, "role": "viewer", "wrapped_keys": {}}}),
        ("post", f"/api/documents/{paper}/versions", {"files": {"file": ("x", b"0" * 32)}, "data": {"meta": "{}"}}),
        ("delete", f"/api/documents/{paper}/shares/{teacher.id}", {}),
        ("delete", f"/api/documents/{paper}", {}),
    ]
    codes = [getattr(ta, m)(u, **kw).status_code for m, u, kw in attempts]
    check(2, "status of all 8 swapped-id requests", [404] * 8, codes)
    LOG.write("\nForbidden document vs. a document that does not exist:")
    forbidden = ta.get(f"/api/documents/{paper}")
    missing = ta.get(f"/api/documents/{uuid.uuid4()}")
    check(2, "forbidden and missing give identical answers", True,
          (forbidden.status_code, forbidden.text) == (missing.status_code, missing.text))
    for _ in range(4):
        ta.get(f"/api/documents/{uuid.uuid4()}")
    alerts = admin.get("/api/admin/alerts").json()
    LOG.write("\nid_enumeration alert: " + json.dumps(alerts["id_enumeration"]))
    check(2, "enumeration alert names the TA", True, ta.email in [a["actor_email"] for a in alerts["id_enumeration"]])
    admin_panel(admin_page)
    admin_page.click("#btn-alerts")
    admin_page.wait_for_selector("#admin-result:not([hidden])")
    admin_page.wait_for_selector("#admin-result >> text=ta.ali@examvault.test")
    shot(admin_page, "s2_admin_alerts.png")

    LOG.write("\nTiming side channels (Part 1 L-3.3): median of 25 requests (4 for login, to stay below the lockout), server Argon2 at production settings:")
    LOG.on = False

    def median_ms(fn, n=25):
        times = []
        for _ in range(n):
            t = time.perf_counter(); fn(); times.append((time.perf_counter() - t) * 1000)
        return statistics.median(times)
    c = httpx.Client(base_url=BASE, timeout=60)
    t_pre_real = median_ms(lambda: c.post("/api/prelogin", json={"email": teacher.email}))
    t_pre_fake = median_ms(lambda: c.post("/api/prelogin", json={"email": "nobody@examvault.test"}))
    bad_key = b64(b"\x01" * 32)
    unlock = lambda: sql("UPDATE users SET failed_logins=0, first_failure_at=NULL, locked_until=NULL")
    t_login_wrong = median_ms(lambda: c.post("/api/login", json={"email": hod.email, "auth_key": bad_key}), 4)
    unlock()
    t_login_ghost = median_ms(lambda: c.post("/api/login", json={"email": "ghost@examvault.test", "auth_key": bad_key}), 4)
    for _ in range(5):                                   # lock the HOD's account
        c.post("/api/login", json={"email": hod.email, "auth_key": bad_key})
    t_login_locked = median_ms(lambda: c.post("/api/login", json={"email": hod.email, "auth_key": bad_key}), 4)
    unlock()
    t_doc_forbidden = median_ms(lambda: ta.get(f"/api/documents/{paper}"))
    t_doc_missing = median_ms(lambda: ta.get(f"/api/documents/{uuid.uuid4()}"))
    LOG.on = True
    for label, a, b in (("prelogin: existing vs unknown email", t_pre_real, t_pre_fake),
                        ("login: wrong password vs unknown account", t_login_wrong, t_login_ghost),
                        ("login: locked account vs unknown account", t_login_locked, t_login_ghost),
                        ("document: forbidden vs non-existent id", t_doc_forbidden, t_doc_missing)):
        LOG.write(f"  {label:45} {a:7.1f} ms vs {b:7.1f} ms  (difference {abs(a - b):5.1f} ms)")

    # ----- Scenario 3 -----
    LOG.open("s3_storage_exposure.txt", "Scenario 3: the storage folder and the database are copied by an attacker")
    blobs = sorted(p for p in (RUN / "blobs").rglob("*") if p.is_file())
    LOG.write("Files in blob storage:")
    for p in blobs:
        LOG.write(f"  {p.relative_to(RUN / 'blobs')}  {p.stat().st_size} bytes")
    first = next(p for p in blobs if p.stat().st_size == len(PAPER) + 16)
    LOG.write(f"\nFirst 64 bytes of the exam paper's file (hex): {first.read_bytes()[:64].hex()}")
    stolen = b"".join(p.read_bytes() for p in blobs)
    for needle in (b"CS3002", b"AES-GCM", NAME.encode(), b"Final Exam"):
        check(3, f"{needle.decode()!r} found in the stolen files", False, needle in stolen)
    db_text = json.dumps([dict(r) for t in ("users", "documents", "document_versions", "document_keys", "acl", "audit_log")
                          for r in sql(f"SELECT * FROM {t}")], default=lambda v: bytes(v).hex()
                         if isinstance(v, (bytes, memoryview)) else str(v))
    for needle in ("CS3002", NAME, PASSWORD, "Final Exam"):
        check(3, f"{needle!r} found in a full database dump", False, needle in db_text or needle.encode().hex() in db_text)
    LOG.write("\nWhat the attacker CAN read from the database (metadata):")
    table(sql("""SELECT u.email AS owner, v.version, v.size, v.created_at, v.enc_metadata
                 FROM document_versions v JOIN documents d ON d.id = v.doc_id JOIN users u ON u.id = d.owner_id
                 ORDER BY v.created_at"""))
    LOG.write("\nSharing graph:")
    table(sql("""SELECT o.email AS owner, m.email AS member, a.role FROM acl a JOIN documents d ON d.id = a.doc_id
                 JOIN users o ON o.id = d.owner_id JOIN users m ON m.id = a.user_id ORDER BY o.email, a.role"""))
    LOG.write("\nStored credentials (no passwords; Argon2id verifier and encrypted private key):")
    table(sql("SELECT email, auth_hash, salt, enc_priv_wrapped FROM users WHERE email=?", (teacher.email,)))
    LOG.write("\nCost of offline password guessing against a stolen account (production client parameters):")
    t = time.perf_counter()
    for i in range(3):
        hash_secret_raw(f"guess{i}".encode(), os.urandom(16), time_cost=3, memory_cost=65536, parallelism=1,
                        hash_len=32, type=Type.ID)
    argon_ms = (time.perf_counter() - t) / 3 * 1000
    t = time.perf_counter()
    for i in range(200000):
        hashlib.sha256(b"guess%d" % i).digest()
    sha_per_s = 200000 / (time.perf_counter() - t)
    LOG.write(f"  Argon2id (64 MiB, t=3): {argon_ms:.0f} ms per guess, about {1000 / argon_ms:.1f} guesses per second per core")
    LOG.write(f"  For comparison, plain SHA-256: about {sha_per_s:,.0f} guesses per second per core "
              f"({sha_per_s / (1000 / argon_ms):,.0f} times faster)")
    LOG.write(f"  10,000-word dictionary against one account: about {10000 * argon_ms / 1000 / 60:.0f} minutes per core")

    # ----- Scenario 4 -----
    LOG.open("s4_document_modification.txt", "Scenario 4: the stored exam paper is changed outside ExamVault")
    v_row = sql("SELECT * FROM document_versions WHERE doc_id=? AND version=1", (paper,))[0]
    blob = RUN / "blobs" / str(v_row["blob_id"])[:2] / str(v_row["blob_id"])
    original = blob.read_bytes()
    hod_page = browser.new_context(accept_downloads=True).new_page()
    ui_login(hod_page, hod.email)
    open_doc(hod_page, NAME)
    with hod_page.expect_download():
        hod_page.click("text=Verify and download")
    msg = flash_text(hod_page, "Signature verified")
    check(4, "HOD downloads the genuine paper", True, msg.startswith("Signature verified"))
    shot(hod_page, "s4_0_genuine_download.png")

    LOG.write("\n4a. One bit of the stored file is flipped directly on disk.")
    data = bytearray(original); data[40] ^= 1; blob.write_bytes(bytes(data))
    teacher_page = browser.new_context(accept_downloads=True).new_page()
    ui_login(teacher_page, teacher.email)
    open_doc(teacher_page, NAME)
    teacher_page.click("text=Verify and download")
    msg = flash_text(teacher_page, "Integrity check failed")
    check(4, "download of the changed file", True, "Integrity check failed" in msg)
    shot(teacher_page, "s4a_tampered_download.png")
    check(4, "server status for the changed file", 409, teacher.get(f"/api/documents/{paper}/versions/1/content").status_code)
    admin_panel(admin_page)
    admin_page.click("#btn-scan")
    admin_page.wait_for_selector("#admin-result >> text=failed")
    shot(admin_page, "s4a_admin_integrity_scan.png")
    blob.write_bytes(original)

    LOG.write("\n4b. An insider with database AND storage write access swaps in a forged paper for the HOD,")
    LOG.write("    encrypted correctly for the HOD, with the stored hash updated, signed with the insider's own key.")
    k_row = sql("SELECT wrapped_dek FROM document_keys WHERE doc_id=? AND version=1 AND user_id=?", (paper, hod.id))[0]
    forged = b"CS3002 Final (Set A)\nQ1. (leaked easy question) What does AES stand for? (10)\n"
    dek, nonce, meta_iv = os.urandom(32), os.urandom(12), os.urandom(12)
    ct = AESGCM(dek).encrypt(nonce, forged, f"{paper}|1".encode())
    em = meta_iv + AESGCM(dek).encrypt(meta_iv, json.dumps({"name": NAME, "type": "application/pdf"}).encode(),
                                       f"{paper}|1|meta".encode())
    insider = ec.generate_private_key(ec.SECP256R1())
    sig = sign_raw(insider, signed_message(paper, 1, hashlib.sha256(ct).digest(), em, nonce))

    def plant(signature):
        sql("UPDATE document_versions SET ciphertext_sha256=?, nonce=?, enc_metadata=?, signature=?, size=? "
            "WHERE doc_id=? AND version=1", (hashlib.sha256(ct).digest(), nonce, em, signature, len(ct), paper))
        sql("UPDATE document_keys SET wrapped_dek=? WHERE doc_id=? AND version=1 AND user_id=?",
            (wrap_dek(dek, hod.enc_pub), paper, hod.id))
        blob.write_bytes(ct)
    plant(sig)
    check(4, "server-side hash check on the forged file (insider updated the hash)", 200,
          hod.get(f"/api/documents/{paper}/versions/1/content").status_code)
    open_doc(hod_page, NAME)
    hod_page.click("text=Verify and download")
    msg = flash_text(hod_page, "signature is not valid")
    check(4, "HOD's browser rejects the forged paper", True, "signature is not valid" in msg)
    shot(hod_page, "s4b_forged_paper_rejected.png")
    LOG.write("Client report recorded by the server:")
    table(sql("SELECT seq, action, outcome, details FROM audit_log WHERE action='SIGNATURE_INVALID' ORDER BY seq"))

    LOG.write("\n4c. Stronger insider: also replaces the teacher's public signing key in the users table.")
    orig_sig_pub = sql("SELECT sig_pub FROM users WHERE id=?", (teacher.id,))[0]["sig_pub"]
    insider_pub = insider.public_key().public_bytes(serialization.Encoding.DER,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo)
    sql("UPDATE users SET sig_pub=? WHERE id=?", (insider_pub, teacher.id))
    open_doc(hod_page, NAME)
    hod_page.click("text=Verify and download")
    msg = flash_text(hod_page, "has changed")
    check(4, "HOD's browser (teacher's key pinned earlier) warns that the key changed", True, "has changed" in msg)
    shot(hod_page, "s4c_key_change_warning.png")
    fresh_page = browser.new_context(accept_downloads=True).new_page()
    ui_login(fresh_page, hod.email)
    open_doc(fresh_page, NAME)
    with fresh_page.expect_download() as dl:
        fresh_page.click("text=Verify and download")
    msg = flash_text(fresh_page, "Signature verified")
    accepted = dl.value.path().read_bytes() == forged
    check(4, "LIMITATION: a browser that never pinned the teacher's key accepts the forgery", True, accepted)
    shot(fresh_page, "s4c_limitation_unpinned_browser.png")
    fresh_page.context.close()
    # Restore everything for the next scenarios.
    sql("UPDATE users SET sig_pub=? WHERE id=?", (orig_sig_pub, teacher.id))
    sql("UPDATE document_versions SET ciphertext_sha256=?, nonce=?, enc_metadata=?, signature=?, size=? "
        "WHERE doc_id=? AND version=1", (v_row["ciphertext_sha256"], v_row["nonce"], v_row["enc_metadata"],
                                          v_row["signature"], v_row["size"], paper))
    sql("UPDATE document_keys SET wrapped_dek=? WHERE doc_id=? AND version=1 AND user_id=?",
        (k_row["wrapped_dek"], paper, hod.id))
    blob.write_bytes(original)
    LOG.write("(original file, rows and key restored)")

    # ----- Scenario 5 -----
    LOG.open("s5_privilege_misuse.txt", "Scenario 5: users try operations beyond their role")
    LOG.write("Print office (viewer):")
    codes = [printer.upload(paper, 2, b"changed by print office", members=[], expect=403).status_code,
             printer.post(f"/api/documents/{paper}/shares",
                          json={"user_id": ta.id, "role": "viewer", "wrapped_keys": {}}).status_code,
             printer.delete(f"/api/documents/{paper}/shares/{hod.id}").status_code,
             printer.delete(f"/api/documents/{paper}").status_code,
             printer.get(f"/api/documents/{paper}/members").status_code]
    check(5, "viewer: upload, share, revoke, delete, member list", [403] * 5, codes)
    LOG.write("\nHOD (editor):")
    codes = [hod.post(f"/api/documents/{paper}/shares", json={"user_id": ta.id, "role": "viewer",
                                                               "wrapped_keys": {}}).status_code,
             hod.delete(f"/api/documents/{paper}/shares/{printer.id}").status_code,
             hod.delete(f"/api/documents/{paper}").status_code]
    check(5, "editor: share, revoke, delete", [403] * 3, codes)
    LOG.write("\nTeacher tries to grant the owner role:")
    check(5, "share with role=owner", 422, teacher.post(f"/api/documents/{paper}/shares", json={
        "user_id": ta.id, "role": "owner", "wrapped_keys": {}}).status_code)
    LOG.write("\nIT administrator tries to read the paper:")
    check(5, "admin opens the paper", 404, admin.get(f"/api/documents/{paper}").status_code)
    LOG.write("Administrator with database access adds themselves to the ACL directly:")
    sql("INSERT INTO acl (id, doc_id, user_id, role, granted_by, created_at) VALUES (?,?,?,'viewer',?,?)",
        (str(uuid.uuid4()), paper, admin.id, admin.id, datetime.now(timezone.utc)))
    info = admin.get(f"/api/documents/{paper}").json()
    check(5, "versions (with a key) visible to the admin", 0, len(info["versions"]))
    check(5, "admin downloads the ciphertext", 404, admin.get(f"/api/documents/{paper}/versions/1/content").status_code)
    sql("DELETE FROM acl WHERE doc_id=? AND user_id=?", (paper, admin.id))
    LOG.write("\nA normal user calls administrator functions or tries to register as admin:")
    check(5, "TA lists all users", 403, ta.get("/api/admin/users").status_code)
    check(5, "registration with an extra role field", 422,
          ta.client.post("/api/register", json={"email": "x@examvault.test", "role": "admin"}).status_code)
    LOG.write("\nAdministrator tries to change their own account:")
    check(5, "admin disables own account", 403,
          admin.post(f"/api/admin/users/{admin.id}/status", json={"status": "disabled"}).status_code)
    printer_page = browser.new_context(accept_downloads=True).new_page()
    ui_login(printer_page, printer.email)
    open_doc(printer_page, NAME)
    check(5, "viewer's page shows upload or sharing controls", False,
          printer_page.is_visible("#form-new-version") or printer_page.is_visible("#owner-tools"))
    shot(printer_page, "s5_print_office_view.png")

    # ----- Scenario 6 -----
    LOG.open("s6_permission_revocation.txt", "Scenario 6: a TA is removed from the course; the print office's access expires")
    teacher.share(paper, ta, role="viewer")
    v1 = ta.get(f"/api/documents/{paper}").json()["versions"][0]
    kept_dek = ta.dek_for(v1)
    check(6, "TA reads the paper while allowed", PAPER, ta.download(paper)[0])
    LOG.write("(The TA keeps a copy of the paper's key from browser memory.)")
    open_doc(teacher_page, NAME)
    teacher_page.click(f"#member-rows tr:has-text('{ta.email}') >> text=Remove access")
    teacher_page.wait_for_selector("#rotation-banner:not([hidden])")
    shot(teacher_page, "s6_revoked_rotation_banner.png")
    check(6, "TA opens the paper after removal", 404, ta.get(f"/api/documents/{paper}").status_code)
    check(6, "TA downloads after removal", 404, ta.get(f"/api/documents/{paper}/versions/1/content").status_code)
    teacher_page.click("#btn-rotate")
    msg = flash_text(teacher_page, "Re-encrypted")
    check(6, "teacher re-encrypts with a new key", True, msg.startswith("Re-encrypted"))
    shot(teacher_page, "s6_rotated.png")
    v2 = sql("SELECT blob_id, nonce FROM document_versions WHERE doc_id=? AND version=2", (paper,))[0]
    ct2 = (RUN / "blobs" / str(v2["blob_id"])[:2] / str(v2["blob_id"])).read_bytes()
    try:
        AESGCM(kept_dek).decrypt(bytes(v2["nonce"]), ct2, f"{paper}|2".encode())
        opened = True
    except Exception as e:
        opened = False
        LOG.write(f"Kept key on the new ciphertext: {type(e).__name__} (cannot decrypt)")
    check(6, "TA's kept key opens the re-encrypted version (even with a leaked copy)", False, opened)
    check(6, "HOD (still a member) reads the new version", PAPER, hod.download(paper)[0])
    LOG.write("\nPrint office: the clock passes the end of exam day (expires_at moved into the past):")
    sql("UPDATE acl SET expires_at=? WHERE user_id=?", (datetime.now(timezone.utc) - timedelta(minutes=1), printer.id))
    check(6, "print office opens the paper after expiry", 404, printer.get(f"/api/documents/{paper}").status_code)
    table(sql("""SELECT seq, action, outcome, details FROM audit_log
                 WHERE action IN ('SHARE_REVOKED','SHARE_EXPIRED') OR json_extract(details, '$.reason') IN ('revoked','expired')
                 ORDER BY seq"""))
    alerts = admin.get("/api/admin/alerts").json()["access_after_revocation"]
    check(6, "access-after-revocation alert lists the TA and the print office", True,
          {ta.email, printer.email} <= {a["actor_email"] for a in alerts})
    enum = admin.get("/api/admin/alerts").json()["id_enumeration"]
    check(6, "print office (refused edits in scenario 5, not guessing ids) flagged as enumeration", False,
          printer.email in {a["actor_email"] for a in enum})
    printer_page.goto(BASE)
    printer_page.wait_for_selector("#view-unlock:not([hidden])")
    printer_page.fill("#form-unlock [name=password]", PASSWORD)
    printer_page.click("#form-unlock button[type=submit]")
    printer_page.wait_for_selector("#view-docs:not([hidden])")
    printer_page.wait_for_selector("#no-docs:not([hidden])")
    shot(printer_page, "s6_print_office_after_expiry.png")

    # ----- Scenario 7 -----
    LOG.open("s7_audit_tampering.txt", "Scenario 7: someone tries to alter or remove audit records")
    LOG.write("7a. Someone opens the database file directly (sqlite3) and tries to change audit records:")
    for stmt in ("UPDATE audit_log SET outcome='success'", "DELETE FROM audit_log", "DELETE FROM audit_log WHERE seq = 1"):
        try:
            sql(stmt)
            result = "allowed"
        except sqlite3.Error as e:
            result = str(e)
            LOG.write(f"  {stmt:40} -> {e}")
        check(7, f"direct file access: {stmt}", True, "append-only" in result)

    admin_panel(admin_page)
    admin_page.click("#btn-verify")
    msg = flash_text(admin_page, "Audit chain intact")
    check(7, "verification before any tampering", True, msg.startswith("Audit chain intact"))
    shot(admin_page, "s7_verify_intact.png")

    LOG.write("\n7b. The newest record (written after the last checkpoint) is deleted.")
    admin.post("/api/admin/audit/checkpoint")
    ta.get(f"/api/documents/{paper}")          # one more denied attempt, after the checkpoint
    tail = sql("SELECT max(seq) AS s FROM audit_log")[0]["s"]
    sql("DELETE FROM audit_log WHERE seq=?", (tail,), drop_triggers=True)
    LOG.write(f"  Record {tail} deleted. Verifying straight away, before anything else is logged:")
    res = admin.post("/api/admin/audit/verify").json()
    check(7, "LIMITATION: deleted newest record detected before any new record exists", False, not res["ok"])
    LOG.write("  The verification run itself was logged. Verifying again:")
    res = admin.post("/api/admin/audit/verify").json()
    check(7, "deleted newest record detected once the next record is written", True,
          any(f"records {tail}..{tail} are missing" in p for p in res["problems"]))

    LOG.write("\n7c. A rogue administrator tries to open the paper; later that record is deleted from the middle.")
    admin.get(f"/api/documents/{paper}")
    evidence = sql("""SELECT seq FROM audit_log WHERE action='ACCESS_DENIED' AND actor_id=?
                      ORDER BY seq DESC LIMIT 1""", (admin.id,))[0]["seq"]
    ta.get(f"/api/documents/{paper}")          # life goes on: more records after it
    admin.post("/api/admin/audit/checkpoint")
    LOG.write(f"  Record {evidence} (ACCESS_DENIED for it.admin) is deleted with triggers switched off.")
    sql("DELETE FROM audit_log WHERE seq=?", (evidence,), drop_triggers=True)
    admin_panel(admin_page)
    admin_page.click("#btn-verify")
    msg = flash_text(admin_page, "TAMPERED")
    check(7, "verification after deleting a record", True, "TAMPERED" in msg)
    shot(admin_page, "s7_verify_tampered.png")
    res = admin.post("/api/admin/audit/verify").json()
    check(7, "deleted record reported as missing", True,
          any(f"records {evidence}..{evidence} are missing" in p for p in res["problems"]))

    LOG.write("\n7d. A record is edited: a failed login is changed to 'success'.")
    teacher.login(password="wrong password", expect=401)
    edited = sql("SELECT seq FROM audit_log WHERE action='LOGIN_FAILURE' ORDER BY seq DESC LIMIT 1")[0]["seq"]
    sql("UPDATE audit_log SET outcome='success' WHERE seq=?", (edited,), drop_triggers=True)
    res = admin.post("/api/admin/audit/verify").json()
    check(7, "edited record reported as modified", True, any(f"record {edited}: content" in p for p in res["problems"]))

    LOG.write("\n7e. The newest records, including a checkpointed one, are cut off.")
    cp = admin.post("/api/admin/audit/checkpoint").json()["seq"]
    sql("DELETE FROM audit_log WHERE seq >= ?", (cp - 1,), drop_triggers=True)
    res = admin.post("/api/admin/audit/verify").json()
    check(7, "truncation reported by the signed checkpoint", True, any("truncated" in p for p in res["problems"]))
    LOG.write("\nFinal verification report:\n" + json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
