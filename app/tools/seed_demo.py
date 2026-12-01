"""Create the ExamVault demo cast and sample papers on an EMPTY database, through the normal API
(the same encryption as the browser). Test data only: no real people, no real secrets.

    python -m tools.seed_demo                  # server must be running on http://127.0.0.1:8000
    python -m tools.seed_demo --url http://127.0.0.1:8000

Saves the administrator's two-factor secret to data/demo_admin_totp.txt: add it to an authenticator app before the demo.
"""
import argparse
from pathlib import Path
from datetime import datetime, timedelta, timezone

import httpx
import pyotp

from tests.evclient import User

CAST = [  # email, password, role in the story
    ("it.admin@examvault.test", "Admin-demo-pass-2026", "IT administrator (system admin, cannot read papers)"),
    ("dr.teacher@examvault.test", "Teacher-demo-pass-2026", "Course teacher (owner of the papers)"),
    ("hod.cs@examvault.test", "Hod-demo-pass-2026", "Head of Department (editor)"),
    ("ta.ali@examvault.test", "Ta-demo-pass-2026", "Teaching assistant (no access yet)"),
    ("print.office@examvault.test", "Print-demo-pass-2026", "Exam/print office (viewer until exam day ends)"),
]

PAPERS = [
    ("CS3002_Final_Fall2026_SetA.txt",
     b"CS3002 Information Security - Final Exam, Fall 2026 (Set A)\n"
     b"Q1. Explain why AES-GCM is called authenticated encryption. (10)\n"
     b"Q2. Describe an IDOR attack and one server-side defence. (10)\n"
     b"Q3. Compare DAC, RBAC and ABAC with one example each. (15)\n"),
    ("CS3002_Final_Fall2026_AnswerKey.txt",
     b"ANSWER KEY - CS3002 Final, Fall 2026 (Set A)\n"
     b"Q1. GCM gives confidentiality (CTR mode) and integrity (GHASH tag) in one primitive...\n"),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    base = ap.parse_args().url
    users = {}
    for email, password, _ in CAST:
        u = User(httpx.Client(base_url=base, timeout=60), email, password=password)
        u.register()
        users[email] = u

    admin = users[CAST[0][0]]
    admin.login()
    if admin.get("/api/me").json()["user"]["role"] != "admin":
        raise SystemExit("The database was not empty: the first account is not the administrator. "
                         "Reset it with: docker compose down -v && docker compose up -d")
    secret = admin.post("/api/mfa/setup").json()["secret"]
    admin.post("/api/mfa/enable", json={"code": pyotp.TOTP(secret).now()}).raise_for_status()
    for row in admin.get("/api/admin/users").json():
        if row["status"] == "pending":
            admin.post(f"/api/admin/users/{row['id']}/status", json={"status": "active"}).raise_for_status()

    teacher, hod, printer = (users[CAST[i][0]] for i in (1, 2, 4))
    for u in (teacher, hod, printer):
        u.login()
    end_of_tomorrow = (datetime.now(timezone(timedelta(hours=5))).replace(hour=23, minute=59, second=0, microsecond=0)
                       + timedelta(days=1)).isoformat()
    paper_id = None
    for name, content in PAPERS:
        doc = teacher.create_document()
        teacher.upload(doc, 1, content, name=name)
        teacher.share(doc, hod, role="editor")
        paper_id = paper_id or doc
    teacher.share(paper_id, printer, role="viewer", expires_at=end_of_tomorrow)

    print("ExamVault demo data created.\n")
    for email, password, role in CAST:
        print(f"  {email:30} {password:24} {role}")
    uri = pyotp.TOTP(secret).provisioning_uri(name=CAST[0][0], issuer_name="ExamVault")
    out = Path(__file__).resolve().parent.parent / "data" / "demo_admin_totp.txt"
    out.parent.mkdir(exist_ok=True)
    out.write_text(f"secret: {secret}\notpauth URI: {uri}\n", encoding="utf-8")
    print(f"\nAdministrator two-factor secret: {secret}")
    print(f"(also saved to {out}; add it to an authenticator app before the demo)")


if __name__ == "__main__":
    main()
