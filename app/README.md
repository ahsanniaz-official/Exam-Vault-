# ExamVault

ExamVault is a secure document management system for university exam papers. It was built for the CS3002 Information Security semester project.

- Papers are encrypted **in the browser** before upload. The server, the database, backups and the IT administrator only ever see ciphertext.
- Every document request is checked on the server against a per-document access list. Users can be the owner, an editor or a viewer.
- Every version is signed by its author, so any change made outside the app is detected.
- Security events go to an append-only, HMAC-chained audit log with signed checkpoints.

The design is in `../report/` (Parts 1 to 5). How to use the application, with every role and demo login, is in `USER_MANUAL.md` (in `../report/`; the submission ZIP has a copy next to this file).

## Requirements

- Python 3.12 or newer. Nothing else: the database is SQLite, which is built into Python.
- Optional: Node.js (crypto interop test) and Google Chrome with Playwright (browser test, evidence script).

## Setup (once)

```
cd project/app
python -m pip install -r requirements.txt
copy .env.example .env                      (Linux/macOS: cp .env.example .env)
python -m server.gen_secrets >> .env        creates the four server secrets
```

## Run

```
python -m uvicorn server.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000.

On the first start, the server creates the folder `data/` and everything in it:

| Path | What it is |
|---|---|
| `data/examvault.db` | The whole database, one SQLite file |
| `data/blobs/` | The encrypted papers, one file per version, kept apart from the database |
| `data/audit_checkpoints.jsonl` | The signed audit checkpoints, kept outside the database |

The **first account registered becomes the administrator**. It must set up two-factor authentication before it can use administrator functions. Accounts registered after that wait until the administrator activates them.

## Demo data (for the presentation)

With the server running and an empty database:

```
python -m tools.seed_demo
```

| Account | Password | Role in the story |
|---|---|---|
| it.admin@examvault.test | Admin-demo-pass-2026 | IT administrator (two-factor authentication on) |
| dr.teacher@examvault.test | Teacher-demo-pass-2026 | Course teacher, owner of the papers |
| hod.cs@examvault.test | Hod-demo-pass-2026 | Head of Department, editor |
| ta.ali@examvault.test | Ta-demo-pass-2026 | Teaching assistant, no access yet |
| print.office@examvault.test | Print-demo-pass-2026 | Exam or print office, viewer until 23:59 tomorrow |

These are test accounts on the reserved `.test` domain, not real secrets.

The administrator needs a 6-digit code after the password. Print one with:

```
python -m tools.admin_code
```

Or add the secret in `data/demo_admin_totp.txt` to an authenticator app.

To start again from empty: stop the server, delete the `data` folder, start the server, and run the seed again.

## Tests

```
python -m pytest -q
```

Every test gets its own new database file in a temporary folder, so the tests never touch `data/examvault.db`. There are 34 tests:

| File | What it checks |
|---|---|
| `tests/test_scenarios.py` | The seven Part 3 attack scenarios, each as an ExamVault story |
| `tests/test_flow.py` | The full exam-paper lifecycle |
| `tests/test_auth.py` | Login, lockout, MFA (each code works once), CSRF, session timeout, password change, recovery, rate limit, equal Argon2 work on every failure path |
| `tests/test_authz_coverage.py` | Every document route goes through `authorize()`, and every admin route needs an admin |
| `tests/test_interop.py` | The browser crypto (`static/crypto.js`, run in Node) and Python agree byte for byte |
| `tests/test_ui.py` | Headless Chrome: register, 2FA, upload, verify and download, rollback warning, audit check |

## Part 3 evidence

```
python -m tools.capture_evidence
```

This runs all seven attack scenarios against a separate server on port 8766, with its own database file (`data/evidence_run/`). It writes HTTP transcripts, database output and screenshots to `../report/evidence/`. It needs Google Chrome and Playwright.

## Where things are

| Path | Contents |
|---|---|
| `server/main.py` | API routes |
| `server/authz.py` | The single authorisation point and the permission matrix |
| `server/auth.py` | Sessions, CSRF, lockout, rate limit, TOTP |
| `server/audit.py` | HMAC chain, checkpoints, verification |
| `server/keys.py` | Public key and signature checks (the server never decrypts) |
| `server/db.py`, `server/schema.sql` | SQLite connection, tables, append-only audit triggers |
| `server/config.py` | All settings from Part 1 section 0.7 (environment variables, see `.env.example`) |
| `static/crypto.js` | All client-side cryptography (Web Crypto API + hash-wasm Argon2id) |
| `static/app.js`, `static/index.html` | The user interface |
| `static/vendor/` | hash-wasm 4.12.0 (MIT licence), unmodified |
| `tools/` | Demo data, the admin code helper, the evidence script |
| `data/` | Database file, encrypted papers, checkpoints (created at run time, git-ignored) |

## Libraries and credits

| Library | Used for |
|---|---|
| FastAPI, Uvicorn | Web framework and server |
| SQLite (Python `sqlite3`) | Database |
| argon2-cffi | Server-side Argon2id |
| cryptography (pyca) | Signature checks, Ed25519 checkpoints, AES-GCM for TOTP secrets |
| PyOTP | TOTP |
| hash-wasm | Argon2id in the browser |
| Web Crypto API | AES-GCM, RSA-OAEP, ECDSA, HKDF in the browser |

No cryptographic algorithm is implemented in this project.
