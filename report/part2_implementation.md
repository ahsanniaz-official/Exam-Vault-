# Part 2: Implementation

**Project:** ExamVault, a Secure Document Management System for university exam papers
**Status:** Prototype complete (2026-11-21). 34 automated tests pass.

---

## 2.1 What was built

ExamVault is a working web application that implements the design from Part 1.

- **Browser client:** written in plain JavaScript, with no build step. It does all encryption, decryption, signing and key handling. The user's password and the document plaintext never leave the browser.
- **API server:** written in Python with FastAPI. It authenticates users, checks permissions on every request, stores ciphertext, verifies signatures and hashes, and keeps the audit log.
- **SQLite database:** one file, `data/examvault.db`, in the application's local folder. It holds the metadata, access-control lists, wrapped keys and the audit log. It is created automatically on first start.
- **Blob storage:** a folder of ciphertext files with random UUID names, kept separate from the database.

| Layer | Technology | Why it was chosen |
|---|---|---|
| Client cryptography | **Web Crypto API** (built into the browser) and **hash-wasm 4.12.0** for Argon2id | Native, audited implementations of AES-GCM, RSA-OAEP, ECDSA and HKDF. Web Crypto has no Argon2, so we use hash-wasm, a widely used WebAssembly build. We stored a copy of the file with the app (no CDN) and protect it with Subresource Integrity |
| Server | **Python 3, FastAPI** | Clear dependency injection, which lets one authorisation function guard every route and lets a test prove it (§2.5). The team already used Python for the course assignment |
| Password hashing | **argon2-cffi** | Reference Argon2 binding (RFC 9106) |
| Server-side crypto | **cryptography (pyca)** | ECDSA signature checks, Ed25519 checkpoint signatures, AES-GCM for TOTP secrets |
| Database | **SQLite** (Python's built-in `sqlite3`) | One file in a local folder, no server to install (a project requirement). Supports triggers, foreign keys and transactions; the append-only audit log uses triggers (Part 1, Q1.1 and Q5.2) |
| MFA | **PyOTP** | Standard RFC 6238 TOTP |

**Size:** about 2,100 lines of application code. The largest files are `server/main.py` (851), `static/app.js` (498) and `static/crypto.js` (191). There are about 1,400 more lines of tests and tools.

## 2.2 Component map

| Component | File | Part 1 section |
|---|---|---|
| All client-side cryptography | `static/crypto.js` | §2.0, Q2.1, Q2.3 |
| User interface | `static/app.js`, `static/index.html` | Q4.5 |
| API routes | `server/main.py` | all |
| The single authorisation point and the permission matrix | `server/authz.py` | Q3.2 to Q3.4 |
| Sessions, CSRF, lockout, rate limiting, TOTP secret encryption | `server/auth.py` | Q3.1 |
| HMAC-chained audit log, signed checkpoints, verification | `server/audit.py` | Q5.2 |
| Public key and signature checks (the server never decrypts) | `server/keys.py` | Q2.2, Q2.5 |
| All configurable settings | `server/config.py`, `.env.example` | §0.7 |
| SQLite connection, schema, append-only audit triggers | `server/db.py`, `server/schema.sql` | Q1.4, Q5.2 |
| Demo accounts and sample papers | `tools/seed_demo.py` | §0.0 |

## 2.3 The required capabilities

The brief asks for seven capabilities. The table shows where each one is implemented and which automated test proves it.

| Required capability | How ExamVault implements it | Proven by |
|---|---|---|
| User identity management and authentication | Registration with administrator approval. Login with a client-derived AuthKey checked against Argon2id. TOTP two-factor authentication, required for administrators, and each code works only once. Temporary lockout and per-IP rate limiting. Server-side sessions in HttpOnly SameSite=Strict cookies, with idle and absolute timeouts. CSRF tokens. Password change and recovery code | `test_auth.py` (12 tests) |
| Document upload, storage, retrieval and deletion | Upload creates a new version. Ciphertext is stored under a random UUID name. Downloads stream ciphertext after authorisation and a hash check. Deletion removes the blobs, all wrapped keys and all access rows (crypto-shredding) | `test_flow.py::test_exam_paper_lifecycle` |
| Protection of confidential contents | Each version is encrypted in the browser with its own AES-256-GCM key. The file name is encrypted too. The key is wrapped with each member's RSA-OAEP-3072 public key | `test_scenarios.py::test_s3_*`, `test_interop.py` |
| Document-level access control | Owner, editor and viewer roles per document. `authorize()` runs on every document route, denies by default, and gives the same answer for "forbidden" and "not found" | `test_s1_*`, `test_s2_*`, `test_s5_*`, `test_authz_coverage.py` |
| Controlled sharing | The owner looks up a colleague by exact email, checks their key fingerprint, and wraps the document keys for them. Sharing has optional expiry, revocation, and re-encryption under a new key after revocation | `test_s6_*`, `test_s6b_*` |
| Detecting modification | Three layers: the server-side SHA-256 check on download and in an administrator scan; the AES-GCM tag with the document ID and version as associated data; and the author's ECDSA signature, checked in the browser | `test_s4a_*`, `test_s4b_*`, `test_s4c_*` |
| Audit trail | 30+ event types. Records are HMAC-chained with a key held outside the database. Signed Ed25519 checkpoints are written outside the database. Triggers in the database file block UPDATE and DELETE. A one-click verification and eight rule-based alerts are available | `test_s7a_*` to `test_s7e_*` |

## 2.4 Main flows as implemented

**Registration (in the browser):**
1. The browser generates a 16-byte salt.
2. It derives the master key with Argon2id (64 MiB, 3 passes).
3. From the master key it derives the AuthKey and the key-encryption key (KEK) with HKDF.
4. It generates an RSA-3072 key pair and an ECDSA P-256 key pair.
5. It encrypts both private keys under the KEK, and again under a key derived from a random recovery code.
6. It sends only the public keys, the encrypted private keys and the AuthKey.
7. It shows the recovery code once.

The first account becomes the administrator. Every later account waits for the administrator's approval.

**Upload:**
1. The browser asks for a new document ID.
2. It fetches the current members' public keys and checks them against pinned fingerprints.
3. It encrypts the file and its name under a new DEK, with the document ID and version as associated data.
4. It wraps the DEK for every member and signs the result.
5. The server checks permission, the signature and the version number. It also checks that a wrapped key exists for every current member and for nobody else. Then it stores everything.

**Sharing:**
1. The owner's browser unwraps the DEK of every version.
2. It wraps each one for the new member.
3. It sends the role, an optional expiry and the wrapped keys.

**Revocation and rotation:**
1. Revocation deletes the member's access row and all of their wrapped keys at once, and marks the document "needs rotation".
2. The owner sees a banner and clicks "Re-encrypt now".
3. The browser decrypts the current version and uploads it as a new version under a new key, wrapped only for the remaining members.

**Download:**
1. The browser fetches the author's public key and checks the pinned fingerprint.
2. It downloads the ciphertext, checks the hash and the signature, unwraps the DEK and decrypts.
3. It saves the file through a temporary local Blob URL, which is released at once.

Any failure is reported to the server as an integrity event, and the user sees a clear warning.

## 2.5 Security controls in the code

| Control (Part 1) | Implementation detail |
|---|---|
| Complete mediation (Q3.4) | Every route with `{doc_id}` takes `Depends(doc_access("<action>"))`. `test_authz_coverage.py` walks every registered route and fails if one forgets it. The same test checks every admin route |
| No mass assignment (Q3.3) | All request bodies are Pydantic models that reject unknown fields, so sending `"role": "admin"` gives 422 |
| Same answer for forbidden and missing (Q3.3) | `EV_UNAUTHORIZED_RESPONSE=404`. The test compares the two responses byte for byte |
| No account enumeration (Q3.1) | An unknown email gets a deterministic fake salt (`HMAC(server key, email)`). Login runs the same Argon2 work and gives the same error. A duplicate registration gets the same message as a new one |
| Administrators hold no document keys (Q5.4) | Proven in `test_s5`: even after inserting an access row for the administrator directly in the database, the administrator receives no versions and no key |
| Append-only audit (Q5.2) | Triggers block UPDATE and DELETE on `audit_log` for every connection, including direct access to the file. Record numbers come from SQLite's AUTOINCREMENT counter, which is never reused, so a deleted record leaves a visible gap once any later record is written |
| Denied requests are always logged | Audit records are written on their own connection, so a request that fails and rolls back still leaves its `ACCESS_DENIED` record |
| Security headers | Strict CSP: `script-src 'self' 'wasm-unsafe-eval'`, no inline code, `frame-ancestors 'none'`. Also nosniff, `Referrer-Policy: no-referrer` and HSTS when served over HTTPS. Ciphertext responses add `CSP: sandbox` |
| Subresource Integrity (L-2.1) | The server computes SHA-384 hashes of every script and stylesheet when it serves `index.html`, so the hashes are always current |
| Secrets outside the database (Q1.4) | Four 256-bit server secrets come only from the environment or `.env`. The server refuses to start without them. `.env` is git-ignored |
| Settings, not constants (§0.7) | Every Part 1 setting is an environment variable with the recommended default (`.env.example`) |

## 2.6 Design features not in the prototype

These parts of the Part 1 design were **not** implemented, to keep the scope within the deadline. Each is listed here so that nothing is claimed that the code does not do.

| Design feature (Part 1) | Status in the prototype |
|---|---|
| Breached-password check (Q3.1, `breached_password_check`) | Not implemented. Only the minimum length is checked, in the browser (see L-3.5) |
| Capability links (Q4.4, `public_links = on`) | Not implemented. Links are always off, which is the recommended default |
| Size padding (Q1.5, `size_padding = bucket`) | Not implemented. Sizes are visible, as stated in L-1.1 |
| Sandboxed in-browser viewer (Q4.5, marked optional) | Not implemented. Papers are downloaded, not previewed |
| Transfer of ownership (Q3.2) | Not implemented |
| Turning MFA off; replacing a key pair after a private-key compromise (Q2.4) | Not implemented in the interface. The recovery procedure in Q2.4 remains a manual operation |
| Checkpoints exported to another host or WORM storage (Q5.2) | The prototype writes signed checkpoints to a file outside the database (`data/audit_checkpoints.jsonl`). In production this file would go to a separate host |
| Scheduled integrity and audit verification (Q5.2 layer 4) | Run by the administrator with a button. Scheduling would use cron or a task runner |
| Rate limiting across several server processes | The limiter keeps its counts in memory in one process. Several processes would need Redis or the database |
| Database user roles (Q5.2 layer 1 in a server database) | SQLite has none. The append-only rule is enforced by triggers; someone who can write the database file can drop them, and layers 2 to 4 then detect the change |

## 2.7 Test results

Every test gets its own new SQLite file in a temporary folder, so the tests never touch demo data. A direct connection to that file plays the attacker or insider who goes around the application.

```
tests/test_auth.py ............. 13 passed  (login, lockout, MFA replay, CSRF, timeouts, recovery, rate limit, equal Argon2 work)
tests/test_authz_coverage.py ..  2 passed   (every document and admin route is guarded)
tests/test_flow.py ..            2 passed   (full exam-paper lifecycle)
tests/test_interop.py ..         2 passed   (browser crypto.js <-> Python, byte for byte)
tests/test_scenarios.py .......... 14 passed (the seven Part 3 attack scenarios)
tests/test_ui.py .               1 passed   (headless Chrome: register, 2FA, upload, verify, download, rollback warning, audit)
======================= 34 passed in 98.46s (0:01:38) ========================
```

Part 3 found five more weaknesses, all fixed with regression tests (see Part 3, section 3.8). The browser test caught two real bugs, both fixed:
- After registering, the page went back to the Register tab instead of Log in.
- `Content-Disposition: attachment` on the ciphertext response made Chrome turn the script's own `fetch` into a file download.

## 2.8 How to run

The full instructions are in `app/README.md`. In short:

```
python -m pip install -r requirements.txt
python -m server.gen_secrets >> .env
python -m uvicorn server.main:app --port 8000
python -m tools.seed_demo                    optional: the ExamVault demo accounts and papers
```

Open http://127.0.0.1:8000.
