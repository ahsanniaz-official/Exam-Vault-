# Part 5: Technical Documentation

This part collects the nine deliverables from the brief. Items 6 and 7 are Parts 3 and 4 of this report. Item 8 (the repository) and item 9 (the demonstration) are described at the end.

| # | Deliverable | Where |
|---|---|---|
| 1 | System architecture diagram | §5.1 |
| 2 | Threat model | §5.2 |
| 3 | Database and storage design | §5.3 |
| 4 | Cryptographic design | §5.4 |
| 5 | Access-control design | §5.5 |
| 6 | Security testing report | Part 3 |
| 7 | Design decision records | Part 4 |
| 8 | Repository: source, setup, test data, screenshots | §5.6 |
| 9 | Demonstration and presentation | §5.7 and the User Manual §8 |

---

## 5.1 System architecture

![Figure 5.1: ExamVault components, data flows and the five trust boundaries.](diagrams/architecture.png)

**Components.**

| Component | Technology | Responsibility |
|---|---|---|
| Browser client | HTML, JavaScript, Web Crypto API, hash-wasm | Key derivation, encryption, decryption, signing, verifying, key pinning, user interface |
| API server | Python, FastAPI, Uvicorn | Authentication, sessions, authorisation, signature and hash checks, audit log, alerts |
| Metadata database | SQLite file `data/examvault.db` | Users, access-control list, versions, wrapped keys, audit log |
| Blob storage | Folder `data/blobs/` | One ciphertext file per version, random names |
| Checkpoint file | `data/audit_checkpoints.jsonl` | Signed audit checkpoints, outside the database |
| Server secrets | `.env` (environment) | Audit HMAC key, checkpoint signing key, TOTP encryption key, fake-salt key |

**Main data flows.**
1. **Login:** the browser derives the AuthKey from the password, and the server checks it with Argon2id. The password itself never crosses the network.
2. **Upload:** the browser encrypts, wraps the key for each member and signs. The server checks the signature and permissions, then writes ciphertext to blob storage and metadata to the database.
3. **Download:** the server checks permissions and the stored hash, then returns ciphertext plus the user's wrapped key. The browser verifies the signature and decrypts.
4. **Every action:** an HMAC-chained audit record is written. Signed checkpoints go to the checkpoint file.

---

## 5.2 Threat model

**Method.** STRIDE (spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege), applied to each element and trust boundary in Figure 5.1. Assets A1 to A7 and threat actors T1 to T6 are defined in Part 1 §0.1 and §0.2.

**Trust boundaries.**

| # | Boundary | Trusted for | Not trusted for |
|---|---|---|---|
| TB1 | User's device and browser | Plaintext and keys while the user is logged in | n/a (endpoint compromise is out of scope, Part 1 §0.3) |
| TB2 | Application server | Serving the genuine client code; enforcing access control | Plaintext, private keys, passwords |
| TB3 | Database file | Storing metadata | Confidentiality of anything sensitive (stored only protected) |
| TB4 | Blob storage | Storing ciphertext | Confidentiality, integrity (checked by hashes and signatures) |
| TB5 | Checkpoint store | Holding signed checkpoints | Nothing secret is stored there |

**Threats and mitigations.**

| # | Element or boundary | STRIDE | Threat (ExamVault example) | Mitigation | Verified or residual risk |
|---|---|---|---|---|---|
| 1 | Login (TB1 to TB2) | S | Password guessing or credential stuffing against a teacher's account | Argon2id (twice), lockout after 5 failures, rate limit, TOTP for admins | Tests; alert `login_after_failures` |
| 2 | Login | I | Learning which emails have accounts | Fake salt for unknown emails; equal Argon2 work on every failure path; same error text | Part 3 §3.2 timing (fixed two leaks); residual: statistical timing |
| 3 | Session (TB1 to TB2) | S | Stolen or fixed session; CSRF from another site | HttpOnly SameSite=Strict cookie, new token per login, CSRF token, idle and absolute timeouts | Tests |
| 4 | Document API | E | A TA opens a paper by changing the ID (IDOR) | `authorize()` on every route, deny by default, same 404 for missing and forbidden | Part 3 scenarios 1, 2 |
| 5 | Document API | E | A viewer uploads or shares; anyone grants "owner"; a user calls admin functions | Permission matrix, strict request schemas (no extra fields), `require_admin` | Part 3 scenario 5 |
| 6 | Admin account | I, E | The IT administrator reads papers | No wrapped key for admins (DDR-6) | Part 3 scenario 5 (even with direct ACL insertion) |
| 7 | Admin account | D | The admin disables a teacher before the exam | Logged; admins cannot change their own account | Residual: needs second-admin approval |
| 8 | Network (TB1 to TB2) | I, T | Eavesdropping or changing traffic | HTTPS (TLS); ciphertext and signatures inside it | Deployment requirement (HSTS when HTTPS is on) |
| 9 | Blob storage (TB4) | I | The storage folder is copied | Client-side AES-256-GCM, random file names | Part 3 scenario 3; residual: sizes leak |
| 10 | Database (TB3) | I | The database file is copied | No passwords stored; names and keys encrypted or wrapped; Argon2id verifiers | Part 3 scenario 3; residual: metadata, offline guessing of weak passwords |
| 11 | Blob storage | T | A question is changed in the stored file | SHA-256 check on download and in the scan; GCM tag with document id and version as associated data | Part 3 scenario 4a |
| 12 | Database + storage | T, S | An insider swaps in a forged paper with an updated hash | Author's ECDSA signature checked in every browser | Part 3 scenario 4b |
| 13 | Database | S | An insider replaces the teacher's public key | Fingerprint pinning, key-change warning, fingerprints shown for comparison | Part 3 §3.4; residual for first-time readers (L-2.2) |
| 14 | Document versions | T | An old version is restored (rollback) | Signed version numbers; browser warns if the version goes down | `test_ui.py` |
| 15 | Sharing | E | A removed TA or an expired print office keeps access | Immediate deletion of grant and keys; expiry checked per request; re-encryption | Part 3 scenario 6; residual: downloaded copies |
| 16 | Audit log (TB3) | T, R | An insider deletes the record of their attempt | Triggers, HMAC chain (key outside the database), never-reused numbers, signed checkpoints, verification | Part 3 scenario 7; residual: unlogged tail (7b) |
| 17 | Audit log | I | Secrets written into logs | Logs contain IDs and reasons only; no passwords, keys or contents | Code review of `audit.record` calls |
| 18 | Server (TB2) | T, E | A compromised server sends malicious JavaScript | Strict CSP, Subresource Integrity, no third-party scripts | Residual (L-2.1): a signed client app would close it |
| 19 | Upload | D | Huge uploads fill the disk | 25 MB limit enforced on the server | Configurable |
| 20 | Browser display | T | A malicious document runs script in the app | Files are downloaded as Blobs; ciphertext responses carry `CSP: sandbox` and `nosniff` | Design review |

---

## 5.3 Database and storage design

![Figure 5.2: Tables, keys and relations in the SQLite file, and the separate blob storage.](diagrams/database.png)

**What is stored, where, and why.**

| Data | Where | Form | Why there |
|---|---|---|---|
| Paper contents | `data/blobs/<xx>/<uuid>` | AES-256-GCM ciphertext | Large data, kept apart from the metadata that locates it |
| File name, type | `document_versions.enc_metadata` | AES-256-GCM under the version's DEK | Names reveal the subject of a paper |
| Ciphertext hash, nonce, signature, signer | `document_versions` | Plain (integrity data, not secret) | The server checks files without decrypting them |
| Wrapped DEKs | `document_keys` (one row per member and version) | RSA-OAEP for that member | Useless without that member's private key |
| Who may do what | `acl` | Plain, enforced by the server | Needed on every request |
| Public keys | `users.enc_pub`, `users.sig_pub` | Public | Needed for sharing and verification |
| Private keys | `users.*_wrapped`, `users.*_recovery` | AES-GCM under KEK or recovery KEK | Lets the user log in from any device; the server cannot use them |
| Login verifiers | `users.auth_hash`, `users.recovery_hash` | Argon2id | The password and recovery code are never stored |
| TOTP secrets | `users.totp_secret_enc` | AES-GCM under a server key | A database copy alone does not reveal 2FA seeds |
| Sessions | `sessions.token_hash` | SHA-256 of the token | A copied session table cannot be replayed |
| Audit records | `audit_log` | Append-only, HMAC-chained | Tamper-evident accountability |
| Audit checkpoints | `data/audit_checkpoints.jsonl` | Ed25519-signed | Outside the database, to catch truncation and rewrites |
| Server secrets | `.env` | Plain, outside the database and repository | Compromise of the database or storage must not reveal them |

**Integrity features in the database.**
- Foreign keys with cascading deletes: deleting a paper removes its versions, wrapped keys and access rows.
- `CHECK` constraints on roles, statuses and outcomes.
- `UNIQUE (doc_id, user_id)` on the access-control list.
- Triggers that make `audit_log` append-only.
- `AUTOINCREMENT` record numbers that are never reused.

---

## 5.4 Cryptographic design

![Figure 5.3: Key hierarchy: what stays in the browser, what is stored only protected, and what is public.](diagrams/key_hierarchy.png)

**Algorithms and parameters.**

| Purpose | Algorithm | Parameters | Library |
|---|---|---|---|
| Password → master key | Argon2id | 64 MiB, 3 passes, 1 lane, 16-byte salt, 32-byte output | hash-wasm 4.12.0 (browser) |
| Master key → AuthKey, KEK | HKDF-SHA256 | Labels `examvault auth`, `examvault wrap`; empty salt; 32 bytes | Web Crypto |
| Recovery code → keys | HKDF-SHA256 | 128-bit code; labels `examvault recovery auth`, `examvault recovery wrap` | Web Crypto |
| AuthKey at the server | Argon2id | 19 MiB, 2 passes, 1 lane | argon2-cffi |
| Private-key wrapping | AES-256-GCM | 96-bit random nonce; associated data `examvault privkey enc` or `sig` | Web Crypto |
| Content and file name | AES-256-GCM | New DEK per version; 96-bit random nonces; associated data `doc_id\|version` and `doc_id\|version\|meta` | Web Crypto |
| DEK wrapping | RSA-OAEP | 3072-bit, SHA-256, MGF1-SHA256 | Web Crypto |
| Author signature | ECDSA P-256, SHA-256 | Over `examvault-v1\|doc_id\|version\|SHA-256(ciphertext)\|SHA-256(enc_metadata)\|nonce`; raw r‖s | Web Crypto; checked with pyca/cryptography |
| Integrity fingerprint | SHA-256 | Of the ciphertext | Web Crypto, hashlib |
| Key fingerprint | SHA-256 | Of the two public keys; first 128 bits shown | Web Crypto |
| Audit chain | HMAC-SHA256 | 256-bit key outside the database | Python `hmac` |
| Audit checkpoints | Ed25519 | 256-bit seed outside the database | pyca/cryptography |
| TOTP | RFC 6238 | 30-second step, ±1 step, each code accepted once | PyOTP |
| TOTP secret at rest | AES-256-GCM | Server key | pyca/cryptography |

**Key lifecycle** (also in Figure 5.3).

| Key | Created | Stored | Changed or destroyed |
|---|---|---|---|
| Master key, AuthKey, KEK | Derived at every login | Never stored (AuthKey only as an Argon2id hash) | Change with the password |
| Private keys | In the browser at registration | Encrypted under the KEK and under the recovery KEK | Re-wrapped on a password change or recovery |
| DEK | Per version, at upload | Only wrapped, one row per member | New one for every version and for re-encryption; destroyed with all its wrapped copies on delete |
| Recovery code | At registration and after each use | Only with the user | Replaced after use |
| Server secrets | `python -m server.gen_secrets` | `.env` | Rotated by the operator; `key_id` is stored in every audit record |

**Trust assumptions.**
- The user's device is not compromised while logged in.
- TLS protects the connection in deployment.
- The browser's Web Crypto API and the listed libraries are correct.
- The server delivers the genuine client code. This is the main residual risk, L-2.1.
- Server secrets stay out of the database and the repository.

---

## 5.5 Access-control design

**Roles.** System roles `admin` and `user` (RBAC). Document roles `owner`, `editor` and `viewer` (DAC, per paper). Conditions: account active, share not expired, session valid (ABAC). Details and the full matrix are in the User Manual §3 and §4.

**Permission matrix in code** (`server/authz.py`):

| Action | Owner | Editor | Viewer |
|---|:-:|:-:|:-:|
| view, download | ✔ | ✔ | ✔ |
| upload a version, read the member list | ✔ | ✔ | ✘ |
| share, revoke, rotate, delete, history | ✔ | ✘ | ✘ |

Administrator functions use a separate check, `require_admin`. It also requires two-factor authentication to be on.

**How a request is authorised** (every route with a document ID):
1. **Session:** read the session cookie and look up its hash in `sessions`. Reject if missing, idle for 15 minutes, older than 8 hours, or the account is not active. For changes, the CSRF token must match.
2. **Valid ID:** parse the document ID. An invalid ID is denied with reason `bad_id`.
3. **Grant:** find the access row for (document, this user). If none exists, deny with reason `no_grant`, or `revoked` if the audit log shows an earlier removal.
4. **Expiry:** if the row has expired, remove it and its keys, record `SHARE_EXPIRED`, and deny with reason `expired`.
5. **Role:** if the role does not allow the action, deny with 403 and reason `role_insufficient`.
6. **Allow:** pass the grant to the route. The success audit record stores its `grant_id`.

Every denial is recorded as `ACCESS_DENIED` with its reason. Steps 2 to 4 answer **404 "Document not found"**, exactly like a missing paper.

**Guarantees backed by tests.**
- `test_authz_coverage.py` fails if any document route lacks the `doc_access()` dependency, or any admin route lacks `require_admin`.
- Request bodies reject unknown fields, so `role`, `owner_id` or `user_id` cannot be injected.
- Identity is never taken from the request body.

---

## 5.6 Repository

**Contents** (`project/`):

```
project/
  app/                       the working application
    server/                  FastAPI server: main.py, authz.py, auth.py, audit.py, keys.py, db.py, schema.sql
    static/                  browser client: index.html, app.js, crypto.js, style.css, vendor/ (hash-wasm)
    tests/                   34 automated tests
    tools/                   seed_demo.py, admin_code.py, capture_evidence.py
    requirements.txt, .env.example, .gitignore, README.md
  report/
    part1 ... part5 (.md, Markdown sources), USER_MANUAL.md
    diagrams/                architecture, database, key hierarchy (.svg sources, .png)
    evidence/                Part 3 transcripts, screenshots, results.json
    build_docx.py            builds the Word report from the Markdown sources
```

**Secrets and test data.**
- `.env` (server secrets) and `data/` (database file, encrypted papers, checkpoints, the demo 2FA secret) are git-ignored and never committed.
- The demo accounts in `tools/seed_demo.py` are test accounts on the reserved `.test` domain, with demo-only passwords.
- The evidence screenshots in `report/evidence/` show only test data.

**Setup for a grader:** `app/README.md`. Install the requirements, generate the secrets, start the server, and optionally seed the demo. No database server is needed.

---

## 5.7 Demonstration and presentation

The demonstration follows the ExamVault story, using the demo accounts (User Manual §2):

1. **Normal workflow.** The teacher opens and verifies Set A. The teacher shares it with the TA, and the TA reads it.
2. **Revocation.** The teacher removes the TA and re-encrypts. The TA's next request fails at once.
3. **Least privilege.** The print office has a read-only view with an end date. The administrator sees no papers at all.
4. **Accountability.** The administrator searches the audit log for `ACCESS_DENIED`, shows the alerts, and verifies the audit chain.
5. **Attacks.** The seven Part 3 scenarios, replayed with `python -m tools.capture_evidence`. Key screenshots are in Part 3: the forged paper rejected (Figure 3.6), the key-change warning (Figure 3.7), and the tampered audit log (Figure 3.14).

The presentation slides summarise the problem, the design (Figures 5.1 and 5.3), the seven attack results and the honest limitations.
