# Part 4: Design Decision Records

The brief asks for at least five decision records, covering storage, cryptography and key management, authentication and access control, sharing and revocation, and audit logging. Each record below states the problem, the alternatives considered, the decision and why it was made, the Information Security concepts behind it, and its limitations. Three extra records cover decisions that shaped the design almost as much: DDR-6 (the administrator holds no keys), DDR-7 (the password never leaves the browser) and DDR-8 (the database).

| DDR | Decision | Area required by the brief |
|---|---|---|
| DDR-1 | Encrypt every paper in the browser; store only ciphertext, apart from the database | Document storage and protection |
| DDR-2 | Envelope encryption: AES-256-GCM per version, RSA-OAEP key wrapping, ECDSA signatures, Argon2id + HKDF key hierarchy | Cryptographic approach and key management |
| DDR-3 | Hybrid access control: system RBAC + per-document DAC + ABAC conditions, through one `authorize()` | Authentication and access-control model |
| DDR-4 | Share by wrapping the key for the recipient; revoke at once and re-encrypt | Document sharing and permission revocation |
| DDR-5 | Append-only, HMAC-chained audit log with signed external checkpoints | Audit logging and protection of audit records |
| DDR-6 | The administrator manages the system but holds no document keys | (extra) Least privilege for administrators |
| DDR-7 | Client-derived AuthKey: the password never reaches the server | (extra) Authentication design |
| DDR-8 | SQLite file in a local folder instead of a database server | (extra) Storage platform |

---

## DDR-1: Document storage and protection

**Problem.** Exam papers must stay secret even if the storage disk, a backup or the database is copied, and even from people who run the server. Where and in what form should papers be stored?

**Alternatives considered.**

| Option | Assessment |
|---|---|
| Store the original files | Any storage leak, backup leak or curious administrator exposes every paper |
| Disk or database encryption only | Protects a stolen, switched-off disk; does nothing against anyone using the running system |
| Server-side encryption under one server key | Protects storage and backups, but the server and its administrators can decrypt everything; one key compromise exposes all papers |
| **Client-side encryption, one key per version; ciphertext stored apart from the metadata** | **Selected** |

**Decision and justification.** Each paper is encrypted in the user's browser before upload. The encrypted file is stored under a random UUID name in `data/blobs/`, separate from the database. The file name and type are encrypted too. This is the only option where a compromise of the server, the database, the storage or the administrator account still reveals no paper contents.

**Information Security concepts.**
- Confidentiality of data at rest.
- Defence in depth: encryption **and** access control.
- Separation of storage: no single store holds both the ciphertext and a usable key.
- Attack-surface reduction: no user input in file paths.

**Limitations, risks and trade-offs.**
- The server cannot scan papers for malware or index them for search (L-1.2).
- Metadata leaks: sizes (ciphertext = paper + 16 bytes), timestamps and the sharing graph (Part 3 §3.3).
- The design trusts the browser and the code the server delivers to it (L-2.1).

**Evidence:** Part 3 scenario 3. No question text, file name or password was found in a full copy of the storage and the database.

---

## DDR-2: Cryptographic approach and key management

**Problem.** Which algorithms protect confidentiality and integrity? How are keys created, stored, shared, changed and destroyed, when the server must never hold a usable key?

**Alternatives considered.**

| Purpose | Selected | Rejected or not chosen, and why |
|---|---|---|
| Content | AES-256-GCM | AES-CBC + HMAC (two primitives, easy to misuse); ChaCha20-Poly1305 (not in Web Crypto); DES/3DES (56-bit key, deprecated: Lecture 2) |
| Sharing keys | RSA-OAEP 3072 | ECDH + AES-KW (more steps); RSA PKCS#1 v1.5 (padding-oracle history) |
| Signatures | ECDSA P-256 | RSA-PSS (larger); Ed25519 (browser support only recent) |
| Password to key | Argon2id (64 MiB, 3 passes) | PBKDF2 (not memory-hard); bcrypt (not a key-derivation function) |
| Key separation | HKDF-SHA256 | Using one key for several purposes |

**Decision and justification.** Envelope encryption:
- A new random DEK for each version encrypts the content and the file name. The associated data binds the ciphertext to its document and version, so a file moved elsewhere fails decryption.
- The DEK is wrapped with each member's RSA-OAEP public key.
- Private keys are stored only encrypted, under a KEK derived from the password (Argon2id, then HKDF). A second copy is encrypted under a recovery code.
- The author signs every version.
- Lifecycle:
  - A password change re-wraps two private keys and nothing else.
  - A new version or a revocation creates a new DEK.
  - Deletion destroys every wrapped DEK (crypto-shredding).
- Every algorithm comes from the browser's Web Crypto API, hash-wasm or pyca/cryptography. None is implemented by us.

**Information Security concepts.**
- Authenticated encryption (confidentiality and integrity together).
- Hybrid cryptography.
- Key separation and key hierarchy.
- Memory-hard key derivation.
- Digital signatures for authenticity and non-repudiation of authorship.
- Crypto-shredding.
- Kerckhoffs's principle (open design).

**Limitations, risks and trade-offs.**
- Losing both the password and the recovery code loses the keys, by design (L-2.3).
- Public keys are distributed by the server. An insider can substitute a key before a reader has ever seen the real one; pinning protects only readers who saw it before (Part 3 §3.4, Figure 3.8).
- Weak passwords can still be guessed offline at about 33 minutes per 10,000 guesses per core (Part 3 §3.3).

**Evidence:** Part 3 scenarios 3 and 4; `test_interop.py` (the browser and Python agree byte for byte).

---

## DDR-3: Authentication and access-control model

**Problem.** How does the system know who is asking, and how does it decide, on **every** request, whether that person may perform an action on a particular paper?

**Alternatives considered.**

| Model | Assessment |
|---|---|
| Pure RBAC | Cannot express "this teacher owns this paper; the print office may view it until exam day" |
| Pure DAC | Fits documents, but has no system administration |
| Full ABAC (policy language) | Very expressive, but heavy and harder to test |
| **Hybrid: RBAC (admin or user) + DAC per document (owner, editor or viewer) + ABAC conditions (active account, expiry, valid session)** | **Selected** |

**Decision and justification.**
- **Identity** comes only from a server-side session: an HttpOnly, SameSite=Strict cookie, plus a CSRF token, with idle and absolute timeouts.
- **Login** needs the client-derived AuthKey (DDR-7) and, for administrators, a TOTP code that works only once.
- **Lockout and rate limits** slow down guessing.
- **One function, `authorize(user, action, doc)`,** implements the permission matrix. It runs as a mandatory dependency on every document route. It denies by default, and "forbidden" looks exactly like "not found".
- **An automated test** walks every route and fails if one forgets the check.

**Information Security concepts.**
- Authentication, multi-factor authentication.
- Complete mediation, fail-safe defaults, least privilege.
- Broken object-level authorisation (IDOR, OWASP A01).
- Session management, CSRF protection.
- Avoiding enumeration and timing side channels.

**Limitations, risks and trade-offs.**
- TOTP can be phished in real time (L-3.1).
- The password rules can be checked only in the browser (L-3.5).
- Editors cannot re-share, which is deliberate but limits collaboration (L-3.4).
- Timing equality was measured, not proven (Part 3 §3.2).

**Evidence:** Part 3 scenarios 1, 2 and 5; `test_authz_coverage.py`; 13 authentication tests. Testing found and fixed two timing leaks.

---

## DDR-4: Document sharing and permission revocation

**Problem.** How does the teacher give the HOD or the print office access without the server ever seeing a key? And how is access taken away again, including from someone who kept a copy of a key?

**Alternatives considered.**

| Option | Assessment |
|---|---|
| The server re-encrypts for the recipient | The server would see the DEK, which breaks DDR-1 |
| A shared password per paper | Cannot be revoked per person; people reuse it |
| "Anyone with the link" URLs | Bearer access: leaks through history, logs and forwarding; no attribution |
| **The owner's browser wraps the DEK for the recipient's public key; access-control row + wrapped key per person; optional expiry; immediate revocation followed by re-encryption** | **Selected** |

**Decision and justification.**
- **Sharing:** the owner looks the recipient up by exact email and checks their fingerprint, then wraps every version's DEK for them.
- **Revocation:** deletes the recipient's access row and every wrapped key immediately. Their next request is denied.
- **Re-encryption** (`revocation_mode = rotate`, the default): the owner's browser re-encrypts the current version under a new DEK for the remaining members only.
- **Expiry:** expiry times are enforced on every request.
- **Upload check:** the server rejects an upload that does not wrap the key for exactly the current members.

**Information Security concepts.**
- Discretionary access control.
- Revocation and key rotation.
- Time-bound access (least privilege in time).
- Forward protection of new versions.
- Accountability through recorded downloads.

**Limitations, risks and trade-offs.**
- Copies already downloaded cannot be recalled (L-4.1).
- Old versions remain readable to a removed user who kept both the key and a copy of the ciphertext.
- Re-encryption needs the owner's browser, so there is a window until the owner acts (L-4.2).
- Printed papers are outside the system (L-4.4).

**Evidence:** Part 3 scenario 6. The removed TA got 404 at once, the kept key failed on the new version, and expiry was enforced.

---

## DDR-5: Audit logging and protection of audit records

**Problem.** Investigators must be able to tell who accessed a paper and when, and an insider who changes the log to hide their actions must be detected.

**Alternatives considered.**

| Option | Assessment |
|---|---|
| Plain log table or text file | Anyone with write access edits it silently |
| Plain hash chain | Anyone with write access can recompute the hashes |
| External logging service only | Strong, but needs infrastructure beyond the project's local setup |
| **Append-only triggers + HMAC chain with a key outside the database + signed checkpoints outside the database + verification tool + alert rules** | **Selected** |

**Decision and justification.** Four independent layers:
1. **Triggers** block UPDATE and DELETE for every connection.
2. **Keyed HMAC chain:** each record's MAC covers the previous MAC. The key is not stored in the database, so a database writer cannot recompute the chain.
3. **Signed checkpoints:** Ed25519-signed checkpoints are written outside the database. They catch a cut-off tail and a complete rewrite.
4. **One-click verification** reports the exact broken records.

In addition:
- Record numbers are never reused, so a deleted record leaves a gap.
- Every successful access stores the grant that allowed it.
- Passwords, keys and paper contents are never logged.
- Eight rule-based alerts point investigators to suspicious patterns.

**Information Security concepts.**
- Accountability and non-repudiation.
- Integrity of logs, tamper evidence.
- Separation of duties: the administrator reads the log but cannot change it.
- Security monitoring and anomaly detection.
- Data minimisation in logs.

**Limitations, risks and trade-offs.**
- The design detects tampering; it does not prevent it. Someone who can write the database file can drop the triggers.
- The newest records can be removed without trace if nothing else is logged before verification (Part 3 §3.7, 7b).
- With the database **and** both server secrets, an attacker could rewrite the local checkpoint file too. That is why checkpoints belong on a separate host in production.

**Evidence:** Part 3 scenario 7. Every edit, deletion and truncation was reported. Testing found and fixed the reuse of record numbers.

---

## DDR-6: The administrator holds no document keys

**Problem.** The IT administrator needs to run the system. Should that include the power to read exam papers?

**Alternatives considered.**
- **Read everything:** one compromised or bribed administrator account exposes all papers.
- **Policy only** ("the admin could, but must not"): unenforceable.
- **Key escrow with break-glass access** (split key, two officers): valid where law requires it, but it is a built-in backdoor plus complexity.
- **No keys at all: selected.**

**Decision and justification.** No wrapped DEK is ever created for the administrator. Even an administrator who inserts themselves into the access-control table directly receives ciphertext only (Part 3 scenario 5). Administrators also cannot change their own account. The most powerful account therefore cannot become the biggest leak.

**Information Security concepts.** Least privilege, separation of duties, insider threat, cryptographic enforcement instead of policy.

**Limitations, risks and trade-offs.**
- No recovery path for lost keys (DDR-2).
- An administrator can still **disable** a teacher's account just before an exam. That is a denial of service, not a leak, and it is recorded. Fix: second-administrator approval (Part 3 §3.5).

---

## DDR-7: Client-derived AuthKey (the password never reaches the server)

**Problem.** The password both authenticates the user and protects their private keys. If the server received the password, it could derive the user's encryption keys.

**Alternatives considered.**
- **Send the password; the server hashes it** (standard): the server sees the password, so it could unlock the keys.
- **Single sign-on only:** no secret left to derive keys from.
- **Passkeys (WebAuthn):** the best phishing resistance, but key derivation needs an extension that is not widely supported yet.
- **The browser derives an AuthKey and a KEK separately from the password: selected.**

**Decision and justification.**
- The browser runs Argon2id on the password, then HKDF with two different labels.
- One result (AuthKey) is sent and hashed again on the server with Argon2id.
- The other (KEK) never leaves the browser.
- Unknown emails get a stable fake salt, so the login step does not reveal which accounts exist.

**Information Security concepts.** Key separation, zero-knowledge storage of credentials, defence against offline attacks (memory-hard hashing twice), user-enumeration resistance.

**Limitations, risks and trade-offs.**
- The server cannot enforce password rules (L-3.5).
- A malicious server could serve modified JavaScript that captures the password (L-2.1).

---

## DDR-8: SQLite file in a local folder instead of a database server

**Problem.** The metadata (users, sharing rules, wrapped keys, audit log) needs a database. The project must run from a local folder without installing a database server.

**Alternatives considered.**

| Option | Assessment |
|---|---|
| PostgreSQL server (first prototype, in Docker) | Database roles let the application be limited to INSERT on the audit log. But it needs a separate server or container |
| JSON or CSV files | No transactions, no constraints, easy to corrupt |
| **SQLite file (`data/examvault.db`)** | **Selected:** built into Python, one file, transactions, foreign keys, CHECK constraints and triggers |

**Decision and justification.** SQLite gives the integrity features the design needs (transactions, foreign keys, triggers, AUTOINCREMENT) with zero setup. The whole system lives in one folder that a grader can run directly. The first prototype used PostgreSQL. The move was made at the project's request, and every test and every piece of Part 3 evidence was run again on SQLite.

**Information Security concepts.** Integrity constraints, append-only enforcement by triggers, simplicity (economy of mechanism), and availability of the system for its users.

**Limitations, risks and trade-offs.**
- **No database user roles.** Anyone who can write the file can drop the audit triggers. Operating-system file permissions are the only barrier, so layers 2 to 4 of DDR-5 carry the detection.
- **One writer at a time.** Enough for one department; a larger deployment would move back to a database server.
- **Location matters.** The file sits next to the blob folder. In production the blob storage would move to a separate store (Part 1, Q1.1 option C), so that one copied folder does not hold both.
