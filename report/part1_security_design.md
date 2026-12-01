# Part 1: Security Research and Design

**Project:** ExamVault, a Secure Document Management System for university exam papers
**Course:** CS3002 Information Security
**Status:** Draft 2 (2026-11-21)

---

## 0. Foundations

The five problem areas in the brief all depend on one shared picture: the real-world use case, what we protect, from whom, and which parts of the system we trust. That picture is set out once here, and the five sections refer back to it.

### 0.0 Use case: ExamVault

**The problem.** Exam papers are among the most sensitive documents a university handles. Before the exam, a paper passes through many hands: the course teacher writes it, the Head of Department (HOD) reviews it, and the exam office prints it. It sits on shared drives, email attachments and USB sticks, and any IT staff member with server access can open it. Leaked papers force a university to cancel and repeat exams, and a paper changed after approval makes an exam unfair. Usually nobody can say afterwards who opened the paper, or when.

**The solution.** ExamVault is a secure document management system built around this workflow. Only the people who need a paper can ever read it, and that includes the system administrator: they cannot read it either. Every change is detectable and every access is recorded.

**Users and roles**

| ExamVault user | System role | Document role | What they do |
|---|---|---|---|
| Course teacher (examiner) | `user` | `owner` | Writes and uploads the paper and answer key, shares them, revokes access, deletes old drafts |
| Head of Department (HOD) | `user` | `editor` | Reviews the paper and uploads a corrected version |
| Teaching assistant (TA) | `user` | `viewer` (optional) | Reads the answer key for grading after the exam. Removed when they leave the course |
| Exam or print office | `user` | `viewer`, with expiry | Downloads the final paper for printing. Access expires automatically after the exam |
| IT administrator | `admin` | none | Manages accounts and audit logs. **Cannot read any paper** |

**Lifecycle of one exam paper**

1. The teacher uploads a draft. It is encrypted in the browser before upload.
2. The teacher shares it with the HOD as `editor`. The HOD reviews it and uploads a corrected version, signed with the HOD's key.
3. The teacher approves the final version and shares it with the exam office as `viewer`, with access expiring at the end of exam day.
4. The exam office downloads and prints it. Each download is recorded in the audit log.
5. After the exam, the exam office's access expires automatically. TAs get the answer key for grading.
6. When the semester ends, the teacher deletes old drafts, which destroys their keys (crypto-shredding). The audit history is kept.

**Why each security goal matters here**

| Goal | Failure in ExamVault terms |
|---|---|
| Confidentiality | A leaked paper means a cancelled exam, a repeat exam and damage to the university's reputation |
| Integrity | A question changed after HOD approval makes the exam unfair and can be used to favour certain students |
| Authenticity | Everyone must know the printed paper is the version the teacher and HOD approved, not a swapped copy |
| Accountability | If a paper leaks, the investigation committee must find out who accessed it and when |
| Availability | The paper must be ready to print on the morning of the exam |

**Scope.** ExamVault is the scenario we demonstrate. The design itself is general: the same mechanisms protect any confidential documents (HR files, medical reports, legal cases). The rest of this part describes the general mechanisms and uses ExamVault for examples.

### 0.1 Assets

| ID | Asset | Why it matters | ExamVault example |
|---|---|---|---|
| A1 | Document contents | The main confidential asset | Exam questions and answer keys |
| A2 | Document metadata (file name, type, size, owner, timestamps) | Can reveal sensitive facts even when the contents stay hidden | A file named `CS3002_Final_SetB_AnswerKey.pdf` shows which set will be used |
| A3 | Sharing relationships (who can access what) | Show organisational structure and who collaborates with whom | Who is the examiner of which course |
| A4 | User credentials (passwords, MFA secrets) | Give access to every other asset | A teacher's login |
| A5 | Cryptographic keys (user private keys, document keys) | Allow documents to be decrypted | The key that opens one paper |
| A6 | Audit records | Provide accountability. If they can be altered, an attack can be hidden | The record of who opened a paper the night before the exam |
| A7 | Service availability | Users must be able to reach their documents | The paper must be printable on exam morning |

### 0.2 Threat actors

| ID | Actor | Capability assumed | ExamVault example |
|---|---|---|---|
| T1 | External attacker | Has network access to the public interface. Can send any request and replay or change parameters | An outsider trying to steal papers to sell them |
| T2 | Malicious or curious registered user | Has a valid account. Tries to reach documents beyond their permissions (IDOR, privilege escalation) | A TA or a teacher of another course trying to open a paper they were not given |
| T3 | Revoked user | Had legitimate access in the past, may have kept data, and tries to keep using it | A TA removed from the course, or the print office after the exam |
| T4 | Malicious or curious administrator | Has full rights inside the application. Tries to read user documents or hide their own actions | An IT administrator offered money for a paper |
| T5 | Storage or database thief | Gets a copy of the file storage, the database, or a backup (misconfigured bucket, stolen disk, leaked dump) | A stolen server disk or a leaked backup |
| T6 | Insider with write access to the infrastructure | Can change stored files, database rows, or audit rows directly, outside the application | Someone with database access who changes questions or removes their tracks from the log |

### 0.3 Trust assumptions

1. The **user's device and browser are trusted** while the user is logged in. If the endpoint is compromised (malware, keylogger), this design cannot protect that user's data. This is stated as a limitation, not hidden.
2. **TLS** correctly protects traffic between the browser and the server, using the standard web PKI.
3. The browser's **Web Crypto API** and the established libraries we use implement their algorithms correctly. We do not implement any cryptographic algorithm ourselves, as the brief requires.
4. **The server is trusted to serve the genuine client code**, but it is *not* trusted to see plaintext documents or user private keys. This is the main limitation of browser-based end-to-end encryption (see §2.6, L-2.1).
5. Server secrets (audit HMAC key, checkpoint signing key, session secret) are stored **outside the database and outside the repository**, in environment or secret-manager configuration.

### 0.4 Security goals

| Goal | Meaning in this system |
|---|---|
| Confidentiality | Only users who were granted access can read a document's contents and file name. This includes the server, database administrators and system administrators |
| Integrity | Any change to a stored document outside the normal workflow is detected, and so is substitution of a forged document |
| Authenticity | A reader can verify *which user* produced a document version |
| Authorisation | Every operation is checked on the server against the current permissions. Access is denied by default |
| Accountability | Every security-relevant action is attributed to a user, and the audit trail cannot be changed without detection |
| Availability | Lost passwords do not mean lost data for users who kept their recovery code |

### 0.5 Design principles applied

The design follows the Saltzer and Schroeder principles and maps each one to a concrete mechanism.

| Principle | Where it is applied |
|---|---|
| Least privilege | Administrators get no document keys (§5.4). Viewers cannot upload, and editors cannot share (§3.2). Triggers in the database stop every `UPDATE` or `DELETE` of audit rows (§5.2) |
| Complete mediation | One authorisation function runs on every document route, including key fetches and version lists (§3.4) |
| Fail-safe defaults | Deny unless an access-control row grants the action. Unknown and forbidden documents give the same response (§3.3) |
| Defence in depth | Server-side authorisation **and** encryption on the client: a bypass of one control still leaves the attacker with ciphertext only (§2.1) |
| Separation of duties | Administrators manage accounts and audits but cannot read documents or change audit records (§5.4) |
| Economy of mechanism | One encryption scheme (AES-256-GCM) for all content, and one authorisation function for all routes |
| Open design | Security depends on keys, not on hidden URLs or secret algorithms. Document IDs are random, but the access-control check is the real control (§3.3) |
| Key separation | Separate keys for authentication, private-key wrapping, encryption and signing, each derived for a single purpose (§2.3) |

### 0.6 Architecture chosen (summary)

After comparing the options in §2, we chose **client-side (end-to-end) envelope encryption with server-side authorisation as a second, independent layer**.

```
 TRUST BOUNDARY 1: user device                     TRUST BOUNDARY 2: server side
+--------------------------------+      TLS      +---------------------------------------------+
| Browser client                 |  ciphertext   | API server (FastAPI)                         |
|  - derives keys from password  | ------------> |  - authentication (Argon2id, TOTP)           |
|  - AES-256-GCM encrypt/decrypt |  wrapped keys |  - session management                        |
|  - wraps keys (RSA-OAEP)       |  signatures   |  - authorize(user, action, doc) on EVERY call|
|  - signs/verifies (ECDSA)      | <------------ |  - verifies upload signatures, stores hashes |
|  Plaintext exists ONLY here    |               |  - writes HMAC-chained audit records         |
+--------------------------------+               +--------+----------------------+-------------+
                                                          |                      |
                                       TRUST BOUNDARY 3   |                      |  TRUST BOUNDARY 4
                                  +-----------------------v--+        +----------v---------------+
                                  | Metadata DB (SQLite file)|        | Blob storage (filesystem |
                                  |  users, ACL, wrapped     |        |  or object store)        |
                                  |  keys, hashes, audit log |        |  ciphertext only, random |
                                  +--------------------------+        |  UUID names              |
                                                                      +--------------------------+
                                  Server secrets (audit HMAC key, checkpoint signing key, session
                                  secret): environment or secret manager, NOT in DB, NOT in repo.
                                  Audit checkpoints: exported to a separate append-only location.
```

**One-sentence summary:** plaintext and usable keys exist only on the devices of authorised users, so a compromised database, storage system, backup or administrator account reveals only ciphertext and limited metadata, while server-side access control blocks unauthorised requests before any ciphertext is served.

### 0.7 Configurable parameters

Values that a deployment may need to change are **settings, not hard-coded constants**. The recommended value is the default. The implementation in Part 2 must read these from configuration.

| Setting | Default | Options | Section |
|---|---|---|---|
| `client_kdf` | Argon2id, m=64 MiB, t=3, p=1 | Argon2id parameters; PBKDF2-SHA256 with 600,000 iterations as fallback | §2.3 |
| `server_auth_hash` | Argon2id, m=19 MiB, t=2, p=1 (OWASP minimum) | Higher Argon2id parameters | §3.1 |
| `password_min_length` | 12 | integer | §3.1 |
| `breached_password_check` | on | on or off | §3.1 |
| `mfa_required_roles` | `[admin]` | `[]`, `[admin]`, `[admin, user]` | §3.1 |
| `registration_mode` | `approval` | `open` or `approval` or `admin_only` | §3.1 |
| `login_max_failures` | 5 per 15 min, then a 15 min lock | integers | §3.1 |
| `session_idle_timeout` | 15 min | minutes | §3.1 |
| `session_absolute_timeout` | 8 h | hours | §3.1 |
| `unauthorized_response` | `404` | `404` or `403` | §3.3 |
| `revocation_mode` | `rotate` | `soft` or `rotate` | §4.3 |
| `share_default_expiry` | none | none or duration | §4.2 |
| `public_links` | off | off or on (capability links, §4.4) | §4.4 |
| `max_upload_size` | 25 MB | MB | §1.1 |
| `size_padding` | off | off or bucket (round up to 64 KiB) | §1.5 |
| `audit_checkpoint_interval` | every 100 records or 1 h | records or time | §5.2 |
| `anomaly_thresholds` | 20 downloads/10 min; 10 denials/5 min | integers | §5.5 |

---

## 1. Data Storage and Confidentiality

### Q1.1 How will uploaded documents be stored?

**Alternatives considered**

| Option | Strengths | Weaknesses |
|---|---|---|
| A. Files as BLOBs inside the database | One system to back up; transactional consistency | Database grows very large; a database dump leaks everything at once; mixes two kinds of data with different protection needs |
| B. Files on the local filesystem, metadata in the database | Simple; fast; keeps storage and database separate | Path traversal risk if file names come from user input; one server only |
| C. Object storage (S3/MinIO), metadata in the database | Scales; supports separate access policies; versioning | Extra service to run; bucket misconfiguration is a common cause of breaches |

**Selected:** Option B for the prototype. All file access goes through two small functions (write a blob, read a blob), so Option C can replace it without design changes.

**Metadata database.** The metadata goes in **SQLite**: a single database file in the application's local `data/` folder, next to the blob folder. We also considered a PostgreSQL server.

| | SQLite (selected) | PostgreSQL server (considered) |
|---|---|---|
| Setup | None: built into Python, one file in a local folder | A separate server or container to install and run |
| Database user roles | None: anyone who can write the file can change anything in it | Roles: the application can be limited to `INSERT` on the audit log |
| Triggers, foreign keys, transactions | Yes | Yes |
| Concurrent writers | One at a time (enough for one department) | Many |

We chose SQLite because the project must run from a local folder without extra software. The cost is the loss of database roles; Q5.2 explains how the audit log stays tamper-evident without them.
- Each stored object is the **ciphertext of one document version**, named by a random UUIDv4 with no extension, for example `blobs/3f/3f9c...e1`. The name is never taken from user input, which removes path traversal and file-name injection.
- The storage directory is **outside the web root** and is never served directly. Every download goes through the authorised API route (§4.5).
- `max_upload_size` (default 25 MB) is enforced on the server before the file is stored.

**Justification:** keeping storage and database separate means a compromise of one does not give the attacker the other (§1.5). The filesystem keeps the prototype simple without weakening the design, because the protection comes from encryption, not from the storage medium.

### Q1.2 Original form, protected form, or a combination?

**Alternatives considered**

| Option | Assessment |
|---|---|
| Original (plaintext) | Rejected. Any storage leak, backup leak or curious administrator exposes everything |
| Protected by full-disk or database encryption only | Rejected as the *only* control. It protects against a stolen disk but not against anyone who can query the running system, including administrators and an attacker with application-level access |
| Protected with server-side encryption under one server key | Better, but the server and administrators can still decrypt everything. One key compromise exposes all documents |
| **Protected with client-side encryption, one key per document version** | **Selected** |

**Selected:** documents are stored **only in protected form**. Each document version is encrypted with its own random 256-bit Data Encryption Key (DEK) using AES-256-GCM. The file name and MIME type are encrypted with the same DEK in a separate operation with its own nonce. Plaintext is never written to server storage, server temporary files or logs.

Disk encryption on the server is still recommended as an extra layer (defence in depth), but the design does not depend on it.

### Q1.3 At what point does protection take place?

**Alternatives considered**

| Encryption point | Who can read plaintext | Assessment |
|---|---|---|
| At the storage layer (disk encryption) | The OS, the application, administrators | Protects only against physical theft |
| In the application server, before writing to storage | The server process and anyone controlling it | Protects storage and backups but trusts the server completely |
| **In the client, before upload** | **Only the user's device and authorised recipients** | **Selected** |

**Selected:** the encryption boundary is the **user's browser**. The file is encrypted in memory with the Web Crypto API *before* it leaves the device. The network (in addition to TLS), the API server, the database, the storage system and backups therefore handle ciphertext only.

**Justification:** this is the only option where a compromised server or administrator cannot read documents. It turns "the administrator must not read documents" (§5.4) from a policy promise into a **cryptographic guarantee**.

**Trade-off accepted:** the server cannot scan contents for malware, index them for search, or create previews. For this system's purpose (confidential documents), confidentiality takes priority over these features.

### Q1.4 What goes in the database, and what is stored separately?

| Data | Location | Protection | Reason |
|---|---|---|---|
| Document contents | Blob storage | AES-256-GCM (client-side) | Large; kept apart from the metadata needed to find it |
| File name, MIME type | Database (`document_versions.enc_metadata`) | AES-256-GCM under the document DEK | Names often reveal the subject of a document |
| Document ID, owner ID, timestamps, version number, size | Database | Plaintext (needed for server operations) | The server must enforce ownership and order versions. Exposure is listed in §1.5 |
| Ciphertext SHA-256 hash, GCM nonce, uploader signature | Database | Integrity data, not secret | Lets the server check stored blobs without decrypting them (§2.2) |
| Wrapped DEKs (one per authorised user per version) | Database (`document_keys`) | Encrypted with the recipient's RSA-OAEP public key | Useless without the recipient's private key |
| Access-control list (user, role, expiry, granted by) | Database (`acl`) | Plaintext, server-enforced | Needed for authorisation on every request |
| User public keys | Database | Public by definition | Needed for sharing and signature checks |
| User private keys (encryption and signing) | Database | Encrypted with a key derived from the user's password, plus a second copy encrypted with the recovery key | Lets the user log in from any device without the server being able to use the keys |
| Authentication verifier | Database | Argon2id hash of the client-derived AuthKey | The server never sees the password |
| TOTP secrets | Database | Encrypted with a server key held outside the database | A database dump alone does not reveal MFA seeds |
| Sessions | Database or in-memory store | Only a hash of each session token is stored | A stolen session table cannot be replayed |
| Audit log | Database (separate append-only table), plus signed checkpoints exported elsewhere | HMAC chain and signed checkpoints | Tampering is detectable (§5.2) |
| Server secrets (audit HMAC key, checkpoint signing key, TOTP encryption key, session secret, fake-salt key) | Environment or secret manager | Never in the DB, never in the repository | A DB or storage compromise alone must not give the attacker these keys |

**Principle:** each store holds only what it needs, and **no single store holds both the ciphertext and a usable key for it**.

### Q1.5 If an attacker gets access to the storage system, what can they learn?

The brief asks about the storage system. We answer for each realistic compromise scope, because attacks rarely stop exactly at one boundary.

| Compromise scope | Attacker CAN learn | Attacker CANNOT learn |
|---|---|---|
| **Blob storage only** (T5) | Number of stored versions, approximate size of each (ciphertext length = plaintext length + 16-byte tag), creation and modification times | Contents, file names, owners, who shares with whom. Blob names are random and not linked to users |
| **Database only** (T5) | User emails, roles, public keys; document IDs, owners, sizes, timestamps, version counts; the full sharing graph; audit records (metadata only); Argon2id verifiers; encrypted private keys | Contents (not present), file names (encrypted), DEKs (wrapped), private keys (encrypted), passwords (only an Argon2id hash of a derived key) |
| **Database + storage** (T5) | All of the above, plus which blob belongs to which document | Still no contents or names. The attacker would have to crack a user's password through Argon2id (deliberately slow and memory-hard) to unwrap that one user's keys |
| **Database + storage + server secrets** (full server-side compromise at rest) | All of the above; could forge new audit entries with a valid HMAC | Still no document contents: the server secrets do not include any document keys. Audit entries already exported to checkpoints cannot be rewritten without detection |
| **Live, active server compromise** (T6, ongoing) | Could serve malicious JavaScript and capture passwords of users who log in afterwards | Documents of users who do not log in during the compromise stay protected. This residual risk is stated in §2.6 (L-2.1) |
| **One user's device** | That user's documents and the documents shared with them | Other users' documents |
| **Administrator account** (T4) | Account list, audit records | Any document contents (no wrapped DEK exists for administrators) |

**Metadata that leaks by design, and the mitigations:**
- *Sizes:* the ciphertext length shows the approximate plaintext size. Mitigation: the optional setting `size_padding = bucket` rounds sizes up to 64 KiB buckets, at a storage cost. It is off by default.
- *Sharing graph and timestamps:* needed for server-side authorisation, so they cannot be hidden from the server. Accepted and documented.
- *Weak passwords:* an attacker holding the database can attempt offline guessing. Mitigations: Argon2id with tuned parameters, a minimum length of 12, and a check against breached-password lists.

### 1.6 Limitations (Area 1)

- L-1.1: metadata (sizes, timestamps, sharing graph) is visible to anyone with database access.
- L-1.2: the server cannot scan encrypted uploads for malware. Recipients must treat downloads as untrusted files.
- L-1.3: the local filesystem is a single node. Object storage would be needed for redundancy at scale.
- L-1.4: database backups contain the wrapped keys. Deleting a document removes its key rows, but older backups keep them until the backups expire (§3.2 deletion note).

---

## 2. Cryptographic Protection

### 2.0 Algorithm selection

| Purpose | Selected | Alternatives considered | Reason for the choice |
|---|---|---|---|
| Content encryption | **AES-256-GCM** (96-bit random nonce, 128-bit tag) | AES-CBC + HMAC (secure but two primitives and order-of-operations risks); ChaCha20-Poly1305 (excellent, but not in Web Crypto); DES/3DES (rejected: 56-bit key brute-forceable; 3DES deprecated by NIST, 64-bit block) | Authenticated encryption gives confidentiality and integrity in one primitive. Built into Web Crypto with hardware acceleration. AES is the NIST standard (FIPS 197) |
| Key wrapping (sharing) | **RSA-OAEP, 3072-bit, SHA-256** | ECDH (P-256/X25519) + HKDF + AES-KW (smaller keys, more steps); RSA PKCS#1 v1.5 (rejected: padding-oracle history) | Directly supported by Web Crypto `wrapKey`. 3072-bit gives about 128-bit security (NIST SP 800-57), matching AES-128 or better. Simple to explain and audit |
| Digital signatures | **ECDSA P-256 with SHA-256** | RSA-PSS (larger signatures); Ed25519 (strong, but browser support only recent) | Small, fast, Web Crypto-native, NIST-approved (FIPS 186-5) |
| Password-based key derivation (client) | **Argon2id** (RFC 9106) | PBKDF2-SHA256 (Web Crypto-native but not memory-hard, so GPU cracking is cheaper); scrypt; bcrypt (not a KDF; 72-byte limit) | Memory-hard: the strongest available defence against offline guessing. Winner of the Password Hashing Competition. PBKDF2 is kept as a fallback setting |
| Key separation | **HKDF-SHA256** (RFC 5869) | Using the password-derived key directly for several purposes (rejected: breaks key separation) | Derives independent sub-keys for authentication and wrapping from one master key |
| Integrity fingerprint | **SHA-256** of the ciphertext | SHA-512 (also acceptable; SHA-256 chosen to match ECDSA-P256 and HKDF) ; MD5/SHA-1 (rejected: broken collision resistance) | Collision-resistant and standard |
| Audit chain | **HMAC-SHA256** + **Ed25519** checkpoint signatures (server-side) | Plain hash chain (rejected: anyone with DB write access can recompute it) | A keyed MAC cannot be recomputed without the key held outside the database |

**Libraries (all established; no algorithm is implemented by us):**
- Client: the W3C **Web Crypto API** (`SubtleCrypto`), built into the browser, and **hash-wasm** for Argon2id.
- Server (Python): **cryptography** (pyca) for signature checks and Ed25519, **argon2-cffi** for password hashing, the standard-library `hmac`/`hashlib`/`secrets` modules, and **pyotp** for TOTP.

### Q2.1 How do we ensure only authorised users can read confidential documents?

There are **two independent layers**. Bypassing one still leaves the other.

1. **Access control (server-side):** the server serves ciphertext and wrapped keys only to users whose access-control row allows it (§3.4).
2. **Cryptographic (end-to-end):** even if ciphertext is obtained anyway (storage leak, authorisation bug, administrator), it can only be decrypted by someone who holds a wrapped DEK *and* the matching private key.

**Key hierarchy:**

```
password ──Argon2id(salt_u, client_kdf)──> Master Key MK (256-bit, client only, never sent)
   MK ──HKDF("auth")──> AuthKey ───────────> sent at login; server stores Argon2id(AuthKey)
   MK ──HKDF("wrap")──> KEK_u (AES-256-GCM) ──> encrypts the user's private keys
recovery code (128-bit random, shown once) ──> KEK_recovery ──> second copy of the private keys

per user:      RSA-OAEP keypair (Enc_pub, Enc_priv)   ECDSA keypair (Sig_pub, Sig_priv)
per version:   DEK (random AES-256) ──AES-GCM──> ciphertext + encrypted file name
               DEK ──RSA-OAEP(Enc_pub of each authorised user)──> wrapped DEK rows
```

**Upload flow (owner):**
1. The client generates a fresh random DEK and a random 96-bit nonce.
2. The client encrypts the file with AES-256-GCM. The **associated data (AAD)** is `doc_id || version`, which binds the ciphertext to one document and one version. A blob moved to another document or version fails decryption.
3. The client encrypts the file name and MIME type with the same DEK and a different nonce.
4. The client wraps the DEK with the owner's RSA-OAEP public key.
5. The client signs `SHA-256(doc_id || version || ciphertext_hash || enc_metadata_hash || nonce)` with the owner's ECDSA private key.
6. The client sends the ciphertext, wrapped DEK, nonce, encrypted metadata and signature.
7. The server authorises the request, **checks the signature against the uploader's registered public key**, computes and stores the ciphertext SHA-256, writes the blob, and records an audit entry.

**Download flow:** the server authorises the request and returns the ciphertext and *that user's* wrapped DEK. The client unwraps the DEK with its private key, checks the signature, decrypts (which also checks the GCM tag and AAD), and only then shows or saves the file.

### Q2.2 How do we detect unauthorised modification of a stored document?

Three layers, each catching a different attack:

| Layer | Mechanism | Detects | Where it is checked |
|---|---|---|---|
| 1 | **SHA-256 of the ciphertext** stored in the DB at upload | Any change to the blob on disk (bit flip, replacement, truncation) | Server: on every download, and in a scheduled or administrator-triggered integrity scan, **without decrypting** |
| 2 | **AES-GCM authentication tag + AAD** | Any change to the ciphertext, nonce or AAD; a blob moved to another document or version | Client: decryption fails, so no corrupted plaintext is ever shown |
| 3 | **ECDSA signature** by the uploader | *Substitution by an insider with write access to both the DB and storage* (T6) | Client on download; server on upload |

**Why layer 3 is needed:** an insider who can write to the DB and storage could encrypt a *forged* document under a new DEK, wrap it with a victim's public key (public keys are public) and replace both the blob and the wrapped-key row. GCM would accept this, because it is a valid encryption. Only the signature exposes it: the insider cannot sign as the owner without the owner's private key.

**Rollback:** the signed data includes `version`, and the server keeps a version counter that only increases. A client warns if the version it receives is lower than the last one it saw for that document. Full rollback prevention against a fully compromised server would need state held on the client. This is listed as limitation L-2.4.

**Response to a detected change:** the download is refused, the user sees "integrity check failed", and an `INTEGRITY_FAILURE` audit event is recorded with the document ID, version, and expected and actual hash. Part 3 scenario 4 demonstrates this.

### Q2.3 How does the system manage the cryptographic material?

**Key lifecycle:**

| Key | Generated | Stored | Used | Rotated or destroyed |
|---|---|---|---|---|
| Master Key (MK) | Derived on the client at each login from the password + per-user salt | **Never stored**, only held in memory | Derives AuthKey and KEK_u | Changes when the password changes |
| AuthKey | HKDF(MK, "auth") | Server stores only Argon2id(AuthKey) | Login | Changes with the password |
| KEK_u | HKDF(MK, "wrap") | Never stored | Wraps the private keys | Changes with the password: private keys are re-wrapped and no document needs re-encryption |
| Private keys (RSA, ECDSA) | Client, at registration (Web Crypto `generateKey`) | Server, encrypted under KEK_u and under KEK_recovery | Unwrapping DEKs; signing | On suspected compromise (Q2.4) |
| Recovery code | Client, at registration (128-bit CSPRNG, shown once) | **The user keeps it offline**. The server stores only the private keys encrypted under it | Account recovery | Re-generated after use |
| DEK | Client, once per document version (CSPRNG) | Only in wrapped form, one row per authorised user | Encrypts one version | A new DEK for every new version and on revocation in `rotate` mode. Destroyed when all its wrapped rows are deleted (crypto-shredding) |
| Server secrets | Deployment time | Environment or secret manager | Audit HMAC, checkpoint signing, TOTP encryption, session signing, fake salts | Rotated by the operator. The key ID is stored with each record so verification survives rotation |

**Handling in the client:** decrypted private keys are held only in memory as Web Crypto `CryptoKey` objects marked **non-extractable**, so page scripts cannot export the raw key bytes. A DEK exists as raw bytes only for the moment it is needed (to encrypt, decrypt or wrap it for a new member) and is then overwritten with zeros. Everything is lost on logout or reload, after which the password is needed again. Nothing secret is written to `localStorage`; it holds only public data (pinned key fingerprints and the last version number seen for each document).

**Public key authenticity:** because the server distributes public keys, a malicious server could substitute its own key when the teacher shares a paper with the HOD. Mitigations:
1. The client shows a **key fingerprint** (a short SHA-256 of the public key) that users can compare out of band.
2. The client **pins** a recipient's key the first time it sees it (trust on first use) and warns if the key later changes.
The remaining risk is stated as limitation L-2.2.

### Q2.4 What happens if a user's credentials or keys are compromised or lost?

| Event | Response | Effect on documents |
|---|---|---|
| **Password compromised** | User (or administrator, on request) forces a password change. The client derives a new MK, re-wraps the private keys and registers a new AuthKey hash. **All sessions are revoked.** | No re-encryption needed. Note: an attacker who already downloaded the encrypted private key *and* knows the old password could still unwrap it, so it is treated as a key compromise unless the attacker clearly had no database access |
| **Password forgotten** | User enters the **recovery code**. The client unwraps the private-key copy, the user sets a new password, and a new recovery code is issued | No data lost |
| **Password and recovery code both lost** | An administrator can reset the account, but **cannot recover the keys**. The user gets new keypairs | Documents the user owned become unreadable unless other members still hold wrapped keys and re-share them. **This is a deliberate trade-off:** any mechanism that lets the administrator recover keys would also let the administrator read documents (see §5.4) |
| **Private key compromised** (device theft, malware) | The user revokes all sessions, generates new keypairs, re-wraps every accessible DEK to the new public key, and rotates the DEKs of documents they own (re-encrypt). Other members see a "key changed" warning (Q2.3) | Old wrapped rows are deleted. The attacker keeps only what they had already decrypted or copied |
| **Session token stolen** | Tokens are HttpOnly (not readable by scripts) and bound to idle and absolute timeouts. Sessions can be revoked from the account page or by an administrator | No keys are in the token, so a stolen token gives access to ciphertext only. Decryption still needs the private key, which is only in the logged-in browser's memory |
| **Server secret compromised** | The operator rotates the key. Audit checkpoints exported before the compromise still prove what the earlier log contained | No effect on document confidentiality |

### Q2.5 Which cryptographic operations run on the client, and which on the server?

| Operation | Client | Server | Reason |
|---|---|---|---|
| Password to MK (Argon2id) | ✔ | | The password never leaves the device |
| AuthKey verification (Argon2id of AuthKey) | | ✔ | The server must authenticate. Hashing AuthKey again means a stolen verifier cannot be used as a login credential |
| Keypair generation | ✔ | | Private keys are created where they are used |
| DEK generation, AES-GCM encrypt/decrypt | ✔ | | Plaintext stays on the device |
| DEK wrap/unwrap (RSA-OAEP) | ✔ | | Unwrapping needs the private key |
| Signing | ✔ | | Needs the private key |
| Signature check | ✔ (on download) | ✔ (on upload) | The server rejects forged uploads early. The client does not trust the server's check |
| Ciphertext SHA-256 + blob integrity scan | | ✔ | The server can check storage without being able to decrypt |
| Audit HMAC chain + checkpoint signing | | ✔ | The server is the single place where events are recorded |
| TOTP check, session tokens, CSPRNG for server tokens | | ✔ | Server-side authentication functions |
| TLS | ✔ | ✔ | Protects the channel, including metadata and the AuthKey |

### 2.6 Limitations (Area 2)

- **L-2.1 Code-delivery trust (main limitation):** in browser-based end-to-end encryption, the server delivers the code that performs the encryption. A fully compromised server could deliver modified JavaScript. Mitigations in the design: a strict Content-Security-Policy, Subresource Integrity on scripts, and no third-party scripts. The full fix (a signed desktop app or browser extension) is out of scope for the prototype.
- **L-2.2 Public-key substitution:** reduced by fingerprints and pinning, but users must compare fingerprints for full assurance.
- **L-2.3 Unrecoverable data:** losing both the password and the recovery code loses access to owned documents. This is intentional, so that no administrator backdoor exists.
- **L-2.4 Rollback:** detected through signed version numbers and client warnings, but not fully prevented if the server is fully compromised.
- **L-2.5 Large files:** Web Crypto AES-GCM encrypts in one pass in memory. This is acceptable within the 25 MB `max_upload_size`. Larger files would need chunked encryption with a per-chunk nonce and AAD.

---

## 3. Authentication and Authorisation

### Q3.1 How will the system verify the identity of a user?

**Alternatives considered**

| Option | Assessment |
|---|---|
| Password sent to the server and hashed there | Standard, but the server sees the password. That conflicts with deriving encryption keys from it |
| **Client-derived AuthKey + server Argon2id + TOTP MFA** | **Selected.** The server never sees the password, and the same password also protects the keys |
| Single sign-on (OAuth/OIDC) only | Delegates identity, but gives no secret from which to derive encryption keys. A future extension |
| Passkeys (WebAuthn) | Strongest phishing resistance. Recommended future work; the key derivation would need the PRF extension, which is not yet widely supported |

**Selected login protocol:**
1. **Prelogin:** the client sends the email and receives that user's salt and KDF parameters. To stop **account enumeration**, an unknown email gets a *deterministic fake salt* computed as `HMAC(server_secret, email)`, so real and fake accounts look the same.
2. The client derives MK and AuthKey, and sends the email and AuthKey over TLS.
3. The server checks `Argon2id(AuthKey)` (parameters from `server_auth_hash`) in constant time. Every failure gives the same generic error message, "Invalid email or password".
4. If MFA is required (`mfa_required_roles`, default administrators) or the user enabled it, the server asks for a **TOTP** code (RFC 6238, ±1 time step tolerance, each code accepted only once).
5. On success, a new session is created (session fixation prevention). The client fetches and unwraps the private keys.

**Supporting controls:**
- **Registration:** in the default `registration_mode = approval`, new accounts start as `pending` until an administrator activates them.
- **Passwords:** minimum length `password_min_length` (12). When `breached_password_check` is on (default), it is checked against a breached-password list (k-anonymity range query or a local list). No composition rules, following NIST SP 800-63B guidance. Because the password never reaches the server, **these checks can only run in the browser** (see L-3.5).
- **Brute force:** rate limiting per IP and per account. After `login_max_failures` (5 in 15 minutes), the account is locked temporarily (15 minutes), not permanently, so an attacker cannot lock out a victim indefinitely. Every lock is audited.
- **Sessions:** a random 256-bit opaque token in a cookie with the `__Host-` prefix and the `HttpOnly`, `Secure` and `SameSite=Strict` flags. Only a hash of the token is stored on the server. The session expires after `session_idle_timeout` (15 minutes) idle or `session_absolute_timeout` (8 hours) total. Logout, password change and account disable delete it on the server.
  - *Why not JWT:* stateless tokens cannot be revoked immediately when an account is disabled or a permission is revoked, unless a denylist is added, and a denylist is just a server-side session table.
- **CSRF:** `SameSite=Strict`, plus a synchroniser token on every request that changes state.

### Q3.2 How do we distinguish administrators, owners, editors and viewers?

**Alternatives considered**

| Model | Fit |
|---|---|
| Pure RBAC (roles for the whole system) | Cannot express "this teacher owns *this* paper and this print office may view *it* until exam day" |
| Pure DAC (owners control access) | Fits documents well, but has no system-level administration or account control |
| Pure ABAC (attribute policies, XACML-style) | Very expressive, but heavy for this scope and harder to audit and test |
| **Hybrid: RBAC at system level + DAC per document + ABAC conditions** | **Selected** |

**Selected model:**
- **System roles (RBAC):** `admin` or `user`. These control account and audit functions only.
- **Document roles (DAC):** `owner`, `editor` or `viewer`, stored per document in the `acl` table. The owner decides who gets access.
- **Conditions (ABAC):** the account must be `active`, the share must not be past its `expires_at`, and the session must be valid. All are checked on every request.
- **In ExamVault:** the teacher is the `owner` of their papers, the HOD is an `editor`, and TAs and the print office are `viewer`s. The IT administrator has the system role `admin` and no document role (see the table in §0.0).

**Permission matrix** (the single source of truth for the authorisation code and for the Part 3 tests):

| Action | Owner | Editor | Viewer | Admin (no document role) |
|---|:-:|:-:|:-:|:-:|
| List or see the document in "my documents" | ✔ | ✔ | ✔ | ✘ |
| Download ciphertext + own wrapped key | ✔ | ✔ | ✔ | ✘ |
| Upload a new version | ✔ | ✔ | ✘ | ✘ |
| Share or change roles or revoke | ✔ | ✘ | ✘ | ✘ |
| Delete the document | ✔ | ✘ | ✘ | ✘ |
| Transfer ownership | ✔ | ✘ | ✘ | ✘ |
| See the member list and members' public keys | ✔ | ✔ | ✘ | ✘ |
| View this document's access history | ✔ | ✘ | ✘ | ✔ (metadata only) |
| View the system audit log, run the integrity scan | ✘ | ✘ | ✘ | ✔ |
| Create, activate, disable accounts; revoke sessions | ✘ | ✘ | ✘ | ✔ |
| Change audit records | ✘ | ✘ | ✘ | ✘ (nobody) |

A user's system role and document role are independent. An administrator who owns a document has owner rights on *that* document only.

**Deletion:** the owner deletes the blobs, all wrapped-key rows and all access-control rows. Once no wrapped DEK remains, the ciphertext cannot be recovered (crypto-shredding). The audit records of the document's history are kept.

### Q3.3 How do we stop users from accessing other users' documents?

The targeted threat is **IDOR or broken object-level authorisation**, which is A01 (Broken Access Control) in the OWASP Top 10 (2021).

1. **Identity comes only from the server-side session**, never from a `user_id`, `role` or `owner` field in the request. Request bodies are checked against strict schemas that do not accept these fields, which prevents mass assignment.
2. **Queries are scoped to the current user's permissions.** Every document lookup joins `acl` on the current user, for example `... FROM documents d JOIN acl a ON a.doc_id = d.id WHERE d.id = :id AND a.user_id = :current_user AND (a.expires_at IS NULL OR a.expires_at > now())`. A document the user may not see simply does not exist in the result.
3. **Same response for "forbidden" and "not found":** with `unauthorized_response = 404` (the default), an attacker cannot use the error to learn whether a document ID exists.
4. **Random UUIDv4 identifiers** make guessing impractical. This is defence in depth only: the access-control check in step 2 is the real control, and the design stays secure even if IDs are known.
5. **The cryptographic layer still applies:** even if steps 1 to 3 had a bug, the attacker would get ciphertext with no wrapped DEK for their own key.
6. Every denial is audited as `ACCESS_DENIED`, which feeds the enumeration detection rule (§5.5).

### Q3.4 How are permissions checked on every document operation?

- **One policy enforcement point:** a single function `authorize(session_user, action, doc_id) -> Grant | Deny` implements the permission matrix in §3.2. It runs as a mandatory FastAPI dependency on **every** document route: list, metadata, download, key fetch, version list, upload, share, revoke, delete and audit view.
- **Deny by default:** if no access-control row matches, or the action is not in the role's allowed set, the result is Deny.
- **No route without a check:** an automated test lists every registered route and fails if a document route does not use the `authorize` dependency. This makes complete mediation testable, not just a promise.
- **Checked at use, not cached:** permissions are read from the database on every request, so a revocation takes effect on the next request (no stale permissions).
- **The user interface is not a control:** hiding a button is only for usability. Every Part 3 test sends raw HTTP requests that bypass the UI.
- **Every grant records its reason:** a successful access audit record stores the ID of the access-control row that allowed it, so an investigator can trace *why* access was given (§5.5).

### Q3.5 Can an owner revoke access they granted?

**Yes.** The process is described in §4.3. In short, the access-control row and the user's wrapped-key rows are deleted at once, and the next request from that user is denied. In the default `revocation_mode = rotate`, the document is also re-encrypted under a new DEK, so a revoked user who kept the old DEK cannot read future versions.

### 3.6 Limitations (Area 3)

- L-3.1: TOTP can be phished in real time. WebAuthn is recommended as future work.
- L-3.2: temporary lockout still allows slow password guessing. Rate limiting and breached-password checks reduce the risk.
- L-3.3: the deterministic fake salt hides whether an account exists, but timing differences need care in the implementation. Part 3 (section 3.2) measured them: differences of 0.2 to 8.7 ms, at noise level, after fixing two code paths that skipped the Argon2 work.
- L-3.4: the hybrid model has no delegation (an editor cannot re-share). This is deliberate (least privilege), but it limits collaboration.
- L-3.5: the server never sees the password, so it cannot enforce the minimum length or the breached-password check. A modified client could register a weak password. The impact is limited to that user's own documents, and Argon2id still slows offline guessing.

---

## 4. Secure Document Sharing

### Q4.1 How does one user share a confidential document with another?

**Alternatives considered**

| Option | Assessment |
|---|---|
| Server re-encrypts for the recipient | Requires the server to see the DEK, which breaks end-to-end encryption |
| Share one password for the document out of band | Poor usability, cannot be revoked per person, people reuse passwords |
| Anonymous "anyone with the link" URL | Bearer token: whoever has the link has access (risks in §4.4) |
| **Wrap the DEK with the recipient's public key (envelope sharing)** | **Selected.** The server never sees the DEK, each recipient gets their own key copy, and revocation works per recipient |

**Sharing flow:**
1. The owner enters the recipient's **exact email**. There is no searchable user directory, to prevent enumeration of users.
2. The client fetches the recipient's public key and fingerprint, and checks them against the pinned key if one exists (Q2.3).
3. The client unwraps the DEK of the current version (and of older versions, if the owner chooses to share history) with the owner's private key.
4. The client wraps each DEK with the recipient's RSA-OAEP public key.
5. The client sends `POST /documents/{id}/shares` with `{recipient_id, role ∈ {viewer, editor}, wrapped_keys[], expires_at?}`.
6. The server runs `authorize(owner, SHARE, doc)`, checks that the role value is allowed (owner cannot be granted this way) and that the recipient account is active, writes the `acl` and `document_keys` rows in **one transaction**, and records an audit entry (`SHARE_GRANTED`, with role and expiry).

**New versions by editors:** the editor's client wraps the new DEK to the public key of **every current member** (it fetches the member list from the server) and signs the version. The server rejects the upload unless it contains a wrapped key for every current member, so no member is accidentally left out.

### Q4.2 How do we make sure sharing permissions are enforced?

- **On the server, on every request**, through `authorize` (§3.4). The UI is never relied on.
- **Enforced by cryptography as well:** a user without a wrapped DEK cannot decrypt, even if a server bug served the ciphertext.
- **Role limits:** only the owner can share or revoke. The server rejects a share request from editors or viewers even if it is crafted by hand (Part 3 scenario 5).
- **Expiry:** a share can have an `expires_at` time (default from `share_default_expiry`, none by default). `authorize` treats an expired share as missing. The first request that touches an expired share removes its row and wrapped keys, records `SHARE_EXPIRED`, and applies the `revocation_mode` policy. Lists of documents already leave expired shares out, so no background job is needed. In ExamVault, the print office's access to a paper is set to expire at the end of exam day, so nobody has to remember to remove it.
- **Consistency:** the access-control row and the key rows change together in one transaction. A share never exists without a key, and a key never exists without a share.

### Q4.3 What happens when a user tries to access a document after revocation?

**Revocation process (owner):**
1. The server immediately deletes the user's `acl` row and **all of their `document_keys` rows** for that document, in one transaction. It records `SHARE_REVOKED`.
2. **The next request is denied.** Because permissions are checked at use (§3.4), the revoked user gets `404` on every route, with no grace period. Their open sessions stay valid for *other* documents, but this document no longer exists for them.
3. **The attempt is audited** as `ACCESS_DENIED` with reason `revoked`, which is a signal for investigators (§5.5).
4. With `revocation_mode = rotate` (default), the owner's client generates a new DEK, re-encrypts the current version, wraps the new DEK to the **remaining** members only, and uploads it as a new signed version.

**ExamVault example:** a TA leaves the course a week before the final exam. The teacher removes the TA, and the TA's next request for the answer key is denied. Because of rotation, even a DEK the TA copied from browser memory does not open the re-encrypted paper.

**Why `rotate` is the default:** with `soft` revocation, a revoked user who saved the old DEK from browser memory, together with a copy of the ciphertext, could still decrypt that copy. After rotation, the current and all future versions use a key the revoked user never had.

**Limitations (stated honestly, as the brief requires):**
- Plaintext the user **already downloaded** cannot be recalled. No technical control can stop someone from keeping data they were once allowed to read. Only legal and organisational controls cover this.
- Old versions they were allowed to read stay readable to them *if* they kept the ciphertext and the DEK.
- Rotation costs one re-encryption and re-upload. This is acceptable for documents up to `max_upload_size`.

### Q4.4 What risks come from download links or shared URLs?

| Risk | Explanation |
|---|---|
| Bearer access | Whoever holds the URL has access. There is no identity, so actions cannot be attributed to a person |
| Leakage | URLs end up in browser history, proxy and server logs, `Referer` headers, chat previews, forwarded emails and screenshots |
| Guessable tokens | Sequential or short tokens can be enumerated |
| No effective revocation | A link that was already forwarded keeps working until it expires |
| Pre-fetching | Chat apps and email scanners open links automatically and can use up single-use links |
| Server sees the key | If the decryption key is in the URL path or query string, it reaches the server and its logs |

**Decision:** the default is `public_links = off`. **Sharing is only possible with registered, authenticated users**, so that every access is attributable and revocable.

**If enabled (`public_links = on`), capability links follow these rules:**
- A 256-bit random token, with only its hash stored on the server.
- The DEK is placed in the **URL fragment** (`#k=...`), which browsers never send to the server.
- A short expiry (for example 24 hours), an optional maximum number of uses, and revocation by the owner.
- `Referrer-Policy: no-referrer`, and no third-party content on the page.
- Every use is audited with the link ID.

### Q4.5 How do we handle downloads and temporary copies?

- **No direct blob URLs.** Every download goes through `GET /documents/{id}/versions/{v}/content`, which runs `authorize`, checks the stored SHA-256, and streams the **ciphertext**.
- **Response headers:** `Cache-Control: no-store`, `Content-Type: application/octet-stream`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: sandbox`, so that nothing is stored in browser or proxy caches and the browser cannot interpret the content as a page even if the URL is opened directly. (`Content-Disposition: attachment` was tried and dropped: Chrome then treated the script's own `fetch` as a file download.)
- **No plaintext temporary files on the server:** the server never has plaintext, so it cannot leak it through temporary files, caches or crash dumps.
- **Decryption on the client** happens in memory. The plaintext becomes a `Blob`, is handed to the browser's save dialog through an object URL, and the URL is revoked immediately afterwards. Nothing is written to `localStorage` or IndexedDB.
- **Viewing in the browser** (optional): the plaintext is shown in a sandboxed `iframe` under a strict CSP, so a malicious document cannot run scripts in the application's origin.
- **Every download is audited** (`DOCUMENT_DOWNLOADED`), which feeds the bulk-download detection rule.
- **Limitation:** once saved to the user's disk, the file is outside the system's control (see Q4.3). Watermarking or DRM could discourage leaks but cannot prevent them, and is out of scope.

### 4.6 Limitations (Area 4)

- L-4.1: downloaded plaintext cannot be recalled after revocation.
- L-4.2: `rotate` revocation needs the owner's client to be online. Revocation by expiry is enforced immediately, but rotation waits until the owner next logs in.
- L-4.3: sharing with unregistered people is not supported by default (a deliberate security choice).
- L-4.4: in ExamVault, the printed paper is a physical copy and leaves the system's control. Protecting printed copies (sealed envelopes, print-room procedures) is an organisational control, outside this system.

---

## 5. Auditing and Accountability

### Q5.1 Which user activities should be recorded?

| Category | Events |
|---|---|
| Authentication | `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `MFA_FAILURE`, `ACCOUNT_LOCKED`, `LOGOUT`, `SESSION_EXPIRED`, `PASSWORD_CHANGED`, `RECOVERY_USED`, `MFA_ENABLED/DISABLED` |
| Account administration | `USER_REGISTERED`, `USER_ACTIVATED`, `USER_DISABLED`, `ROLE_CHANGED`, `SESSIONS_REVOKED`, `KEYS_ROTATED` |
| Documents | `DOCUMENT_UPLOADED`, `VERSION_UPLOADED`, `DOCUMENT_DOWNLOADED`, `DOCUMENT_DELETED`, `OWNERSHIP_TRANSFERRED` |
| Sharing | `SHARE_GRANTED`, `SHARE_ROLE_CHANGED`, `SHARE_REVOKED`, `SHARE_EXPIRED`, `LINK_CREATED/USED/REVOKED` |
| Security | `ACCESS_DENIED` (with reason: `no_grant`, `revoked`, `expired`, `role_insufficient`), `INTEGRITY_FAILURE`, `SIGNATURE_INVALID`, `AUDIT_VERIFY_RUN`, `AUDIT_CHAIN_BROKEN` |

**Fields in every record:** `seq` (number that only increases), `timestamp` (server UTC), `actor_id`, `actor_role`, `action`, `target_type`, `target_id`, `outcome` (success/deny/error), `grant_id` (the access-control row that allowed the action), `source_ip`, `user_agent`, `session_ref` (a hash of the session ID, not the token itself), `details` (structured JSON), `prev_mac`, `mac`.

**Never recorded:** passwords, AuthKeys, MFA codes, session tokens, private keys, DEKs (wrapped or not), document contents, or plaintext file names (they are encrypted anyway). Logging code builds records from an allow-list of fields, so a secret cannot be added to a log by accident.

### Q5.2 How are audit records protected against change or deletion?

There are four independent layers. Each blocks or detects a different attacker.

| Layer | Mechanism | Stops or detects |
|---|---|---|
| 1. Append-only triggers | Triggers inside the database file reject every `UPDATE` and `DELETE` on `audit_log`, from the application and from anyone who opens the file directly (for example with the `sqlite3` tool). The application itself has no code path that changes or deletes audit rows | Changes through the application, including through an administrator account or an SQL-injection-style bug, and casual edits with database tools. An attacker who can write the file can drop the triggers first; layers 2 to 4 then detect the change |
| 2. HMAC chain | `mac_n = HMAC-SHA256(K_audit, mac_{n-1} \|\| canonical(record_n))`. `K_audit` is held **outside the database** | Any change, insertion, deletion or reordering inside the chain by someone with write access to the database but without `K_audit`. Unlike a plain hash chain, it cannot be recomputed |
| 3. Signed external checkpoints | Every `audit_checkpoint_interval` (100 records or 1 hour), the server signs `{last_seq, last_mac, timestamp}` with an Ed25519 key and exports it to a separate append-only location (a separate file or host, remote syslog, or a WORM bucket) | **Truncation** (deleting the most recent records, which a chain alone cannot detect) and a complete rewrite of the chain even by someone who stole `K_audit` |
| 4. Verification tool | An administrator function (and a scheduled job) recomputes the chain and compares it with the checkpoints. It reports the first broken `seq`, and the result is itself audited | Makes detection routine instead of only possible in principle. Demonstrated in Part 3 scenario 7 |

**Limitation:** these layers *detect* tampering. They do not physically *prevent* it by someone who can write the database file and drops the triggers (SQLite has no database user roles that could stop them; operating-system file permissions are the only barrier). An attacker with full root access on the server could also stop new records from being written. The external checkpoints limit the damage to records written after the last checkpoint.

### Q5.3 What should an administrator be able to investigate?

- **Search and filter** by user, document ID, action, outcome, time range, source IP and session reference.
- A **user timeline**: everything one account did, in order.
- **Document access history**: who accessed a document, when, and under which grant. Owners can see the history of their own documents (transparency).
- **Security alerts** produced by the rules in §5.5.
- **Integrity status**: the result of the last audit chain check and the last blob integrity scan.
- **Account state**: active or locked accounts, current sessions (with the option to revoke them), MFA status.

**Not visible to administrators:** document contents and file names (encrypted), and credentials or keys (never logged).

### Q5.4 Should an administrator automatically be able to read every user's documents?

**No.**

**Alternatives considered**

| Option | Assessment |
|---|---|
| Administrator can read everything | Rejected. A single compromised or malicious administrator account (T4) would expose all data. It violates least privilege and separation of duties |
| Policy-only restriction (the administrator *could* decrypt but is told not to) | Rejected. Unenforceable, and a stolen administrator account ignores policies |
| Key escrow with break-glass access (the escrow key is split, for example with Shamir's secret sharing, between two officers; every use is audited) | A valid enterprise option where law or compliance requires access to documents. Rejected for the prototype: it adds a recovery backdoor and complexity. Documented as an extension |
| **Administrators hold no document keys at all** | **Selected.** Enforced by cryptography, not by policy: no wrapped DEK exists for an administrator, so even an administrator who edits the access-control table directly receives only ciphertext |

**Justification:** administrators need to *manage the system* (accounts, audits, integrity), not *read the data*. Separating these duties means a compromise of the most powerful account does not become a compromise of all documents.

### Q5.5 How can an investigator tell legitimate access from suspicious activity?

**Every access can be explained:** each successful document access record includes the `grant_id` that allowed it. An investigator can check that the grant existed, had the right role and had not expired at that moment. Legitimate access is *access with a valid grant used normally*.

**Rule-based detection** (thresholds are settings, `anomaly_thresholds`):

| Pattern | Likely meaning |
|---|---|
| Many `ACCESS_DENIED` on *different* document IDs from one account or IP in a short time | IDOR or ID enumeration (Part 3 scenario 2) |
| `ACCESS_DENIED` with reason `revoked` | A revoked user trying to keep access |
| Bulk `DOCUMENT_DOWNLOADED` above the threshold | Data being copied out (exfiltration) |
| A run of `LOGIN_FAILURE` followed by `LOGIN_SUCCESS` | A successful brute-force or credential-stuffing attack |
| Login from a new IP or user agent, or at unusual hours, for that account | A possibly stolen account |
| In ExamVault: a paper opened late at night shortly before its exam, by anyone other than its teacher | A possible leak attempt; the exam committee should review it |
| `INTEGRITY_FAILURE` or `SIGNATURE_INVALID` | Tampering with storage or the database (Part 3 scenario 4) |
| An administrator tries to change their own account (status or role). The system blocks this and records it | Possible misuse of privileges: changes to an administrator account need a second administrator |
| `AUDIT_CHAIN_BROKEN` | Tampering with the audit log (Part 3 scenario 7) |

**Correlation:** `session_ref` links all actions of one session, so an investigator can rebuild exactly what one login did.

### 5.6 Limitations (Area 5)

- L-5.1: tampering is detected, but anyone who can write the database file can still drop the triggers and delete records. Records after the last checkpoint can be lost without proof beyond the gap.
- L-5.2: rule-based detection uses fixed thresholds. It will miss slow, careful attacks and can flag legitimate heavy users. Thresholds are settings so they can be tuned.
- L-5.3: IP-based signals are weak when users are behind NAT or a VPN.

---

## 6. Traceability

Each Part 3 attack scenario maps to the Part 1 controls it tests, and to the ExamVault story used in the demonstration. Each Part 4 decision record draws on the sections below.

| Part 3 scenario | ExamVault demonstration story | Controls tested | Sections |
|---|---|---|---|
| 1. Unauthorised document access | A TA with an account tries to open the CS3002 final paper they were never given | `authorize` deny by default, scoped queries, 404, audit | Q3.3, Q3.4, Q5.1 |
| 2. Identifier manipulation (IDOR) | The TA copies a paper ID from their own course and changes it in the request to guess another paper | Session-only identity, scoped queries, UUIDs, enumeration rule | Q3.3, Q5.5 |
| 3. Storage exposure | The server disk is copied. The thief sees only ciphertext with random names: no questions, no file names | Client-side encryption, encrypted file names, compromise matrix | Q1.3, Q1.5 |
| 4. Document modification | Someone edits a question directly in the stored file on the server. The download is refused as tampered | Ciphertext SHA-256, GCM tag + AAD, signatures | Q2.2 |
| 5. Privilege misuse | The print office (viewer) tries to upload a new version or share the paper. The IT admin tries to open a paper | Permission matrix, owner-only sharing, no administrator access to documents | Q3.2, Q4.2, Q5.4 |
| 6. Permission revocation | A TA removed from the course tries to open the answer key again. The print office tries after its access expired | Immediate deletion, check at use, `rotate`, downloaded-copy limitation | Q4.3 |
| 7. Audit tampering | A rogue admin deletes the log entry showing they tried to open a paper. The chain check reports the break | Append-only triggers, HMAC chain, checkpoints, verification tool | Q5.2 |

| Part 4 decision record | Draws on |
|---|---|
| DDR-1 Document storage and protection | §1 |
| DDR-2 Cryptographic approach and key management | §2 |
| DDR-3 Authentication and access-control model | §3 |
| DDR-4 Sharing and permission revocation | §4 |
| DDR-5 Audit logging and protection | §5 |
| DDR-6 (extra) Administrators hold no document keys | Q5.4 |
| DDR-7 (extra) Client-derived AuthKey instead of server-side password hashing | Q3.1, Q2.3 |

---

## 7. Residual Risk Register

| ID | Risk | Likelihood | Impact | Treatment |
|---|---|---|---|---|
| R1 | Server delivers malicious client code (L-2.1) | Low | High | CSP, Subresource Integrity, no third-party scripts. Signed client app as future work |
| R2 | Weak user password cracked offline from a DB dump | Medium | High (that user only) | Argon2id, minimum length, breached-password check, MFA |
| R3 | Revoked user keeps downloaded copies (L-4.1), for example a TA who downloaded the answer key before being removed | High | Medium | Accepted. Policy and legal controls. `rotate` protects future versions. Download records show who has copies |
| R4 | Metadata leakage (sizes, sharing graph) (L-1.1) | Medium | Low to Medium | Encrypted file names; optional padding |
| R5 | Data lost when password and recovery code are both lost (L-2.3) | Low | Medium | Recovery code at registration; owners can share with a second account |
| R6 | Recent audit records lost after a full server compromise (L-5.1) | Low | Medium | Frequent checkpoints exported off the server |
| R7 | Malware in a shared document (L-1.2) | Medium | Medium | Downloads as attachments, sandboxed viewer, warnings to users |

---

## 8. References

1. NIST FIPS 197, *Advanced Encryption Standard (AES)*.
2. NIST SP 800-38D, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*.
3. NIST SP 800-57 Part 1 Rev. 5, *Recommendation for Key Management*.
4. NIST FIPS 186-5, *Digital Signature Standard*.
5. NIST SP 800-63B, *Digital Identity Guidelines: Authentication and Lifecycle Management*.
6. RFC 9106, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*.
7. RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*.
8. RFC 8017, *PKCS #1: RSA Cryptography Specifications v2.2* (RSA-OAEP).
9. RFC 6238, *TOTP: Time-Based One-Time Password Algorithm*.
10. RFC 8032, *Edwards-Curve Digital Signature Algorithm (EdDSA)*.
11. W3C, *Web Cryptography API*.
12. OWASP Top 10 (2021), A01 Broken Access Control.
13. OWASP Cheat Sheet Series: Password Storage; Session Management; Authorization; Cross-Site Request Forgery Prevention; Logging.
14. OWASP Application Security Verification Standard (ASVS) 4.0.3.
15. J. H. Saltzer and M. D. Schroeder, "The Protection of Information in Computer Systems", *Proceedings of the IEEE*, 1975.
16. W. Stallings, *Cryptography and Network Security: Principles and Practice* (course textbook).
17. Bitwarden, *Security Whitepaper*. Consulted as an example of client-side key derivation that separates the login key from the encryption key. Our design, parameters and sharing model are our own.
