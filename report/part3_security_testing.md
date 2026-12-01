# Part 3: Security Testing and Adversarial Demonstration

**Project:** ExamVault, a Secure Document Management System for university exam papers
**Test date:** 2026-11-21
**Result:** all seven scenarios behaved as designed. Testing found five weaknesses in our own code, and all five were fixed. Three limitations remain, and they are stated with evidence.

---

## 3.0 Test method

**Scope and authorisation.** Every test was run against our own ExamVault instance on the test machine (`127.0.0.1`). It used its own SQLite database file (never the real `data/examvault.db`) and five test accounts on the reserved `.test` domain. No real people, real exam papers or outside systems were involved.

**Database note.** The prototype first used a PostgreSQL server. At the project's request it was moved to SQLite, a single database file in the application's local folder. Every test and every piece of evidence in this part was run again on SQLite.

**The cast.** All five accounts are test accounts that play the roles from Part 1 §0.0:

| Account | Role in the story | Role in ExamVault |
|---|---|---|
| `it.admin@examvault.test` | IT administrator | system `admin`, two-factor authentication on |
| `dr.teacher@examvault.test` | Course teacher | `owner` of the exam paper |
| `hod.cs@examvault.test` | Head of Department | `editor` |
| `ta.ali@examvault.test` | Teaching assistant | no access at first (the attacker in scenarios 1 and 2) |
| `print.office@examvault.test` | Exam or print office | `viewer` until the end of exam day |

The exam paper is `CS3002_Final_Fall2026_SetA.pdf`, a short test text.

**How the attacks were carried out.**

| Attacker | Tool used to play them |
|---|---|
| A user acting through the application | HTTP requests made directly, bypassing the user interface, and a real Chrome browser driven by Playwright for what a user sees |
| An insider or thief who goes around the application | Direct access to the SQLite database file (the `sqlite3` module), plus direct edits to the stored files on disk |

**Evidence.** The script `app/tools/capture_evidence.py` runs all seven scenarios in one go. It saves the following into `report/evidence/`:
- HTTP transcripts (`s1_...txt` to `s7_...txt`), with every request and response;
- database output;
- 15 browser screenshots;
- `results.json`, which holds **53 automated checks: 53 passed**.

The same attacks are also part of the regular test suite (`app/tests/test_scenarios.py`, 14 tests). The whole suite of **34 tests passes**. To reproduce:

```
cd app
python -m tools.capture_evidence        writes report/evidence/
python -m pytest -q                     34 passed
```

To keep the run short, the evidence server used lighter Argon2 parameters for the **browser-side** key derivation. Server-side hashing kept its production values. The offline-guessing cost in §3.3 was measured with the production browser parameters (64 MiB, 3 passes).

### Summary of results

| # | Scenario (ExamVault story) | Asset targeted | Expected | Actual | Checks |
|---|---|---|---|---|---|
| 1 | A TA opens the final paper that was never shared | Paper contents (A1) | Denied, logged | Denied (404), logged as `ACCESS_DENIED no_grant` | 5/5 |
| 2 | The TA changes the document ID in requests | Paper contents, existence of papers | Denied, no leak, flagged | All 8 routes returned 404; "forbidden" and "missing" identical; enumeration alert raised | 4/4 |
| 3 | Storage folder and database are copied | Contents, names, passwords (A1, A2, A4) | Only ciphertext and metadata exposed | No question text, file name or password found anywhere; metadata exposure measured | 8/8 |
| 4 | Stored paper is changed outside ExamVault | Paper integrity | Change detected | Bit flip, forged swap and key swap all detected; one limitation confirmed | 7/7 |
| 5 | Roles try actions beyond their rights | Sharing and editing rights | Refused by the server | 403/404/422 on every attempt; admin got no key even after editing the ACL directly | 10/10 |
| 6 | A TA is removed; print office access expires | Future access to the paper | Immediate loss of access; old key useless | 404 at once; kept key fails on the new version; expiry enforced | 9/9 |
| 7 | Someone edits or deletes audit records | Audit trail (A6) | Blocked or detected | Blocked by triggers for every connection; every edit, deletion and truncation reported; one limitation confirmed | 10/10 |

---

## 3.1 Scenario 1: Unauthorised document access

**Threat and asset.** A registered user (threat actor T2, a TA) tries to read an exam paper they were never given. The asset is the paper's content (A1).

**Steps.**
1. The teacher uploads the final paper and shares it with the HOD and the print office only.
2. The TA logs in and lists their documents.
3. The TA requests the paper's metadata (`GET /api/documents/{id}`) and its ciphertext (`GET .../versions/1/content`) directly, using the real document ID.
4. The administrator searches the audit log for `ACCESS_DENIED`.

**Expected and actual behaviour.**

| Check | Expected | Actual |
|---|---|---|
| Paper appears in the TA's document list | No | No |
| Metadata request | 404 | 404 |
| Ciphertext request | 404 | 404 |
| Attempts are audited with the reason | Yes | Yes: records 22 and 23, `reason: no_grant` |
| Audit search returns only `ACCESS_DENIED` | Yes | Yes |

**Evidence** (`evidence/s1_unauthorized_access.txt`):

```
[ta] GET /api/documents/e4299605-7bec-4c53-a236-cbbf1d97499b  ->  404  {"detail":"Document not found"}
[ta] GET /api/documents/e4299605-7bec-4c53-a236-cbbf1d97499b/versions/1/content  ->  404  {"detail":"Document not found"}
seq  action         outcome  target_id                             details
22   ACCESS_DENIED  deny     e4299605-7bec-4c53-a236-cbbf1d97499b  {'action': 'view', 'reason': 'no_grant'}
23   ACCESS_DENIED  deny     e4299605-7bec-4c53-a236-cbbf1d97499b  {'action': 'download', 'reason': 'no_grant'}
```

![Figure 3.1: The TA's own view lists only the TA's grading notes; the exam paper does not appear.](evidence/s1_ta_document_list.png)

![Figure 3.2: The administrator's audit search shows both refused attempts, with user, document, IP address and reason.](evidence/s1_admin_audit_denied.png)

**Limitations and how to address them.** None found in the control itself. Even if this check were bypassed, the TA would receive ciphertext with no wrapped key for their own private key (see scenario 5).

---

## 3.2 Scenario 2: Identifier manipulation (IDOR)

**Threat and asset.** The TA (T2) takes a valid request for their **own** document and swaps in the paper's ID, on every kind of route. This is broken object-level authorisation, A01 in the OWASP Top 10 (2021). The assets are the paper and the information about whether a given paper exists.

**Steps.**
1. The TA opens their own document: allowed.
2. The TA sends the same 8 requests (view, download, member list, history, share, upload, revoke, delete) with the paper's ID.
3. The TA compares the answer for the forbidden paper with the answer for a random ID that does not exist.
4. The TA probes a few more random IDs. The administrator then opens the alerts.
5. We measured response times, to check whether timing reveals which accounts or documents exist (Part 1 promised this in L-3.3).

**Expected and actual behaviour.**

| Check | Expected | Actual |
|---|---|---|
| Own document | 200 | 200 |
| All 8 swapped-ID requests | 404 each | `[404, 404, 404, 404, 404, 404, 404, 404]` |
| Forbidden vs. non-existent ID | Identical status and body | Identical (`404 {"detail":"Document not found"}`) |
| Enumeration alert | Names the TA | `id_enumeration: ta.ali@examvault.test, count 16` |

![Figure 3.3: Rule-based alerts. The ID-enumeration rule flags the TA after repeated refused requests for documents they have no grant for.](evidence/s2_admin_alerts.png)

**Timing measurement.** We compared the median response time for pairs of requests that should look the same. Medians are of 25 requests each, or 4 for login, to stay below the lockout limit. Server-side Argon2 ran at its production settings.

| Pair compared | Time | Difference |
|---|---|---|
| Prelogin: existing vs. unknown email | 5.5 ms vs 6.4 ms | 0.8 ms |
| Login: wrong password vs. unknown account | 77.2 ms vs 78.2 ms | 0.9 ms |
| Login: locked account vs. unknown account | 68.2 ms vs 78.2 ms | 9.9 ms |
| Document: forbidden vs. non-existent ID | 34.0 ms vs 31.1 ms | 2.9 ms |

The differences were small, and they changed size and direction between runs (for example, the document pair measured 1.3 ms, 8.7 ms and 2.9 ms in three runs). This points to measurement noise rather than a usable signal. The login rows are medians of only 4 requests, so they are the noisiest.

**Limitations and how to address them.**
- **Found and fixed during this test:** writing the timing test showed that a **locked** account answered without doing the Argon2 work. It was therefore measurably faster than an unknown account, which would reveal that the account exists. The password-recovery endpoint had the same flaw. Both paths now always do one Argon2 check, and a regression test (`test_failed_logins_and_recoveries_always_do_the_argon2_work`) enforces it.
- Timing equality was measured, not proven. An attacker with many thousands of samples might still find a small difference. To address this, the server could pad every response to a fixed minimum time.
- Document IDs are visible to everyone a paper is shared with. This is acceptable, because IDs are not secrets: the access-control check is the real control (Part 1, Q3.3).

---

## 3.3 Scenario 3: Storage exposure

**Threat and asset.** An attacker obtains a full copy of the blob storage folder **and** a full dump of the database (T5), for example from a stolen disk or a leaked backup. The assets are the paper contents (A1), file names (A2) and passwords (A4).

**Steps.**
1. List and read every stored file.
2. Search the files and the complete database dump for the paper's text, its file name and the users' password.
3. Record what the attacker *can* read.
4. Measure how expensive it is to guess a password offline.

**Expected and actual behaviour.**

| Search | Expected | Actual |
|---|---|---|
| `"CS3002"`, `"AES-GCM"`, `"Final Exam"` in stored files | Not found | Not found |
| The file name in stored files | Not found | Not found |
| `"CS3002"`, `"Final Exam"`, the file name in the database dump | Not found | Not found |
| The test password in the database dump | Not found | Not found |

**Evidence** (`evidence/s3_storage_exposure.txt`). The stored files have random names and contain only ciphertext:

```
Files in blob storage:
  0c\0c261a66-aa3d-4436-ad11-aaad1a21ffbf  56 bytes
  a8\a86387af-3a16-4de0-9700-87a6bb76d9fb  141 bytes
First 64 bytes of the exam paper's file (hex): 4d7ae4e8cba1015089e3d1127ba67c702b74032ecda4ff19...
```

What the attacker **can** learn from the database, as Part 1 Q1.5 predicted:

```
owner                      version  size  created_at                        enc_metadata
dr.teacher@examvault.test  1        141   2026-11-21 11:29:09.333726+00:00  94c3c393937bf708dcfc8397...
Sharing graph:
dr.teacher@examvault.test  hod.cs@examvault.test        editor
dr.teacher@examvault.test  print.office@examvault.test  viewer
Stored credentials: $argon2id$v=19$m=19456,t=2,p=1$... (verifier), enc_priv_wrapped (ciphertext)
```

**Cost of offline guessing.** With the stolen database, the attacker could try to guess a user's password. Each guess means running Argon2id with the production browser parameters:

| Measurement | Result |
|---|---|
| Argon2id, 64 MiB, 3 passes | **196 ms per guess**, about 5.1 guesses per second per CPU core |
| Plain SHA-256, for comparison | about 673,000 guesses per second per core: about 132,000 times faster |
| A 10,000-word dictionary against one account | about 33 minutes per core |

Argon2id needs a lot of memory for each guess. That also limits how much a GPU can speed up guessing, unlike SHA-256.

**Limitations and how to address them.**
- **Sizes leak** (confirmed). The ciphertext is always exactly 16 bytes longer than the paper (141 = 125 + 16). Fix: the `size_padding` setting from Part 1, which is not yet built.
- **Metadata leaks** (confirmed): owners, sharing relationships, timestamps and emails are readable, as stated in Part 1 L-1.1. These are needed for server-side access control.
- **Weak passwords remain guessable.** 33 minutes per 10,000 guesses slows an attacker down but does not stop a targeted attack on a weak password. Fix: the breached-password check (Part 2 §2.6) and two-factor authentication for all staff (`EV_MFA_REQUIRED_ROLES=admin,user`). Note that two-factor authentication protects logins, not an offline attack on a stolen database. Only the password's strength protects against that.

---

## 3.4 Scenario 4: Document modification outside the application

**Threat and asset.** The stored paper is changed without going through ExamVault. The asset is the paper's integrity: questions changed after the HOD approved them. We tested three attackers of increasing strength.

**Steps.**
- **4a. Storage tampering.** One bit of the stored file is flipped on disk. The teacher then downloads it, and the administrator runs the integrity scan.
- **4b. Forged substitution.** An insider with write access to **both** the database and storage (T6) replaces the paper for the HOD with a forged one. The forgery is correctly encrypted for the HOD, its stored hash is updated, and it is signed with the insider's own key.
- **4c. Forgery plus key substitution.** The same insider also replaces the teacher's public signing key in the `users` table with the insider's key. This targets Part 1 L-2.2.

**Expected and actual behaviour.**

| Check | Expected | Actual |
|---|---|---|
| Genuine download by the HOD (before the attacks) | Verified | "Signature verified (dr.teacher@examvault.test) and decrypted." |
| 4a: download of the changed file | Refused | Server answered **409**, and the browser showed "Integrity check failed" |
| 4a: administrator integrity scan | Reports the file | `failed: [{doc_id, version: 1, missing: false}]` |
| 4b: server hash check (the insider updated the hash) | Passes, which is why layer 3 is needed | 200 |
| 4b: HOD's browser | Rejects the forgery | "The signature is not valid: this version was not produced by its claimed author." Recorded as `SIGNATURE_INVALID` |
| 4c: HOD's browser, which saw the teacher's key before | Warns | "WARNING: the key of dr.teacher@examvault.test has changed since you last saw it." |
| 4c: a browser that never saw the teacher's key | (limitation) | **Accepts the forgery** as "Signature verified" |

![Figure 3.4: 4a. The bit flipped on disk is caught by the server's SHA-256 check before anything is decrypted.](evidence/s4a_tampered_download.png)

![Figure 3.5: 4a. The administrator's integrity scan finds the changed file without being able to decrypt it.](evidence/s4a_admin_integrity_scan.png)

![Figure 3.6: 4b. The forged paper passes the server's hash check, but the HOD's browser rejects the signature.](evidence/s4b_forged_paper_rejected.png)

![Figure 3.7: 4c. The teacher's key was replaced in the database. The HOD's browser remembers the old fingerprint and warns.](evidence/s4c_key_change_warning.png)

![Figure 3.8: 4c, limitation. A browser with no earlier record of the teacher's key accepts the forgery.](evidence/s4c_limitation_unpinned_browser.png)

**Limitations and how to address them.**
- **Key substitution against a first-time reader** (confirmed, Figure 3.8). Our server distributes public keys. An insider who controls the database can therefore replace a key before a reader has ever seen the real one. Pinning only protects readers who have seen the real key before. This is exactly the residual risk stated in Part 1 L-2.2. Ways to address it:
  1. Compare fingerprints in person when someone joins a course. The fingerprints are shown in the UI.
  2. Publish every user's key in an append-only, signed key log, so any change is visible to everyone (key transparency, as used in secure messengers).
  3. Have the HOD countersign the approved version.
- The browser's pinned keys are stored per browser. Moving to a new computer starts with nothing pinned. The fix is the same as above.

---

## 3.5 Scenario 5: Privilege misuse

**Threat and asset.** Users try actions their role does not allow. The asset is the integrity of sharing and editing rights. This also tests the Part 1 rule that the IT administrator manages accounts but cannot read papers.

**Steps.** We sent direct HTTP requests that bypass the user interface, as each role in turn:
- the print office (viewer);
- the HOD (editor);
- the teacher trying to grant the owner role;
- the administrator, both through the app and after **adding themselves to the ACL table directly** with database access;
- a normal user calling administrator functions and trying to register as an administrator;
- the administrator trying to change their own account.

**Expected and actual behaviour.**

| Attempt | Expected | Actual |
|---|---|---|
| Viewer: upload a version, share, revoke, delete, read the member list | 403 each | `[403, 403, 403, 403, 403]` |
| Editor: share, revoke, delete | 403 each | `[403, 403, 403]` |
| Owner shares with `role: "owner"` | Rejected | 422 (`Input should be 'editor' or 'viewer'`) |
| Admin opens the paper | 404 | 404 |
| Admin after inserting themselves into the ACL | No usable access | 0 versions visible (no wrapped key exists for them), download 404 |
| TA calls `GET /api/admin/users` | 403 | 403 `Administrators only` |
| Registration with an extra `role: admin` field | Rejected | 422 |
| Admin disables their own account | Refused | 403 `Administrators cannot change their own account` |
| Viewer's page shows upload or sharing controls | No | No (but see "found and fixed" below) |

**Evidence** (`evidence/s5_privilege_misuse.txt`, extract):

```
[printer] POST   /api/documents/e4299605-.../versions  ->  403  {"detail":"Not allowed"}
[printer] POST   /api/documents/e4299605-.../shares    ->  403  {"detail":"Not allowed"}
[hod]     DELETE /api/documents/e4299605-...           ->  403  {"detail":"Not allowed"}
[admin]   GET    /api/documents/e4299605-...           ->  404  {"detail":"Document not found"}
Administrator with database access adds themselves to the ACL directly:
CHECK PASS: versions (with a key) visible to the admin: expected 0, actual 0
[admin]   GET    /api/documents/e4299605-.../versions/1/content  ->  404  {"detail":"Version not found"}
```

![Figure 3.9: The print office's view: read-only. The server enforces this anyway; the transcript above shows the refused requests.](evidence/s5_print_office_view.png)

**Limitations and how to address them.**
- **Found and fixed during this test:** the first screenshot of this view showed an "Upload a corrected version" form to the print office. Its `hidden` attribute was overridden by a CSS `display: flex` rule. The server still refused the upload with 403, which shows why hiding a button is not access control. One CSS rule now makes `hidden` always win. It also fixed the two-factor code field, which was always visible on the login page. The browser test now checks both.
- An administrator cannot read papers, but can **disable** a teacher's account just before an exam. That is a denial of service, not a confidentiality breach, and it is recorded in the audit log. Fix: require a second administrator to approve disabling an account. This is the same two-person rule already used for administrators' own accounts.

---

## 3.6 Scenario 6: Permission revocation

**Threat and asset.** A TA who has left the course (T3) tries to keep reading the paper. The print office tries to read it after exam day. The asset is future access to the paper.

**Steps.**
1. The teacher shares the paper with the TA. The TA reads it, and also **keeps a copy of the paper's key** from browser memory: the worst case.
2. The teacher clicks "Remove access" for the TA in the browser.
3. The TA tries again, through the app and directly by HTTP.
4. The teacher clicks "Re-encrypt now". We then try the TA's kept key on the new version's ciphertext, taken straight from storage.
5. The print office's expiry time is moved into the past, to simulate the end of exam day. The print office tries again.

**Expected and actual behaviour.**

| Check | Expected | Actual |
|---|---|---|
| TA reads while allowed | Yes | Yes |
| TA after removal: view and download | 404 at once | 404, 404 (`reason: revoked`) |
| Re-encryption by the teacher | New version for remaining members | Version 2 created; the HOD still reads it |
| TA's kept key on the new ciphertext | Fails | `InvalidTag` (cannot decrypt) |
| Print office after expiry | 404 | 404; `SHARE_EXPIRED` and `ACCESS_DENIED reason: expired` recorded |
| Alert "access after revocation" | Lists the TA and the print office | Lists both |

![Figure 3.10: After removing the TA, the teacher is asked to re-encrypt, so the removed person's key will not open future copies.](evidence/s6_revoked_rotation_banner.png)

![Figure 3.11: Version 2 is encrypted under a new key, for the remaining members only.](evidence/s6_rotated.png)

![Figure 3.12: After exam day the paper disappears from the print office's list.](evidence/s6_print_office_after_expiry.png)

**Evidence** (`evidence/s6_permission_revocation.txt`, extract):

```
seq  action         outcome  details
135  SHARE_REVOKED  success  {'user_id': '6630a9d2-...', 'role': 'viewer'}
136  ACCESS_DENIED  deny     {'action': 'view', 'reason': 'revoked'}
137  ACCESS_DENIED  deny     {'action': 'download', 'reason': 'revoked'}
141  SHARE_EXPIRED  success  {'user_id': '5c2402f7-...', 'role': 'viewer'}
142  ACCESS_DENIED  deny     {'action': 'view', 'reason': 'expired'}
Kept key on the new ciphertext: InvalidTag (cannot decrypt)
```

**Limitations and how to address them.**
- **Copies already downloaded cannot be recalled** (Part 1 L-4.1). The TA downloaded the paper before being removed. No technical control can take that copy back. The download is recorded, though, so the exam committee knows exactly who holds a copy. Organisational controls must cover the rest: confidentiality agreements, and issuing a new paper if it is compromised.
- **Old versions:** a removed TA who kept both the old key and a leaked copy of the old ciphertext can still read **that old version**. They could already read it before. Re-encryption protects only the current and future versions.
- **Re-encryption needs the owner's browser.** Until the teacher clicks "Re-encrypt now", the current version is still under the old key. Access is cut immediately anyway, so the risk is only a combined key-plus-storage leak during that window. Fix: an email reminder to the owner.
- **Found and fixed during this test:** the "ID enumeration" alert also flagged the print office. Its refused **edit** attempts from scenario 5 were counted as ID guessing. The rule now counts only `no_grant` and `bad_id` refusals, and the evidence run checks that the print office is no longer flagged.

---

## 3.7 Scenario 7: Audit tampering

**Threat and asset.** Someone tries to change or remove audit records to hide an action, for example a rogue administrator hiding their attempt to open a paper. The asset is the audit trail (A6). We tested the four protection layers from Part 1 Q5.2, one after another.

**Steps and results.**

| Step | Attacker | Expected | Actual |
|---|---|---|---|
| 7a | Someone opens the database file directly and runs `UPDATE`, `DELETE` (all rows) and `DELETE` (one row) on `audit_log` | Refused | `audit_log is append-only: UPDATE is not allowed` or `DELETE is not allowed` (×3) |
| 7a | Verification before any tampering | Intact | "Audit chain intact" |
| 7b | Attacker with write access to the file drops the triggers and deletes the **newest** record, written after the last checkpoint | (limitation) | Not detected **until the next record** is written; then reported: `records 144..144 are missing (deleted)` |
| 7c | Same attacker deletes the administrator's `ACCESS_DENIED` record from the **middle** of the log | Detected | `records 148..148 are missing (deleted)`, "AUDIT LOG HAS BEEN TAMPERED WITH" |
| 7d | Same attacker edits a failed login to `success` | Detected | `record N: content does not match its MAC (modified)` |
| 7e | Same attacker cuts off the newest records, including one covered by a checkpoint | Detected | `checkpoint at record 156: record no longer exists (log truncated)` |

![Figure 3.13: Verification before tampering: the whole HMAC chain and the signed checkpoint agree.](evidence/s7_verify_intact.png)

![Figure 3.14: After the rogue administrator's record was deleted directly in the database, verification reports exactly which records are missing.](evidence/s7_verify_tampered.png)

**Evidence** (`evidence/s7_audit_tampering.txt`, extract):

```
UPDATE audit_log SET outcome='success'   -> audit_log is append-only: UPDATE is not allowed
DELETE FROM audit_log WHERE seq = 1      -> audit_log is append-only: DELETE is not allowed
7b. Record 144 deleted. Verifying straight away:  {"ok":true, ... "problems":[]}
    Verifying again after the next record:       {"ok":false, "problems":["records 144..144 are missing (deleted)"]}
7c. Record 148 (ACCESS_DENIED for it.admin) is deleted with triggers switched off.
    {"ok":false, "problems":["records 144..144 are missing (deleted)", "records 148..148 are missing (deleted)", ...]}
```

**Limitations and how to address them.**
- **Found and fixed during this test:** the first run of step 7b showed that record numbers were assigned as "largest existing number + 1". After the newest record was deleted, the next record **reused its number**, so the deletion left no gap at all. Numbers now come from a counter that never hands out the same number twice (a sequence in the first PostgreSQL version, SQLite's AUTOINCREMENT counter now), so the gap stays visible. Regression test: `test_s7e_deleting_the_newest_record_leaves_a_gap_once_anything_new_is_logged`.
- **Remaining limitation (confirmed, 7b):** if the newest records are deleted and **nothing else** is logged before verification, there is nothing to compare against. Ways to address it:
  1. Write a checkpoint after every security-critical event.
  2. Send each record to a remote log server (syslog) as it is written.
  The protection is detection, not prevention (Part 1 L-5.1). An attacker with write access to the file can also drop the triggers and reset the AUTOINCREMENT counter; SQLite has no database user roles that could stop this. The signed checkpoints, kept outside the database, are the final backstop.
- **Key custody:** an attacker holding the database **and** both server secrets (the HMAC key and the checkpoint signing key) could rewrite the whole chain and the local checkpoint file. In production, checkpoints go to a separate host that the application server cannot overwrite (Part 2 §2.6).

---

## 3.8 Weaknesses found by testing and fixed

Testing our own system found real weaknesses. Each fix has a regression test, so it cannot quietly return.

| # | Found in | Weakness | Fix | Regression check |
|---|---|---|---|---|
| 1 | Scenario 2 (timing) | A locked account answered faster than an unknown one, revealing that the account exists | Locked path does the same Argon2 work | Argon2-work test in `test_auth.py` |
| 2 | Same review | Password recovery skipped Argon2 for unknown or locked accounts | Always one Argon2 check | Same test |
| 3 | Scenario 7 | Deleting the newest audit record left no gap, because record numbers were reused | Never-reused record numbers (SQLite AUTOINCREMENT) | `test_s7e` in `test_scenarios.py` |
| 4 | Scenario 5 (screenshot) | Hidden controls were shown by CSS (an upload form for viewers; the 2FA field) | `[hidden] { display: none !important }` | `test_ui.py` and evidence check |
| 5 | Scenario 6 | The enumeration alert counted refused edits as ID guessing (false positive) | The rule counts only `no_grant` and `bad_id` | Check in `capture_evidence.py` |

The browser test in Part 2 had already found and fixed two interface bugs: the wrong tab after registration, and a download header that broke `fetch` in Chrome.

## 3.9 Remaining limitations

| Limitation | Shown in | How to address it |
|---|---|---|
| Key substitution against a reader who never saw the real key | 4c, Figure 3.8 | Compare fingerprints in person; a signed, append-only key log (key transparency) |
| Downloaded copies cannot be recalled | 6 | Download records identify who holds copies; organisational controls |
| Newest audit records deleted with nothing logged afterwards | 7b | Checkpoint per critical event; remote append-only log |
| Sizes and sharing metadata visible to a database thief | 3 | Size padding; this metadata is needed for access control |
| Weak passwords can be guessed offline (33 min per 10,000 guesses) | 3 | Breached-password check; longer minimum length; passphrases |
| An administrator can lock a teacher out (availability) | 5 | Second-administrator approval for disabling accounts |
