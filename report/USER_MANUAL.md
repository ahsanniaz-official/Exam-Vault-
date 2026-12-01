# ExamVault User Manual

**ExamVault** keeps university exam papers safe. A paper is encrypted on your own computer before it is uploaded, so only the people it is shared with can ever read it. That includes the IT administrator: they cannot read papers either. Every change is checked and every action is recorded.

This manual explains how to start ExamVault, which demo accounts exist, what each role may do, the security rules, and how to do every task step by step.

---

## 1. Starting ExamVault

You need **Python 3.12 or newer**. No database server is needed: all data is kept in the folder `project/app/data/`.

**First time only** (in a terminal, inside `project/app`):

```
python -m pip install -r requirements.txt
copy .env.example .env
python -m server.gen_secrets >> .env
```

On Linux or macOS, use `cp` instead of `copy`.

**Every time:**

```
python -m uvicorn server.main:app --host 127.0.0.1 --port 8000
```

Then open **http://127.0.0.1:8000** in Chrome, Edge or Firefox. Leave the terminal window open while you use ExamVault.

**Load the demo accounts and sample papers** (once, with the server running, in a second terminal):

```
python -m tools.seed_demo
```

**Where the data is kept:**

| Path | Contents |
|---|---|
| `data/examvault.db` | The database (one SQLite file): users, sharing rules, wrapped keys, audit log |
| `data/blobs/` | The encrypted papers (unreadable without a key) |
| `data/audit_checkpoints.jsonl` | Signed checkpoints that prove the audit log was not cut short |
| `data/demo_admin_totp.txt` | The demo administrator's two-factor secret |

**Start again from empty:** stop the server (Ctrl+C), delete the `data` folder, start the server, and run the seed again.

---

## 2. Default demo logins

`tools.seed_demo` creates these accounts. They are test accounts on the reserved `.test` domain. Do not use them for real papers.

| Login (email) | Password | Story role | System role | Rights on the sample papers |
|---|---|---|---|---|
| `it.admin@examvault.test` | `Admin-demo-pass-2026` | IT administrator | **admin** (two-factor on) | None: cannot open any paper |
| `dr.teacher@examvault.test` | `Teacher-demo-pass-2026` | Course teacher | user | **Owner** of both papers |
| `hod.cs@examvault.test` | `Hod-demo-pass-2026` | Head of Department | user | **Editor** of both papers |
| `ta.ali@examvault.test` | `Ta-demo-pass-2026` | Teaching assistant | user | None (the teacher can share with them) |
| `print.office@examvault.test` | `Print-demo-pass-2026` | Exam or print office | user | **Viewer** of Set A, until 23:59 tomorrow |

**Sample papers:** `CS3002_Final_Fall2026_SetA.txt` and `CS3002_Final_Fall2026_AnswerKey.txt`, both uploaded by the teacher.

**The administrator's 6-digit code.** After the password, the administrator is asked for a code from an authenticator app. For the demo, print one in the `project/app` folder:

```
python -m tools.admin_code
```

Each code works **once** and for about 30 seconds. Alternatively, add the secret in `data/demo_admin_totp.txt` to Google Authenticator, Microsoft Authenticator or a similar app.

**Your own account.** Use **Register** on the login page. Your account waits until the administrator activates it (section 5.1).

---

## 3. Roles

ExamVault has two kinds of role.

**System roles** decide what you can do with *accounts and the audit log*:

| System role | How you get it | Purpose |
|---|---|---|
| `admin` | The **first** account ever registered becomes admin. An admin can make other users admin | Runs the system: accounts, audit log, integrity checks, alerts. **Holds no paper keys** |
| `user` | Every other account, after an admin activates it | Works with papers |

**Document roles** decide what you can do with *one particular paper*. The same person can be the owner of one paper and a viewer of another.

| Document role | How you get it | In the ExamVault story |
|---|---|---|
| `owner` | You uploaded the paper | The course teacher |
| `editor` | The owner shared the paper with you as editor | The HOD reviewing the paper |
| `viewer` | The owner shared the paper with you as viewer (optionally until a set time) | The print office, or a TA reading the answer key |

There is only one owner per paper, and the owner role can never be given through sharing.

---

## 4. Who can do what

### 4.1 On a paper

| Action | Owner | Editor | Viewer | Admin (no document role) | Anyone else |
|---|:-:|:-:|:-:|:-:|:-:|
| See the paper in "Exam papers" | ✔ | ✔ | ✔ | ✘ | ✘ |
| Verify and download any version | ✔ | ✔ | ✔ | ✘ | ✘ |
| Upload a corrected version | ✔ | ✔ | ✘ | ✘ | ✘ |
| See who has access and their key fingerprints | ✔ | ✔ (used in the background when uploading) | ✘ | ✘ | ✘ |
| Share with a colleague, change their role or end date | ✔ | ✘ | ✘ | ✘ | ✘ |
| Remove someone's access | ✔ | ✘ | ✘ | ✘ | ✘ |
| Re-encrypt after removing someone | ✔ | ✘ | ✘ | ✘ | ✘ |
| See the paper's access history | ✔ | ✘ | ✘ | ✔ (through the audit log) | ✘ |
| Delete the paper | ✔ | ✘ | ✘ | ✘ | ✘ |

"Anyone else" includes users who were removed, and users whose access has expired. For them, ExamVault answers "Document not found", exactly as if the paper did not exist.

### 4.2 On accounts and the system

| Action | Admin | User |
|---|:-:|:-:|
| Register, log in, change own password, set up two-factor, reset own password with the recovery code | ✔ | ✔ |
| Upload new papers (and become their owner) | ✔ | ✔ |
| See the list of all users | ✔ | ✘ |
| Activate or disable **another** account | ✔ | ✘ |
| Make another user admin, or make an admin a normal user | ✔ | ✘ |
| End another user's sessions (log them out everywhere) | ✔ | ✘ |
| Search the audit log | ✔ | ✘ |
| Verify the audit chain, write a checkpoint | ✔ | ✘ |
| Run the integrity scan of all stored files | ✔ | ✘ |
| See security alerts | ✔ | ✘ |
| Change **their own** status or role | ✘ (needs a second admin) | ✘ |
| Read the contents of any paper not shared with them | ✘ | ✘ |

**Why the admin cannot read papers:** paper keys are wrapped only for the people a paper is shared with, and no key exists for the administrator. This is enforced by cryptography, not just by a rule in the program.

---

## 5. Step by step

### 5.1 Register and get approved

1. On the login page, open **Register**.
2. Enter your email and a password of at least 12 characters, twice. A passphrase of several words is easiest to remember.
3. Wait a few seconds while your browser creates your keys.
4. A **recovery code** appears. Write it down and keep it offline. It is shown only once, and it is the **only** way back in if you forget your password.
5. Click **I have saved it**. The page returns to **Log in**.
6. Logging in now shows "Your account is waiting for administrator approval" until an administrator activates you.

**Administrator:** log in, open **Administration**, find the person under **Users**, and click **Activate**.

### 5.2 Log in

1. Enter your email and password and click **Log in**.
2. If two-factor authentication is on, a code field appears. Enter the 6-digit code and click **Log in** again.
3. An administrator who has not set up two-factor authentication is asked to do so at once. **Later** skips it, but administrator functions stay locked until it is done.

**After a page reload** you see **Unlock your keys**. Your session is still valid, but your keys were only kept in memory, so type your password again.

### 5.3 Upload a paper (anyone)

1. Under **Exam papers**, choose a file (up to 25 MB) and click **Encrypt and upload**.
2. The file and its name are encrypted in your browser, then uploaded. You are the owner.

### 5.4 Open, verify and download (owner, editor, viewer)

1. Click the paper's name.
2. Next to a version, click **Verify and download**.
3. ExamVault checks the author's signature and the file's integrity, decrypts it in your browser, and saves it. The message "Signature verified (author) and decrypted." confirms it.

### 5.5 Upload a corrected version (owner, editor)

On the paper's page, under **Upload a corrected version**, choose the file and click **Encrypt and upload**. The new version is encrypted for every current member and signed by you.

### 5.6 Share a paper (owner)

1. Open the paper. Under **People with access**, enter the colleague's **exact** email.
2. Choose **viewer (read only)** or **editor (can upload versions)**.
3. Optionally set **Access until** (for example, the end of exam day for the print office).
4. Click **Share**. The message shows the colleague's key fingerprint. For full assurance, compare it with them in person: they can see it under **Account**.

To change someone's role or end date, share again with the same email and the new settings.

### 5.7 Remove access and re-encrypt (owner)

1. Under **People with access**, click **Remove access** next to the person. They lose access at once.
2. A yellow banner asks you to **Re-encrypt now**. Click it. The paper is encrypted again under a new key for the remaining people only, so even a key the removed person copied will not open new copies.
3. Copies the removed person already downloaded cannot be taken back. The access history shows who downloaded what.

### 5.8 See who accessed a paper (owner)

The paper's page shows **Access history**: every view, download, share, removal and refused attempt, with time and person.

### 5.9 Delete a paper (owner)

Click **Delete this paper**, then click again within 5 seconds to confirm. All keys for the paper are destroyed, so its encrypted files can never be opened again. The history stays in the audit log.

### 5.10 Account page (everyone)

Click **Account** at the top right.
- **Change password:** enter the current and the new password. Your keys are re-wrapped, and other devices are logged out.
- **Your key fingerprint:** what colleagues should see when they share with you.
- **Set up two-factor authentication:** add the shown key to an authenticator app and enter the 6-digit code.

### 5.11 Forgot your password

1. On the login page, open **Forgot password**.
2. Enter your email, your recovery code and a new password.
3. A **new** recovery code is shown, and the old one stops working. Save the new one.

Without the password **and** the recovery code, your papers cannot be recovered. This is deliberate: there is no administrator backdoor.

### 5.12 Administration (admin)

Open the **Administration** tab.

| Button or area | What it does |
|---|---|
| **Users** table | Activate or Disable an account, Make admin or Make user, End sessions. Your own row shows "(you)" and has no buttons |
| **Audit log** search | Filter by user email, document ID, action (for example `ACCESS_DENIED`) and outcome |
| **Verify audit chain** | Recomputes the whole HMAC chain and checks the signed checkpoints. "Audit chain intact" or "AUDIT LOG HAS BEEN TAMPERED WITH", with the exact records |
| **Write checkpoint** | Signs the current end of the log and saves it outside the database |
| **Integrity scan of stored files** | Checks every encrypted file against its recorded fingerprint, without decrypting anything |
| **Show alerts** | Lists suspicious activity, as below |

| Alert | Meaning |
|---|---|
| `id_enumeration` | Someone keeps requesting papers they have no access to (ID guessing) |
| `bulk_download` | Many downloads in a short time |
| `access_after_revocation` | A removed or expired user tried again |
| `login_after_failures` | A successful login right after several failed ones |
| `new_ip_login` | A login from a new address for that account |
| `late_night_access` | A paper downloaded late at night (00:00 to 05:00, Pakistan time) by someone other than its teacher |
| `tampering` | A stored file, a signature or the audit log failed a check |
| `admin_self_action` | An administrator tried to change their own account |

---

## 6. Security rules

These are the default settings. Each one can be changed in `project/app/.env` (see `.env.example`).

| Rule | Default |
|---|---|
| New accounts | Wait for administrator approval (`EV_REGISTRATION_MODE=approval`) |
| First account ever | Becomes the administrator |
| Password length | At least 12 characters |
| Where the password goes | Never leaves your browser; the server receives only a derived login key |
| Two-factor authentication | Required for administrators before admin functions; optional for users |
| Two-factor codes | Each code works once; ±30 seconds of clock difference is allowed |
| Wrong passwords | After 5 failures within 15 minutes, the account is locked for 15 minutes |
| Too many attempts from one computer | More than 30 login-type requests per minute get "Too many requests" |
| Idle session | Logged out after 15 minutes without activity |
| Longest session | 8 hours, then log in again |
| After a page reload | Password needed again to unlock your keys |
| Upload size | Up to 25 MB per file |
| Sharing | Only with registered, active users, by exact email. No public links |
| Expiry | A share with an end date stops working automatically at that time |
| Removing access | Immediate; the owner is asked to re-encrypt |
| Papers you may not see | Shown as "Document not found", the same as papers that do not exist |
| Administrators | Cannot read papers; cannot change their own status or role |
| Every action | Recorded in the tamper-evident audit log (no passwords, keys or paper contents are ever logged) |

---

## 7. Messages and what they mean

| Message | Meaning | What to do |
|---|---|---|
| Your account is waiting for administrator approval | Registered but not activated yet | Ask the administrator to activate you |
| Invalid email or password, or the account is temporarily locked | Wrong details, or 5 recent failures | Check the details; wait 15 minutes if locked |
| Enter the code from your authenticator app | Two-factor is on | Enter the current 6-digit code |
| Invalid authentication code | Wrong or already-used code | Wait for the next code |
| Set up two-factor authentication before using administrator functions | Admin without two-factor | Account → Set up two-factor authentication |
| Session expired or Not logged in | Idle for 15 minutes or 8 hours passed | Log in again |
| Document not found | You have no access, your access was removed or has expired, or it really does not exist | Ask the paper's owner |
| Integrity check failed: the stored file was changed outside ExamVault | The encrypted file on the server was modified | Tell the administrator; the event is logged |
| The signature is not valid: this version was not produced by its claimed author | Someone tried to substitute a forged version | Do not use this version; tell the administrator |
| WARNING: the key of … has changed since you last saw it | The colleague's key is different from before | Compare fingerprints in person before continuing |
| Warning: this paper went back from version X to Y | An older copy may have been restored | Tell the administrator |
| AUDIT LOG HAS BEEN TAMPERED WITH | Audit records were changed or deleted outside ExamVault | Investigate the listed records |
| Too many requests. Try again in a minute. | Rate limit reached | Wait one minute |

---

## 8. Five-minute demonstration

A suggested order for the presentation, using the demo accounts:

1. **Teacher** logs in, shows both papers, opens Set A, **Verify and download**. Point out the "Signature verified" message.
2. **Teacher** shares Set A with `ta.ali@examvault.test` as viewer. The **TA** logs in (in a private window) and downloads it.
3. **Teacher** clicks **Remove access** for the TA, then **Re-encrypt now**. The TA refreshes: the paper is gone.
4. **Print office** logs in: read-only view, no upload or sharing controls, and the access end time is shown.
5. **Admin** logs in with a code from `python -m tools.admin_code`. Show that they cannot see any paper. Then open **Administration**: the users list, the audit log search for `ACCESS_DENIED`, **Show alerts** (the TA's attempt after removal), and **Verify audit chain**.
6. Optional attack demo: run `python -m tools.capture_evidence` in another terminal to replay all seven Part 3 attacks with screenshots. It uses its own database, so the demo data is not touched.
