# ExamVault

**A secure document management system that never asks you to trust it with a single exam paper.**

Built for CS3002 - Information Security, Semester Project
National University of Computer and Emerging Sciences, Chiniot-Faisalabad Campus

| | |
|---|---|
| **Muhammad Tanveer** | 23F-0543 |
| **Usman Ahmad** | 23F-0570 |
| **Ahsan Niaz** | 23F-0584 |

---

## The one-sentence pitch

Every exam paper is encrypted **inside your browser**, before it ever leaves your device, so the server, the database, a stolen backup, and even the system administrator all see nothing but ciphertext, forever.

## Why this exists

A university exam-paper repository is a genuinely hostile environment to design for: the people who administer the system are not supposed to be able to read the exams, the people who print the exams are not supposed to be able to edit them, and a single leaked question paper is a real, costly incident, not a hypothetical one. ExamVault was designed around that threat model from day one, not bolted on afterward.

## What makes this different from "add HTTPS and call it secure"

- **Zero-knowledge storage.** The server never sees a plaintext exam paper, not even for a millisecond. Encryption and decryption happen entirely in the browser with the Web Crypto API.
- **A real access-control matrix**, checked on *every single request*, server-side: owner, editor, viewer, and an administrator role that is deliberately locked out of document contents by design, not by convention.
- **Tamper-evident everything.** Every document version is signed by its author. Every audit log entry is chained to the one before it with an HMAC, and periodically checkpointed with an Ed25519 signature. Change one byte, anywhere, and the chain tells you exactly where.
- **No invented cryptography.** Argon2id, AES-256-GCM, RSA-OAEP, ECDSA, HKDF, Ed25519: all from audited, established libraries (`pyca/cryptography`, the Web Crypto API, hash-wasm). Nothing here was designed by us; only assembled, correctly.
- **34 automated tests**, including a real headless-browser run of the entire user journey, not just unit tests against isolated functions.

## Repository layout

```
project
  app/        the working application (Python/FastAPI backend, plain-JS browser client)
  report/     the complete project report, diagrams, and Part 3 attack evidence
```

| Path | What you'll find there |
|---|---|
| `app/server/` | FastAPI routes, the single `authorize()` choke-point, sessions, crypto helpers, the audit chain |
| `app/static/` | The browser client. `crypto.js` does every cryptographic operation, in the open, so it can be read line by line |
| `app/tests/` | 34 tests: the seven Part 3 attack scenarios, full lifecycle, auth, authorization coverage, and a real browser test |
| `app/tools/` | Demo data seeding, an admin TOTP-code helper, and the script that captured every screenshot in the report |
| `report/` | The full submission: research and design, implementation notes, security testing with evidence, design decision records, and technical documentation, as Markdown sources and as one combined Word/PDF report |

## Getting it running

```
cd project/app
python -m pip install -r requirements.txt
cp .env.example .env
python -m server.gen_secrets >> .env
python -m uvicorn server.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`. The first account you register becomes the administrator.

Full setup detail, demo accounts, and a five-minute presentation script live in `app/README.md` and `report/USER_MANUAL.md`.

## Proving it, not just claiming it

```
cd project/app
python -m pytest -q
```

Thirty-four tests, including a genuine browser-driven run of register → enable two-factor → upload (encrypted) → verify and download → attempt a rollback → check the audit chain. Want to watch the seven required attacks happen live and regenerate every screenshot in the report yourself?

```
python -m tools.capture_evidence
```

It spins up a second, disposable server on its own database, runs all seven Part 3 scenarios against it, and writes the transcripts and screenshots straight into `report/evidence/`. Your real demo data is never touched.

## What's deliberately *not* here

No cryptographic primitive was implemented from scratch; every one is from an established, audited library. No real secret ever touches this repository: `.env` is generated locally by each developer from `.env.example`, and the local SQLite database and encrypted blob storage are created fresh on first run, not shipped pre-populated. What you clone is source code and documentation; what you run locally is your own, disposable instance.

## Read the report

The complete report (research and design, the implementation, all seven adversarial test scenarios with evidence, five formal design decision records, and the full technical documentation) is in `report/23F-0584 23F-0570 23F-0543 IS Project.docx` (and the matching `.pdf`).

---

*The objective was never to build the largest system. It was to build one we could defend, line by line, in front of anyone who asked.*
