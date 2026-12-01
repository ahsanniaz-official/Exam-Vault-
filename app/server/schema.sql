-- ExamVault database schema (Part 1, Q1.4). SQLite: the whole database is one file,
-- data/examvault.db, created automatically on first start (server/db.py).
-- Column types TIMESTAMP and JSON are converted to Python datetime or dict by server/db.py.
-- Ids are UUID strings made by the application.

CREATE TABLE IF NOT EXISTS users (
    id                 TEXT PRIMARY KEY,
    email              TEXT NOT NULL UNIQUE CHECK (email = lower(email)),
    role               TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    status             TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disabled')),
    kdf                JSON NOT NULL,           -- client Argon2id parameters
    salt               BLOB NOT NULL,           -- client KDF salt
    auth_hash          TEXT NOT NULL,           -- Argon2id(AuthKey), server side
    enc_pub            BLOB NOT NULL,           -- RSA-OAEP public key (SPKI)
    sig_pub            BLOB NOT NULL,           -- ECDSA P-256 public key (SPKI)
    enc_priv_wrapped   BLOB NOT NULL,           -- private keys encrypted under KEK_u
    sig_priv_wrapped   BLOB NOT NULL,
    enc_priv_recovery  BLOB NOT NULL,           -- private keys encrypted under KEK_recovery
    sig_priv_recovery  BLOB NOT NULL,
    recovery_hash      TEXT NOT NULL,           -- Argon2id(recovery AuthKey)
    totp_secret_enc    BLOB,                    -- TOTP secret encrypted with a server key
    mfa_enabled        INTEGER NOT NULL DEFAULT 0,
    totp_last_step     INTEGER,                 -- last accepted TOTP time step (each code works once)
    failed_logins      INTEGER NOT NULL DEFAULT 0,
    first_failure_at   TIMESTAMP,
    locked_until       TIMESTAMP,
    created_at         TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash  BLOB PRIMARY KEY,               -- SHA-256 of the cookie token; the token itself is never stored
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token  TEXT NOT NULL,
    created_at  TIMESTAMP NOT NULL,
    last_seen   TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS documents (
    id               TEXT PRIMARY KEY,
    owner_id         TEXT NOT NULL REFERENCES users(id),
    current_version  INTEGER NOT NULL DEFAULT 0,
    needs_rotation   INTEGER NOT NULL DEFAULT 0,
    created_at       TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS document_versions (
    doc_id             TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    version            INTEGER NOT NULL CHECK (version > 0),
    blob_id            TEXT NOT NULL UNIQUE,    -- random file name in blob storage
    size               INTEGER NOT NULL,
    ciphertext_sha256  BLOB NOT NULL,
    nonce              BLOB NOT NULL,           -- AES-GCM nonce for the content
    enc_metadata       BLOB NOT NULL,           -- nonce || AES-GCM(file name, MIME type)
    signature          BLOB NOT NULL,           -- ECDSA P-256 (raw r||s) by the uploader
    signer_id          TEXT NOT NULL REFERENCES users(id),
    created_at         TIMESTAMP NOT NULL,
    PRIMARY KEY (doc_id, version)
);

CREATE TABLE IF NOT EXISTS acl (
    id          TEXT PRIMARY KEY,               -- the grant_id written to audit records
    doc_id      TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role        TEXT NOT NULL CHECK (role IN ('owner', 'editor', 'viewer')),
    granted_by  TEXT NOT NULL REFERENCES users(id),
    expires_at  TIMESTAMP,
    created_at  TIMESTAMP NOT NULL,
    UNIQUE (doc_id, user_id)
);

CREATE TABLE IF NOT EXISTS document_keys (
    doc_id       TEXT NOT NULL,
    version      INTEGER NOT NULL,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    wrapped_dek  BLOB NOT NULL,                 -- RSA-OAEP(DEK) for this user
    PRIMARY KEY (doc_id, version, user_id),
    FOREIGN KEY (doc_id, version) REFERENCES document_versions(doc_id, version) ON DELETE CASCADE
);

-- AUTOINCREMENT: SQLite never hands out the same number twice, even after the newest rows are
-- deleted, so a deletion always leaves a visible gap once a later record is written.
CREATE TABLE IF NOT EXISTS audit_log (
    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            TIMESTAMP NOT NULL,
    actor_id      TEXT,
    actor_role    TEXT,
    action        TEXT NOT NULL,
    target_type   TEXT,
    target_id     TEXT,
    outcome       TEXT NOT NULL CHECK (outcome IN ('success', 'deny', 'error')),
    grant_id      TEXT,
    source_ip     TEXT,
    user_agent    TEXT,
    session_ref   TEXT,
    details       JSON NOT NULL DEFAULT '{}',
    prev_mac      BLOB NOT NULL,
    mac           BLOB NOT NULL,
    key_id        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_actor_idx  ON audit_log (actor_id, ts);
CREATE INDEX IF NOT EXISTS audit_target_idx ON audit_log (target_id, ts);

-- Audit records can only be added (Part 1, Q5.2 layer 1). These triggers stop every connection,
-- including someone who opens the database file with the sqlite3 tool, unless they drop the triggers.
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE is not allowed'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only: DELETE is not allowed'); END;
