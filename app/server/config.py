"""Settings (Part 1, section 0.7). Every value can be changed with an environment
variable or a line in app/.env; the defaults are the recommended values.

Server secrets have no default: the server refuses to start without them.
Create them once with:  python -m server.gen_secrets >> .env
"""
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv():
    env_file = APP_DIR / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip())


_load_dotenv()


def _env(name, default):
    return os.environ.get(name, default)


def _secret(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"{name} is not set. Run: python -m server.gen_secrets >> .env")
    key = bytes.fromhex(value)
    if len(key) != 32:
        raise RuntimeError(f"{name} must be 32 bytes (64 hex characters)")
    return key


@dataclass(frozen=True)
class Settings:
    db_path: Path = Path(_env("EV_DB_PATH", str(APP_DIR / "data" / "examvault.db")))   # SQLite file
    blob_dir: Path = Path(_env("EV_BLOB_DIR", str(APP_DIR / "data" / "blobs")))
    checkpoint_file: Path = Path(_env("EV_CHECKPOINT_FILE", str(APP_DIR / "data" / "audit_checkpoints.jsonl")))

    # Client key derivation (Argon2id). The server sends these to new users and rejects weaker ones.
    client_kdf: dict = field(default_factory=lambda: json.loads(_env(
        "EV_CLIENT_KDF", '{"alg": "argon2id", "m_kib": 65536, "t": 3, "p": 1}')))
    # Server hash of the AuthKey (OWASP minimum: m=19 MiB, t=2, p=1).
    server_auth_hash: dict = field(default_factory=lambda: json.loads(_env(
        "EV_SERVER_AUTH_HASH", '{"m_kib": 19456, "t": 2, "p": 1}')))

    password_min_length: int = int(_env("EV_PASSWORD_MIN_LENGTH", "12"))     # checked in the browser (Part 1, L-3.5)
    registration_mode: str = _env("EV_REGISTRATION_MODE", "approval")      # open or approval or admin_only
    mfa_required_roles: tuple = tuple(r for r in _env("EV_MFA_REQUIRED_ROLES", "admin").split(",") if r)
    login_max_failures: int = int(_env("EV_LOGIN_MAX_FAILURES", "5"))
    login_failure_window_min: int = int(_env("EV_LOGIN_FAILURE_WINDOW_MIN", "15"))
    lockout_min: int = int(_env("EV_LOCKOUT_MIN", "15"))
    ip_rate_limit_per_min: int = int(_env("EV_IP_RATE_LIMIT_PER_MIN", "30"))   # auth endpoints only
    session_idle_timeout_min: int = int(_env("EV_SESSION_IDLE_TIMEOUT_MIN", "15"))
    session_absolute_timeout_h: int = int(_env("EV_SESSION_ABSOLUTE_TIMEOUT_H", "8"))
    cookie_secure: bool = _env("EV_COOKIE_SECURE", "true") == "true"
    unauthorized_response: int = int(_env("EV_UNAUTHORIZED_RESPONSE", "404"))  # 404 or 403
    revocation_mode: str = _env("EV_REVOCATION_MODE", "rotate")                # soft or rotate
    share_default_expiry_h: int = int(_env("EV_SHARE_DEFAULT_EXPIRY_H", "0"))  # 0 = no expiry
    local_timezone: str = _env("EV_TIMEZONE", "Asia/Karachi")                 # for the late-night alert rule
    late_night_hours: tuple = tuple(int(h) for h in _env("EV_LATE_NIGHT_HOURS", "0,5").split(","))
    max_upload_bytes: int = int(_env("EV_MAX_UPLOAD_MB", "25")) * 1024 * 1024
    audit_checkpoint_every: int = int(_env("EV_AUDIT_CHECKPOINT_EVERY", "100"))
    audit_checkpoint_seconds: int = int(_env("EV_AUDIT_CHECKPOINT_SECONDS", "3600"))
    alert_downloads: tuple = (int(_env("EV_ALERT_DOWNLOADS", "20")), int(_env("EV_ALERT_DOWNLOADS_WINDOW_MIN", "10")))
    alert_denials: tuple = (int(_env("EV_ALERT_DENIALS", "10")), int(_env("EV_ALERT_DENIALS_WINDOW_MIN", "5")))

    # Server secrets: kept outside the database and the repository (Part 1, Q1.4).
    audit_hmac_key: bytes = field(default_factory=lambda: _secret("EV_AUDIT_HMAC_KEY"))
    checkpoint_signing_seed: bytes = field(default_factory=lambda: _secret("EV_CHECKPOINT_SIGNING_SEED"))
    totp_encryption_key: bytes = field(default_factory=lambda: _secret("EV_TOTP_ENCRYPTION_KEY"))
    fake_salt_key: bytes = field(default_factory=lambda: _secret("EV_FAKE_SALT_KEY"))
    audit_key_id: str = _env("EV_AUDIT_KEY_ID", "k1")


settings = Settings()
