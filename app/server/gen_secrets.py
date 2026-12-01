"""Print fresh server secrets in .env format: python -m server.gen_secrets >> .env"""
import secrets

for name in ("EV_AUDIT_HMAC_KEY", "EV_CHECKPOINT_SIGNING_SEED", "EV_TOTP_ENCRYPTION_KEY", "EV_FAKE_SALT_KEY"):
    print(f"{name}={secrets.token_hex(32)}")
