"""Tamper-evident audit log (Part 1, Q5.1 and Q5.2).

Layer 1: triggers in the database file block UPDATE and DELETE on audit_log for every connection.
Layer 2: every record carries mac_n = HMAC-SHA256(K_audit, mac_{n-1} || canonical(record_n)).
         K_audit lives outside the database, so a database writer cannot recompute the chain.
Layer 3: signed checkpoints {seq, mac} are appended to a file outside the database, which
         detects truncation of the newest records and a full chain rewrite.
Layer 4: verify() recomputes everything and reports the first broken record.

Records are written on their own connection, so a denied request that rolls back its own
transaction still leaves its ACCESS_DENIED record behind.
"""
import hashlib
import hmac
import json
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .config import settings
from .db import connect

GENESIS_MAC = bytes(32)
_signing_key = Ed25519PrivateKey.from_private_bytes(settings.checkpoint_signing_seed)
CHECKPOINT_PUBLIC_KEY = _signing_key.public_key()

# Fields covered by the MAC, in a fixed order.
FIELDS = ("seq", "ts", "actor_id", "actor_role", "action", "target_type", "target_id", "outcome",
          "grant_id", "source_ip", "user_agent", "session_ref", "details", "key_id")


def _canonical(rec):
    data = {k: rec[k] for k in FIELDS}
    data["ts"] = rec["ts"].astimezone(timezone.utc).isoformat()
    for k in ("actor_id", "grant_id"):
        data[k] = str(data[k]) if data[k] is not None else None
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def _mac(prev_mac, rec):
    return hmac.new(settings.audit_hmac_key, bytes(prev_mac) + _canonical(rec), hashlib.sha256).digest()


def record(action, outcome, *, actor=None, request=None, session_ref=None, target_type=None,
           target_id=None, grant_id=None, details=None):
    """Append one audit record. `actor` is a users row (dict) or None.
    Never pass passwords, keys, tokens or document contents in `details`."""
    rec = {
        "ts": datetime.now(timezone.utc),
        "actor_id": actor["id"] if actor else None,
        "actor_role": actor["role"] if actor else None,
        "action": action,
        "target_type": target_type,
        "target_id": str(target_id) if target_id is not None else None,
        "outcome": outcome,
        "grant_id": grant_id,
        "source_ip": request.client.host if request and request.client else None,
        "user_agent": (request.headers.get("user-agent", "")[:200] if request else None),
        "session_ref": session_ref,
        "details": details or {},
        "key_id": settings.audit_key_id,
    }
    rec["grant_id"] = str(grant_id) if grant_id is not None else None
    with connect(write=True) as conn:   # one writer at a time keeps the chain linear
        last = conn.execute("SELECT seq, mac FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        # Next number from SQLite's AUTOINCREMENT counter, which never goes back after deletions.
        counter = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'").fetchone()
        rec["seq"] = (counter["seq"] if counter else 0) + 1
        prev_mac = bytes(last["mac"]) if last else GENESIS_MAC
        rec["mac"] = _mac(prev_mac, rec)
        conn.execute(
            """INSERT INTO audit_log (seq, ts, actor_id, actor_role, action, target_type, target_id, outcome,
                   grant_id, source_ip, user_agent, session_ref, details, prev_mac, mac, key_id)
               VALUES (:seq, :ts, :actor_id, :actor_role, :action, :target_type, :target_id,
                   :outcome, :grant_id, :source_ip, :user_agent, :session_ref,
                   :details_json, :prev_mac, :mac, :key_id)""",
            {**rec, "details_json": json.dumps(rec["details"]), "prev_mac": prev_mac},
        )
    _maybe_checkpoint(rec["seq"], rec["mac"], rec["ts"])
    return rec["seq"]


# ---------- checkpoints ----------

def _read_checkpoints():
    path = settings.checkpoint_file
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _checkpoint_body(cp):
    return json.dumps({k: cp[k] for k in ("seq", "mac", "ts", "key_id")}, sort_keys=True,
                      separators=(",", ":")).encode()


def write_checkpoint(seq, mac, ts=None):
    cp = {"seq": seq, "mac": bytes(mac).hex(), "key_id": settings.audit_key_id,
          "ts": (ts or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()}
    cp["sig"] = _signing_key.sign(_checkpoint_body(cp)).hex()
    settings.checkpoint_file.parent.mkdir(parents=True, exist_ok=True)
    with open(settings.checkpoint_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(cp) + "\n")
        f.flush()
    return cp


def _maybe_checkpoint(seq, mac, ts):
    cps = _read_checkpoints()
    last = cps[-1] if cps else None
    old = last is None or (ts - datetime.fromisoformat(last["ts"])).total_seconds() >= settings.audit_checkpoint_seconds
    if seq % settings.audit_checkpoint_every == 0 or old:
        write_checkpoint(seq, mac, ts)


def checkpoint_now():
    with connect() as conn:
        last = conn.execute("SELECT seq, mac, ts FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    return write_checkpoint(last["seq"], last["mac"]) if last else None


# ---------- verification ----------

def verify():
    """Recompute the HMAC chain and check every signed checkpoint against the database."""
    problems = []
    with connect() as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
    by_seq = {}
    prev_mac, expected_seq, first_bad = GENESIS_MAC, 1, None
    for row in rows:
        if row["seq"] != expected_seq:
            problems.append(f"records {expected_seq}..{row['seq'] - 1} are missing (deleted)")
            first_bad = first_bad or expected_seq
        if bytes(row["prev_mac"]) != prev_mac:
            problems.append(f"record {row['seq']}: link to the previous record is broken")
            first_bad = first_bad or row["seq"]
        rec = dict(row)
        rec["details"] = row["details"] or {}
        if not hmac.compare_digest(_mac(row["prev_mac"], rec), bytes(row["mac"])):
            problems.append(f"record {row['seq']}: content does not match its MAC (modified)")
            first_bad = first_bad or row["seq"]
        by_seq[row["seq"]] = row
        prev_mac, expected_seq = bytes(row["mac"]), row["seq"] + 1

    cps = _read_checkpoints()
    for cp in cps:
        try:
            CHECKPOINT_PUBLIC_KEY.verify(bytes.fromhex(cp["sig"]), _checkpoint_body(cp))
        except Exception:
            problems.append(f"checkpoint at record {cp['seq']}: invalid signature (checkpoint file modified)")
            continue
        row = by_seq.get(cp["seq"])
        if row is None:
            problems.append(f"checkpoint at record {cp['seq']}: record no longer exists (log truncated)")
            first_bad = first_bad or cp["seq"]
        elif bytes(row["mac"]).hex() != cp["mac"]:
            problems.append(f"checkpoint at record {cp['seq']}: MAC differs (chain rewritten)")
            first_bad = first_bad or cp["seq"]
    return {"ok": not problems, "records": len(rows), "checkpoints": len(cps),
            "first_bad_seq": first_bad, "problems": problems}
