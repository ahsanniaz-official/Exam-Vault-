"""The browser crypto (static/crypto.js) and the Python test client must agree byte for byte.
Runs crypto.js under Node with the same vendored hash-wasm file the browser loads."""
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from server import keys
from tests.evclient import (OAEP, b64, password_keys, recovery_keys, sign_raw, signed_message, unb64, unwrap_private,
                            wrap_dek, wrap_private)

APP = Path(__file__).resolve().parent.parent
KDF = {"alg": "argon2id", "m_kib": 8192, "t": 1, "p": 1}
pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")


def node(mode, stdin=None):
    out = subprocess.run(["node", str(APP / "tests" / "interop.mjs"), mode], input=stdin, capture_output=True,
                         text=True, encoding="utf-8", timeout=120, cwd=APP)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_python_opens_what_the_browser_made():
    d = node("make")
    assert d["roundTrip"] is True
    auth_key, kek = password_keys(d["password"], unb64(d["salt"]), d["kdf"])
    assert b64(auth_key) == d["authKey"]                                     # Argon2id + HKDF agree
    enc_priv = serialization.load_der_private_key(unwrap_private(kek, unb64(d["encPrivWrapped"]), "enc"), None)
    serialization.load_der_private_key(unwrap_private(kek, unb64(d["sigPrivWrapped"]), "sig"), None)
    rec_auth, rec_kek = recovery_keys(d["recoveryCode"])
    assert b64(rec_auth) == d["recoveryAuth"]
    unwrap_private(rec_kek, unb64(d["encPrivRecovery"]), "enc")
    keys.load_enc_pub(unb64(d["encPub"]))                                    # server accepts the key types
    keys.load_sig_pub(unb64(d["sigPub"]))
    assert keys.fingerprint(unb64(d["encPub"]), unb64(d["sigPub"])) == d["fingerprint"]

    m, ct = d["meta"], unb64(d["ciphertext"])
    msg = keys.signed_message(d["docId"], 1, hashlib.sha256(ct).digest(), unb64(m["enc_metadata"]), unb64(m["nonce"]))
    assert keys.verify_signature(unb64(d["sigPub"]), unb64(m["signature"]), msg)   # server-side check works
    dek = enc_priv.decrypt(unb64(m["wrapped_keys"]["me"]), OAEP)
    assert AESGCM(dek).decrypt(unb64(m["nonce"]), ct, f"{d['docId']}|1".encode()) == unb64(d["plaintext"])
    em = unb64(m["enc_metadata"])
    assert json.loads(AESGCM(dek).decrypt(em[:12], em[12:], f"{d['docId']}|1|meta".encode()))["name"] == "Final_ü.pdf"


def test_browser_opens_what_python_made():
    password, salt = "Pässword with ümlauts", os.urandom(16)
    auth_key, kek = password_keys(password, salt, KDF)
    enc_priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    sig_priv = ec.generate_private_key(ec.SECP256R1())
    der = lambda k: k.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
    spki = lambda k: k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    doc_id, plaintext = "6b0d3c3e-0000-4000-8000-000000000001", "Q1: Explain HMAC chains.".encode()
    dek, nonce, meta_iv = os.urandom(32), os.urandom(12), os.urandom(12)
    ct = AESGCM(dek).encrypt(nonce, plaintext, f"{doc_id}|1".encode())
    em = meta_iv + AESGCM(dek).encrypt(meta_iv, json.dumps({"name": "py.pdf", "type": "application/pdf"}).encode(),
                                       f"{doc_id}|1|meta".encode())
    sig = sign_raw(sig_priv, signed_message(doc_id, 1, hashlib.sha256(ct).digest(), em, nonce))
    d = node("open", json.dumps({
        "password": password, "salt": b64(salt), "docId": doc_id, "ciphertext": b64(ct), "sigPub": b64(spki(sig_priv)),
        "encPrivWrapped": b64(wrap_private(kek, der(enc_priv), "enc")),
        "sigPrivWrapped": b64(wrap_private(kek, der(sig_priv), "sig")),
        "v": {"version": 1, "nonce": b64(nonce), "enc_metadata": b64(em), "signature": b64(sig),
              "ciphertext_sha256": hashlib.sha256(ct).hexdigest(), "wrapped_dek": b64(wrap_dek(dek, spki(enc_priv)))}}))
    assert d["authKey"] == b64(auth_key)
    assert unb64(d["plaintext"]) == plaintext and d["name"] == "py.pdf"
    assert d["tamperedRejected"] is True
