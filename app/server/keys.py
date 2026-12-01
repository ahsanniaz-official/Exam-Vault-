"""Server-side checks on client key material and signatures (Part 1, Q2.2 layer 3 and Q2.5).
The server never decrypts anything; it only checks public keys and signatures."""
import base64
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

RSA_BITS = 3072


def load_enc_pub(spki: bytes):
    key = serialization.load_der_public_key(spki)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != RSA_BITS:
        raise ValueError(f"encryption key must be RSA-{RSA_BITS}")
    return key


def load_sig_pub(spki: bytes):
    key = serialization.load_der_public_key(spki)
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise ValueError("signing key must be ECDSA P-256")
    return key


def signed_message(doc_id, version, ciphertext_sha256: bytes, enc_metadata: bytes, nonce: bytes) -> bytes:
    """Must match signedMessage() in static/crypto.js."""
    return "|".join([
        "examvault-v1", str(doc_id), str(version), ciphertext_sha256.hex(),
        hashlib.sha256(enc_metadata).hexdigest(), base64.b64encode(nonce).decode(),
    ]).encode()


def verify_signature(sig_pub_spki: bytes, signature: bytes, message: bytes) -> bool:
    """Web Crypto ECDSA signatures are raw r||s (64 bytes); convert to DER for pyca."""
    if len(signature) != 64:
        return False
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    try:
        load_sig_pub(sig_pub_spki).verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def fingerprint(enc_pub: bytes, sig_pub: bytes) -> str:
    """Must match fingerprint() in static/crypto.js."""
    h = hashlib.sha256(bytes(enc_pub) + bytes(sig_pub)).hexdigest()[:32].upper()
    return " ".join(h[i:i + 4] for i in range(0, 32, 4))
