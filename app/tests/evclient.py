"""Python version of static/crypto.js, used by the tests to act as real ExamVault users.
Same algorithms and byte formats as the browser client (checked by test_interop.py)."""
import base64
import hashlib
import json
import os
import unicodedata

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def b64(b):
    return base64.b64encode(bytes(b)).decode()


def unb64(s):
    return base64.b64decode(s)


def hkdf(ikm, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info.encode()).derive(ikm)


def password_keys(password, salt, kdf):
    mk = hash_secret_raw(unicodedata.normalize("NFC", password).encode(), salt, time_cost=kdf["t"],
                         memory_cost=kdf["m_kib"], parallelism=kdf["p"], hash_len=32, type=Type.ID)
    return hkdf(mk, "examvault auth"), hkdf(mk, "examvault wrap")   # AuthKey, KEK


def recovery_keys(code):
    ikm = bytes.fromhex(code.replace("-", ""))
    return hkdf(ikm, "examvault recovery auth"), hkdf(ikm, "examvault recovery wrap")


def new_recovery_code():
    h = os.urandom(16).hex().upper()
    return "-".join(h[i:i + 4] for i in range(0, 32, 4))


def wrap_private(kek, pkcs8, which):
    iv = os.urandom(12)
    return iv + AESGCM(kek).encrypt(iv, pkcs8, f"examvault privkey {which}".encode())


def unwrap_private(kek, blob, which):
    return AESGCM(kek).decrypt(blob[:12], blob[12:], f"examvault privkey {which}".encode())


def signed_message(doc_id, version, ct_sha256, enc_metadata, nonce):
    return "|".join(["examvault-v1", str(doc_id), str(version), ct_sha256.hex(),
                     hashlib.sha256(enc_metadata).hexdigest(), b64(nonce)]).encode()


def sign_raw(sig_priv, message):
    r, s = decode_dss_signature(sig_priv.sign(message, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_raw(sig_pub_spki, signature, message):
    key = serialization.load_der_public_key(sig_pub_spki)
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))


def wrap_dek(dek, enc_pub_spki):
    return serialization.load_der_public_key(enc_pub_spki).encrypt(dek, OAEP)


class User:
    """A test user: generates keys like the browser does and talks to the API through a TestClient."""

    def __init__(self, client, email, password="correct horse battery staple", kdf=None):
        self.client, self.email, self.password = client, email, password
        self.kdf = kdf or client.get("/api/config").json()["client_kdf"]
        self.csrf = None
        self.id = None

    # ----- account -----
    def register(self):
        self.salt = os.urandom(16)
        auth_key, kek = password_keys(self.password, self.salt, self.kdf)
        self.enc_priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        self.sig_priv = ec.generate_private_key(ec.SECP256R1())
        der = lambda k: k.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption())
        pub = lambda k: k.public_key().public_bytes(serialization.Encoding.DER,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo)
        self.enc_pub, self.sig_pub = pub(self.enc_priv), pub(self.sig_priv)
        self.recovery_code = new_recovery_code()
        rec_auth, rec_kek = recovery_keys(self.recovery_code)
        r = self.client.post("/api/register", json={
            "email": self.email, "salt": b64(self.salt), "kdf": self.kdf, "auth_key": b64(auth_key),
            "enc_pub": b64(self.enc_pub), "sig_pub": b64(self.sig_pub),
            "enc_priv_wrapped": b64(wrap_private(kek, der(self.enc_priv), "enc")),
            "sig_priv_wrapped": b64(wrap_private(kek, der(self.sig_priv), "sig")),
            "enc_priv_recovery": b64(wrap_private(rec_kek, der(self.enc_priv), "enc")),
            "sig_priv_recovery": b64(wrap_private(rec_kek, der(self.sig_priv), "sig")),
            "recovery_auth": b64(rec_auth)})
        assert r.status_code == 200, r.text
        return self

    def login(self, totp=None, expect=200, password=None):
        pre = self.client.post("/api/prelogin", json={"email": self.email}).json()
        auth_key, kek = password_keys(password or self.password, unb64(pre["salt"]), pre["kdf"])
        body = {"email": self.email, "auth_key": b64(auth_key)}
        if totp:
            body["totp"] = totp
        r = self.client.post("/api/login", json=body)
        assert r.status_code == expect, r.text
        if expect == 200 and "user" in r.json():
            data = r.json()
            self.csrf, self.id = data["csrf"], data["user"]["id"]
            # Prove the stored private keys really open with the password (like the browser does).
            unwrap_private(kek, unb64(data["keys"]["enc_priv_wrapped"]), "enc")
        return r

    def h(self):
        return {"X-CSRF-Token": self.csrf}

    def get(self, url, **kw):
        return self.client.get(url, **kw)

    def post(self, url, **kw):
        return self.client.post(url, headers=self.h(), **kw)

    def delete(self, url, **kw):
        return self.client.delete(url, headers=self.h(), **kw)

    # ----- documents -----
    def create_document(self):
        r = self.post("/api/documents")
        assert r.status_code == 200, r.text
        return r.json()["id"]

    def members(self, doc_id):
        r = self.get(f"/api/documents/{doc_id}/members")
        assert r.status_code == 200, r.text
        return r.json()

    def encrypt_version(self, doc_id, version, plaintext, name, members):
        dek, nonce, meta_iv = os.urandom(32), os.urandom(12), os.urandom(12)
        ct = AESGCM(dek).encrypt(nonce, plaintext, f"{doc_id}|{version}".encode())
        enc_meta = meta_iv + AESGCM(dek).encrypt(meta_iv, json.dumps({"name": name, "type": "application/pdf"}).encode(),
                                                 f"{doc_id}|{version}|meta".encode())
        sig = sign_raw(self.sig_priv, signed_message(doc_id, version, hashlib.sha256(ct).digest(), enc_meta, nonce))
        wrapped = {m["id"]: b64(wrap_dek(dek, unb64(m["enc_pub"]))) for m in members}
        return ct, {"version": version, "nonce": b64(nonce), "enc_metadata": b64(enc_meta),
                    "signature": b64(sig), "wrapped_keys": wrapped}

    def upload(self, doc_id, version, plaintext, name="paper.pdf", members=None, expect=200):
        members = members if members is not None else self.members(doc_id)
        ct, meta = self.encrypt_version(doc_id, version, plaintext, name, members)
        r = self.post(f"/api/documents/{doc_id}/versions", files={"file": ("blob", ct)},
                      data={"meta": json.dumps(meta)})
        assert r.status_code == expect, r.text
        return r

    def dek_for(self, v):
        return self.enc_priv.decrypt(unb64(v["wrapped_dek"]), OAEP)

    def download(self, doc_id, version=None):
        """Download, check the signature, decrypt. Returns (plaintext, name)."""
        info = self.get(f"/api/documents/{doc_id}").json()
        v = next(x for x in info["versions"] if version is None or x["version"] == version)
        r = self.get(f"/api/documents/{doc_id}/versions/{v['version']}/content")
        if r.status_code != 200:
            return r
        ct = r.content
        signer = self.get(f"/api/users/{v['signer_id']}/public-keys").json()
        enc_meta, nonce = unb64(v["enc_metadata"]), unb64(v["nonce"])
        verify_raw(unb64(signer["sig_pub"]), unb64(v["signature"]),
                   signed_message(doc_id, v["version"], hashlib.sha256(ct).digest(), enc_meta, nonce))
        dek = self.dek_for(v)
        pt = AESGCM(dek).decrypt(nonce, ct, f"{doc_id}|{v['version']}".encode())
        meta = json.loads(AESGCM(dek).decrypt(enc_meta[:12], enc_meta[12:], f"{doc_id}|{v['version']}|meta".encode()))
        return pt, meta["name"]

    def share(self, doc_id, other, role="viewer", expires_at=None, expect=200):
        info = self.get(f"/api/documents/{doc_id}").json()
        target = self.get("/api/users/lookup", params={"email": other.email}).json()
        wrapped = {str(v["version"]): b64(wrap_dek(self.dek_for(v), unb64(target["enc_pub"]))) for v in info["versions"]}
        body = {"user_id": target["id"], "role": role, "wrapped_keys": wrapped}
        if expires_at:
            body["expires_at"] = expires_at
        r = self.post(f"/api/documents/{doc_id}/shares", json=body)
        assert r.status_code == expect, r.text
        return r
