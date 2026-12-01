// ExamVault client-side cryptography (Part 1, section 2). Runs in the browser; also loaded by the
// Node interop test. Uses only the Web Crypto API plus hash-wasm for Argon2id.
// Byte formats here must match server/keys.py and tests/evclient.py.

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

export const b64 = (buf) => {
  const bytes = new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
};
export const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.byteLength, 0));
  let o = 0;
  for (const p of parts) { out.set(new Uint8Array(p), o); o += p.byteLength; }
  return out;
};
export const randomBytes = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
export const sha256 = async (data) => new Uint8Array(await subtle.digest("SHA-256", data));

// ---------- password -> keys (Part 1, Q2.1 key hierarchy) ----------

export async function deriveMasterKey(password, salt, kdf) {
  if (kdf.alg !== "argon2id") throw new Error("unsupported KDF");
  return globalThis.hashwasm.argon2id({
    password: enc.encode(password.normalize("NFC")), salt, parallelism: kdf.p, iterations: kdf.t,
    memorySize: kdf.m_kib, hashLength: 32, outputType: "binary",
  });
}

async function hkdfBits(ikm, info) {
  const base = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode(info) }, base, 256));
}

async function hkdfAesKey(ikm, info) {
  const raw = await hkdfBits(ikm, info);
  return subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

// AuthKey goes to the server; KEK never leaves the browser.
export async function passwordKeys(password, salt, kdf) {
  const mk = await deriveMasterKey(password, salt, kdf);
  return { authKey: await hkdfBits(mk, "examvault auth"), kek: await hkdfAesKey(mk, "examvault wrap") };
}

// Recovery code: 16 random bytes shown as 8 groups of 4 hex characters.
export function newRecoveryCode() {
  return hex(randomBytes(16)).toUpperCase().match(/.{4}/g).join("-");
}
export async function recoveryKeys(code) {
  const clean = code.replace(/[^0-9a-fA-F]/g, "");
  if (clean.length !== 32) throw new Error("A recovery code has 32 hexadecimal characters");
  const ikm = Uint8Array.from(clean.match(/.{2}/g), (h) => parseInt(h, 16));
  return { authKey: await hkdfBits(ikm, "examvault recovery auth"), kek: await hkdfAesKey(ikm, "examvault recovery wrap") };
}

// ---------- user key pairs ----------

const RSA = { name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };
const ECDSA = { name: "ECDSA", namedCurve: "P-256" };

export async function generateUserKeys() {
  const encPair = await subtle.generateKey(RSA, true, ["encrypt", "decrypt"]);
  const sigPair = await subtle.generateKey(ECDSA, true, ["sign", "verify"]);
  return {
    encPub: new Uint8Array(await subtle.exportKey("spki", encPair.publicKey)),
    sigPub: new Uint8Array(await subtle.exportKey("spki", sigPair.publicKey)),
    encPriv: new Uint8Array(await subtle.exportKey("pkcs8", encPair.privateKey)),
    sigPriv: new Uint8Array(await subtle.exportKey("pkcs8", sigPair.privateKey)),
  };
}

// Private keys are stored on the server as nonce || AES-GCM(KEK, pkcs8). The AAD says which key it is.
export async function wrapPrivateKey(kek, pkcs8, which) {
  const iv = randomBytes(12);
  const ct = await subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode("examvault privkey " + which) }, kek, pkcs8);
  return concat(iv, ct);
}

async function unwrapPkcs8(kek, blob, which) {
  return subtle.decrypt({ name: "AES-GCM", iv: blob.slice(0, 12), additionalData: enc.encode("examvault privkey " + which) },
    kek, blob.slice(12));
}

// Unlocked keys are non-extractable CryptoKey objects held only in memory (Part 1, Q2.3).
export async function unlockPrivateKeys(kek, encBlob, sigBlob) {
  const encPkcs8 = await unwrapPkcs8(kek, encBlob, "enc");
  const sigPkcs8 = await unwrapPkcs8(kek, sigBlob, "sig");
  return {
    encPriv: await subtle.importKey("pkcs8", encPkcs8, RSA, false, ["decrypt"]),
    sigPriv: await subtle.importKey("pkcs8", sigPkcs8, ECDSA, false, ["sign"]),
  };
}

// Re-wrap under a new KEK (password change, recovery). Needs the raw pkcs8 once, then forgets it.
export async function rewrapPrivateKeys(oldKek, encBlob, sigBlob, newKek) {
  return {
    enc: await wrapPrivateKey(newKek, await unwrapPkcs8(oldKek, encBlob, "enc"), "enc"),
    sig: await wrapPrivateKey(newKek, await unwrapPkcs8(oldKek, sigBlob, "sig"), "sig"),
  };
}

export async function importEncPub(spki) { return subtle.importKey("spki", spki, RSA, false, ["encrypt"]); }
export async function importSigPub(spki) { return subtle.importKey("spki", spki, ECDSA, false, ["verify"]); }

export async function fingerprint(encPub, sigPub) {
  const h = hex(await sha256(concat(encPub, sigPub))).slice(0, 32).toUpperCase();
  return h.match(/.{4}/g).join(" ");
}

// ---------- documents (Part 1, Q2.1 upload/download flow) ----------

// The DEK is raw bytes only while wrapping it for members; content encryption uses a CryptoKey.
export const newDek = () => randomBytes(32);
const dekKey = (raw) => subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);

export async function wrapDek(dek, encPubSpki) {
  return new Uint8Array(await subtle.encrypt({ name: "RSA-OAEP" }, await importEncPub(encPubSpki), dek));
}
export async function unwrapDek(wrapped, encPriv) {
  return new Uint8Array(await subtle.decrypt({ name: "RSA-OAEP" }, encPriv, wrapped));
}

const contentAad = (docId, version) => enc.encode(`${docId}|${version}`);
const metaAad = (docId, version) => enc.encode(`${docId}|${version}|meta`);

export function signedMessage(docId, version, ciphertextSha256, encMetadataSha256, nonce) {
  return enc.encode(["examvault-v1", docId, String(version), hex(ciphertextSha256), hex(encMetadataSha256), b64(nonce)].join("|"));
}

// Encrypts one version for a list of members [{id, enc_pub(base64)}] and signs it.
export async function encryptVersion({ docId, version, plaintext, name, type, members, sigPriv }) {
  const dek = newDek();
  const key = await dekKey(dek);
  const nonce = randomBytes(12);
  const ciphertext = new Uint8Array(await subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: contentAad(docId, version) }, key, plaintext));
  const metaIv = randomBytes(12);
  const encMetadata = concat(metaIv, await subtle.encrypt(
    { name: "AES-GCM", iv: metaIv, additionalData: metaAad(docId, version) }, key,
    enc.encode(JSON.stringify({ name, type }))));
  const message = signedMessage(docId, version, await sha256(ciphertext), await sha256(encMetadata), nonce);
  const signature = new Uint8Array(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, sigPriv, message));
  const wrapped = {};
  for (const m of members) wrapped[m.id] = b64(await wrapDek(dek, unb64(m.enc_pub)));
  dek.fill(0);
  return { ciphertext, meta: { version, nonce: b64(nonce), enc_metadata: b64(encMetadata), signature: b64(signature), wrapped_keys: wrapped } };
}

export class IntegrityError extends Error {
  constructor(problem, message) { super(message); this.problem = problem; }
}

// Verifies the signer's signature, then decrypts (GCM also checks the tag and the AAD).
export async function decryptVersion({ docId, v, ciphertext, encPriv, signerSigPub }) {
  const encMetadata = unb64(v.enc_metadata);
  const nonce = unb64(v.nonce);
  const ctHash = await sha256(ciphertext);
  if (hex(ctHash) !== v.ciphertext_sha256) throw new IntegrityError("decrypt_failed", "The file does not match its recorded hash.");
  const message = signedMessage(docId, v.version, ctHash, await sha256(encMetadata), nonce);
  const ok = await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, await importSigPub(signerSigPub), unb64(v.signature), message);
  if (!ok) throw new IntegrityError("signature_invalid", "The signature is not valid: this version was not produced by its claimed author.");
  const dek = await unwrapDek(unb64(v.wrapped_dek), encPriv);
  const key = await dekKey(dek);
  try {
    const meta = JSON.parse(dec.decode(await subtle.decrypt(
      { name: "AES-GCM", iv: encMetadata.slice(0, 12), additionalData: metaAad(docId, v.version) }, key, encMetadata.slice(12))));
    const plaintext = new Uint8Array(await subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: contentAad(docId, v.version) }, key, ciphertext));
    return { plaintext, name: meta.name, type: meta.type, dek };
  } catch {
    throw new IntegrityError("decrypt_failed", "Decryption failed: the data was modified or does not belong to this document.");
  }
}

// Only the file name and type (for lists), without touching the content.
export async function decryptMetadata({ docId, v, encPriv }) {
  const dek = await unwrapDek(unb64(v.wrapped_dek), encPriv);
  const encMetadata = unb64(v.enc_metadata);
  const meta = await subtle.decrypt({ name: "AES-GCM", iv: encMetadata.slice(0, 12), additionalData: metaAad(docId, v.version) },
    await dekKey(dek), encMetadata.slice(12));
  dek.fill(0);
  return JSON.parse(dec.decode(meta));
}
