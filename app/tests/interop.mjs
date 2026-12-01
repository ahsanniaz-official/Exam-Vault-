// Runs the real browser crypto code (static/crypto.js + the vendored hash-wasm) under Node, so
// test_interop.py can check that the browser and Python produce byte-compatible results.
//   node tests/interop.mjs make            -> prints JSON made by crypto.js
//   node tests/interop.mjs open < in.json  -> decrypts data made by Python, prints JSON
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";

const require = createRequire(import.meta.url);
globalThis.hashwasm = require("../static/vendor/argon2.umd.min.js");
const c = await import("../static/crypto.js");

const kdf = { alg: "argon2id", m_kib: 8192, t: 1, p: 1 };
const mode = process.argv[2];

if (mode === "make") {
  const password = "Pässword with ümlauts";       // also checks Unicode normalisation on both sides
  const salt = c.randomBytes(16);
  const { authKey, kek } = await c.passwordKeys(password, salt, kdf);
  const k = await c.generateUserKeys();
  const encPrivWrapped = await c.wrapPrivateKey(kek, k.encPriv, "enc");
  const sigPrivWrapped = await c.wrapPrivateKey(kek, k.sigPriv, "sig");
  const recoveryCode = c.newRecoveryCode();
  const rec = await c.recoveryKeys(recoveryCode);
  const encPrivRecovery = await c.wrapPrivateKey(rec.kek, k.encPriv, "enc");
  const unlocked = await c.unlockPrivateKeys(kek, encPrivWrapped, sigPrivWrapped);
  const docId = globalThis.crypto.randomUUID();
  const plaintext = new TextEncoder().encode("CS3002 Final Exam. Q1: What does GCM authenticate?");
  const out = await c.encryptVersion({ docId, version: 1, plaintext, name: "Final_ü.pdf", type: "application/pdf",
    members: [{ id: "me", enc_pub: c.b64(k.encPub) }], sigPriv: unlocked.sigPriv });
  // Round trip inside crypto.js too.
  const v = { ...out.meta, wrapped_dek: out.meta.wrapped_keys.me, ciphertext_sha256: c.hex(await c.sha256(out.ciphertext)) };
  const back = await c.decryptVersion({ docId, v, ciphertext: out.ciphertext, encPriv: unlocked.encPriv, signerSigPub: k.sigPub });
  console.log(JSON.stringify({
    password, salt: c.b64(salt), kdf, authKey: c.b64(authKey), encPub: c.b64(k.encPub), sigPub: c.b64(k.sigPub),
    encPrivWrapped: c.b64(encPrivWrapped), sigPrivWrapped: c.b64(sigPrivWrapped), recoveryCode,
    recoveryAuth: c.b64(rec.authKey), encPrivRecovery: c.b64(encPrivRecovery), fingerprint: await c.fingerprint(k.encPub, k.sigPub),
    docId, ciphertext: c.b64(out.ciphertext), meta: out.meta, plaintext: c.b64(plaintext),
    roundTrip: c.b64(back.plaintext) === c.b64(plaintext) && back.name === "Final_ü.pdf",
  }));
} else if (mode === "open") {
  const d = JSON.parse(readFileSync(0, "utf8"));
  const { authKey, kek } = await c.passwordKeys(d.password, c.unb64(d.salt), kdf);
  const keys = await c.unlockPrivateKeys(kek, c.unb64(d.encPrivWrapped), c.unb64(d.sigPrivWrapped));
  const res = await c.decryptVersion({ docId: d.docId, v: d.v, ciphertext: c.unb64(d.ciphertext),
    encPriv: keys.encPriv, signerSigPub: c.unb64(d.sigPub) });
  let tamperedRejected = false;
  try {
    const bad = c.unb64(d.ciphertext); bad[5] ^= 1;
    await c.decryptVersion({ docId: d.docId, v: { ...d.v, ciphertext_sha256: c.hex(await c.sha256(bad)) }, ciphertext: bad,
      encPriv: keys.encPriv, signerSigPub: c.unb64(d.sigPub) });
  } catch (e) { tamperedRejected = e instanceof c.IntegrityError; }
  console.log(JSON.stringify({ authKey: c.b64(authKey), plaintext: c.b64(res.plaintext), name: res.name, tamperedRejected }));
}
