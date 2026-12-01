// ExamVault browser client. All encryption happens here (crypto.js); the server sees ciphertext only.
// Every value from the server is inserted with textContent, never innerHTML.
import * as C from "./crypto.js";

const $ = (id) => document.getElementById(id);
const state = { user: null, keys: null, priv: null, csrf: null, config: null, doc: null, docs: [] };

// ---------- small helpers ----------

function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "onclick") e.addEventListener("click", v);
    else if (k === "class") e.className = v;
    else e[k] = v;
  }
  for (const c of children) e.append(c instanceof Node ? c : document.createTextNode(c ?? ""));
  return e;
}

function flash(message, kind = "ok") {
  const f = $("flash");
  f.textContent = message;
  f.className = kind;
  f.hidden = false;
  clearTimeout(flash.t);
  flash.t = setTimeout(() => (f.hidden = true), kind === "error" ? 9000 : 4000);
}

function show(view) {
  for (const s of document.querySelectorAll("main > section")) s.hidden = s.id !== "view-" + view;
  $("whoami").hidden = !state.user || !state.priv;
}

async function api(method, url, body, { form = false, raw = false } = {}) {
  const headers = {};
  if (state.csrf && method !== "GET") headers["X-CSRF-Token"] = state.csrf;
  let payload;
  if (body !== undefined) {
    if (form) payload = body;
    else { headers["Content-Type"] = "application/json"; payload = JSON.stringify(body); }
  }
  const r = await fetch(url, { method, headers, body: payload, credentials: "same-origin" });
  if (!r.ok) {
    let detail = r.statusText;
    try { const j = await r.json(); detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch {}
    const err = new Error(detail); err.status = r.status; throw err;
  }
  return raw ? new Uint8Array(await r.arrayBuffer()) : r.json();
}

// Runs an async action with the button disabled and errors shown to the user.
function busy(handler) {
  return async (ev) => {
    ev.preventDefault();
    const btn = ev.submitter || (ev.currentTarget instanceof HTMLButtonElement ? ev.currentTarget : null);
    if (btn) btn.disabled = true;
    try { await handler(ev); } catch (e) {
      if (e.status === 401 && state.user) { state.user = state.priv = null; show("auth"); }
      flash(e.message || String(e), "error");
    } finally { if (btn) btn.disabled = false; }
  };
}

const fmtDate = (s) => (s ? new Date(s).toLocaleString() : "");
const fmtSize = (n) => (n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(1) + " MB");

// Key pinning (trust on first use, Part 1 Q2.3). Public data only, so localStorage is fine.
function pins() { try { return JSON.parse(localStorage.getItem("ev-pins") || "{}"); } catch { return {}; } }
function checkPin(user) {
  const p = pins();
  if (p[user.id] && p[user.id] !== user.fingerprint) {
    throw new Error(`WARNING: the key of ${user.email} has changed since you last saw it. Compare fingerprints in person before continuing.`);
  }
  if (!p[user.id]) { p[user.id] = user.fingerprint; try { localStorage.setItem("ev-pins", JSON.stringify(p)); } catch {} }
}
async function publicKeys(userId) {
  const u = await api("GET", `/api/users/${userId}/public-keys`);
  checkPin(u);
  return u;
}

// ---------- account: register, login, unlock, recover ----------

// The server never sees the password, so only the browser can check it (Part 1, L-3.5).
function checkNewPassword(pw) {
  const min = state.config.password_min_length;
  if (pw.length < min) throw new Error(`Use at least ${min} characters. A short passphrase of several words is easiest.`);
}

async function register(email, password) {
  const salt = C.randomBytes(16);
  const kdf = state.config.client_kdf;
  const { authKey, kek } = await C.passwordKeys(password, salt, kdf);
  const k = await C.generateUserKeys();
  const code = C.newRecoveryCode();
  const rec = await C.recoveryKeys(code);
  const body = {
    email, salt: C.b64(salt), kdf, auth_key: C.b64(authKey), enc_pub: C.b64(k.encPub), sig_pub: C.b64(k.sigPub),
    enc_priv_wrapped: C.b64(await C.wrapPrivateKey(kek, k.encPriv, "enc")),
    sig_priv_wrapped: C.b64(await C.wrapPrivateKey(kek, k.sigPriv, "sig")),
    enc_priv_recovery: C.b64(await C.wrapPrivateKey(rec.kek, k.encPriv, "enc")),
    sig_priv_recovery: C.b64(await C.wrapPrivateKey(rec.kek, k.sigPriv, "sig")),
    recovery_auth: C.b64(rec.authKey),
  };
  k.encPriv.fill(0); k.sigPriv.fill(0);
  const r = await api("POST", "/api/register", body);
  return { message: r.message, code };
}

async function unlock(password, keys) {
  const { kek } = await C.passwordKeys(password, C.unb64(keys.salt), keys.kdf);
  try {
    state.priv = await C.unlockPrivateKeys(kek, C.unb64(keys.enc_priv_wrapped), C.unb64(keys.sig_priv_wrapped));
  } catch { throw new Error("Wrong password"); }
  state.keys = keys;
}

async function afterLogin(data) {
  state.user = data.user; state.csrf = data.csrf;
  $("me-email").textContent = data.user.email;
  $("me-role").textContent = data.user.role;
  $("tab-admin").hidden = data.user.role !== "admin";
  $("my-fingerprint").textContent = await C.fingerprint(C.unb64(data.keys.enc_pub), C.unb64(data.keys.sig_pub));
  if (data.mfa_setup_required) return startMfa();
  await openDocs();
}

$("form-login").addEventListener("submit", busy(async (ev) => {
  const f = ev.target;
  const email = f.email.value.trim().toLowerCase();
  const pre = await api("POST", "/api/prelogin", { email });
  const { authKey } = await C.passwordKeys(f.password.value, C.unb64(pre.salt), pre.kdf);
  const body = { email, auth_key: C.b64(authKey) };
  if (!$("totp-row").hidden) body.totp = f.totp.value.trim();
  const data = await api("POST", "/api/login", body);
  if (data.mfa_required) { $("totp-row").hidden = false; f.totp.focus(); return flash("Enter the code from your authenticator app."); }
  await unlock(f.password.value, data.keys);
  f.reset(); $("totp-row").hidden = true;
  await afterLogin(data);
}));

$("form-register").addEventListener("submit", busy(async (ev) => {
  const f = ev.target;
  if (f.password.value !== f.password2.value) throw new Error("The passwords do not match");
  checkNewPassword(f.password.value);
  flash("Generating your keys. This takes a few seconds...");
  const { message, code } = await register(f.email.value.trim().toLowerCase(), f.password.value);
  f.reset();
  $("recovery-code").textContent = code;
  show("recovery");
  flash(message);
}));

$("btn-recovery-done").addEventListener("click", () => {
  $("recovery-code").textContent = "";
  if (state.priv) return openDocs();
  selectAuthTab("login");   // after registering or resetting, the next step is always logging in
  show("auth");
});

$("form-unlock").addEventListener("submit", busy(async (ev) => {
  const me = await api("GET", "/api/me");
  await unlock(ev.target.password.value, me.keys);
  ev.target.reset();
  await afterLogin(me);
}));

$("form-recover").addEventListener("submit", busy(async (ev) => {
  const f = ev.target;
  const email = f.email.value.trim().toLowerCase();
  checkNewPassword(f.password.value);
  const rec = await C.recoveryKeys(f.code.value);
  const got = await api("POST", "/api/recovery/keys", { email, recovery_auth: C.b64(rec.authKey) });
  const salt = C.randomBytes(16);
  const kdf = state.config.client_kdf;
  const pw = await C.passwordKeys(f.password.value, salt, kdf);
  const re = await C.rewrapPrivateKeys(rec.kek, C.unb64(got.enc_priv_recovery), C.unb64(got.sig_priv_recovery), pw.kek);
  const newCode = C.newRecoveryCode();
  const newRec = await C.recoveryKeys(newCode);
  const reRec = await C.rewrapPrivateKeys(rec.kek, C.unb64(got.enc_priv_recovery), C.unb64(got.sig_priv_recovery), newRec.kek);
  await api("POST", "/api/recovery/reset", {
    email, recovery_auth: C.b64(rec.authKey),
    new: { salt: C.b64(salt), kdf, auth_key: C.b64(pw.authKey), enc_priv_wrapped: C.b64(re.enc), sig_priv_wrapped: C.b64(re.sig) },
    new_recovery_auth: C.b64(newRec.authKey), new_enc_priv_recovery: C.b64(reRec.enc), new_sig_priv_recovery: C.b64(reRec.sig),
  });
  f.reset();
  $("recovery-code").textContent = newCode;
  show("recovery");
  flash("Password reset. Your old recovery code no longer works: save the new one.");
}));

$("btn-logout").addEventListener("click", busy(async () => {
  try { await api("POST", "/api/logout"); } finally {
    Object.assign(state, { user: null, keys: null, priv: null, csrf: null, doc: null });
    show("auth");
  }
}));

$("btn-account").addEventListener("click", () => show("account"));
$("btn-account-back").addEventListener("click", () => openDocs());

$("form-password").addEventListener("submit", busy(async (ev) => {
  const f = ev.target;
  checkNewPassword(f.password.value);
  const old = await C.passwordKeys(f.old.value, C.unb64(state.keys.salt), state.keys.kdf);
  const salt = C.randomBytes(16);
  const kdf = state.config.client_kdf;
  const nw = await C.passwordKeys(f.password.value, salt, kdf);
  let re;
  try { re = await C.rewrapPrivateKeys(old.kek, C.unb64(state.keys.enc_priv_wrapped), C.unb64(state.keys.sig_priv_wrapped), nw.kek); }
  catch { throw new Error("Current password is wrong"); }
  await api("POST", "/api/password", { old_auth_key: C.b64(old.authKey), new: {
    salt: C.b64(salt), kdf, auth_key: C.b64(nw.authKey), enc_priv_wrapped: C.b64(re.enc), sig_priv_wrapped: C.b64(re.sig) } });
  state.keys = (await api("GET", "/api/me")).keys;
  f.reset();
  flash("Password changed. Other devices were logged out.");
}));

async function startMfa() {
  const r = await api("POST", "/api/mfa/setup");
  $("mfa-secret").textContent = r.secret.match(/.{1,4}/g).join(" ");
  show("mfa");
}
$("btn-mfa-setup").addEventListener("click", busy(startMfa));
$("btn-mfa-later").addEventListener("click", () => { $("mfa-secret").textContent = ""; openDocs(); });
$("form-mfa").addEventListener("submit", busy(async (ev) => {
  await api("POST", "/api/mfa/enable", { code: ev.target.code.value.trim() });
  ev.target.reset(); $("mfa-secret").textContent = "";
  flash("Two-factor authentication is on.");
  await openDocs();
}));

function selectAuthTab(tab) {
  for (const x of document.querySelectorAll("#view-auth .tabs button")) x.classList.toggle("active", x.dataset.tab === tab);
  for (const t of ["login", "register", "recover"]) $("form-" + t).hidden = t !== tab;
}
for (const b of document.querySelectorAll("#view-auth .tabs button")) {
  b.addEventListener("click", () => selectAuthTab(b.dataset.tab));
}

// ---------- documents ----------

async function docName(docId, v) {
  if (!v || !v.wrapped_dek) return "(no version yet)";
  try { return (await C.decryptMetadata({ docId, v, encPriv: state.priv.encPriv })).name; }
  catch { return "(cannot decrypt name)"; }
}

async function openDocs() {
  show("docs");
  selectMain("docs");
  state.docs = await api("GET", "/api/documents");
  const rows = $("doc-rows");
  rows.replaceChildren();
  for (const d of state.docs) {
    const name = await docName(d.id, d.latest);
    rows.append(el("tr", {},
      el("td", {}, el("button", { class: "link", onclick: () => openDoc(d.id) }, name)),
      el("td", {}, d.role), el("td", {}, d.owner_email), el("td", {}, String(d.current_version)),
      el("td", {}, d.expires_at ? fmtDate(d.expires_at) : "no limit"),
      el("td", {}, d.needs_rotation ? "needs re-encryption" : "")));
  }
  $("no-docs").hidden = state.docs.length > 0;
}

// Encrypts `file` as `version` for every current member and uploads it.
async function uploadVersion(docId, version, plaintext, name, type) {
  const members = await api("GET", `/api/documents/${docId}/members`);
  for (const m of members) checkPin(m);
  const { ciphertext, meta } = await C.encryptVersion({ docId, version, plaintext, name, type, members, sigPriv: state.priv.sigPriv });
  const form = new FormData();
  form.append("file", new Blob([ciphertext]), "blob");
  form.append("meta", JSON.stringify(meta));
  return api("POST", `/api/documents/${docId}/versions`, form, { form: true });
}

async function readFile(input) {
  const file = input.files[0];
  if (!file) throw new Error("Choose a file first");
  if (file.size > state.config.max_upload_bytes) throw new Error("The file is too large");
  return { data: new Uint8Array(await file.arrayBuffer()), name: file.name, type: file.type || "application/octet-stream" };
}

$("form-upload").addEventListener("submit", busy(async (ev) => {
  const f = await readFile(ev.target.file);
  const { id } = await api("POST", "/api/documents");
  await uploadVersion(id, 1, f.data, f.name, f.type);
  f.data.fill(0);
  ev.target.reset();
  flash(`"${f.name}" was encrypted in your browser and uploaded.`);
  await openDocs();
}));

// Download, verify the signature, decrypt (Part 1, Q2.1 download flow and Q2.2).
async function fetchAndDecrypt(docId, v) {
  const signer = await publicKeys(v.signer_id);
  const ciphertext = await api("GET", `/api/documents/${docId}/versions/${v.version}/content`, undefined, { raw: true });
  try {
    return await C.decryptVersion({ docId, v, ciphertext, encPriv: state.priv.encPriv, signerSigPub: C.unb64(signer.sig_pub) });
  } catch (e) {
    if (e instanceof C.IntegrityError) {
      await api("POST", `/api/documents/${docId}/integrity-report`, { version: v.version, problem: e.problem }).catch(() => {});
    }
    throw e;
  }
}

function saveFile(bytes, name, type) {
  const url = URL.createObjectURL(new Blob([bytes], { type }));
  const a = el("a", { href: url, download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);   // the plaintext is not kept around (Part 1, Q4.5)
}

async function openDoc(docId) {
  const d = await api("GET", `/api/documents/${docId}`);
  state.doc = d;
  show("doc");
  const latest = d.versions[0];
  $("doc-title").textContent = await docName(docId, latest);
  $("doc-sub").textContent = `Owner: ${d.owner_email} · your role: ${d.role}` + (d.expires_at ? ` · your access ends ${fmtDate(d.expires_at)}` : "");
  $("rotation-banner").hidden = !d.needs_rotation;
  // Rollback check (Part 1, Q2.2): versions only go up, so a lower number than last time means an old copy was restored.
  let seen = 0;
  try { seen = Number(localStorage.getItem("ev-seen-" + docId)) || 0; } catch {}
  if (d.current_version < seen) {
    flash(`Warning: this paper went back from version ${seen} to ${d.current_version}. An old copy may have been restored.`, "error");
    api("POST", `/api/documents/${docId}/integrity-report`, { version: d.current_version, problem: "rollback" }).catch(() => {});
  } else {
    try { localStorage.setItem("ev-seen-" + docId, String(d.current_version)); } catch {}
  }
  $("form-new-version").hidden = !["owner", "editor"].includes(d.role);
  $("owner-tools").hidden = d.role !== "owner";

  const rows = $("version-rows");
  rows.replaceChildren();
  for (const v of d.versions) {
    rows.append(el("tr", {}, el("td", {}, String(v.version)), el("td", {}, v.signer_email), el("td", {}, fmtDate(v.created_at)),
      el("td", {}, fmtSize(v.size)),
      el("td", {}, el("button", { class: "secondary", onclick: busy(async () => {
        const r = await fetchAndDecrypt(docId, v);
        r.dek.fill(0);
        saveFile(r.plaintext, r.name, r.type);
        flash(`Signature verified (${v.signer_email}) and decrypted.`);
      }) }, "Verify and download"))));
  }
  if (d.role === "owner") await loadOwnerTools(docId);
}

async function loadOwnerTools(docId) {
  const members = await api("GET", `/api/documents/${docId}/members`);
  const rows = $("member-rows");
  rows.replaceChildren();
  for (const m of members) {
    rows.append(el("tr", {}, el("td", {}, m.email), el("td", {}, m.role), el("td", {}, m.expires_at ? fmtDate(m.expires_at) : "no limit"),
      el("td", { class: "code small" }, m.fingerprint),
      el("td", {}, m.role === "owner" ? "" : el("button", { class: "secondary", onclick: busy(async () => {
        const r = await api("DELETE", `/api/documents/${docId}/shares/${m.id}`);
        flash(`${m.email} can no longer open this paper.` + (r.rotation_required ? " Re-encrypt it now." : ""));
        await openDoc(docId);
      }) }, "Remove access"))));
  }
  const hist = await api("GET", `/api/documents/${docId}/history`);
  const hrows = $("history-rows");
  hrows.replaceChildren();
  for (const h of hist.slice(-100).reverse()) {
    hrows.append(el("tr", {}, el("td", {}, fmtDate(h.ts)), el("td", {}, h.actor_email || "system"), el("td", {}, h.action),
      el("td", { class: h.outcome }, h.outcome), el("td", {}, JSON.stringify(h.details))));
  }
}

$("btn-doc-back").addEventListener("click", busy(openDocs));

$("form-new-version").addEventListener("submit", busy(async (ev) => {
  const f = await readFile(ev.target.file);
  await uploadVersion(state.doc.id, state.doc.current_version + 1, f.data, f.name, f.type);
  f.data.fill(0);
  ev.target.reset();
  flash("New version encrypted, signed and uploaded.");
  await openDoc(state.doc.id);
}));

$("btn-rotate").addEventListener("click", busy(async () => {
  const d = state.doc;
  const r = await fetchAndDecrypt(d.id, d.versions[0]);
  r.dek.fill(0);
  await uploadVersion(d.id, d.current_version + 1, r.plaintext, r.name, r.type);
  r.plaintext.fill(0);
  flash("Re-encrypted with a new key for the remaining people only.");
  await openDoc(d.id);
}));

$("form-share").addEventListener("submit", busy(async (ev) => {
  const f = ev.target;
  const d = state.doc;
  const target = await api("GET", `/api/users/lookup?email=${encodeURIComponent(f.email.value.trim())}`);
  checkPin(target);
  const wrapped = {};
  for (const v of d.versions) {    // give the recipient a key for every version
    const dek = await C.unwrapDek(C.unb64(v.wrapped_dek), state.priv.encPriv);
    wrapped[v.version] = C.b64(await C.wrapDek(dek, C.unb64(target.enc_pub)));
    dek.fill(0);
  }
  const body = { user_id: target.id, role: f.role.value, wrapped_keys: wrapped };
  if (f.expires.value) body.expires_at = new Date(f.expires.value).toISOString();
  await api("POST", `/api/documents/${d.id}/shares`, body);
  f.reset();
  flash(`Shared with ${target.email}. Their key fingerprint: ${target.fingerprint}`);
  await openDoc(d.id);
}));

$("btn-delete").addEventListener("click", busy(async (ev) => {
  const b = ev.currentTarget;
  if (!b.dataset.armed) {   // two clicks instead of a browser confirm() dialog
    b.dataset.armed = "1"; b.textContent = "Click again to delete permanently";
    setTimeout(() => { delete b.dataset.armed; b.textContent = "Delete this paper"; }, 5000);
    return;
  }
  await api("DELETE", `/api/documents/${state.doc.id}`);
  flash("Paper deleted. Its keys were destroyed, so the old ciphertext cannot be opened.");
  await openDocs();
}));

// ---------- administration ----------

function selectMain(which) {
  for (const b of document.querySelectorAll("#main-tabs button")) b.classList.toggle("active", b.dataset.main === which);
  $("panel-docs").hidden = which !== "docs";
  $("panel-admin").hidden = which !== "admin";
}
for (const b of document.querySelectorAll("#main-tabs button")) {
  b.addEventListener("click", busy(async () => {
    selectMain(b.dataset.main);
    if (b.dataset.main === "admin") { await loadUsers(); await loadAudit({}); }
  }));
}

async function loadUsers() {
  const users = await api("GET", "/api/admin/users");
  const rows = $("user-rows");
  rows.replaceChildren();
  for (const u of users) {
    const act = (label, url, body) => el("button", { class: "link", onclick: busy(async () => {
      await api("POST", url, body); flash(`${label}: ${u.email}`); await loadUsers(); }) }, label);
    const tools = u.id === state.user.id ? ["(you)"] : [
      u.status === "active" ? act("Disable", `/api/admin/users/${u.id}/status`, { status: "disabled" })
                            : act("Activate", `/api/admin/users/${u.id}/status`, { status: "active" }),
      act(u.role === "admin" ? "Make user" : "Make admin", `/api/admin/users/${u.id}/role`, { role: u.role === "admin" ? "user" : "admin" }),
      act("End sessions", `/api/admin/users/${u.id}/revoke-sessions`)];
    rows.append(el("tr", {}, el("td", {}, u.email), el("td", {}, u.role), el("td", {}, u.status + (u.locked_until ? " (locked)" : "")),
      el("td", {}, u.mfa_enabled ? "on" : "off"), el("td", {}, String(u.sessions)), el("td", {}, ...tools)));
  }
}

async function loadAudit(filters) {
  const q = new URLSearchParams(Object.entries(filters).filter(([, v]) => v));
  const rows = await api("GET", "/api/admin/audit?" + q);
  const body = $("audit-rows");
  body.replaceChildren();
  for (const r of rows) {
    body.append(el("tr", {}, el("td", {}, String(r.seq)), el("td", {}, fmtDate(r.ts)), el("td", {}, r.actor_email || "-"),
      el("td", {}, r.action), el("td", { class: r.outcome }, r.outcome), el("td", {}, r.target_id || ""),
      el("td", {}, r.source_ip || ""), el("td", {}, JSON.stringify(r.details))));
  }
}
$("form-audit").addEventListener("submit", busy(async (ev) => {
  const f = ev.target;
  await loadAudit({ actor: f.filter_actor.value.trim(), target: f.filter_target.value.trim(), action: f.filter_action.value.trim(), outcome: f.filter_outcome.value });
}));

function showResult(obj) { const p = $("admin-result"); p.hidden = false; p.textContent = JSON.stringify(obj, null, 2); }
$("btn-verify").addEventListener("click", busy(async () => {
  const r = await api("POST", "/api/admin/audit/verify");
  showResult(r);
  flash(r.ok ? `Audit chain intact: ${r.records} records, ${r.checkpoints} checkpoint${r.checkpoints === 1 ? "" : "s"}.` : "AUDIT LOG HAS BEEN TAMPERED WITH", r.ok ? "ok" : "error");
  await loadAudit({});
}));
$("btn-checkpoint").addEventListener("click", busy(async () => showResult(await api("POST", "/api/admin/audit/checkpoint"))));
$("btn-scan").addEventListener("click", busy(async () => {
  const r = await api("POST", "/api/admin/integrity-scan");
  showResult(r);
  flash(r.failed.length ? `${r.failed.length} stored file(s) were modified!` : `All ${r.checked} stored files are intact.`, r.failed.length ? "error" : "ok");
}));
$("btn-alerts").addEventListener("click", busy(async () => showResult(await api("GET", "/api/admin/alerts"))));

// ---------- start ----------

(async () => {
  try {
    state.config = await api("GET", "/api/config");
    const me = await api("GET", "/api/me");     // session still valid after a reload?
    state.user = me.user; state.csrf = me.csrf;
    show("unlock");
  } catch {
    show("auth");
  }
})();
