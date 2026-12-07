/* Device verification with the Web Crypto API.
 *  - ECDSA P-256 key pair, private key NON-extractable, stored in IndexedDB
 *  - public key (SPKI, base64) registered with the Flask backend
 *  - server challenge signed in the browser; server verifies with the public key
 *  - signed requests: method + path + timestamp + nonce + body hash, one nonce per request
 * The message formats here must match security/security_utils.py exactly.
 */
(function () {
  "use strict";
  const DB = "session-armor", STORE = "device";
  const $ = (id) => document.getElementById(id);
  const logEl = $("proto-log");
  let record = null, serverDevices = [], sessionDevice = null, extensionDevice = null, selectedDevice = null, lastSigned = null;

  /* ---------------------------------------------------------------- storage */
  const openDb = () => new Promise((resolve, reject) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE, { keyPath: "id" });
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
  const idb = async (mode, fn) => {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, mode);
      const req = fn(tx.objectStore(STORE));
      tx.oncomplete = () => resolve(req && req.result);
      tx.onerror = () => reject(tx.error);
    });
  };
  const loadRecord = () => idb("readonly", (s) => s.get("current")).then((r) => r || null).catch(() => null);
  const saveRecord = (rec) => idb("readwrite", (s) => s.put(rec));
  const clearRecord = () => idb("readwrite", (s) => s.delete("current"));

  /* ---------------------------------------------------------------- helpers */
  const toB64 = (buf) => { let s = ""; new Uint8Array(buf).forEach((b) => (s += String.fromCharCode(b))); return btoa(s); };
  const toB64Url = (buf) => toB64(buf).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const sha256Hex = async (text) => {
    const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return Array.from(new Uint8Array(d)).map((b) => b.toString(16).padStart(2, "0")).join("");
  };
  const sign = async (privateKey, text) =>
    toB64(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, new TextEncoder().encode(text)));

  function browserName() {
    const ua = navigator.userAgent;
    const m = ua.match(/(Edg|OPR|Firefox|Chrome|Safari)\/([\d.]+)/);
    const name = m ? ({ Edg: "Edge", OPR: "Opera" }[m[1]] || m[1]) : "Browser";
    const os = /Windows/.test(ua) ? "Windows" : /Mac OS/.test(ua) ? "macOS" : /Android/.test(ua) ? "Android" : /Linux/.test(ua) ? "Linux" : /iPhone|iPad/.test(ua) ? "iOS" : "unknown OS";
    return { name, os, full: m ? `${name} ${m[2].split(".")[0]}` : "Unknown browser" };
  }

  function log(title, payload, ok) {
    const stamp = new Date().toLocaleTimeString();
    const body = payload === undefined ? "" : "\n" + (typeof payload === "string" ? payload : JSON.stringify(payload, null, 2));
    const line = `[${stamp}] ${ok === false ? "REJECTED " : ok === true ? "OK       " : ""}${title}${body}\n\n`;
    if (logEl.dataset.fresh !== "1") { logEl.textContent = ""; logEl.dataset.fresh = "1"; }
    logEl.textContent = line + logEl.textContent;
  }

  /* ------------------------------------------------------------------ state */
  async function refresh() {
    const support = !!(window.crypto && crypto.subtle && window.indexedDB);
    $("wc-support").textContent = support ? "Web Crypto available" : "Web Crypto unavailable";
    $("wc-support").className = "badge-sa " + (support ? "b-verified" : "b-high");
    if (!support) { $("st-key").textContent = "This browser (or connection) does not provide Web Crypto and IndexedDB."; return; }

    const { data } = await SA.api("/api/devices", { method: "GET" });
    serverDevices = data.devices || [];
    sessionDevice = data.session_device || null;
    record = await loadRecord();
    extensionDevice = await SA.extension.state();
    const extensionKnown = extensionDevice && serverDevices.find((d) => d.device_uid === extensionDevice.device_uid);
    const localKnown = record && serverDevices.find((d) => d.device_uid === record.uid);
    selectedDevice = extensionKnown
      ? { uid: extensionDevice.device_uid, extension: true }
      : localKnown ? { uid: record.uid, extension: false } : null;
    const known = extensionKnown || localKnown;
    const bound = selectedDevice && sessionDevice === selectedDevice.uid;

    $("st-key").innerHTML = extensionKnown
      ? '<span class="badge-sa b-allowed"><i class="bi bi-key-fill"></i> Paired extension key (non-extractable)</span>'
      : record ? '<span class="badge-sa b-allowed"><i class="bi bi-key-fill"></i> Stored (non-extractable)</span>'
        : '<span class="badge-sa b-unverified">None on this browser</span>';
    $("st-reg").innerHTML = known
      ? `<span class="badge-sa b-${known.trust_status}">${SA.esc(known.name)}: ${SA.esc(known.trust_status)}</span>`
      : record ? '<span class="badge-sa b-high">Key is not registered to this account</span>'
        : extensionDevice ? '<span class="badge-sa b-high">Paired device is not registered</span>' : '<span class="text-muted">No</span>';
    if (bound) $("st-bind").innerHTML = '<span class="badge-sa b-verified"><i class="bi bi-lock-fill"></i> Bound to this browser</span>';
    else $("st-bind").innerHTML = '<span class="badge-sa b-unverified">Not bound</span>';

    $("btn-register").hidden = !!known;
    $("btn-verify").hidden = !selectedDevice || bound || known.trust_status === "revoked";
    $("btn-signed").hidden = !bound;
    $("btn-replay").hidden = !bound || !lastSigned;
    $("btn-reset").hidden = !record;
    $("btn-verify").textContent = selectedDevice && selectedDevice.extension ? "Verify paired extension" : "Verify this browser";
    if (record && !localKnown && !extensionKnown) $("btn-register").textContent = "Create new key and register";
  }

  /* --------------------------------------------------------------- actions */
  async function registerDevice() {
    const b = browserName();
    const password = await SA.dialog({
      title: "Register this browser", text: "Enter your password to confirm. A stolen session cookie alone cannot add a device.",
      confirmLabel: "Create key", input: { label: "Account password", type: "password", autocomplete: "current-password" },
    });
    if (!password) return;
    const btn = $("btn-register"); btn.disabled = true;
    try {
      const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
      const publicKey = toB64(await crypto.subtle.exportKey("spki", pair.publicKey));
      log("Generated ECDSA P-256 key pair", { privateKeyExtractable: pair.privateKey.extractable, publicKeySpkiBytes: publicKey.length });
      const name = `${b.name} on ${b.os}`;
      const { data } = await SA.api("/api/devices/register", { body: { name, browser: b.full, public_key: publicKey, password } });
      log("POST /api/devices/register", { ok: data.ok, code: data.code, message: data.message }, data.ok);
      if (!data.ok) { SA.toast(data.message, "error"); return; }
      await saveRecord({ id: "current", uid: data.device.device_uid, name, privateKey: pair.privateKey, publicKey });
      SA.toast("Device registered. Now verify it.", "success");
      await refresh();
      await verifyDevice();
    } catch (err) {
      log("Key generation failed", String(err), false);
      SA.toast("Could not create the key: " + err.message, "error");
    } finally { btn.disabled = false; }
  }

  async function verifyDevice() {
    if (!selectedDevice) return;
    const btn = $("btn-verify"); btn.disabled = true;
    try {
      const ch = await SA.api(`/api/devices/${selectedDevice.uid}/challenge`, { body: {} });
      log("POST /api/devices/<id>/challenge", ch.data.ok ? { challenge_id: ch.data.challenge_id, expires_at: ch.data.expires_at } : ch.data, ch.data.ok);
      if (!ch.data.ok) { SA.toast(ch.data.message, "error"); return; }
      const signature = selectedDevice.extension
        ? await SA.extension.signChallenge(selectedDevice.uid, ch.data.challenge_id, ch.data.challenge)
        : await sign(record.privateKey, `SESSION-ARMOR-CHALLENGE-V1:${ch.data.challenge_id}:${ch.data.challenge}`);
      const res = await SA.api(`/api/devices/${selectedDevice.uid}/verify`, { body: { challenge_id: ch.data.challenge_id, signature } });
      log("POST /api/devices/<id>/verify  (signature " + signature.slice(0, 14) + "...)", { ok: res.data.ok, code: res.data.code, message: res.data.message }, res.data.ok);
      SA.toast(res.data.message, res.data.ok ? "success" : "error");
      if (res.data.ok) location.reload();
    } catch (err) { SA.toast("Verification failed: " + err.message, "error"); }
    finally { btn.disabled = false; }
  }

  async function sendSigned(replay) {
    if (!selectedDevice) return;
    let headers, body;
    if (replay && lastSigned) { ({ headers, body } = lastSigned); }
    else {
      body = JSON.stringify({ hello: "session-armor", at: Date.now() });
      const nonceBytes = crypto.getRandomValues(new Uint8Array(18));
      const nonce = toB64Url(nonceBytes);
      const stamp = String(Math.floor(Date.now() / 1000));
      const bodyHash = await sha256Hex(body);
      const canonical = ["v1", "POST", "/api/secure/ping", stamp, nonce, bodyHash].join("\n");
      let signature;
      try {
        signature = selectedDevice.extension
          ? await SA.extension.signRequest({ device_uid: selectedDevice.uid, method: "POST", path: "/api/secure/ping",
            timestamp: stamp, nonce, body_hash: bodyHash })
          : await sign(record.privateKey, canonical);
      } catch (error) {
        SA.toast("Could not sign the request: " + error.message, "error");
        return;
      }
      headers = { "X-SA-Device": selectedDevice.uid, "X-SA-Timestamp": stamp, "X-SA-Nonce": nonce, "X-SA-Signature": signature };
      lastSigned = { headers, body };
    }
    try {
      const res = await fetch("/api/secure/ping", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", ...headers }, body });
      const data = await res.json().catch(() => ({}));
      log(`${replay ? "REPLAY" : "SIGNED"} POST /api/secure/ping  nonce=${headers["X-SA-Nonce"].slice(0, 10)}...`, { http: res.status, code: data.code, message: data.message }, data.ok);
      SA.toast(data.message || "Request finished", data.ok ? "success" : "error");
      $("btn-replay").hidden = false;
    } catch (error) {
      SA.toast("Signed request failed: " + error.message, "error");
    }
  }

  async function resetLocal() {
    const ok = await SA.dialog({ title: "Forget the local key", text: "This deletes the private key from this browser. The device entry on the server stays until you remove it, but it can no longer be verified from here.", confirmLabel: "Forget key", danger: true });
    if (!ok) return;
    await clearRecord(); lastSigned = null; SA.toast("Local key removed.", "success"); await refresh();
  }

  async function rename(uid, current) {
    const name = await SA.dialog({ title: "Rename device", confirmLabel: "Save", input: { label: "Device name", value: current } });
    if (name === null || !name.trim()) return;
    const { data } = await SA.api(`/api/devices/${uid}/rename`, { body: { name } });
    SA.toast(data.message, data.ok ? "success" : "error");
    if (data.ok) setTimeout(() => location.reload(), 600);
  }

  $("btn-register").addEventListener("click", registerDevice);
  $("btn-verify").addEventListener("click", verifyDevice);
  $("btn-signed").addEventListener("click", () => sendSigned(false));
  $("btn-replay").addEventListener("click", () => sendSigned(true));
  $("btn-reset").addEventListener("click", resetLocal);
  $("btn-clear-log").addEventListener("click", () => { logEl.textContent = ""; logEl.dataset.fresh = "1"; });
  document.querySelectorAll("[data-rename]").forEach((b) => b.addEventListener("click", () => rename(b.dataset.rename, b.dataset.name)));
  refresh();
})();
