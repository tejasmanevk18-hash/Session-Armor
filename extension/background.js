/* Session Armor extension: service worker.
 *
 * Privacy contract (also enforced server-side):
 *   - What leaves the browser: the HOSTNAME and scheme of a flagged site, boolean page signals, a pages-checked
 *     counter and an ON/OFF flag. Never paths, query strings, page text, form values, passwords or cookies.
 *   - Only sites that are suspicious or dangerous are reported. Safe sites are counted locally, never listed.
 *   - The bearer token lives in chrome.storage.local (extension-only; content scripts cannot read it).
 *
 * Monitoring is ACTIVE only when: paired AND the user's local switch is ON AND the server says protection is
 * connected. Disconnecting in the Session Armor dashboard therefore pauses the extension.
 */
importScripts("lib/analyzer.js");

const HEARTBEAT_ALARM = "sa-heartbeat";
const DEDUPE_MS = 10 * 60 * 1000;
const MAX_ALERTS = 25;
const KEY_DB = "session-armor-extension";
const KEY_STORE = "device-keys";
const PRODUCTION_ORIGIN = "https://session-armor.onrender.com";
const recentReports = new Map();      // host|level -> time (in-memory de-dupe; resets when the worker sleeps)

const defaults = { server: "", token: "", clientUid: "", deviceUid: "", enabled: true, protectionConnected: null, lastSync: null,
  lastError: "", pendingPages: 0, totalChecked: 0, totalFlagged: 0, alerts: [], allow: [] };

const getState = async () => ({ ...defaults, ...(await chrome.storage.local.get(null)) });
const setState = (patch) => chrome.storage.local.set(patch);
const isPaired = (s) => !!(s.server && s.token);
const isActive = (s) => isPaired(s) && s.enabled && s.protectionConnected === true;

chrome.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});

function openKeyDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(KEY_DB, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(KEY_STORE, { keyPath: "id" });
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function loadDeviceKey() {
  const db = await openKeyDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(KEY_STORE, "readonly");
    const request = tx.objectStore(KEY_STORE).get("current");
    request.onsuccess = () => resolve(request.result || null);
    request.onerror = () => reject(request.error);
  });
}

async function saveDeviceKey(record) {
  const db = await openKeyDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(KEY_STORE, "readwrite");
    tx.objectStore(KEY_STORE).put(record);
    tx.oncomplete = resolve;
    tx.onerror = () => reject(tx.error);
  });
}

const toB64 = (buf) => {
  let value = "";
  new Uint8Array(buf).forEach((byte) => { value += String.fromCharCode(byte); });
  return btoa(value);
};

/* ------------------------------------------------------------------------------------- server calls */
function validServer(url) {
  let u; try { u = new URL(url); } catch (_) { return null; }
  const h = u.hostname;
  const local = h === "localhost" || h === "127.0.0.1" || h === "[::1]" || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && local)) return null;   // never send a token over plain HTTP to the internet
  return u.origin;
}

async function call(path, body, { auth = true } = {}) {
  const s = await getState();
  const headers = { "Content-Type": "application/json" };
  if (auth) headers.Authorization = "Bearer " + s.token;
  const res = await fetch(s.server + path, { method: "POST", headers, body: JSON.stringify(body || {}), credentials: "omit", cache: "no-store" });
  let data = {}; try { data = await res.json(); } catch (_) {}
  return { status: res.status, data };
}

async function pair(serverInput, code) {
  const server = validServer((serverInput || "").trim());
  if (!server) return { ok: false, message: "Use https:// (or http:// only for localhost / a private network address)." };
  const browser = (navigator.userAgent.match(/Chrome\/(\d+)/) || [])[0]?.replace("/", " ") || "Chrome";
  const platform = navigator.userAgentData?.platform || "computer";
  let keyRecord;
  try {
    keyRecord = await loadDeviceKey();
    if (!keyRecord) {
      const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
      keyRecord = { id: "current", privateKey: pair.privateKey,
        publicKey: toB64(await crypto.subtle.exportKey("spki", pair.publicKey)) };
      await saveDeviceKey(keyRecord);
    }
  } catch (error) {
    return { ok: false, message: "Could not create or load the extension's device key: " + error.message };
  }
  let res;
  try {
    res = await fetch(server + "/api/ext/pair", { method: "POST", credentials: "omit", cache: "no-store", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, name: `${browser} on ${platform}`, browser, version: chrome.runtime.getManifest().version,
        public_key: keyRecord.publicKey }) });
  } catch (_) { return { ok: false, message: "Could not reach " + server + ". Is the Session Armor server running?" }; }
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) return { ok: false, message: data.message || "Pairing failed." };
  if (typeof data.device_uid !== "string" || !data.device_uid.startsWith("dev_")) {
    return { ok: false, message: "The server did not return a registered device identifier." };
  }
  await saveDeviceKey({ ...keyRecord, uid: data.device_uid });
  await setState({ server, token: data.token, clientUid: data.client_uid, deviceUid: data.device_uid,
    protectionConnected: null, lastError: "", enabled: true });
  await heartbeat();
  return { ok: true };
}

function validProductionPairRequest(serverInput, code) {
  let server;
  try { server = new URL(serverInput || "").origin; } catch (_) { return false; }
  return server === PRODUCTION_ORIGIN &&
    /^[A-Z0-9]{4}-?[A-Z0-9]{4}$/i.test(String(code || "").trim());
}

async function unpair() {
  try { await call("/api/ext/unpair"); } catch (_) {}
  await setState({ token: "", clientUid: "", deviceUid: "", protectionConnected: null, lastSync: null, lastError: "" });
  setBadge(null);
}

async function dashboardRequest(sender, msg) {
  const s = await getState();
  const pageUrl = sender.tab?.url || sender.url;
  if (!sender.tab || !pageUrl || !isPaired(s) || !s.deviceUid) return { ok: false };
  let origin;
  try { origin = new URL(pageUrl).origin; } catch (_) { return { ok: false }; }
  if (origin !== s.server) return { ok: false };
  if (msg.type === "SA_GET_DEVICE_STATE") {
    return { ok: true, server: s.server, client_uid: s.clientUid, device_uid: s.deviceUid };
  }
  if (msg.device_uid !== s.deviceUid) return { ok: false };
  const key = await loadDeviceKey();
  if (!key || key.uid !== s.deviceUid || !key.privateKey) return { ok: false };

  if (msg.type === "SA_SIGN_CHALLENGE" && typeof msg.challenge_id === "string" &&
      typeof msg.challenge === "string" && msg.challenge_id.length <= 100 && msg.challenge.length <= 200) {
    const message = `SESSION-ARMOR-CHALLENGE-V1:${msg.challenge_id}:${msg.challenge}`;
    return { ok: true, signature: toB64(await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" }, key.privateKey, new TextEncoder().encode(message))) };
  }
  const allowedPaths = ["/api/secure/ping", "/api/secure/protection/connect", "/api/secure/protection/heartbeat"];
  if (msg.type === "SA_SIGN_REQUEST" && msg.method === "POST" && allowedPaths.includes(msg.path) &&
      /^\d{1,12}$/.test(msg.timestamp || "") && /^[A-Za-z0-9_-]{16,64}$/.test(msg.nonce || "") &&
      /^[a-f0-9]{64}$/.test(msg.body_hash || "")) {
    const canonical = ["v1", "POST", msg.path, msg.timestamp, msg.nonce, msg.body_hash].join("\n");
    return { ok: true, signature: toB64(await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" }, key.privateKey, new TextEncoder().encode(canonical))) };
  }
  return { ok: false };
}

async function heartbeat() {
  const s = await getState();
  if (!isPaired(s)) return;
  try {
    const sent = s.pendingPages;
    const { status, data } = await call("/api/ext/heartbeat", { enabled: s.enabled, pages_checked_delta: sent, version: chrome.runtime.getManifest().version });
    if (status === 401) { await setState({ token: "", protectionConnected: null, lastError: data.message || "Access was revoked. Pair again." }); return; }
    if (data.ok) {
      const cur = await getState();
      await setState({ protectionConnected: !!data.protection_connected, lastSync: Date.now(), lastError: "", pendingPages: Math.max(0, cur.pendingPages - sent) });
    }
  } catch (_) { await setState({ lastError: "Server unreachable. Keeping the last known state." }); }
}

async function report(host, scheme, signals, verdict) {
  const key = host + "|" + verdict.level, now = Date.now();
  if (now - (recentReports.get(key) || 0) < DEDUPE_MS) return;
  recentReports.set(key, now);
  try {
    const { status, data } = await call("/api/ext/report", { host, scheme, level: verdict.level, signals });
    if (status === 409) await setState({ protectionConnected: false });      // dashboard disconnected meanwhile
    else if (status === 401) await heartbeat();
    else if (!data.ok) recentReports.delete(key);
  } catch (_) { recentReports.delete(key); }
}

/* -------------------------------------------------------------------------------------------- badge */
function setBadge(level, tabId) {
  const text = level === "dangerous" ? "!!" : level === "suspicious" ? "!" : "";
  const opts = tabId != null ? { tabId } : {};
  chrome.action.setBadgeText({ text, ...opts });
  if (text) chrome.action.setBadgeBackgroundColor({ color: level === "dangerous" ? "#D13F63" : "#F0B03F", ...opts });
}

/* --------------------------------------------------------------------------------- page evaluation */
async function evaluatePage(msg, tabId) {
  const s = await getState();
  if (!isActive(s)) return { show: false, active: false };
  const host = SAAnalyzer.normalizeHost(msg.host), scheme = msg.scheme === "http" ? "http" : "https";
  const signals = { has_password_field: !!msg.signals?.has_password_field, form_cross_origin: !!msg.signals?.form_cross_origin, has_userinfo: !!msg.signals?.has_userinfo };
  if (msg.initial) await setState({ totalChecked: s.totalChecked + 1, pendingPages: s.pendingPages + 1 });
  if (s.allow.includes(host)) { setBadge(null, tabId); return { show: false, active: true, allowed: true }; }
  const verdict = SAAnalyzer.analyze(host, scheme, signals);
  setBadge(verdict.level === "safe" ? null : verdict.level, tabId);
  if (verdict.level === "safe") return { show: false, active: true, verdict };
  const cur = await getState();
  const alerts = [{ host, level: verdict.level, reasons: verdict.reasons, at: Date.now() }, ...cur.alerts.filter((a) => !(a.host === host && a.level === verdict.level))].slice(0, MAX_ALERTS);
  await setState({ alerts, totalFlagged: cur.totalFlagged + (cur.alerts.some((a) => a.host === host && a.level === verdict.level) ? 0 : 1) });
  report(host, scheme, signals, verdict);
  return { show: true, active: true, host, verdict: { ...verdict, texts: verdict.reasons.map((r) => SAAnalyzer.REASON_TEXT[r] || r) } };
}

/* -------------------------------------------------------------------------------------- messaging */
chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  (async () => {
    switch (msg?.type) {
      case "PAGE": return sender.tab && sender.url ? evaluatePage({ ...msg, host: new URL(sender.url).hostname, scheme: new URL(sender.url).protocol.slice(0, -1) }, sender.tab.id) : { show: false };
      case "STATE": { const s = await getState(); const { token, ...safe } = s; return { ...safe, paired: isPaired(s), active: isActive(s) }; }
      case "SA_GET_DEVICE_STATE":
      case "SA_SIGN_CHALLENGE":
      case "SA_SIGN_REQUEST": return dashboardRequest(sender, msg);
      case "PAIR": return sender.tab ? { ok: false } : pair(msg.server, msg.code);
      case "SA_EXTENSION_STATUS":
        if (!sender.tab) return { ok: false };
        try { if (new URL(sender.tab.url).origin !== PRODUCTION_ORIGIN) return { ok: false }; } catch (_) { return { ok: false }; }
        return { ok: true, paired: isPaired(await getState()) };
      case "SA_CONNECT_BROWSER":
        if (!sender.tab) return { ok: false };
        try { if (new URL(sender.tab.url).origin !== PRODUCTION_ORIGIN) return { ok: false }; } catch (_) { return { ok: false }; }
        if (!validProductionPairRequest(msg.server, msg.code)) return { ok: false, message: "Invalid connection request." };
        return pair(msg.server, msg.code);
      case "UNPAIR": if (!sender.tab) await unpair(); return { ok: true };
      case "SET_ENABLED": if (sender.tab) return { ok: false }; await setState({ enabled: !!msg.enabled }); await heartbeat(); return { ok: true };
      case "SYNC": if (!sender.tab) await heartbeat(); return { ok: true };
      case "ALLOW": { if (!sender.tab) return { ok: false };
        const s = await getState(), host = SAAnalyzer.normalizeHost(sender.tab.url ? new URL(sender.tab.url).hostname : "");
        if (host && !s.allow.includes(host)) await setState({ allow: [...s.allow, host] }); setBadge(null, sender.tab.id); return { ok: true }; }
      case "UNALLOW": if (!sender.tab) { const s = await getState(); await setState({ allow: s.allow.filter((h) => h !== msg.host) }); } return { ok: true };
      case "CLEAR_ALERTS": if (!sender.tab) await setState({ alerts: [] }); return { ok: true };
      default: return { ok: false };
    }
  })().then(reply);
  return true;
});

chrome.runtime.onMessageExternal.addListener((msg, sender, reply) => {
  (async () => {
    if (sender.origin !== PRODUCTION_ORIGIN) return { ok: false };
    if (msg?.type === "SA_EXTENSION_STATUS") return { ok: true, paired: isPaired(await getState()) };
    if (msg?.type === "SA_CONNECT_BROWSER") {
      if (!validProductionPairRequest(msg.server, msg.code)) return { ok: false, message: "Invalid connection request." };
      return pair(msg.server, msg.code);
    }
    return { ok: false };
  })().then(reply);
  return true;
});

/* ------------------------------------------------------------------------------------------ timers */
chrome.alarms.create(HEARTBEAT_ALARM, { periodInMinutes: 0.5 });
chrome.alarms.onAlarm.addListener((a) => { if (a.name === HEARTBEAT_ALARM) heartbeat(); });
chrome.runtime.onStartup.addListener(heartbeat);
chrome.runtime.onInstalled.addListener(() => { chrome.alarms.create(HEARTBEAT_ALARM, { periodInMinutes: 0.5 }); heartbeat(); });
