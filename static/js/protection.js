/* Device Protection Connect (dashboard side).
 *
 * Nothing here is simulated:
 *  - START PROTECTION signs a request with this browser's non-extractable device key (the same key and the
 *    same message format as devices.js) and sends it to /api/secure/protection/connect.
 *  - The UI shows CONNECTED only after the server says so AND a follow-up status read confirms it.
 *  - While connected, a signed heartbeat goes out every 15 s. If heartbeats stop (tab closed, network lost) and
 *    no enabled browser extension is vouching for the device, the server closes the session by itself.
 *  - The shield spins only while a real request is in flight and pulses once per real heartbeat/refresh.
 * Loaded on every signed-in page so the heartbeat continues while you navigate the app.
 */
(function () {
  "use strict";
  const DB = "session-armor", STORE = "device";
  const $ = (id) => document.getElementById(id);
  const root = $("protect"), chip = $("pc-chip");
  if (!root && !chip) return;
  const compact = !!root && root.classList.contains("protect-compact");

  const extensionIdsElement = $("paired-extension-ids");
  let visibleExtensionIds = extensionIdsElement ? JSON.parse(extensionIdsElement.textContent) : null;
  let st = null, record = null, busy = false, hbTimer = null, pollTimer = null;

  /* ------------------------------------------------------------ device key (same store as devices.js) */
  const openDb = () => new Promise((resolve, reject) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE, { keyPath: "id" });   // identical to devices.js
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
  async function loadRecord() {
    try {
      const db = await openDb();
      return await new Promise((resolve) => {
        const req = db.transaction(STORE, "readonly").objectStore(STORE).get("current");
        req.onsuccess = () => resolve(req.result || null);
        req.onerror = () => resolve(null);
      });
    } catch (_) { return null; }
  }
  const toB64 = (buf) => { let s = ""; new Uint8Array(buf).forEach((b) => (s += String.fromCharCode(b))); return btoa(s); };
  const toB64Url = (buf) => toB64(buf).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const sha256Hex = async (text) => {
    const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return Array.from(new Uint8Array(d)).map((b) => b.toString(16).padStart(2, "0")).join("");
  };
  async function signedPost(path, bodyObj, deviceUid) {
    const body = JSON.stringify(bodyObj || {});
    const stamp = String(Math.floor(Date.now() / 1000));
    const nonce = toB64Url(crypto.getRandomValues(new Uint8Array(18)));
    const bodyHash = await sha256Hex(body);
    let sig;
    try {
      if (record && record.uid === deviceUid) {
        const canonical = ["v1", "POST", path, stamp, nonce, bodyHash].join("\n");
        sig = toB64(await crypto.subtle.sign(
          { name: "ECDSA", hash: "SHA-256" }, record.privateKey, new TextEncoder().encode(canonical)));
      } else {
        sig = await SA.extension.signRequest({ device_uid: deviceUid, method: "POST", path,
          timestamp: stamp, nonce, body_hash: bodyHash });
      }
    } catch (error) {
      return { status: 0, data: { ok: false, code: "DEVICE_SIGNER_UNAVAILABLE", message: error.message } };
    }
    try {
      const res = await fetch(path, {
        method: "POST", credentials: "same-origin", body,
        headers: { "Content-Type": "application/json", "X-SA-Device": deviceUid, "X-SA-Timestamp": stamp, "X-SA-Nonce": nonce, "X-SA-Signature": sig },
      });
      const data = await res.json().catch(() => ({}));
      return { status: res.status, data };
    } catch (_) { return { status: 0, data: { ok: false, code: "NETWORK", message: "Could not reach the server." } }; }
  }

  /* ----------------------------------------------------------------------------------- formatting */
  const dur = (s) => {
    if (s == null) return "-";
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60;
    return h ? `${h}h ${m}m` : m ? `${m}m ${String(x).padStart(2, "0")}s` : `${x}s`;
  };
  const REASONS = {
    no_device: "This session is not bound to a verified device. Verify this browser on the Devices page first.",
    not_verified: "This device has not completed verification. Verify it on the Devices page.",
    device_revoked: "This device's trust was revoked. Register and verify a device again.",
    test_session: "Protection cannot be started from an Attack Lab simulation session.",
  };
  const set = (name, html, asText = true) => {
    root.querySelectorAll(`[data-f="${name}"]`).forEach((el) => { asText ? (el.textContent = html) : (el.innerHTML = html); });
  };

  /* ---------------------------------------------------------------------------------------- render */
  function render() {
    if (!st) return;
    const state = busy ? "connecting" : st.state;
    const label = { connected: "CONNECTED", disconnected: "DISCONNECTED", unavailable: "NOT READY", connecting: "CONNECTING" }[state];
    if (chip) {
      chip.dataset.state = state;
      chip.querySelector("span").textContent = state === "connected" ? "Protected" : state === "connecting" ? "Connecting" : "Not protected";
    }
    if (!root) return;
    root.dataset.state = state;
    const stateLabel = $("pc-state");
    if (stateLabel) stateLabel.textContent = label;
    const sub = {
      connected: "This browser is connected. Session checks are active.",
      disconnected: st.last_disconnect_reason === "heartbeat_lost" ? "The connection was closed because no heartbeat was received."
        : "Protection is off. Start protection to connect this device.",
      unavailable: REASONS[st.reason] || "Protection is unavailable for this session.",
      connecting: "Working on it. Each step below is a real request.",
    }[state];
    const stateSub = $("pc-sub");
    if (stateSub) stateSub.textContent = sub;
    const btn = $("pc-toggle"), verify = $("pc-verify");
    if (verify) verify.hidden = state !== "unavailable";
    if (btn) {
      btn.hidden = state === "unavailable";
      btn.disabled = busy;
      btn.textContent = state === "connected" ? "STOP PROTECTION" : state === "connecting" ? "CONNECTING..." : "START PROTECTION";
      btn.className = "btn protect-btn " + (state === "connected" ? "btn-danger-soft" : "btn-sa");
    }

    const d = st.device;
    set("device_name", d ? d.name : "No verified device");
    set("device_browser", d ? d.browser : "-");
    set("device_trust", d ? (d.verification_status === "verified" ? "Verified" : "Verification needed") : "Not verified");
    if (compact) {
      const trust = root.querySelector(".protect-compact-device [data-f='device_trust']");
      if (trust) trust.className = "badge-sa " + (d && d.verification_status === "verified" ? "b-verified" : "b-unverified");
      return;
    }
    set("device_fp", d ? d.fingerprint : "-");
    set("connected_at", st.connected_at ? SA.fmtLocal(st.connected_at) : "-");
    set("uptime", st.state === "connected" ? dur(st.uptime_seconds) : "-");
    set("last_connected_at", st.last_connected_at ? SA.fmtLocal(st.last_connected_at) : "Never");
    set("heartbeat", st.state === "connected" ? `${st.last_heartbeat_age}s ago (${st.heartbeats} total)` : "-");

    $("pc-services").innerHTML = st.services.filter((s) => s.key !== "vpn").map((s) =>
      `<li class="svc ${SA.esc(s.state)}"><span class="svc-dot"></span><div><b>${SA.esc(s.name)}</b><span class="svc-state">${SA.esc(s.state.replace("_", " "))}</span>
       <div class="svc-detail">${SA.esc(s.detail)}</div></div></li>`).join("");

    const a = st.activity || {}, t = st.threats_24h || {};
    set("act_blocked", a.blocked_events ?? 0);
    set("act_susp", t.suspicious ?? 0);
    set("act_danger", t.dangerous ?? 0);
    set("act_pages", a.pages_checked_total ?? 0);
    const rs = $("pc-reasons");
    rs.hidden = !(t.top_reasons || []).length;
    rs.innerHTML = (t.top_reasons || []).map((r) => `<div><i class="bi bi-dot"></i>${SA.esc(r.text)} <span class="text-muted">&times;${r.count}</span></div>`).join("");
    $("pc-alerts").innerHTML = (st.alerts || []).length
      ? st.alerts.map((x) => `<li><span class="dot ${SA.esc(x.level === "dangerous" ? "high" : x.level === "suspicious" ? "low" : x.level)}"></span><div class="flex-grow-1">
          <div class="event-title">${SA.esc(x.title)}${x.count > 1 ? ` <span class="text-muted">&times;${x.count}</span>` : ""}</div>
          <div class="event-meta">${SA.esc(x.detail)}${x.detail ? " &middot; " : ""}${SA.esc(SA.fmtLocal(x.at))}</div></div></li>`).join("")
      : '<li class="text-muted small">No alerts. Alerts appear here when the server blocks a request or the extension flags a site.</li>';
  }

  function pulse() {
    if (!root) return;
    const s = $("pc-shield");
    if (!s) return;
    s.classList.remove("beat"); void s.getBoundingClientRect(); s.classList.add("beat");
  }

  /* ------------------------------------------------------------------------------------- data flow */
  async function refresh() {
    const { data } = await SA.api("/api/protection/status", { method: "GET" });
    if (data && data.ok) {
      if (visibleExtensionIds && Array.isArray(data.extensions)) {
        const nextIds = data.extensions.map((extension) => extension.uid).sort();
        if (JSON.stringify(nextIds) !== JSON.stringify(visibleExtensionIds.slice().sort())) {
          location.reload();
          return st;
        }
      }
      st = data; render(); pulse(); schedule();
    }
    else if (root && !st) { $("pc-state").textContent = "UNKNOWN"; $("pc-sub").textContent = data.message || "Could not read protection status."; }
    return st;
  }

  function setStep(name, mode) {
    if (!root) return;
    const order = ["auth", "connect", "monitor"];
    root.querySelectorAll("#pc-steps li").forEach((li) => {
      const i = order.indexOf(li.dataset.step), cur = order.indexOf(name);
      li.className = mode === "fail" && i === cur ? "fail" : i < cur ? "done" : i === cur ? "run" : "";
    });
  }

  async function start() {
    if (busy) return;
    busy = true; $("pc-hint").textContent = ""; $("pc-steps").hidden = false; render();
    try {
      setStep("auth");
      record = await loadRecord();
      const ext = await SA.extension.state();
      const deviceUid = st.device && st.device.uid;
      const canSign = deviceUid && ((record && record.uid === deviceUid) || (ext && ext.device_uid === deviceUid));
      if (!canSign) {
        setStep("auth", "fail");
        $("pc-hint").textContent = "This browser does not hold the key of the device bound to this session, so it cannot prove itself. Verify this browser on the Devices page.";
        return;
      }
      setStep("connect");
      const res = await signedPost("/api/secure/protection/connect", {}, deviceUid);
      if (!res.data.ok) {
        setStep("connect", "fail");
        $("pc-hint").textContent = `${res.data.message || "Connection refused."} (${res.data.code || res.status})`;
        return;
      }
      setStep("monitor");
      await refresh();
      if (st.state !== "connected") { setStep("monitor", "fail"); $("pc-hint").textContent = "The server did not confirm the connection."; return; }
      SA.toast("Protection connected.", "success");
    } finally {
      busy = false; $("pc-steps").hidden = true; render();
    }
  }

  async function stop() {
    if (busy) return;
    busy = true; render();
    try {
      const { data } = await SA.api("/api/protection/disconnect", { body: {} });
      SA.toast(data.message || "Protection disconnected.", data.ok ? "success" : "error");
    } finally { busy = false; await refresh(); }
  }

  async function beat() {
    if (!st || st.state !== "connected" || busy) return;
    record = record || await loadRecord();
    if (!st.device) return;
    const ext = await SA.extension.state();
    if ((!record || record.uid !== st.device.uid) && (!ext || ext.device_uid !== st.device.uid)) return;
    const res = await signedPost("/api/secure/protection/heartbeat", {}, st.device.uid);
    if (!res.data.ok || res.data.connected === false) await refresh();
    else pulse();
  }

  function schedule() {
    clearInterval(hbTimer);
    if (st && st.state === "connected") hbTimer = setInterval(beat, 15000);
  }

  if (root) $("pc-toggle").addEventListener("click", () => (st && st.state === "connected" ? stop() : start()));

  /* Extension pairing (Protection page only). */
  const pairBtn = $("btn-pair");
  if (pairBtn) {
    let ttlTimer = null;
    pairBtn.addEventListener("click", async () => {
      if (pairBtn.disabled) return;
      pairBtn.disabled = true;
      try {
        const password = await SA.dialog({ title: "Pair a browser extension", text: "Enter your password. A stolen session cookie alone cannot pair an extension.",
          confirmLabel: "Create code", input: { label: "Account password", type: "password", autocomplete: "current-password" } });
        if (!password) return;
        const { status, data } = await SA.api("/api/protection/pairing-code", { body: { password } });
        if (!data.ok) { SA.toast(data.message || `Could not create a code (${status}).`, "error"); return; }
        if (typeof data.code !== "string" || !Number.isFinite(data.expires_in) || data.expires_in <= 0) {
          SA.toast("The server returned an invalid pairing-code response. Please try again.", "error");
          return;
        }
        $("pair-box").hidden = false; $("pair-code").textContent = data.code;
        let left = data.expires_in; clearInterval(ttlTimer);
        const tick = () => { $("pair-ttl").textContent = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
          if (left-- <= 0) { clearInterval(ttlTimer); $("pair-box").hidden = true; } };
        tick(); ttlTimer = setInterval(tick, 1000);
        SA.toast("One-time pairing code generated.", "success");
      } catch (error) {
        SA.toast(error && error.message ? error.message : "Could not create a pairing code. Please try again.", "error");
      } finally {
        pairBtn.disabled = false;
      }
    });
  }

  /* Keep UI in sync with changes made elsewhere (extension toggles, expiry, another tab). */
  pollTimer = setInterval(() => { if (!busy && !document.hidden) refresh(); }, 10000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
  loadRecord().then((r) => { record = r; }).finally(refresh);

  const chromeConnect = $("chrome-connect");
  if (chromeConnect) {
    const status = $("chrome-connect-status");
    const connectBtn = $("chrome-connect-btn");
    const checkBtn = $("chrome-check-btn");
    const launchBtn = $("chrome-connect-launch");
    const extensionId = chromeConnect.dataset.extensionId;
    const serverOrigin = chromeConnect.dataset.serverOrigin;

    const setConnectStatus = (kind, title, detail) => {
      status.className = "chrome-connect-status " + (kind || "");
      status.innerHTML = "";
      const heading = document.createElement("b");
      heading.textContent = title;
      const text = document.createElement("div");
      text.textContent = detail || "";
      status.append(heading, text);
    };

    const extensionRequest = (message) => new Promise((resolve) => {
      let settled = false;
      const finish = (value) => { if (settled) return; settled = true; resolve(value || { ok: false }); };
      if (window.chrome && chrome.runtime && chrome.runtime.sendMessage && extensionId) {
        try {
          chrome.runtime.sendMessage(extensionId, message, (response) => finish(chrome.runtime.lastError ? { ok: false } : response));
          setTimeout(() => finish({ ok: false }), 1200);
          return;
        } catch (_) {}
      }
      const requestId = "sa-" + (crypto.randomUUID ? crypto.randomUUID() : String(Date.now()));
      const receive = (event) => {
        if (event.source !== window || event.origin !== location.origin ||
            event.data?.source !== "session-armor-connect-response" ||
            event.data.request_id !== requestId) return;
        window.removeEventListener("message", receive);
        finish(event.data.response || { ok: false });
      };
      window.addEventListener("message", receive);
      window.postMessage({ source: "session-armor-connect", request_id: requestId, ...message }, location.origin);
      setTimeout(() => { window.removeEventListener("message", receive); finish({ ok: false }); }, 1500);
    });

    const checkExtension = async () => {
      setConnectStatus("", "Checking Chrome connection…", "Make sure the SessionArmor extension is installed and enabled.");
      const result = await extensionRequest({ type: "SA_EXTENSION_STATUS" });
      if (!result.ok) {
        setConnectStatus("error", "Chrome helper not detected",
          "Install or enable the SessionArmor Chrome extension, then return here and try again. This page cannot silently install or enable a browser extension.");
        return false;
      }
      setConnectStatus(result.paired ? "paired" : "", result.paired ? "Chrome helper is paired" : "Chrome helper is installed",
                        result.paired ? "This browser is paired. Protection status is shown below." : "Click Connect Browser to finish pairing.");
      return !!result.paired;
    };

    checkBtn.addEventListener("click", checkExtension);
    launchBtn.addEventListener("click", () => {
      if (chromeConnect.dataset.storeUrl) {
        document.getElementById("chrome-store-link")?.focus();
      } else {
        checkExtension();
      }
    });
    connectBtn.addEventListener("click", async () => {
      if (connectBtn.disabled) return;
      connectBtn.disabled = true;
      try {
        const password = await SA.dialog({
          title: "Connect this Chrome browser",
          text: "Enter your account password to authorize this browser connection.",
          confirmLabel: "Connect Browser",
          input: { label: "Account password", type: "password", autocomplete: "current-password" },
        });
        if (!password) return;
        const codeResponse = await SA.api("/api/protection/pairing-code", { body: { password } });
        if (!codeResponse.data.ok) {
          setConnectStatus("error", "Could not start connection", codeResponse.data.message || "Please try again.");
          return;
        }
        if (!serverOrigin) {
          setConnectStatus("error", "Connection is not configured", "This deployment needs a public HTTPS address.");
          return;
        }
        setConnectStatus("", "Connecting browser…", "Approve any browser prompt, then wait for confirmation.");
        const result = await extensionRequest({
          type: "SA_CONNECT_BROWSER",
          server: serverOrigin,
          code: codeResponse.data.code,
        });
        if (!result.ok) {
          setConnectStatus("error", "Chrome connection failed",
            result.message || "Install or enable the SessionArmor Chrome extension, then try again. The website cannot silently install or enable it.");
          return;
        }
        setConnectStatus("success", "Chrome Connected Successfully", "This browser is paired to your SessionArmor account.");
        refresh();
      } catch (error) {
        setConnectStatus("error", "Chrome connection failed", error.message || "Please try again.");
      } finally {
        connectBtn.disabled = false;
      }
    });

    checkExtension();
  }
})();
