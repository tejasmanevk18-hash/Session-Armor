/* Session Armor extension: content script.
 * Reads ONLY structural facts about the page: whether a password input exists and whether its form posts to a
 * different registrable domain. It never reads input values, cookies, storage or page text, and it never
 * touches the network. The warning banner lives in a closed shadow root and is built with textContent only. */
(function () {
  "use strict";
  if (window.top !== window || !/^https?:$/.test(location.protocol)) return;
  let sentInitial = false, lastKey = "", bannerHost = null;

  window.addEventListener("message", async (event) => {
    const request = event.data;
    if (event.source === window && event.origin === location.origin &&
        request && request.source === "session-armor-connect") {
      let response;
      if (request.type === "SA_EXTENSION_STATUS") {
        try { response = await chrome.runtime.sendMessage({ type: "SA_EXTENSION_STATUS" }); }
        catch (_) { response = { ok: false }; }
      } else if (request.type === "SA_CONNECT_BROWSER" &&
                 typeof request.server === "string" && typeof request.code === "string") {
        try { response = await chrome.runtime.sendMessage({ type: "SA_CONNECT_BROWSER", server: request.server, code: request.code }); }
        catch (_) { response = { ok: false, message: "The browser extension could not start the connection." }; }
      } else {
        response = { ok: false };
      }
      window.postMessage({ source: "session-armor-connect-response",
        request_id: request.request_id, response }, location.origin);
      return;
    }
    if (event.source !== window || event.origin !== location.origin ||
        !request || request.source !== "session-armor-dashboard" ||
        typeof request.request_id !== "string" ||
        !["SA_GET_DEVICE_STATE", "SA_SIGN_CHALLENGE", "SA_SIGN_REQUEST"].includes(request.type)) return;
    let response;
    try { response = await chrome.runtime.sendMessage(request); }
    catch (_) { response = { ok: false, message: "Session Armor extension is unavailable." }; }
    window.postMessage({ source: "session-armor-extension", type: "SA_EXTENSION_RESPONSE",
      request_id: request.request_id, response }, location.origin);
  });

  function collect() {
    const pw = Array.from(document.querySelectorAll('input[type="password"]'));
    let cross = false;
    if (pw.length) {
      const here = SAAnalyzer.registrableDomain(SAAnalyzer.normalizeHost(location.hostname));
      for (const input of pw) {
        const form = input.form; if (!form) continue;
        try {
          const target = new URL(form.getAttribute("action") || location.href, location.href);
          if (/^https?:$/.test(target.protocol) && SAAnalyzer.registrableDomain(SAAnalyzer.normalizeHost(target.hostname)) !== here) cross = true;
        } catch (_) { /* ignore unparsable action */ }
      }
    }
    return { has_password_field: pw.length > 0, form_cross_origin: cross, has_userinfo: !!(location.username || location.password) };
  }

  async function check() {
    const signals = collect(), key = JSON.stringify(signals);
    if (sentInitial && key === lastKey) return;
    const initial = !sentInitial; sentInitial = true; lastKey = key;
    let res;
    try { res = await chrome.runtime.sendMessage({ type: "PAGE", initial, host: location.hostname, scheme: location.protocol.slice(0, -1), signals }); }
    catch (_) { return; }                                         // extension reloaded/unavailable
    if (res && res.show) showBanner(res.verdict, res.host);
  }

  function showBanner(verdict, host) {
    if (bannerHost) bannerHost.remove();
    bannerHost = document.createElement("div");
    const root = bannerHost.attachShadow({ mode: "closed" });
    const danger = verdict.level === "dangerous", color = danger ? "#D13F63" : "#F0B03F";
    const style = document.createElement("style");
    style.textContent = `.b{all:initial;position:fixed;top:0;left:0;right:0;z-index:2147483647;font:14px/1.45 system-ui,Segoe UI,sans-serif;color:#E9F0FA;
      background:#0B1628;border-bottom:4px solid ${color};box-shadow:0 8px 30px rgba(0,0,0,.45);padding:14px 20px;display:flex;gap:16px;align-items:flex-start}
      .i{font-size:26px;line-height:1}.t{font-weight:800;font-size:16px;color:${color}}.s{opacity:.8;font-size:12px;margin-top:2px}ul{margin:8px 0 0 18px;padding:0}
      .c{flex:1}.a{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}button{all:unset;cursor:pointer;padding:7px 14px;border-radius:8px;font-weight:700;font-size:13px;border:1px solid #3B8BFF}
      .p{background:${color};border-color:${color};color:#0B1628}.q:hover{background:rgba(59,139,255,.2)}`;
    const wrap = document.createElement("div"); wrap.className = "b"; wrap.setAttribute("role", "alertdialog");
    const icon = document.createElement("div"); icon.className = "i"; icon.textContent = danger ? "⛔" : "⚠️";
    const body = document.createElement("div"); body.className = "c";
    const title = document.createElement("div"); title.className = "t";
    title.textContent = `Session Armor: ${danger ? "dangerous" : "suspicious"} website (${host})`;
    const sub = document.createElement("div"); sub.className = "s";
    sub.textContent = "Heuristic warning. It is not proof of an attack, and a missing warning is not proof a site is safe. Do not enter passwords unless you are sure of the address.";
    const list = document.createElement("ul"); (verdict.texts || []).forEach((t) => { const li = document.createElement("li"); li.textContent = t; list.appendChild(li); });
    const actions = document.createElement("div"); actions.className = "a";
    const btn = (label, cls, fn) => { const b = document.createElement("button"); b.className = cls; b.textContent = label; b.addEventListener("click", fn); actions.appendChild(b); };
    btn("Leave this site", "p", () => { location.replace("about:blank"); });
    btn("Dismiss", "q", () => bannerHost.remove());
    btn("Don't warn for this site", "q", async () => { try { await chrome.runtime.sendMessage({ type: "ALLOW" }); } catch (_) {} bannerHost.remove(); });
    body.append(title, sub, list, actions);
    wrap.append(icon, body); root.append(style, wrap);
    document.documentElement.appendChild(bannerHost);
  }

  check();
  // Single-page apps render login forms late: re-check (debounced) for a limited time when the DOM changes.
  let timer = null; const started = Date.now();
  const obs = new MutationObserver(() => { if (Date.now() - started > 20000) { obs.disconnect(); return; } clearTimeout(timer); timer = setTimeout(check, 600); });
  obs.observe(document.documentElement, { childList: true, subtree: true });
})();
