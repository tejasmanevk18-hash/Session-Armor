"use strict";
const $ = (id) => document.getElementById(id);
const send = (m) => chrome.runtime.sendMessage(m);

async function render() {
  const s = await send({ type: "STATE" });
  $("unpaired").hidden = s.paired; $("paired").hidden = !s.paired;
  if (!s.paired) { if (s.lastError) { $("pair-msg").textContent = s.lastError; } return; }
  const box = $("status");
  let cls = "paused", title = "Paused", text = "Waiting for the first sync with the server.";
  if (s.active) { cls = "active"; title = "Protection active"; text = "Checking the sites you visit."; }
  else if (!s.enabled) { cls = "off"; title = "Switched off"; text = "You turned browser protection off."; }
  else if (s.protectionConnected === false) { cls = "paused"; title = "Paused"; text = "Protection is disconnected in the Session Armor dashboard. Press START PROTECTION there."; }
  if (s.lastError) { cls = cls === "active" ? "warn" : cls; text = s.lastError; }
  box.className = "status " + cls; $("status-title").textContent = title; $("status-text").textContent = text;
  $("enabled").checked = s.enabled;
  $("n-checked").textContent = s.totalChecked; $("n-flagged").textContent = s.totalFlagged;
  const fill = (ul, items, make, emptyText) => { ul.replaceChildren(); if (!items.length) { const li = document.createElement("li"); li.className = "empty"; li.textContent = emptyText; ul.appendChild(li); return; } items.forEach((i) => ul.appendChild(make(i))); };
  fill($("alerts"), s.alerts.slice(0, 8), (a) => { const li = document.createElement("li"); const h = document.createElement("span"); h.textContent = a.host;
    const l = document.createElement("span"); l.className = "lv-" + a.level; l.textContent = a.level; li.append(h, l); return li; }, "No flagged sites yet.");
  fill($("allow"), s.allow, (h) => { const li = document.createElement("li"); const t = document.createElement("span"); t.textContent = h;
    const b = document.createElement("button"); b.className = "link"; b.textContent = "Remove"; b.addEventListener("click", async () => { await send({ type: "UNALLOW", host: h }); render(); }); li.append(t, b); return li; }, "None.");
  $("sync").textContent = s.lastSync ? "Last sync " + new Date(s.lastSync).toLocaleTimeString() : "Not synced yet";
}

$("pair").addEventListener("click", () => {
  const msg = $("pair-msg"), button = $("pair"), server = $("server").value.trim();
  msg.className = "msg"; msg.textContent = "";
  let origin;
  try {
    const url = new URL(server), host = url.hostname;
    const local = host === "localhost" || host === "127.0.0.1" || host === "[::1]" ||
      /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host);
    if (url.protocol === "https:" || (url.protocol === "http:" && local)) origin = url.origin;
  } catch (_) { /* Invalid server address is reported below. */ }
  if (!origin) { msg.textContent = "Use https:// (or http:// only for localhost / a private network address)."; return; }

  button.disabled = true;
  chrome.permissions.request({ origins: [origin + "/*"] }, async (granted) => {
    const permissionError = chrome.runtime.lastError;
    if (permissionError || !granted) {
      msg.textContent = permissionError?.message || "Allow access to this Session Armor server to pair.";
      button.disabled = false;
      return;
    }
    msg.textContent = "Pairing...";
    try {
      const r = await send({ type: "PAIR", server, code: $("code").value });
      if (!r?.ok) { msg.textContent = r?.message || "Pairing failed."; return; }
      msg.className = "msg ok"; msg.textContent = "Paired."; render();
    } catch (err) {
      msg.textContent = err.message || "Could not contact the extension service worker.";
    } finally { button.disabled = false; }
  });
});
$("enabled").addEventListener("change", async (e) => { await send({ type: "SET_ENABLED", enabled: e.target.checked }); render(); });
$("sync-now").addEventListener("click", async () => { await send({ type: "SYNC" }); render(); });
$("unpair").addEventListener("click", async () => { if (confirm("Unpair this browser from Session Armor?")) { await send({ type: "UNPAIR" }); render(); } });
render(); setInterval(render, 4000);
