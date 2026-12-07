/* Sign-in / sign-up behaviour: live status, device-key detection, password strength, confirm-match check. */
(function () {
  "use strict";

  /* ---- System status: a real liveness probe against /api/health ---- */
  const pill = document.getElementById("sys-status");
  if (pill) {
    const text = document.getElementById("sys-status-text");
    const probe = async () => {
      let online = false;
      try { const r = await fetch("/api/health", { cache: "no-store" }); online = r.ok && (await r.json()).ok === true; } catch (_) { /* offline */ }
      pill.dataset.state = online ? "online" : "offline";
      text.textContent = online ? "Online" : "Offline";
    };
    probe();
    setInterval(() => { if (!document.hidden) probe(); }, 20000);
  }

  /* ---- Does this browser already hold a device key? (same DB/store as devices.js) ---- */
  const chip = document.getElementById("keychip");
  if (chip) {
    const label = chip.querySelector("span");
    const set = (found, msg) => { chip.classList.toggle("found", found); label.textContent = msg; };
    try {
      const open = indexedDB.open("session-armor", 1);
      open.onupgradeneeded = () => open.result.createObjectStore("device", { keyPath: "id" });
      open.onerror = () => set(false, "Device keys are unavailable in this browser mode.");
      open.onsuccess = () => {
        const get = open.result.transaction("device").objectStore("device").get("current");
        get.onsuccess = () => get.result
          ? set(true, "Device key found on this browser.")
          : set(false, "No device key here yet. Create one after signing in.");
        get.onerror = () => set(false, "Could not read this browser's device key.");
      };
    } catch (e) { set(false, "Device keys are unavailable in this browser mode."); }
  }

  /* ---- Password strength (mirrors security_utils.password_errors on the server) ---- */
  const pw = document.getElementById("password");
  const plates = document.getElementById("plates");
  if (pw && plates) {
    const email = document.getElementById("email");
    const text = document.getElementById("plate-text");
    const rules = {};
    document.querySelectorAll("#rules li").forEach((li) => (rules[li.dataset.rule] = li));
    const names = ["not started", "weak", "fair", "decent", "strong", "excellent"];
    const update = () => {
      const v = pw.value;
      const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(v)).length;
      // The server derives the username from the part of the email before the @.
      const handle = ((email && email.value.split("@")[0]) || "").toLowerCase();
      const checks = {
        length: v.length >= 10,
        mix: classes >= 3,
        name: !(handle.length >= 3 && v.toLowerCase().includes(handle)),
        long: v.length >= 12,
      };
      Object.entries(checks).forEach(([k, ok]) => rules[k] && rules[k].classList.toggle("ok", v.length > 0 && ok));
      let level = 0;
      if (v.length) {
        level = 1 + (checks.length ? 1 : 0) + (checks.mix ? 1 : 0) + (checks.long ? 1 : 0) + (classes === 4 && v.length >= 14 ? 1 : 0);
        if (!checks.name) level = Math.min(level, 2);
        level = Math.min(level, 5);
      }
      plates.dataset.level = String(level);
      text.textContent = "Password strength: " + names[level];
    };
    pw.addEventListener("input", update);
    if (email) email.addEventListener("input", update);
    update();
  }

  /* ---- Confirm-password match, shown while typing ---- */
  const confirm = document.getElementById("confirm_password");
  const confirmMsg = document.getElementById("confirm-msg");
  if (pw && confirm && confirmMsg) {
    const field = document.getElementById("confirm-field");
    const check = () => {
      const bad = confirm.value.length > 0 && confirm.value !== pw.value;
      confirmMsg.hidden = !bad;
      field.classList.toggle("invalid", bad);
    };
    confirm.addEventListener("input", check);
    pw.addEventListener("input", check);
  }
})();
