/* Session Armor - shared front-end helpers (no inline scripts: the CSP forbids them). */
(function () {
  "use strict";

  const csrf = () => (document.querySelector('meta[name="csrf-token"]') || {}).content || "";

  /** JSON fetch that always resolves with {status, data}; network errors become a data.ok=false object. */
  async function api(url, { method = "POST", body = null, headers = {} } = {}) {
    const opts = { method, credentials: "same-origin", headers: { "X-CSRF-Token": csrf(), ...headers } };
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = typeof body === "string" ? body : JSON.stringify(body);
    }
    try {
      const res = await fetch(url, opts);
      let data = {};
      try { data = await res.json(); } catch (_) { /* non-JSON */ }
      return { status: res.status, data };
    } catch (err) {
      return { status: 0, data: { ok: false, code: "NETWORK", message: "Could not reach the server." } };
    }
  }

  function toast(message, kind = "info") {
    let stack = document.querySelector(".toast-stack");
    if (!stack) { stack = document.createElement("div"); stack.className = "toast-stack"; stack.setAttribute("aria-live", "polite"); document.body.appendChild(stack); }
    const el = document.createElement("div");
    el.className = "sa-toast " + (kind === "error" ? "err" : kind === "success" ? "ok" : "");
    el.textContent = message;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 4800);
  }

  function fallbackDialog({ title, text = "", confirmLabel = "Confirm", danger = false, input = null }) {
    return new Promise((resolve) => {
      const dialog = document.createElement("dialog");
      dialog.className = "sa-fallback-dialog";
      const form = document.createElement("form");
      const heading = document.createElement("h2");
      heading.textContent = title;
      form.appendChild(heading);
      if (text) {
        const description = document.createElement("p");
        description.textContent = text;
        form.appendChild(description);
      }

      let field = null;
      if (input) {
        const label = document.createElement("label");
        label.textContent = input.label;
        label.htmlFor = "sa-fallback-dialog-input";
        field = document.createElement("input");
        field.id = "sa-fallback-dialog-input";
        field.type = input.type || "text";
        field.value = input.value || "";
        field.autocomplete = input.autocomplete || "off";
        field.className = "form-control";
        form.appendChild(label);
        const row = document.createElement("div");
        row.className = "sa-fallback-input-row";
        row.appendChild(field);
        if (field.type === "password") {
          const toggle = document.createElement("button");
          toggle.type = "button";
          toggle.className = "btn btn-ghost sa-fallback-password-toggle";
          toggle.dataset.togglePassword = field.id;
          toggle.setAttribute("aria-controls", field.id);
          toggle.setAttribute("aria-pressed", "false");
          toggle.setAttribute("aria-label", "Show password");
          const svgNS = "http://www.w3.org/2000/svg";
          const icon = document.createElementNS(svgNS, "svg");
          icon.setAttribute("viewBox", "0 0 24 24");
          icon.setAttribute("width", "20");
          icon.setAttribute("height", "20");
          icon.setAttribute("aria-hidden", "true");
          icon.setAttribute("fill", "none");
          icon.setAttribute("stroke", "currentColor");
          icon.setAttribute("stroke-width", "2");
          icon.setAttribute("stroke-linecap", "round");
          icon.setAttribute("stroke-linejoin", "round");
          const eye = document.createElementNS(svgNS, "path");
          eye.dataset.passwordIcon = "eye";
          eye.setAttribute("d", "M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z");
          const pupil = document.createElementNS(svgNS, "circle");
          pupil.dataset.passwordIcon = "eye";
          pupil.setAttribute("cx", "12");
          pupil.setAttribute("cy", "12");
          pupil.setAttribute("r", "3");
          const eyeOff = document.createElementNS(svgNS, "path");
          eyeOff.dataset.passwordIcon = "eye-off";
          eyeOff.setAttribute("display", "none");
          eyeOff.setAttribute("d", "m3 3 18 18M10.6 6.1A9.6 9.6 0 0 1 12 6c6.5 0 10 6 10 6a17 17 0 0 1-3.2 3.9M6.6 6.7C3.6 8.5 2 12 2 12s3.5 6 10 6c1.6 0 3-.4 4.3-1M9.9 9.9a3 3 0 0 0 4.2 4.2");
          icon.append(eye, pupil, eyeOff);
          toggle.appendChild(icon);
          row.appendChild(toggle);
        }
        form.appendChild(row);
      }

      const actions = document.createElement("div");
      actions.className = "sa-fallback-actions";
      const cancel = document.createElement("button");
      cancel.type = "button";
      cancel.className = "btn btn-ghost";
      cancel.textContent = "Cancel";
      const confirm = document.createElement("button");
      confirm.type = "submit";
      confirm.className = "btn " + (danger ? "btn-danger-soft" : "btn-sa");
      confirm.textContent = confirmLabel;
      actions.append(cancel, confirm);
      form.appendChild(actions);
      dialog.appendChild(form);

      let answer = input ? null : false;
      const close = () => { if (dialog.open) dialog.close(); };
      cancel.addEventListener("click", close);
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        answer = input ? field.value : true;
        close();
      });
      dialog.addEventListener("cancel", (event) => { event.preventDefault(); close(); });
      dialog.addEventListener("close", () => { dialog.remove(); resolve(answer); }, { once: true });
      document.body.appendChild(dialog);
      dialog.showModal();
      if (field) field.focus();
      else confirm.focus();
    });
  }

  /** Bootstrap modal confirm / prompt. Resolves true/false (or the typed text for prompts, null if cancelled). */
  function dialog({ title, text = "", confirmLabel = "Confirm", danger = false, input = null }) {
    if (typeof bootstrap === "undefined" || !bootstrap.Modal) {
      return fallbackDialog({ title, text, confirmLabel, danger, input });
    }
    return new Promise((resolve) => {
      const root = document.getElementById("sa-dialog");
      root.querySelector(".modal-title").textContent = title;
      root.querySelector(".dlg-text").textContent = text;
      const field = root.querySelector(".dlg-input");
      const label = root.querySelector(".dlg-label");
      field.classList.toggle("d-none", !input);
      label.classList.toggle("d-none", !input);
      if (input) { label.textContent = input.label; field.type = input.type || "text"; field.value = input.value || ""; field.autocomplete = input.autocomplete || "off"; }
      const passwordToggle = root.querySelector(".dlg-password-toggle");
      passwordToggle.hidden = !input || field.type !== "password";
      passwordToggle.setAttribute("aria-pressed", "false");
      passwordToggle.setAttribute("aria-label", "Show password");
      passwordToggle.querySelector("i").className = "bi bi-eye";
      const ok = root.querySelector(".dlg-ok");
      ok.textContent = confirmLabel;
      ok.className = "btn dlg-ok " + (danger ? "btn-danger-soft" : "btn-sa");
      const modal = bootstrap.Modal.getOrCreateInstance(root);
      let answer = input ? null : false;
      const onOk = () => { answer = input ? field.value : true; modal.hide(); };
      const onKey = (e) => { if (e.key === "Enter" && input) { e.preventDefault(); onOk(); } };
      const onHidden = () => { ok.removeEventListener("click", onOk); field.removeEventListener("keydown", onKey); root.removeEventListener("hidden.bs.modal", onHidden); resolve(answer); };
      ok.addEventListener("click", onOk);
      field.addEventListener("keydown", onKey);
      root.addEventListener("hidden.bs.modal", onHidden);
      root.addEventListener("shown.bs.modal", () => { if (input) field.focus(); else ok.focus(); }, { once: true });
      modal.show();
    });
  }

  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  const fmtLocal = (utc) => {
    if (!utc) return "-";
    const d = new Date(utc.replace(" ", "T") + "Z");
    return isNaN(d) ? utc : d.toLocaleString([], { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
  };

  let extensionRequestId = 0;
  function extensionRequest(type, values = {}) {
    const requestId = `${Date.now()}-${++extensionRequestId}`;
    return new Promise((resolve, reject) => {
      const finish = (error, value) => {
        clearTimeout(timer);
        window.removeEventListener("message", receive);
        if (error) reject(error);
        else resolve(value);
      };
      const receive = (event) => {
        if (event.source !== window || event.origin !== location.origin ||
            event.data?.source !== "session-armor-extension" ||
            event.data.type !== "SA_EXTENSION_RESPONSE" || event.data.request_id !== requestId) return;
        finish(null, event.data.response || { ok: false });
      };
      const timer = setTimeout(() => finish(new Error("Session Armor extension is unavailable on this page.")), 800);
      window.addEventListener("message", receive);
      window.postMessage({ source: "session-armor-dashboard", type, request_id: requestId, ...values }, location.origin);
    });
  }

  const extension = {
    async state() {
      try {
        const response = await extensionRequest("SA_GET_DEVICE_STATE");
        return response.ok && response.server === location.origin ? response : null;
      } catch (_) { return null; }
    },
    async signChallenge(deviceUid, challengeId, challenge) {
      const response = await extensionRequest("SA_SIGN_CHALLENGE", {
        device_uid: deviceUid, challenge_id: challengeId, challenge,
      });
      if (!response.ok || !response.signature) throw new Error(response.message || "The paired extension could not sign the device challenge.");
      return response.signature;
    },
    async signRequest(values) {
      const response = await extensionRequest("SA_SIGN_REQUEST", values);
      if (!response.ok || !response.signature) throw new Error(response.message || "The paired extension could not sign the protection request.");
      return response.signature;
    },
  };

  window.SA = { api, toast, dialog, esc, fmtLocal, csrf, extension };

  /* Generic "POST this URL" buttons:  data-post="/api/..." [data-confirm="..."] [data-method="DELETE"] */
  document.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-post]");
    if (!btn || btn.disabled) return;
    e.preventDefault();
    if (btn.dataset.confirm) {
      const ok = await dialog({ title: btn.dataset.confirmTitle || "Are you sure?", text: btn.dataset.confirm, confirmLabel: btn.dataset.confirmLabel || "Confirm", danger: btn.hasAttribute("data-danger") });
      if (!ok) return;
    }
    btn.disabled = true;
    const { status, data } = await api(btn.dataset.post, { method: btn.dataset.method || "POST", body: {} });
    if (data.ok) {
      toast(data.message || "Done.", "success");
      if (data.revoked_self) { setTimeout(() => (location.href = "/login"), 700); return; }
      setTimeout(() => location.reload(), 650);
    } else {
      toast(data.message || "Request failed (" + status + ").", "error");
      btn.disabled = false;
    }
  });

  /* Logout forms etc. use plain POST; sidebar toggle for small screens. */
  document.addEventListener("click", (e) => {
    if (e.target.closest("[data-nav-toggle]")) document.body.classList.toggle("nav-open");
    else if (e.target.closest(".sidebar-backdrop")) document.body.classList.remove("nav-open");
    else if (window.innerWidth < 992 && e.target.closest(".sidebar .side-link")) document.body.classList.remove("nav-open");
  });

  /* Selects that submit their form when changed (inline handlers are blocked by the CSP). */
  document.addEventListener("change", (e) => {
    const el = e.target.closest("[data-autosubmit-plain]");
    if (el && el.form) el.form.submit();
  });

  /* Show/hide password buttons. */
  document.addEventListener("click", (e) => {
    const t = e.target.closest("[data-toggle-password]");
    if (!t) return;
    const input = document.getElementById(t.dataset.togglePassword);
    if (!input) return;
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    const use = t.querySelector("use");  // sign-in pages use the inline SVG sprite
    if (use) use.setAttribute("href", show ? "#i-eye-off" : "#i-eye");
    else if (t.querySelector("i")) t.querySelector("i").className = show ? "bi bi-eye-slash" : "bi bi-eye";
    t.querySelectorAll("[data-password-icon]").forEach((icon) => {
      icon.setAttribute("display", icon.dataset.passwordIcon === (show ? "eye-off" : "eye") ? "inline" : "none");
    });
    t.setAttribute("aria-pressed", String(show));
    t.setAttribute("aria-label", show ? "Hide password" : "Show password");
  });
})();
