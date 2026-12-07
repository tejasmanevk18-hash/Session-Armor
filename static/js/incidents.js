/* Incident details drawer with Mark as reviewed and Revoke session actions. */
(function () {
  "use strict";
  const { esc, fmtLocal } = SA;
  const drawerEl = document.getElementById("incident-drawer");
  const body = document.getElementById("inc-body");
  const drawer = bootstrap.Offcanvas.getOrCreateInstance(drawerEl);
  const badge = (cls, text) => `<span class="badge-sa b-${cls}">${esc(text)}</span>`;

  async function open(id) {
    body.innerHTML = '<div class="text-muted">Loading&hellip;</div>';
    drawer.show();
    const { data } = await SA.api(`/api/incidents/${id}`, { method: "GET" });
    if (!data.ok) { body.innerHTML = `<div class="alert alert-danger">${esc(data.message)}</div>`; return; }
    const i = data.incident;
    document.getElementById("inc-title").textContent = `INC-${String(i.id).padStart(4, "0")} · ${i.incident_type}`;
    const reviewed = i.status === "reviewed";
    body.innerHTML = `
      <div class="d-flex flex-wrap gap-2 mb-3">${badge(i.severity, i.severity)} ${badge(i.status, i.status)} ${i.is_simulated ? badge("sim", "Simulated") : ""}</div>
      <p>${esc(i.description)}</p>
      <dl class="kv mb-3">
        <dt>Detected</dt><dd>${esc(fmtLocal(i.created_at))}</dd>
        <dt>Last seen</dt><dd>${esc(fmtLocal(i.last_seen_at))}</dd>
        <dt>Occurrences</dt><dd>${i.occurrences}</dd>
        <dt>User</dt><dd>${esc(i.username || "-")}</dd>
        <dt>Related session</dt><dd><span class="mono">${esc(i.session_masked)}</span> ${i.session_status ? badge(i.session_status, i.session_status) : ""}</dd>
        ${reviewed ? `<dt>Reviewed</dt><dd>${esc(fmtLocal(i.reviewed_at))}</dd>` : ""}
      </dl>
      <div class="d-flex flex-wrap gap-2 mb-4">
        ${!reviewed ? '<button class="btn btn-sa btn-sm" id="act-review"><i class="bi bi-check2-circle me-1"></i>Mark as reviewed</button>' : ""}
        ${i.can_revoke ? '<button class="btn btn-danger-soft btn-sm" id="act-revoke"><i class="bi bi-slash-circle me-1"></i>Revoke related session</button>' : ""}
      </div>
      <h3 class="fs-6">Related events</h3>
      ${data.events.length ? `<ul class="event-list" style="margin:0 -1.15rem">${data.events.map((e) => `<li><span class="dot ${e.severity}"></span><div><div class="event-title">${esc(e.title)}</div><div class="event-meta">${esc(fmtLocal(e.created_at))} · ${esc(e.ip_address || "")}</div><div class="event-meta">${esc(e.detail || "")}</div></div></li>`).join("")}</ul>` : '<p class="text-muted">No related events with a severity above info.</p>'}`;

    const act = async (url, confirmText, label, danger) => {
      const ok = await SA.dialog({ title: label, text: confirmText, confirmLabel: label, danger });
      if (!ok) return;
      const r = await SA.api(url, { body: {} });
      SA.toast(r.data.message, r.data.ok ? "success" : "error");
      if (r.data.ok) setTimeout(() => location.reload(), 700);
    };
    const review = document.getElementById("act-review");
    if (review) review.addEventListener("click", () => act(`/api/incidents/${id}/review`, "Mark this incident as reviewed?", "Mark as reviewed", false));
    const revoke = document.getElementById("act-revoke");
    if (revoke) revoke.addEventListener("click", () => act(`/api/incidents/${id}/revoke-session`, "Revoke the related session? Its cookie will stop working immediately.", "Revoke session", true));
  }

  document.querySelectorAll("[data-incident]").forEach((b) => b.addEventListener("click", () => open(b.dataset.incident)));
})();
