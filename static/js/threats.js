/* Threat Detection Center: signal chart and the posture scan button. */
(function () {
  "use strict";
  const dataEl = document.getElementById("signal-data");
  const canvas = document.getElementById("signalChart");
  if (dataEl && canvas) {
    const d = JSON.parse(dataEl.textContent);
    const css = getComputedStyle(document.documentElement);
    Chart.defaults.color = css.getPropertyValue("--sa-muted").trim();
    Chart.defaults.borderColor = "rgba(170,184,200,.14)";
    new Chart(canvas, {
      type: "bar",
      data: { labels: d.labels, datasets: [{ data: d.counts, backgroundColor: css.getPropertyValue("--sa-blue").trim(), borderRadius: 4 }] },
      options: { indexAxis: "y", responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } },
        scales: { x: { beginAtZero: true, ticks: { precision: 0 } }, y: { grid: { display: false }, ticks: { font: { size: 11 } } } } },
    });
  }

  const btn = document.getElementById("scan-btn");
  if (!btn) return;
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Scanning&hellip;';
    const { data } = await SA.api("/api/threats/scan", { body: {} });
    btn.disabled = false;
    btn.innerHTML = '<i class="bi bi-search me-1"></i>Run posture scan';
    if (!data.ok) { SA.toast(data.message || "Scan failed.", "error"); return; }
    document.getElementById("scan-panel").hidden = false;
    document.getElementById("scan-time").textContent = SA.fmtLocal(data.scanned_at);
    document.getElementById("scan-body").innerHTML = `
      <div class="row g-3 mb-3">
        <div class="col-6 col-md-3"><div class="text-muted small">Active sessions</div><div class="fs-4">${data.active_sessions}</div></div>
        <div class="col-6 col-md-3"><div class="text-muted small">Sessions expired by scan</div><div class="fs-4">${data.expired_sessions}</div></div>
        <div class="col-6 col-md-3"><div class="text-muted small">Old nonces purged</div><div class="fs-4">${data.purged_nonces}</div></div>
        <div class="col-6 col-md-3"><div class="text-muted small">Old challenges purged</div><div class="fs-4">${data.purged_challenges}</div></div>
      </div>
      <h3 class="fs-6">Findings</h3><ul class="mb-0">${data.findings.map((f) => `<li>${SA.esc(f)}</li>`).join("")}</ul>`;
    SA.toast("Posture scan complete.", "success");
  });
})();
