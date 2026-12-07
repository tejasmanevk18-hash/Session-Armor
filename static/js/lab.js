/* Attack Simulation Lab: calls the real backend endpoints and renders the verdicts they return. */
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const { esc, fmtLocal } = SA;
  let history = JSON.parse($("lab-history").textContent);

  const actorClass = (a) => (/attacker/i.test(a) ? "attacker" : /legit|admin/i.test(a) ? "legit" : "system");

  function showResult(r) {
    $("result-panel").hidden = false;
    $("res-name").textContent = r.name;
    const label = $("res-label");
    label.textContent = r.label;
    label.className = "res-label " + (r.test_passed ? "good" : "bad");
    $("res-time").textContent = fmtLocal(r.created_at) + (r.duration_ms ? ` · ${r.duration_ms} ms` : "");
    $("res-attack").textContent = r.attack_status;
    $("res-detect").textContent = r.detection_result;
    $("res-prevent").textContent = r.prevention_result;
    $("res-test").innerHTML = r.test_passed
      ? '<span class="badge-sa b-verified"><i class="bi bi-check-lg"></i> Passed: every step behaved as designed</span>'
      : '<span class="badge-sa b-high"><i class="bi bi-x-lg"></i> Failed: a step did not behave as designed</span>';
    $("res-explain").textContent = r.explanation;
    $("res-steps").innerHTML = (r.steps || []).map((s, i) => `
      <div class="step-row">
        <div><div class="actor ${actorClass(s.actor)}">${esc(s.actor)}</div><div class="text-muted small">Step ${i + 1}</div></div>
        <div><div>${esc(s.action)}</div><div class="text-muted small mono">${esc(s.request)} &rarr; ${s.http_status ? "HTTP " + s.http_status + " " : ""}${esc(s.code)}${s.message ? " · " + esc(s.message) : ""}</div>
        <div class="text-muted small">Expected: ${esc(s.expected)}</div></div>
        <div>${s.passed ? '<span class="badge-sa b-verified">As expected</span>' : '<span class="badge-sa b-high">Unexpected</span>'}</div>
      </div>`).join("");
    $("result-panel").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function renderHistory() {
    const wrap = $("history-wrap");
    if (!history.length) {
      wrap.innerHTML = '<div class="empty"><i class="bi bi-bug"></i><h3>No simulations run yet</h3><p>Run a scenario above. Each run is stored in the database and used in the PDF report.</p></div>';
      return;
    }
    wrap.innerHTML = `<div class="table-wrap"><table class="sa-table"><thead><tr><th>Simulation</th><th>Result</th><th>Self-test</th><th>Duration</th><th>Run at</th><th></th></tr></thead><tbody>` +
      history.map((h, i) => `<tr><td class="fw-semibold">${esc(h.name)}</td><td><span class="badge-sa ${h.test_passed ? "b-verified" : "b-high"}">${esc(h.outcome_label)}</span></td>
        <td>${h.test_passed ? "Pass" : "Fail"}</td><td class="text-muted">${h.duration_ms} ms</td><td class="text-nowrap">${esc(fmtLocal(h.created_at))}</td>
        <td class="text-end"><button class="btn btn-ghost btn-sm" data-view="${i}">View</button></td></tr>`).join("") + "</tbody></table></div>";
    wrap.querySelectorAll("[data-view]").forEach((b) => b.addEventListener("click", () => showResult(history[+b.dataset.view])));
  }

  function setBusy(busy) {
    document.querySelectorAll("[data-sim], #run-all").forEach((b) => (b.disabled = busy));
    $("run-all").innerHTML = busy ? '<span class="spinner-border spinner-border-sm me-2"></span>Running&hellip;' : '<i class="bi bi-play-fill me-1"></i>Run all simulations';
  }

  function markLast(r) {
    const el = document.querySelector(`[data-last="${r.key}"]`);
    if (!el) return;
    el.textContent = r.test_passed ? "Passed" : "Failed";
    el.className = "badge-sa " + (r.test_passed ? "b-verified" : "b-high");
  }

  function remember(r) {
    history.unshift({ ...r, outcome_label: r.label, steps: r.steps });
    history = history.slice(0, 15);
    markLast(r);
    renderHistory();
  }

  async function runOne(key) {
    setBusy(true);
    const { data } = await SA.api("/api/simulations/" + key);
    setBusy(false);
    if (!data.ok) { SA.toast(data.message || "Simulation failed to start.", "error"); return; }
    remember(data.result); showResult(data.result);
    SA.toast(`${data.result.name}: ${data.result.label}`, data.result.test_passed ? "success" : "error");
  }

  async function runAll() {
    setBusy(true);
    const { data } = await SA.api("/api/simulations/run-all");
    setBusy(false);
    if (!data.ok) { SA.toast(data.message || "Could not run simulations.", "error"); return; }
    data.results.forEach(remember);
    showResult(data.results[data.results.length - 1]);
    const passed = data.results.filter((r) => r.test_passed).length;
    SA.toast(`${passed} of ${data.results.length} simulations passed.`, passed === data.results.length ? "success" : "error");
  }

  document.querySelectorAll("[data-sim]").forEach((b) => b.addEventListener("click", () => runOne(b.dataset.sim)));
  $("run-all").addEventListener("click", runAll);
  renderHistory();
})();
