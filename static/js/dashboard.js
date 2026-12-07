(function () {
  "use strict";

  const init = JSON.parse(document.getElementById("dash-data").textContent);
  const refreshButton = document.getElementById("dashboard-refresh");
  const time = document.getElementById("dashboard-updated");
  const errorBanner = document.getElementById("dashboard-error");
  const showError = (message) => {
    errorBanner.textContent = message;
    errorBanner.hidden = false;
  };
  const formatFeedTime = (utc) => {
    if (!utc) return "-";
    const date = new Date(utc.replace(" ", "T") + "Z");
    return Number.isNaN(date.getTime()) ? utc : date.toLocaleString([], { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
  };
  const severityClass = (value) => {
    if (value === "dangerous" || value === "critical" || value === "high") return "high";
    if (value === "suspicious" || value === "medium") return "medium";
    return "low";
  };

  function empty(container, icon, message) {
    const row = document.createElement("div");
    row.className = "feed-empty";
    const mark = document.createElement("i");
    mark.className = "bi " + icon;
    const text = document.createElement("span");
    text.textContent = message;
    row.append(mark, text);
    container.replaceChildren(row);
  }

  function renderAlerts(alerts) {
    const container = document.getElementById("dashboard-alerts");
    if (!alerts.length) {
      empty(container, "bi-shield-check", "No security alerts.");
      return;
    }
    container.replaceChildren(...alerts.slice(0, 5).map((alert) => {
      const row = document.createElement("article");
      row.className = "feed-row";
      const marker = document.createElement("span");
      marker.className = "activity-marker " + severityClass(alert.level);
      const content = document.createElement("div");
      content.className = "feed-content";
      const title = document.createElement("div");
      title.className = "feed-title";
      title.textContent = alert.title + (alert.count > 1 ? ` ×${alert.count}` : "");
      const detail = document.createElement("div");
      detail.className = "feed-detail";
      detail.textContent = alert.detail || "";
      const at = document.createElement("time");
      at.className = "feed-time";
      at.textContent = formatFeedTime(alert.at);
      content.append(title, detail, at);
      row.append(marker, content);
      return row;
    }));
  }

  function renderActivity(events) {
    const container = document.getElementById("dashboard-activity");
    if (!events.length) {
      empty(container, "bi-clock-history", "No recent activity.");
      return;
    }
    container.replaceChildren(...events.slice(0, 6).map((event) => {
      const row = document.createElement("article");
      row.className = "feed-row";
      const marker = document.createElement("span");
      marker.className = "activity-marker " + severityClass(event.severity);
      const content = document.createElement("div");
      content.className = "feed-content";
      const title = document.createElement("div");
      title.className = "feed-title";
      title.textContent = event.title + (event.is_simulated ? " · Simulated" : "");
      const detail = document.createElement("div");
      detail.className = "feed-detail";
      detail.textContent = event.detail || event.event_type;
      const context = document.createElement("div");
      context.className = "feed-detail";
      context.textContent = [event.event_type, event.browser, event.device, event.outcome].filter(Boolean).join(" · ");
      const at = document.createElement("time");
      at.className = "feed-time";
      at.textContent = formatFeedTime(event.created_at);
      const severity = document.createElement("span");
      severity.className = "badge-sa b-" + (["info", "low", "medium", "high", "critical"].includes(event.severity) ? event.severity : "info");
      severity.textContent = (event.severity || "info").charAt(0).toUpperCase() + (event.severity || "info").slice(1);
      const state = {
        detected: ["info", "Detected"],
        under_investigation: ["open", "Under investigation"],
        resolved: ["reviewed", "Resolved"],
      }[event.status] || ["info", "Detected"];
      const status = document.createElement("span");
      status.className = "badge-sa b-" + state[0];
      status.textContent = state[1];
      content.append(title, detail, context, at);
      row.append(marker, content, severity, status);
      return row;
    }));
  }

  async function refresh() {
    refreshButton.disabled = true;
    refreshButton.setAttribute("aria-busy", "true");
    try {
      const query = `range=${encodeURIComponent(init.range)}&sim=${init.sim ? 1 : 0}`;
      const [dashboard, protection] = await Promise.all([
        SA.api(`/api/dashboard/stats?${query}`, { method: "GET" }),
        SA.api("/api/protection/status", { method: "GET" }),
      ]);
      const failed = [dashboard, protection].find((result) => !result.data.ok);
      if (failed) {
        showError(failed.data.message || "Could not refresh dashboard data.");
        return;
      }
      const feed = dashboard.data.data;
      if (!feed || !Array.isArray(feed.recent_events) || !Array.isArray(protection.data.alerts)) {
        showError("The server returned incomplete dashboard data. Please reload the page.");
        return;
      }
      renderAlerts(protection.data.alerts);
      renderActivity(feed.recent_events);
      errorBanner.hidden = true;
      const updated = feed.generated_at;
      const parsed = updated ? new Date(updated.replace(" ", "T") + "Z") : new Date();
      if (Number.isNaN(parsed.getTime())) {
        time.textContent = "now";
        time.removeAttribute("datetime");
      } else {
        time.textContent = parsed.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
        time.dateTime = parsed.toISOString();
      }
    } catch (error) {
      showError(error && error.message ? error.message : "Could not refresh dashboard data.");
    } finally {
      refreshButton.disabled = false;
      refreshButton.removeAttribute("aria-busy");
    }
  }

  refreshButton.addEventListener("click", refresh);
  window.setInterval(() => {
    if (!document.hidden) refresh();
  }, 30000);
})();
