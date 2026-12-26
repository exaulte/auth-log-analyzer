(() => {
  const statusEl = document.getElementById("status");
  const kpis = document.getElementById("kpis");
  const results = document.getElementById("results");
  const breakdown = document.getElementById("breakdown");
  const alertsBody = document.getElementById("alerts-body");
  const eventsBody = document.getElementById("events-body");
  const topIps = document.getElementById("top-ips");
  const severityFilter = document.getElementById("severity-filter");
  const alertSearch = document.getElementById("alert-search");
  const themeToggle = document.getElementById("theme-toggle");

  let currentRunId = window.INITIAL_RUN_ID || null;
  let currentAlerts = [];

  function setStatus(message, isError) {
    statusEl.textContent = message || "";
    statusEl.classList.toggle("error", Boolean(isError));
  }

  function setTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    themeToggle.textContent = theme === "dark" ? "Light mode" : "Dark mode";
    localStorage.setItem("auth-analyzer-theme", theme);
  }

  const savedTheme = localStorage.getItem("auth-analyzer-theme");
  if (savedTheme === "light" || savedTheme === "dark") {
    setTheme(savedTheme);
  }

  themeToggle.addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    setTheme(next);
  });

  function renderKpis(run) {
    document.getElementById("kpi-events").textContent = run.total_events;
    document.getElementById("kpi-failed").textContent = run.failed_logins;
    document.getElementById("kpi-ips").textContent = run.unique_attacking_ips;
    document.getElementById("kpi-alerts").textContent =
      `${run.critical_alerts} / ${run.high_alerts}`;
    const totalAlerts =
      run.critical_alerts + run.high_alerts + run.medium_alerts + run.low_alerts;
    document.getElementById("kpi-alert-total").textContent = `${totalAlerts} total alerts`;
    kpis.hidden = false;
  }

  function sourceLabel(alert) {
    if (alert.source_ip && alert.username) return `${alert.source_ip} → ${alert.username}`;
    return alert.source_ip || alert.username || "—";
  }

  function renderAlerts(alerts) {
    alertsBody.replaceChildren();
    if (!alerts.length) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 4;
      cell.textContent = "No alerts match the current filters.";
      row.appendChild(cell);
      alertsBody.appendChild(row);
      return;
    }

    for (const alert of alerts) {
      const row = document.createElement("tr");

      const severity = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `badge ${alert.severity}`;
      badge.textContent = alert.severity;
      severity.appendChild(badge);

      const rule = document.createElement("td");
      rule.textContent = alert.title;

      const source = document.createElement("td");
      source.textContent = sourceLabel(alert);

      const explanation = document.createElement("td");
      explanation.textContent = alert.explanation;

      row.append(severity, rule, source, explanation);
      alertsBody.appendChild(row);
    }
  }

  function applyAlertFilters() {
    const severity = severityFilter.value;
    const query = alertSearch.value.trim().toLowerCase();
    const filtered = currentAlerts.filter((alert) => {
      if (severity && alert.severity !== severity) return false;
      if (!query) return true;
      const haystack = [
        alert.title,
        alert.explanation,
        alert.source_ip,
        alert.username,
        alert.rule_id,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(query);
    });
    renderAlerts(filtered);
  }

  function renderTopIps(rows) {
    topIps.replaceChildren();
    const max = rows.reduce((acc, row) => Math.max(acc, row.failure_count), 1);
    if (!rows.length) {
      const item = document.createElement("li");
      item.textContent = "No attacking IPs in this run.";
      topIps.appendChild(item);
      return;
    }
    for (const row of rows) {
      const item = document.createElement("li");
      const left = document.createElement("div");
      left.innerHTML = "";
      const ip = document.createElement("strong");
      ip.textContent = row.source_ip;
      const meta = document.createElement("div");
      meta.textContent = `${row.distinct_users} usernames · ${row.first_seen} → ${row.last_seen}`;
      meta.style.color = "var(--muted)";
      meta.style.fontSize = "0.82rem";
      left.append(ip, meta);

      const count = document.createElement("strong");
      count.textContent = `${row.failure_count} fails`;

      const bar = document.createElement("div");
      bar.className = "bar";
      const fill = document.createElement("span");
      fill.style.width = `${Math.round((row.failure_count / max) * 100)}%`;
      bar.appendChild(fill);

      item.append(left, count, bar);
      topIps.appendChild(item);
    }
  }

  function renderEvents(events) {
    eventsBody.replaceChildren();
    const recent = events.slice(-40).reverse();
    for (const event of recent) {
      const row = document.createElement("tr");
      for (const value of [event.timestamp, event.event_type, event.username, event.source_ip]) {
        const cell = document.createElement("td");
        cell.textContent = value || "—";
        row.appendChild(cell);
      }
      eventsBody.appendChild(row);
    }
  }

  function showRun(payload) {
    const run = payload.run;
    currentRunId = run.id;
    currentAlerts = payload.alerts || [];
    renderKpis(run);
    document.getElementById("run-meta").textContent =
      `Run #${run.id} · ${run.source_name} · ${run.created_at} UTC`;
    document.getElementById("export-json").href = `/api/runs/${run.id}/export.json`;
    document.getElementById("export-csv").href = `/api/runs/${run.id}/export.csv`;
    applyAlertFilters();
    renderTopIps(payload.top_ips || []);
    renderEvents(payload.events || []);
    results.hidden = false;
    breakdown.hidden = false;
  }

  async function readJson(response) {
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || "Request failed");
    }
    return data;
  }

  async function loadRun(runId) {
    const payload = await readJson(await fetch(`/api/runs/${runId}`));
    showRun(payload);
  }

  async function analyzeSample(sampleId) {
    setStatus("Analyzing sample log…");
    try {
      const result = await readJson(
        await fetch(`/api/analyze/sample/${sampleId}`, { method: "POST" })
      );
      await loadRun(result.run_id);
      setStatus(`Loaded ${result.source_name}: ${result.summary.alert_count} alerts.`);
    } catch (error) {
      setStatus(error.message, true);
    }
  }

  document.querySelectorAll("[data-sample]").forEach((button) => {
    button.addEventListener("click", () => analyzeSample(button.dataset.sample));
  });

  document.getElementById("upload-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const fileInput = document.getElementById("logfile");
    const text = document.getElementById("log-text").value;
    setStatus("Analyzing…");

    try {
      let response;
      if (fileInput.files[0]) {
        const form = new FormData();
        form.append("logfile", fileInput.files[0]);
        response = await fetch("/api/analyze", { method: "POST", body: form });
      } else {
        response = await fetch("/api/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text, source_name: "pasted-log" }),
        });
      }
      const result = await readJson(response);
      await loadRun(result.run_id);
      setStatus(`Analyzed ${result.source_name}: ${result.summary.alert_count} alerts.`);
    } catch (error) {
      setStatus(error.message, true);
    }
  });

  severityFilter.addEventListener("change", applyAlertFilters);
  alertSearch.addEventListener("input", applyAlertFilters);

  if (currentRunId) {
    loadRun(currentRunId).catch(() => {
      currentRunId = null;
    });
  }
})();
