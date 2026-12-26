// Draco SOC Command Center frontend.
// Polls /api/summary every 10s and re-renders KPIs, charts and tables.
"use strict";

let severityChart = null;
let ipsChart = null;

const SEVERITY_COLORS = {
  critical: "#dc2626", high: "#f87171", medium: "#fbbf24",
  low: "#60a5fa", info: "#6b7280",
};

function esc(value) {
  // Log lines are attacker-controlled text - never inject them raw.
  const div = document.createElement("div");
  div.textContent = value == null ? "" : String(value);
  return div.innerHTML;
}

function fmtTime(iso) {
  const d = new Date(iso);
  return isNaN(d) ? esc(iso) : d.toLocaleString();
}

function render(data) {
  document.getElementById("mode-badge").textContent =
    data.mode === "demo" ? "DEMO DATA" : "LIVE LOGS";
  document.getElementById("ufw-badge").textContent =
    "UFW: " + data.ufw_mode.toUpperCase();
  document.getElementById("updated").textContent =
    "Updated " + new Date().toLocaleTimeString();
  document.getElementById("rule-hint").textContent =
    `(rule: ≥ ${data.rule.threshold} failed logins / ${data.rule.window_seconds}s from one IP)`;

  document.getElementById("kpi-total").textContent = data.kpis.total_events;
  document.getElementById("kpi-alerts").textContent = data.kpis.ids_alerts;
  document.getElementById("kpi-failed").textContent = data.kpis.failed_logins;
  document.getElementById("kpi-success").textContent = data.kpis.successful_logins;
  document.getElementById("kpi-blocks").textContent = data.kpis.block_candidates;

  // --- severity doughnut ---
  const sevLabels = Object.keys(data.severity);
  const sevValues = sevLabels.map((k) => data.severity[k]);
  if (severityChart) severityChart.destroy();
  severityChart = new Chart(document.getElementById("severity-chart"), {
    type: "doughnut",
    data: {
      labels: sevLabels,
      datasets: [{ data: sevValues, backgroundColor: sevLabels.map((k) => SEVERITY_COLORS[k]) }],
    },
    options: { plugins: { legend: { labels: { color: "#e5edf7" } } } },
  });

  // --- top source IPs bar ---
  if (ipsChart) ipsChart.destroy();
  ipsChart = new Chart(document.getElementById("ips-chart"), {
    type: "bar",
    data: {
      labels: data.top_source_ips.map((x) => x.ip),
      datasets: [{
        label: "events",
        data: data.top_source_ips.map((x) => x.count),
        backgroundColor: "#3b82f6",
      }],
    },
    options: {
      indexAxis: "y",
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: "#8fa3bf" }, grid: { color: "#1e3357" } },
        y: { ticks: { color: "#e5edf7" }, grid: { display: false } },
      },
    },
  });

  // --- block candidates (join with their UFW action) ---
  const actionByIp = {};
  data.block_actions.forEach((a) => { actionByIp[a.ip] = a; });
  const candBody = document.getElementById("candidates-body");
  if (!data.block_candidates.length) {
    candBody.innerHTML = '<tr><td colspan="5" class="muted">No brute-force candidates detected.</td></tr>';
  } else {
    candBody.innerHTML = data.block_candidates.map((c) => {
      const a = actionByIp[c.ip] || {};
      return `<tr>
        <td><code>${esc(c.ip)}</code></td>
        <td>${c.failed_count}</td>
        <td>${esc(c.users_targeted.join(", "))}</td>
        <td>${esc(c.mitre.id)} ${esc(c.mitre.name)}</td>
        <td><code>${esc(a.command || "")}</code><br><span class="muted">${esc(a.status || "")} — ${esc(a.detail || "")}</span></td>
      </tr>`;
    }).join("");
  }

  // --- recent events ---
  document.getElementById("events-body").innerHTML = data.recent_events.map((e) => `
    <tr>
      <td>${fmtTime(e.timestamp)}</td>
      <td>${esc(e.source)}</td>
      <td><span class="sev sev-${esc(e.severity)}">${esc(e.severity)}</span></td>
      <td><code>${esc(e.src_ip || "-")}</code></td>
      <td>${esc(e.message)}</td>
      <td>${e.mitre ? esc(e.mitre.id) + " " + esc(e.mitre.name) : '<span class="muted">-</span>'}</td>
    </tr>`).join("");
}

async function refresh() {
  try {
    const res = await fetch("/api/summary");
    render(await res.json());
  } catch (err) {
    document.getElementById("updated").textContent = "API unreachable - retrying…";
  }
}

refresh();
setInterval(refresh, 10000);
