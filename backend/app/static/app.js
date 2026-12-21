// SentinelX Tactical Obsidian SOC Command Center — Cypheir Kinetic ES Module App
import {
  renderAnomalyTimeSeries,
  renderHistogram,
  renderSeverityBreakdown,
  renderTopologySVG,
  renderXAIBars,
} from "./charts.js";

const DEMO_CREDS = {
  admin: { email: "admin@sentinelx.local", pass: "Admin@SentinelX1!" },
  analyst: { email: "analyst@sentinelx.local", pass: "Analyst@SentinelX1!" },
  viewer: { email: "viewer@sentinelx.local", pass: "Viewer@SentinelX1!" },
};

const ROLE_LEVEL = { Viewer: 0, "SOC Analyst": 1, Administrator: 2 };
const REDUCED_MOTION = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches || false;

const state = {
  token: localStorage.getItem("sx_token") || null,
  user: JSON.parse(localStorage.getItem("sx_user") || "null"),
  theme: localStorage.getItem("sx_theme") || "obsidian",
  view: "overview",
  ws: null,
  liveTicker: [],
  activeBeams: [],
  selectedIncidentId: null,
  incidentDetail: null,
  mitreFilter: null,
  logFilters: { search: "", severity: "all" },
  selectedLogId: null,
  selectedAssetHost: null,
  lastTamperResult: null,
  lastVerifyResult: null,
  contaminationDraft: 0.03,
  scenarios: [],
  topologyData: null,
  refreshTimer: null,
  introTimer: null,
};

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function hasRole(required) {
  if (!state.user) return false;
  return (ROLE_LEVEL[state.user.role] ?? -1) >= (ROLE_LEVEL[required] ?? 99);
}

function fmtTime(iso) {
  if (!iso) return "—";
  return String(iso).replace("T", " ").slice(0, 19);
}

function toast(msg, kind = "info") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  document.getElementById("toast-container").appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function sevBadge(sev) {
  const s = String(sev || "low").toLowerCase();
  const cls =
    s === "critical" ? "badge-critical" :
    s === "high" ? "badge-high" :
    s === "medium" ? "badge-medium" : "badge-low";
  return `<span class="badge ${cls}">${esc(s)}</span>`;
}

function statusBadge(status) {
  const s = String(status || "");
  const cls =
    s === "EXECUTED" || s === "Resolved" || s === "HEALTHY" ? "badge-low" :
    s === "PENDING_APPROVAL" || s === "QUARANTINED" || s === "Investigating" ? "badge-high" :
    s === "Open" || s === "COMPROMISED" ? "badge-critical" : "badge-cyan";
  return `<span class="badge ${cls}">${esc(s)}</span>`;
}

async function api(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
  if (opts.body && typeof opts.body !== "string") {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }
  const res = await fetch(path, { ...opts, headers });
  if (res.status === 401) {
    signOut("Session expired. Please sign in again.");
    throw new Error("Unauthorized");
  }
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      detail = err.detail || detail;
    } catch { /* ignore */ }
    throw new Error(detail);
  }
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) return res.json();
  return res;
}

// ---------------------------------------------------------------------------
// Cypheir Boot / Hero Sequence (Skippable & Reduced-Motion Aware)
// ---------------------------------------------------------------------------
function dismissIntro(immediate = false) {
  const intro = document.getElementById("cypheir-intro");
  if (!intro || intro.classList.contains("hidden")) return;
  if (state.introTimer) { clearTimeout(state.introTimer); state.introTimer = null; }
  sessionStorage.setItem("sx_intro_seen", "1");
  if (immediate || REDUCED_MOTION) {
    intro.classList.add("hidden");
    intro.classList.remove("leaving");
    return;
  }
  intro.classList.add("leaving");
  setTimeout(() => {
    intro.classList.add("hidden");
    intro.classList.remove("leaving");
  }, 440);
}

function playIntro(force = false) {
  const intro = document.getElementById("cypheir-intro");
  if (!intro) return;
  if (!force && (REDUCED_MOTION || sessionStorage.getItem("sx_intro_seen") === "1")) {
    intro.classList.add("hidden");
    return;
  }
  intro.classList.remove("hidden", "leaving");
  if (state.introTimer) clearTimeout(state.introTimer);
  state.introTimer = setTimeout(() => dismissIntro(false), 2600);
}

// ---------------------------------------------------------------------------
// Pointer-Driven 3D Tilt Effect
// ---------------------------------------------------------------------------
function bindTiltCards(root = document) {
  if (REDUCED_MOTION) return;
  root.querySelectorAll(".tilt-card, .kpi-card").forEach((card) => {
    if (card.dataset.tiltBound) return;
    card.dataset.tiltBound = "1";
    card.classList.add("tilt-card");
    card.addEventListener("mousemove", (e) => {
      const rect = card.getBoundingClientRect();
      const px = (e.clientX - rect.left) / Math.max(1, rect.width);
      const py = (e.clientY - rect.top) / Math.max(1, rect.height);
      const rx = (0.5 - py) * 5.2;
      const ry = (px - 0.5) * 6.0;
      card.style.setProperty("--mx", `${(px * 100).toFixed(1)}%`);
      card.style.setProperty("--my", `${(py * 100).toFixed(1)}%`);
      card.style.transform = `perspective(760px) rotateX(${rx.toFixed(2)}deg) rotateY(${ry.toFixed(2)}deg) translateZ(4px)`;
    });
    card.addEventListener("mouseleave", () => {
      card.style.transform = "";
    });
  });
}

// ---------------------------------------------------------------------------
// Theme & Shell
// ---------------------------------------------------------------------------
function applyTheme(theme) {
  state.theme = theme;
  document.documentElement.setAttribute("data-theme", theme);
  localStorage.setItem("sx_theme", theme);
  const lbl = document.getElementById("theme-label");
  if (lbl) lbl.textContent = theme === "obsidian" ? "Daylight" : "Obsidian";
}

function signOut(msg = null) {
  state.token = null;
  state.user = null;
  localStorage.removeItem("sx_token");
  localStorage.removeItem("sx_user");
  if (state.ws) { try { state.ws.close(); } catch { /* ignore */ } state.ws = null; }
  document.getElementById("app-shell").classList.add("hidden");
  document.getElementById("login-screen").classList.remove("hidden");
  document.getElementById("sim-drawer").classList.add("hidden");
  document.getElementById("asset-drawer").classList.add("hidden");
  if (msg) toast(msg, "warn");
}

function enterApp() {
  document.getElementById("login-screen").classList.add("hidden");
  document.getElementById("app-shell").classList.remove("hidden");
  const u = state.user;
  const initials = (u.full_name || u.email || "U").split(/\s+/).map((w) => w[0]).join("").slice(0, 2).toUpperCase();
  document.getElementById("user-avatar").textContent = initials;
  document.getElementById("user-name").textContent = u.full_name || u.email;
  document.getElementById("user-role").textContent = u.role;
  connectWebSocket();
  loadScenarios();
  refreshBadges();
  navigate(state.view);
}

// ---------------------------------------------------------------------------
// WebSocket Telemetry
// ---------------------------------------------------------------------------
function connectWebSocket() {
  if (state.ws) return;
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${proto}//${location.host}/ws/telemetry`);
  state.ws = ws;
  const pill = document.getElementById("ws-indicator");
  const txt = document.getElementById("ws-status-text");

  ws.onopen = () => {
    pill.className = "status-pill live";
    txt.textContent = "WS LIVE";
  };
  ws.onclose = () => {
    pill.className = "status-pill offline";
    txt.textContent = "RECONNECTING";
    state.ws = null;
    if (state.token) setTimeout(connectWebSocket, 3000);
  };
  ws.onerror = () => {
    pill.className = "status-pill offline";
    txt.textContent = "WS DEGRADED";
  };
  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      handleWsMessage(msg);
    } catch { /* ignore */ }
  };
}

function handleWsMessage(msg) {
  const simLog = document.getElementById("sim-live-log");
  if (msg.type === "simulator_started") {
    toast(`Red-Team launched: ${msg.name}`, "warn");
    if (simLog) {
      simLog.innerHTML = `<div style="color:var(--amber)">[START] ${esc(msg.name)} (${msg.total_steps} stages)</div>`;
    }
  } else if (msg.type === "telemetry_event" && msg.data) {
    const d = msg.data;
    state.liveTicker.unshift({
      time: fmtTime(d.event?.timestamp).slice(11),
      severity: d.risk?.severity || "low",
      asset: d.event?.asset || "UNKNOWN",
      event_id: d.event?.event_id || "0",
      score: d.risk?.score ?? 0,
      technique: d.detections?.[0]?.technique || "ML",
      ip: d.event?.source_ip || "0.0.0.0",
    });
    state.liveTicker = state.liveTicker.slice(0, 30);

    if (d.topology_beam) {
      state.activeBeams.push(d.topology_beam);
      state.activeBeams = state.activeBeams.slice(-8);
      setTimeout(() => {
        state.activeBeams.shift();
        if (state.view === "topology" && state.topologyData) {
          const box = document.getElementById("topology-svg-box");
          if (box) {
            box.innerHTML = renderTopologySVG(state.topologyData, state.activeBeams, state.selectedAssetHost);
            bindTopologyNodeClicks();
          }
        }
      }, 4500);
    }
    if (simLog && msg.scenario_id) {
      const row = document.createElement("div");
      row.style.color = d.risk?.severity === "critical" ? "var(--critical)" : "var(--accent)";
      row.textContent = `[${msg.step}/${msg.total_steps}] ${d.event.asset} EID:${d.event.event_id} risk=${d.risk.score} (${d.detections?.[0]?.technique || "anomaly"})`;
      simLog.prepend(row);
    }
    scheduleSoftRefresh();
  } else if (msg.type === "simulator_completed") {
    toast(`Simulation complete: ${msg.name}`, "ok");
    if (simLog) {
      const row = document.createElement("div");
      row.style.color = "var(--green)";
      row.textContent = `[DONE] ${msg.events_generated} events processed.`;
      simLog.prepend(row);
    }
    scheduleSoftRefresh(true);
  } else if (msg.type === "soar_updated" || msg.type === "incident_updated" || msg.type === "ml_retrained") {
    if (msg.type === "soar_updated") {
      toast(`SOAR ${msg.action.status}: ${msg.action.kind} -> ${msg.action.target}`, "ok");
    } else if (msg.type === "ml_retrained") {
      toast(`Isolation Forest retrained: ${msg.model.version} (F1=${msg.model.f1_score})`, "ok");
    }
    scheduleSoftRefresh(true);
  }
}

function scheduleSoftRefresh(immediate = false) {
  if (state.refreshTimer) clearTimeout(state.refreshTimer);
  state.refreshTimer = setTimeout(() => {
    refreshBadges();
    if (["overview", "topology", "mitre", "soar", "incidents"].includes(state.view)) {
      renderCurrentView(false);
    }
  }, immediate ? 120 : 450);
}

async function refreshBadges() {
  if (!state.token) return;
  try {
    const ov = await api("/api/overview");
    const incB = document.getElementById("nav-badge-incidents");
    const soarB = document.getElementById("nav-badge-soar");
    if (ov.active_critical > 0) {
      incB.textContent = ov.active_critical;
      incB.classList.remove("hidden");
    } else {
      incB.classList.add("hidden");
    }
    if (ov.pending_soar > 0) {
      soarB.textContent = ov.pending_soar;
      soarB.classList.remove("hidden");
    } else {
      soarB.classList.add("hidden");
    }
  } catch { /* ignore */ }
}

// ---------------------------------------------------------------------------
// Navigation
// ---------------------------------------------------------------------------
const VIEW_TITLES = {
  overview: "Command Overview",
  topology: "Interactive Network Attack Topology",
  incidents: "Incident Triage & XAI Forensics",
  mitre: "MITRE ATT&CK Live Kill-Chain Matrix",
  soar: "SOAR Response Center",
  logs: "Log Explorer & JSON Diff",
  ml: "ML Diagnostics & Drift Lab",
  audit: "Audit Ledger & RBAC Governance",
};

function navigate(view) {
  state.view = view;
  document.getElementById("view-title").textContent = VIEW_TITLES[view] || "SentinelX";
  const ul = document.querySelector(".title-underline");
  if (ul) {
    ul.classList.remove("animating");
    void ul.offsetWidth;
    ul.classList.add("animating");
    setTimeout(() => ul.classList.remove("animating"), 420);
  }
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === view);
  });
  renderCurrentView(true);
}

async function renderCurrentView(animate = true) {
  const container = document.getElementById("view-container");
  try {
    if (state.view === "overview") await viewOverview(container);
    else if (state.view === "topology") await viewTopology(container);
    else if (state.view === "incidents") await viewIncidents(container);
    else if (state.view === "mitre") await viewMitre(container);
    else if (state.view === "soar") await viewSoar(container);
    else if (state.view === "logs") await viewLogs(container);
    else if (state.view === "ml") await viewML(container);
    else if (state.view === "audit") await viewAudit(container);

    if (animate && !REDUCED_MOTION) {
      container.classList.remove("view-stage-enter");
      void container.offsetWidth;
      container.classList.add("view-stage-enter");
    }
    bindTiltCards(container);
  } catch (err) {
    if (err.message !== "Unauthorized") {
      container.innerHTML = `<div class="callout bad">Failed to load view: ${esc(err.message)}</div>`;
    }
  }
}

// ---------------------------------------------------------------------------
// View 1: Command Overview
// ---------------------------------------------------------------------------
async function viewOverview(el) {
  const [ov, incidents] = await Promise.all([api("/api/overview"), api("/api/incidents")]);
  const tickerRows = state.liveTicker.length
    ? state.liveTicker.map((t) => `
      <div class="ticker-row">
        <span class="muted">${esc(t.time)}</span>
        ${sevBadge(t.severity)}
        <span><strong>${esc(t.asset)}</strong> <span class="muted">EID:${esc(t.event_id)} · ${esc(t.ip)}</span></span>
        <span class="accent">${esc(t.technique)} · ${t.score}</span>
      </div>`).join("")
    : (ov.timeseries || []).slice(-10).reverse().map((p) => `
      <div class="ticker-row">
        <span class="muted">${esc(fmtTime(p.t).slice(11))}</span>
        ${sevBadge(p.severity)}
        <span><strong>${esc(p.asset)}</strong> <span class="muted">EID:${esc(p.event_id)}</span></span>
        <span class="accent">anom ${Number(p.anomaly_score).toFixed(2)}</span>
      </div>`).join("");

  const topIncidents = incidents.slice(0, 6).map((i) => `
    <tr class="clickable" data-open-inc="${i.id}">
      <td class="mono">${esc(i.incident_code)}</td>
      <td>${sevBadge(i.severity)}</td>
      <td><strong>${esc(i.title)}</strong></td>
      <td class="mono">${esc(i.primary_technique)}</td>
      <td>${statusBadge(i.status)}</td>
      <td class="mono">${i.risk_score}/100</td>
    </tr>
  `).join("");

  el.innerHTML = `
    <div class="grid-kpi">
      <div class="kpi-card critical">
        <div class="kpi-label">Active Critical Incidents</div>
        <div class="kpi-value" style="color:var(--critical)">${ov.active_critical}</div>
        <div class="kpi-sub">${ov.incidents} total tracked incidents</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">P95 Pipeline Latency</div>
        <div class="kpi-value">${ov.latency_p95_ms.toFixed(2)}<span style="font-size:13px;color:var(--text-muted)"> ms</span></div>
        <div class="kpi-sub">Rolling avg ${ov.latency_stats.avg_ms.toFixed(2)} ms (${ov.latency_stats.count} samples)</div>
      </div>
      <div class="kpi-card green">
        <div class="kpi-label">Isolation Forest F1</div>
        <div class="kpi-value" style="color:var(--green)">${(ov.ml_summary.f1_score * 100).toFixed(1)}%</div>
        <div class="kpi-sub">FPR ${(ov.ml_summary.fpr * 100).toFixed(2)}% · ${esc(ov.ml_summary.version)}</div>
      </div>
      <div class="kpi-card ${ov.audit_verified ? "green" : "critical"}">
        <div class="kpi-label">Audit Chain Integrity</div>
        <div class="kpi-value" style="font-size:20px;color:${ov.audit_verified ? "var(--green)" : "var(--critical)"}">${ov.audit_verified ? "VERIFIED ✓" : "ALERT !"}</div>
        <div class="kpi-sub">${ov.audit_entries} SHA-256 chained entries</div>
      </div>
      <div class="kpi-card amber">
        <div class="kpi-label">Quarantined Nodes</div>
        <div class="kpi-value" style="color:var(--amber)">${ov.quarantined}</div>
        <div class="kpi-sub">${ov.pending_soar} SOAR pending approval</div>
      </div>
    </div>

    <div class="grid-2">
      <div class="panel">
        <div class="panel-header">
          <h3 class="panel-title">Anomaly Score Time-Series (Isolation Forest)</h3>
          <span class="badge badge-cyan">${ov.events} total events</span>
        </div>
        ${renderAnomalyTimeSeries(ov.timeseries)}
      </div>
      <div class="panel">
        <div class="panel-header">
          <h3 class="panel-title">Severity Breakdown</h3>
          <span class="mono-dim">Dynamic Risk Policy</span>
        </div>
        ${renderSeverityBreakdown(ov.severity_breakdown)}
      </div>
    </div>

    <div class="grid-2">
      <div class="panel">
        <div class="panel-header">
          <h3 class="panel-title">Priority Incidents</h3>
          <button class="btn btn-sm btn-ghost" id="ov-open-inc-view">Open Triage Queue →</button>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Code</th><th>Severity</th><th>Title</th><th>MITRE</th><th>Status</th><th>Risk</th></tr></thead>
            <tbody>${topIncidents || `<tr><td colspan="6" class="muted">No incidents yet.</td></tr>`}</tbody>
          </table>
        </div>
      </div>
      <div class="panel">
        <div class="panel-header">
          <h3 class="panel-title">Live WebSocket Telemetry Ticker</h3>
          <span class="badge badge-low">Real-time</span>
        </div>
        <div class="ticker-list">${tickerRows}</div>
      </div>
    </div>
  `;

  el.querySelector("#ov-open-inc-view")?.addEventListener("click", () => navigate("incidents"));
  el.querySelectorAll("[data-open-inc]").forEach((tr) => {
    tr.addEventListener("click", () => {
      state.selectedIncidentId = Number(tr.dataset.openInc);
      navigate("incidents");
    });
  });
}

// ---------------------------------------------------------------------------
// View 2: Interactive Network Attack Topology
// ---------------------------------------------------------------------------
async function viewTopology(el) {
  const data = await api("/api/assets");
  state.topologyData = data;
  const assets = data.assets || [];

  el.innerHTML = `
    <div class="panel" style="margin-bottom:14px;">
      <div class="panel-header">
        <div>
          <h3 class="panel-title">Enterprise Network Attack Surface (Click any node to inspect blast radius)</h3>
          <div class="muted" style="font-size:12px;margin-top:3px;">Pulsing neon rings mark high-risk nodes; amber <span class="mono">QUARANTINED</span> lock overlays appear immediately when SOAR containment executes.</div>
        </div>
        <div style="display:flex;gap:8px;">
          <button class="btn btn-sm btn-danger" id="topo-launch-sim">Launch Live Attack</button>
          <button class="btn btn-sm btn-ghost" id="topo-refresh">Refresh Map</button>
        </div>
      </div>
      <div id="topology-svg-box" class="topology-wrap">
        ${renderTopologySVG(data, state.activeBeams, state.selectedAssetHost)}
      </div>
    </div>

    <div class="panel">
      <div class="panel-header"><h3 class="panel-title">Asset Risk &amp; Containment Matrix (${assets.length} Enterprise Nodes)</h3></div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Hostname</th><th>Type</th><th>IP / Subnet</th><th>OS</th><th>Criticality</th><th>Risk</th><th>Status</th><th>Inspect</th></tr></thead>
          <tbody>
            ${assets.map((a) => `
              <tr>
                <td class="mono"><strong>${esc(a.hostname)}</strong></td>
                <td>${esc(a.asset_type)}</td>
                <td class="mono">${esc(a.ip_address)} <span class="muted">(${esc(a.subnet)})</span></td>
                <td>${esc(a.os_name)}</td>
                <td class="mono">${Number(a.criticality).toFixed(2)}</td>
                <td class="mono"><strong>${a.risk_score}</strong>/100</td>
                <td>${statusBadge(a.status)}</td>
                <td><button class="btn btn-sm btn-ghost" data-inspect-asset="${esc(a.hostname)}">Blast Radius</button></td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;

  el.querySelector("#topo-launch-sim")?.addEventListener("click", () => {
    document.getElementById("sim-drawer").classList.remove("hidden");
  });
  el.querySelector("#topo-refresh")?.addEventListener("click", () => renderCurrentView(false));
  el.querySelectorAll("[data-inspect-asset]").forEach((b) => {
    b.addEventListener("click", () => openAssetDrawer(b.dataset.inspectAsset));
  });
  bindTopologyNodeClicks();
}

function bindTopologyNodeClicks() {
  document.querySelectorAll(".topo-node").forEach((node) => {
    node.addEventListener("click", () => openAssetDrawer(node.dataset.asset));
  });
}

async function openAssetDrawer(hostname) {
  state.selectedAssetHost = hostname;
  const drawer = document.getElementById("asset-drawer");
  const title = document.getElementById("asset-drawer-title");
  const body = document.getElementById("asset-drawer-body");
  title.textContent = hostname;
  body.innerHTML = `<div class="mono-dim">Loading blast radius telemetry...</div>`;
  drawer.classList.remove("hidden");

  try {
    const info = await api(`/api/assets/${encodeURIComponent(hostname)}/blast-radius`);
    const a = info.asset;
    const canReq = hasRole("SOC Analyst");
    body.innerHTML = `
      <div class="grid-equal" style="margin-bottom:10px;">
        <div class="kpi-card"><div class="kpi-label">Blast Radius Score</div><div class="kpi-value" style="color:var(--amber)">${info.blast_radius_score}</div></div>
        <div class="kpi-card"><div class="kpi-label">Node Status</div><div style="margin-top:8px;">${statusBadge(a.status)}</div></div>
      </div>
      <div class="panel" style="padding:11px;">
        <div class="mono" style="font-size:11.5px;display:grid;gap:4px;">
          <div>IP: <strong>${esc(a.ip_address)}</strong> · Subnet: ${esc(a.subnet)}</div>
          <div>OS: ${esc(a.os_name)}</div>
          <div>Criticality: <strong>${Number(a.criticality).toFixed(2)}</strong> · Risk: <strong>${a.risk_score}/100</strong></div>
          <div>Connected Peers: <span class="accent">${info.connected_peers.join(", ") || "None"}</span></div>
        </div>
      </div>
      ${canReq ? `<button class="btn btn-amber btn-block" id="drawer-isolate-btn">Request SOAR Host Isolation (${esc(a.hostname)})</button>` : `<div class="callout">Viewer role is read-only. Switch to SOC Analyst to request isolation.</div>`}
      <div>
        <h3 class="panel-title" style="margin:6px 0 8px;">Linked Incidents (${info.incidents.length})</h3>
        ${info.incidents.length ? info.incidents.map((i) => `
          <div class="sim-card" style="padding:9px;margin-bottom:6px;">
            <div style="display:flex;justify-content:space-between;">
              <strong class="mono">${esc(i.incident_code)}</strong>${sevBadge(i.severity)}
            </div>
            <div style="font-size:12px;margin-top:3px;">${esc(i.title)}</div>
          </div>`).join("") : `<div class="mono-dim">No incidents linked to this node.</div>`}
      </div>
      <div>
        <h3 class="panel-title" style="margin:6px 0 8px;">Recent Telemetry (${info.recent_logs.length})</h3>
        ${info.recent_logs.map((l) => `
          <div class="mono" style="font-size:10.8px;padding:5px 7px;border-bottom:1px solid var(--border);">
            ${fmtTime(l.event_timestamp).slice(11)} · EID:${esc(l.event_id)} · ${esc(l.source_ip)} · anom ${Number(l.anomaly_score).toFixed(2)}
          </div>`).join("") || `<div class="mono-dim">No logs.</div>`}
      </div>
    `;
    bindTiltCards(body);
    body.querySelector("#drawer-isolate-btn")?.addEventListener("click", async () => {
      try {
        await api("/api/soar/request", {
          method: "POST",
          body: { kind: "ISOLATE_HOST", target: a.hostname, reason: "Blast-radius containment from Topology Map" },
        });
        toast(`SOAR isolation requested for ${a.hostname} (pending Admin approval)`, "ok");
        refreshBadges();
        openAssetDrawer(hostname);
      } catch (err) { toast(err.message, "error"); }
    });
  } catch (err) {
    body.innerHTML = `<div class="callout bad">${esc(err.message)}</div>`;
  }
}

// ---------------------------------------------------------------------------
// View 3: Incident Triage & XAI Forensics
// ---------------------------------------------------------------------------
async function viewIncidents(el) {
  const qs = state.mitreFilter ? `?technique=${encodeURIComponent(state.mitreFilter)}` : "";
  const incidents = await api(`/api/incidents${qs}`);
  if (!state.selectedIncidentId || !incidents.some((i) => i.id === state.selectedIncidentId)) {
    state.selectedIncidentId = incidents[0]?.id || null;
  }
  const detail = state.selectedIncidentId ? await api(`/api/incidents/${state.selectedIncidentId}`) : null;
  state.incidentDetail = detail;

  const canEdit = hasRole("SOC Analyst");
  el.innerHTML = `
    <div class="toolbar">
      ${state.mitreFilter ? `<span class="badge badge-cyan">Filtered MITRE: ${esc(state.mitreFilter)}</span><button class="btn btn-sm btn-ghost" id="clear-mitre-filter">Clear Filter</button>` : `<span class="mono-dim">Shortcuts: <span class="kbd">A</span> Assign to me · <span class="kbd">E</span> Escalate · <span class="kbd">R</span> Resolve</span>`}
    </div>
    <div class="split-pane">
      <div class="panel" style="padding:12px;">
        <div class="panel-header"><h3 class="panel-title">Incident Queue (${incidents.length})</h3></div>
        <div class="incident-list">
          ${incidents.map((i) => `
            <div class="inc-card ${i.id === state.selectedIncidentId ? "active" : ""}" data-inc-id="${i.id}">
              <div class="inc-card-top">
                <span class="mono" style="font-weight:700;">${esc(i.incident_code)}</span>
                ${sevBadge(i.severity)}
              </div>
              <div class="inc-card-title">${esc(i.title)}</div>
              <div class="inc-card-meta">
                <span>${esc(i.asset_hostname)}</span>
                <span>${esc(i.primary_technique)}</span>
                <span>${esc(i.status)}</span>
                <span>Risk ${i.risk_score}</span>
              </div>
            </div>
          `).join("") || `<div class="mono-dim">No matching incidents.</div>`}
        </div>
      </div>

      <div class="panel" id="inc-detail-pane">
        ${detail ? `
          <div class="panel-header" style="align-items:flex-start;">
            <div>
              <div style="display:flex;gap:8px;align-items:center;margin-bottom:5px;">
                <span class="mono" style="font-weight:700;color:var(--accent);">${esc(detail.incident_code)}</span>
                ${sevBadge(detail.severity)}
                ${statusBadge(detail.status)}
                <span class="badge badge-neutral">${esc(detail.primary_technique)} · ${esc(detail.primary_tactic)}</span>
              </div>
              <h2 style="margin:0;font-size:18px;">${esc(detail.title)}</h2>
            </div>
            <button class="btn btn-primary btn-sm" id="btn-export-pdf">Export Forensic PDF</button>
          </div>

          <p class="muted" style="margin-top:0;">${esc(detail.description)}</p>

          <div class="grid-4">
            <div class="kpi-card" style="padding:10px;"><div class="kpi-label">Risk Score</div><div class="mono" style="font-size:19px;font-weight:700;">${detail.risk_score}/100</div></div>
            <div class="kpi-card" style="padding:10px;"><div class="kpi-label">Policy Version</div><div class="mono" style="font-size:14px;color:var(--accent);">${esc(detail.policy_version)}</div></div>
            <div class="kpi-card" style="padding:10px;"><div class="kpi-label">Audit Tag</div><div class="mono" style="font-size:13px;">${esc(detail.audit_tag)}</div></div>
            <div class="kpi-card" style="padding:10px;"><div class="kpi-label">Assigned To</div><div class="mono" style="font-size:11.5px;">${esc(detail.assigned_to_email || "Unassigned")}</div></div>
          </div>

          <div class="panel" style="background:var(--panel-alt);padding:11px;margin-bottom:12px;">
            <div class="kpi-label" style="margin-bottom:3px;">Risk Engine Rationale</div>
            <div class="mono" style="font-size:11.5px;">${esc(detail.rationale)} ${detail.requires_escalation ? '· <strong style="color:var(--critical)">ESCALATION REQUIRED</strong>' : ""}</div>
          </div>

          <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px;">
            <button class="btn btn-sm" id="inc-assign" ${canEdit ? "" : "disabled"}><span class="kbd">A</span> Assign to Me</button>
            <button class="btn btn-sm btn-amber" id="inc-investigate" ${canEdit ? "" : "disabled"}><span class="kbd">E</span> Escalate / Investigating</button>
            <button class="btn btn-sm btn-success" id="inc-resolve" ${canEdit ? "" : "disabled"}><span class="kbd">R</span> Mark Resolved</button>
            <button class="btn btn-sm btn-danger" id="inc-req-soar" ${canEdit ? "" : "disabled"}>Request SOAR Isolation</button>
          </div>

          <div class="grid-equal">
            <div>
              <h3 class="panel-title" style="margin-bottom:8px;">XAI Feature Attribution ("Why Flagged")</h3>
              ${renderXAIBars(detail.xai_attributions)}
            </div>
            <div>
              <h3 class="panel-title" style="margin-bottom:8px;">Analyst Investigation Notes</h3>
              <div style="display:flex;flex-direction:column;gap:6px;max-height:150px;overflow-y:auto;margin-bottom:8px;">
                ${(detail.notes || []).map((n) => `
                  <div style="background:var(--panel-alt);border:1px solid var(--border);border-radius:6px;padding:7px 9px;font-size:12px;">
                    <div class="mono-dim">${esc(n.author)} · ${fmtTime(n.created_at)}</div>
                    <div>${esc(n.text)}</div>
                  </div>`).join("") || `<div class="mono-dim">No notes recorded yet.</div>`}
              </div>
              ${canEdit ? `
                <div style="display:flex;gap:6px;">
                  <input id="inc-note-input" class="input" style="flex:1;" placeholder="Add forensic note..." />
                  <button class="btn btn-sm btn-primary" id="inc-note-save">Add</button>
                </div>` : `<div class="mono-dim">Read-only role cannot add notes.</div>`}
            </div>
          </div>
        ` : `<div class="mono-dim">Select an incident to inspect forensics.</div>`}
      </div>
    </div>
  `;

  el.querySelector("#clear-mitre-filter")?.addEventListener("click", () => {
    state.mitreFilter = null;
    renderCurrentView(true);
  });
  el.querySelectorAll("[data-inc-id]").forEach((card) => {
    card.addEventListener("click", () => {
      state.selectedIncidentId = Number(card.dataset.incId);
      renderCurrentView(false);
    });
  });
  if (detail) {
    el.querySelector("#btn-export-pdf")?.addEventListener("click", async () => {
      try {
        const res = await api(`/api/reports/incident/${detail.id}/pdf`);
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `sentinelx-${detail.incident_code.toLowerCase()}-forensic.pdf`;
        a.click();
        URL.revokeObjectURL(url);
        toast(`Downloaded forensic PDF for ${detail.incident_code}`, "ok");
      } catch (err) { toast(err.message, "error"); }
    });
    el.querySelector("#inc-assign")?.addEventListener("click", () => incidentAction(detail.id, { assigned_to_email: state.user.email }, "Assigned to you"));
    el.querySelector("#inc-investigate")?.addEventListener("click", () => incidentAction(detail.id, { status: "Investigating" }, "Escalated to Investigating"));
    el.querySelector("#inc-resolve")?.addEventListener("click", () => incidentAction(detail.id, { status: "Resolved" }, "Marked Resolved"));
    el.querySelector("#inc-req-soar")?.addEventListener("click", async () => {
      try {
        await api("/api/soar/request", {
          method: "POST",
          body: { kind: "ISOLATE_HOST", target: detail.asset_hostname, incident_id: detail.id, reason: `Containment for ${detail.incident_code}` },
        });
        toast(`SOAR isolation queued for ${detail.asset_hostname}`, "ok");
        refreshBadges();
      } catch (err) { toast(err.message, "error"); }
    });
    el.querySelector("#inc-note-save")?.addEventListener("click", async () => {
      const inp = el.querySelector("#inc-note-input");
      if (!inp.value.trim()) return;
      try {
        await api(`/api/incidents/${detail.id}/notes`, { method: "POST", body: { text: inp.value.trim() } });
        toast("Note added", "ok");
        renderCurrentView(false);
      } catch (err) { toast(err.message, "error"); }
    });
  }
}

async function incidentAction(id, body, label) {
  try {
    await api(`/api/incidents/${id}`, { method: "PATCH", body });
    toast(label, "ok");
    renderCurrentView(false);
    refreshBadges();
  } catch (err) { toast(err.message, "error"); }
}

// ---------------------------------------------------------------------------
// View 4: MITRE ATT&CK Live Kill-Chain Matrix
// ---------------------------------------------------------------------------
async function viewMitre(el) {
  const data = await api("/api/mitre/matrix");
  const techniques = data.techniques || [];
  el.innerHTML = `
    <div class="panel" style="margin-bottom:14px;">
      <div class="panel-header">
        <div>
          <h3 class="panel-title">MITRE ATT&amp;CK Live Detection Coverage</h3>
          <div class="muted" style="font-size:12px;">Click any technique card to filter linked incidents in the Triage &amp; XAI queue.</div>
        </div>
        <span class="badge badge-cyan">${techniques.filter((t) => t.active).length} / ${techniques.length} active</span>
      </div>
      <div class="mitre-grid">
        ${techniques.map((t) => {
          const heat = t.detection_count >= 3 ? "heat-high" : t.detection_count >= 2 ? "heat-med" : t.detection_count >= 1 ? "heat-low" : "";
          return `
            <div class="mitre-col">
              <div class="mitre-tactic">${esc(t.tactic)}</div>
              <div class="mitre-cell tilt-card ${heat}" data-mitre="${esc(t.technique_id)}">
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                  <strong class="mono" style="font-size:14px;">${esc(t.technique_id)}</strong>
                  <span class="badge ${t.active ? "badge-critical" : "badge-neutral"}">${t.detection_count} hits</span>
                </div>
                <div style="font-weight:700;font-size:13px;margin-bottom:4px;">${esc(t.name)}</div>
                <div class="muted" style="font-size:11.5px;margin-bottom:8px;">${esc(t.description)}</div>
                <div class="mono" style="font-size:10.5px;">Incidents: <strong>${t.incident_count}</strong> · Max Risk: <strong>${t.max_risk_score}</strong></div>
              </div>
            </div>
          `;
        }).join("")}
      </div>
    </div>
  `;
  el.querySelectorAll("[data-mitre]").forEach((card) => {
    card.addEventListener("click", () => {
      state.mitreFilter = card.dataset.mitre;
      navigate("incidents");
    });
  });
}

// ---------------------------------------------------------------------------
// View 5: SOAR Response Center
// ---------------------------------------------------------------------------
async function viewSoar(el) {
  const actions = await api("/api/soar/actions");
  const isAdmin = hasRole("Administrator");
  const isAnalyst = hasRole("SOC Analyst");
  const pending = actions.filter((a) => a.status === "PENDING_APPROVAL").length;
  const executed = actions.filter((a) => a.status === "EXECUTED").length;
  const rolled = actions.filter((a) => a.status === "ROLLED_BACK").length;

  el.innerHTML = `
    <div class="grid-4">
      <div class="kpi-card amber"><div class="kpi-label">Pending Approval</div><div class="kpi-value" style="color:var(--amber)">${pending}</div></div>
      <div class="kpi-card green"><div class="kpi-label">Executed</div><div class="kpi-value" style="color:var(--green)">${executed}</div></div>
      <div class="kpi-card"><div class="kpi-label">Rolled Back</div><div class="kpi-value">${rolled}</div></div>
      <div class="kpi-card"><div class="kpi-label">Your RBAC Gate</div><div style="margin-top:8px;">${isAdmin ? `<span class="badge badge-low">ADMIN UNLOCKED</span>` : `<span class="badge badge-high">LOCKED (${esc(state.user.role)})</span>`}</div></div>
    </div>

    ${!isAdmin ? `<div class="callout" style="margin-bottom:14px;">RBAC Enforcement Active: <strong>${esc(state.user.role)}</strong> cannot execute Approve or Rollback actions (HTTP 403 enforced server-side). Sign in as <strong>Administrator</strong> to unlock.</div>` : ""}

    ${isAnalyst ? `
      <div class="panel" style="margin-bottom:14px;">
        <div class="panel-header"><h3 class="panel-title">Queue New Containment Action</h3></div>
        <div class="toolbar" style="margin-bottom:0;">
          <select id="soar-kind" class="select">
            <option value="ISOLATE_HOST">ISOLATE_HOST</option>
            <option value="BLOCK_EXTERNAL_IP">BLOCK_EXTERNAL_IP</option>
            <option value="RATE_LIMIT_SUBNET">RATE_LIMIT_SUBNET</option>
            <option value="REVOKE_SESSION">REVOKE_SESSION</option>
          </select>
          <input id="soar-target" class="input" placeholder="Target host or IP (e.g., PG-VAULT-01)" value="PG-VAULT-01" />
          <input id="soar-reason" class="input" style="flex:1;min-width:200px;" placeholder="Justification reason..." />
          <button id="soar-create-btn" class="btn btn-primary">Request Approval</button>
        </div>
      </div>` : ""}

    <div class="panel">
      <div class="panel-header"><h3 class="panel-title">SOAR Action Queue (${actions.length})</h3></div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>ID</th><th>Action</th><th>Target</th><th>Status</th><th>Requested By</th><th>Approved By</th><th>Reason</th><th>Controls</th></tr></thead>
          <tbody>
            ${actions.map((a) => `
              <tr>
                <td class="mono">#${a.id}</td>
                <td class="mono"><strong>${esc(a.kind)}</strong></td>
                <td class="mono accent">${esc(a.target)}</td>
                <td>${statusBadge(a.status)}</td>
                <td class="mono" style="font-size:11px;">${esc(a.requested_by_email)}</td>
                <td class="mono" style="font-size:11px;">${esc(a.approved_by_email || "—")}</td>
                <td style="max-width:220px;font-size:11.5px;">${esc(a.reason)}</td>
                <td style="white-space:nowrap;">
                  ${a.status === "PENDING_APPROVAL"
                    ? (isAdmin
                        ? `<button class="btn btn-sm btn-success" data-soar-approve="${a.id}">Approve &amp; Execute</button>`
                        : `<span class="badge badge-neutral">🔒 Admin Only</span>`)
                    : a.status === "EXECUTED"
                    ? (isAdmin
                        ? `<button class="btn btn-sm btn-amber" data-soar-rollback="${a.id}">Rollback</button>`
                        : `<span class="badge badge-neutral">🔒 Admin Only</span>`)
                    : `<span class="mono-dim">Completed</span>`}
                </td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;

  el.querySelector("#soar-create-btn")?.addEventListener("click", async () => {
    const kind = el.querySelector("#soar-kind").value;
    const target = el.querySelector("#soar-target").value.trim();
    const reason = el.querySelector("#soar-reason").value.trim();
    if (!target) return toast("Target is required", "warn");
    try {
      await api("/api/soar/request", { method: "POST", body: { kind, target, reason } });
      toast(`Queued ${kind} for ${target}`, "ok");
      renderCurrentView(false);
      refreshBadges();
    } catch (err) { toast(err.message, "error"); }
  });
  el.querySelectorAll("[data-soar-approve]").forEach((b) => {
    b.addEventListener("click", async () => {
      try {
        await api(`/api/soar/${b.dataset.soarApprove}/approve`, { method: "POST" });
        toast("SOAR action APPROVED & EXECUTED", "ok");
        renderCurrentView(false);
        refreshBadges();
      } catch (err) { toast(err.message, "error"); }
    });
  });
  el.querySelectorAll("[data-soar-rollback]").forEach((b) => {
    b.addEventListener("click", async () => {
      try {
        await api(`/api/soar/${b.dataset.soarRollback}/rollback`, { method: "POST" });
        toast("SOAR action ROLLED BACK", "ok");
        renderCurrentView(false);
        refreshBadges();
      } catch (err) { toast(err.message, "error"); }
    });
  });
}

// ---------------------------------------------------------------------------
// View 6: Log Explorer
// ---------------------------------------------------------------------------
async function viewLogs(el) {
  const qs = new URLSearchParams({ limit: "120" });
  if (state.logFilters.search) qs.set("search", state.logFilters.search);
  if (state.logFilters.severity !== "all") qs.set("severity", state.logFilters.severity);
  const data = await api(`/api/telemetry/logs?${qs.toString()}`);
  const logs = data.logs || [];
  const selected = logs.find((l) => l.id === state.selectedLogId) || logs[0] || null;
  if (selected) state.selectedLogId = selected.id;

  el.innerHTML = `
    <div class="panel" style="margin-bottom:14px;">
      <div class="toolbar">
        <input id="log-search" class="input" style="min-width:260px;" placeholder="Search host, IP, user, EID, scenario..." value="${esc(state.logFilters.search)}" />
        <select id="log-sev" class="select">
          ${["all", "critical", "high", "medium", "low"].map((s) => `<option value="${s}" ${state.logFilters.severity === s ? "selected" : ""}>Severity: ${s.toUpperCase()}</option>`).join("")}
        </select>
        <button id="log-apply" class="btn btn-primary btn-sm">Filter</button>
        <button id="log-export-csv" class="btn btn-ghost btn-sm" style="margin-left:auto;">Export CSV</button>
      </div>
      <div class="table-wrap" style="max-height:310px;overflow-y:auto;">
        <table class="data-table">
          <thead><tr><th>Timestamp</th><th>EID</th><th>Source</th><th>Asset</th><th>Source IP</th><th>Fail</th><th>Bytes Out</th><th>Anom</th><th>Severity</th><th>ms</th></tr></thead>
          <tbody>
            ${logs.map((l) => `
              <tr class="clickable ${selected && l.id === selected.id ? "selected" : ""}" data-log-id="${l.id}">
                <td class="mono">${fmtTime(l.event_timestamp)}</td>
                <td class="mono">${esc(l.event_id)}</td>
                <td>${esc(l.source)}</td>
                <td class="mono"><strong>${esc(l.asset_hostname)}</strong></td>
                <td class="mono">${esc(l.source_ip)} ${l.ipv6_malformed ? `<span class="badge badge-high">IPv6!</span>` : ""}</td>
                <td class="mono">${l.failed_login_count}</td>
                <td class="mono">${Number(l.bytes_out).toLocaleString()}</td>
                <td class="mono">${Number(l.anomaly_score).toFixed(2)}</td>
                <td>${sevBadge(l.severity)}</td>
                <td class="mono-dim">${Number(l.ingestion_latency_ms).toFixed(2)}</td>
              </tr>`).join("") || `<tr><td colspan="10" class="muted">No matching logs.</td></tr>`}
          </tbody>
        </table>
      </div>
    </div>

    ${selected ? `
      <div class="panel">
        <div class="panel-header"><h3 class="panel-title">Raw vs Normalized Canonical JSON Diff (${esc(selected.event_uid)})</h3></div>
        <div class="code-diff">
          <div>
            <div class="kpi-label">Raw Input Payload</div>
            <pre class="code-box">${esc(JSON.stringify(selected.raw_payload, null, 2))}</pre>
          </div>
          <div>
            <div class="kpi-label">Normalized Canonical UTC JSON</div>
            <pre class="code-box">${esc(JSON.stringify(selected.normalized_payload, null, 2))}</pre>
          </div>
        </div>
      </div>` : ""}
  `;

  el.querySelector("#log-apply")?.addEventListener("click", () => {
    state.logFilters.search = el.querySelector("#log-search").value.trim();
    state.logFilters.severity = el.querySelector("#log-sev").value;
    renderCurrentView(false);
  });
  el.querySelector("#log-search")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") el.querySelector("#log-apply").click();
  });
  el.querySelector("#log-export-csv")?.addEventListener("click", async () => {
    try {
      const res = await api(`/api/reports/logs/csv?severity=${encodeURIComponent(state.logFilters.severity)}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "sentinelx-telemetry-logs.csv";
      a.click();
      URL.revokeObjectURL(url);
      toast("Exported logs CSV", "ok");
    } catch (err) { toast(err.message, "error"); }
  });
  el.querySelectorAll("[data-log-id]").forEach((tr) => {
    tr.addEventListener("click", () => {
      state.selectedLogId = Number(tr.dataset.logId);
      renderCurrentView(false);
    });
  });
}

// ---------------------------------------------------------------------------
// View 7: ML Diagnostics & Drift Lab
// ---------------------------------------------------------------------------
async function viewML(el) {
  const data = await api("/api/ml/metrics");
  const m = data.active_model || {};
  const lat = data.latency || {};
  const isAdmin = hasRole("Administrator");

  el.innerHTML = `
    <div class="grid-kpi">
      <div class="kpi-card green"><div class="kpi-label">F1-Score</div><div class="kpi-value" style="color:var(--green)">${((m.f1_score || 0) * 100).toFixed(2)}%</div><div class="kpi-sub">Target ≥ 90%</div></div>
      <div class="kpi-card"><div class="kpi-label">Precision</div><div class="kpi-value">${((m.precision || 0) * 100).toFixed(2)}%</div><div class="kpi-sub">True anomaly purity</div></div>
      <div class="kpi-card"><div class="kpi-label">Recall</div><div class="kpi-value">${((m.recall || 0) * 100).toFixed(2)}%</div><div class="kpi-sub">Attack capture rate</div></div>
      <div class="kpi-card ${m.fpr < 0.03 ? "green" : "critical"}"><div class="kpi-label">False Positive Rate</div><div class="kpi-value">${((m.fpr || 0) * 100).toFixed(2)}%</div><div class="kpi-sub">Target &lt; 3.0%</div></div>
      <div class="kpi-card"><div class="kpi-label">P95 Latency</div><div class="kpi-value">${Number(lat.p95_ms || 0).toFixed(2)}<span style="font-size:12px;"> ms</span></div><div class="kpi-sub">Threshold ${m.threshold ?? 0.5}</div></div>
    </div>

    ${m.drift_detected ? `<div class="callout bad" style="margin-bottom:14px;">DRIFT ALERT: Feature distribution drift score <strong>${m.drift_score}</strong> detected on active model <strong>${esc(m.version)}</strong>.</div>` : ""}

    <div class="grid-2">
      <div class="panel">
        <div class="panel-header">
          <h3 class="panel-title">Anomaly Score Distribution Histogram</h3>
          <span class="badge badge-cyan">${esc(m.version || "if-v1")}</span>
        </div>
        ${renderHistogram(m.score_histogram || [])}
      </div>

      <div class="panel">
        <div class="panel-header"><h3 class="panel-title">Retrain Isolation Forest Lab</h3></div>
        <div style="display:grid;gap:12px;">
          <div class="muted" style="font-size:12.5px;">Algorithm: <strong class="mono">sklearn.ensemble.IsolationForest</strong> · Trees: <strong class="mono">${m.n_estimators || 200}</strong> · Samples: <strong class="mono">${m.training_samples || 0}</strong></div>
          <label style="display:flex;flex-direction:column;gap:5px;">
            <span class="mono" style="font-size:11.5px;">Contamination Parameter: <strong id="contam-val">${Number(state.contaminationDraft).toFixed(2)}</strong></span>
            <input id="contam-slider" type="range" min="0.01" max="0.25" step="0.01" value="${state.contaminationDraft}" />
          </label>
          <button id="ml-retrain-btn" class="btn btn-primary" ${isAdmin ? "" : "disabled"}>Retrain Model Now</button>
          ${!isAdmin ? `<div class="callout">Administrator role required to trigger ML retraining.</div>` : ""}
        </div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-header"><h3 class="panel-title">Model Version History</h3></div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Version</th><th>Active</th><th>Contamination</th><th>Precision</th><th>Recall</th><th>F1</th><th>FPR</th><th>Drift</th><th>Trained By</th><th>Created</th></tr></thead>
          <tbody>
            ${(data.history || []).map((v) => `
              <tr>
                <td class="mono"><strong>${esc(v.version)}</strong></td>
                <td>${v.is_active ? `<span class="badge badge-low">ACTIVE</span>` : `<span class="badge badge-neutral">archived</span>`}</td>
                <td class="mono">${Number(v.contamination).toFixed(2)}</td>
                <td class="mono">${(v.precision * 100).toFixed(1)}%</td>
                <td class="mono">${(v.recall * 100).toFixed(1)}%</td>
                <td class="mono"><strong>${(v.f1_score * 100).toFixed(1)}%</strong></td>
                <td class="mono">${(v.fpr * 100).toFixed(2)}%</td>
                <td>${v.drift_detected ? `<span class="badge badge-critical">DRIFT ${v.drift_score}</span>` : `<span class="badge badge-low">OK</span>`}</td>
                <td class="mono" style="font-size:11px;">${esc(v.trained_by)}</td>
                <td class="mono-dim">${fmtTime(v.created_at)}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;

  const slider = el.querySelector("#contam-slider");
  slider?.addEventListener("input", () => {
    state.contaminationDraft = Number(slider.value);
    el.querySelector("#contam-val").textContent = state.contaminationDraft.toFixed(2);
  });
  el.querySelector("#ml-retrain-btn")?.addEventListener("click", async () => {
    try {
      await api("/api/ml/retrain", { method: "POST", body: { contamination: state.contaminationDraft, n_estimators: 200 } });
      toast("Isolation Forest retrained & persisted!", "ok");
      renderCurrentView(false);
    } catch (err) { toast(err.message, "error"); }
  });
}

// ---------------------------------------------------------------------------
// View 8: Audit Ledger & RBAC Governance
// ---------------------------------------------------------------------------
async function viewAudit(el) {
  const [logs, verify, rbac] = await Promise.all([
    api("/api/audit/logs"),
    api("/api/audit/verify"),
    api("/api/rbac/users"),
  ]);
  state.lastVerifyResult = verify;
  const isAdmin = hasRole("Administrator");

  el.innerHTML = `
    <div class="panel" style="margin-bottom:14px;">
      <div class="panel-header">
        <div>
          <h3 class="panel-title">SHA-256 Cryptographic Audit Chain</h3>
          <div class="muted" style="font-size:12px;">Append-only hash chain where <span class="mono">entry_hash = sha256(prev_hash + canonical_json)</span>.</div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button id="audit-verify-btn" class="btn btn-success btn-sm">Verify Cryptographic Chain</button>
          <button id="audit-tamper-btn" class="btn btn-danger btn-sm" ${isAdmin ? "" : "disabled"}>Test Tamper Detection</button>
        </div>
      </div>

      <div class="callout ${verify.valid ? "ok" : "bad"}" style="margin-bottom:10px;">
        <strong>${verify.valid ? "CHAIN VERIFIED INTACT" : "INTEGRITY VIOLATION"}</strong> — ${esc(verify.reason)}<br/>
        <span class="mono" style="font-size:11px;">Head Hash: ${esc(verify.head_hash)}</span>
      </div>

      ${state.lastTamperResult ? `
        <div class="callout ${state.lastTamperResult.tamper_detected ? "ok" : "bad"}" style="margin-bottom:10px;">
          <strong>${state.lastTamperResult.tamper_detected ? "TAMPER DETECTION PROVEN" : "TAMPER CHECK RESULT"}</strong> — ${esc(state.lastTamperResult.message)}<br/>
          <span class="mono" style="font-size:11px;">DB Mutated: ${String(state.lastTamperResult.db_mutated)} · Caught At Seq: #${esc(state.lastTamperResult.tampered_verification?.broken_at_sequence)} · Reason: ${esc(state.lastTamperResult.tampered_verification?.reason)}</span>
        </div>` : ""}

      <div class="table-wrap" style="max-height:310px;overflow-y:auto;">
        <table class="data-table">
          <thead><tr><th>Seq</th><th>Timestamp</th><th>Actor</th><th>Role</th><th>Action</th><th>Resource</th><th>Prev Hash → Entry Hash</th></tr></thead>
          <tbody>
            ${logs.map((r) => `
              <tr>
                <td class="mono">#${r.sequence_no}</td>
                <td class="mono-dim">${fmtTime(r.created_at)}</td>
                <td class="mono" style="font-size:11px;">${esc(r.actor_email)}</td>
                <td><span class="badge badge-neutral">${esc(r.actor_role)}</span></td>
                <td class="mono"><strong>${esc(r.action)}</strong></td>
                <td class="mono" style="font-size:11px;">${esc(r.resource_type)}:${esc(r.resource_id)}</td>
                <td class="hash-mono">${esc(r.prev_hash.slice(0, 10))}… → ${esc(r.entry_hash.slice(0, 12))}…</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>
    </div>

    <div class="grid-equal">
      <div class="panel">
        <div class="panel-header"><h3 class="panel-title">RBAC User Accounts</h3></div>
        <table class="data-table">
          <thead><tr><th>Full Name</th><th>Email</th><th>Role</th><th>Last Login</th></tr></thead>
          <tbody>
            ${rbac.users.map((u) => `
              <tr>
                <td><strong>${esc(u.full_name)}</strong></td>
                <td class="mono" style="font-size:11.5px;">${esc(u.email)}</td>
                <td><span class="badge ${u.role === "Administrator" ? "badge-critical" : u.role === "SOC Analyst" ? "badge-cyan" : "badge-medium"}">${esc(u.role)}</span></td>
                <td class="mono-dim">${fmtTime(u.last_login_at)}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>
      <div class="panel">
        <div class="panel-header"><h3 class="panel-title">Role Capability Matrix</h3></div>
        <table class="data-table">
          <thead><tr><th>Role</th><th>Level</th><th>Policy Scope</th></tr></thead>
          <tbody>
            ${rbac.roles.map((r) => `
              <tr>
                <td class="mono"><strong>${esc(r.name)}</strong></td>
                <td class="mono">${r.level}</td>
                <td style="font-size:11.5px;color:var(--text-muted);">${esc(r.description)}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;

  el.querySelector("#audit-verify-btn")?.addEventListener("click", async () => {
    try {
      const res = await api("/api/audit/verify");
      toast(res.valid ? `Chain verified (${res.verified_entries} entries intact)` : "Integrity breach detected!", res.valid ? "ok" : "error");
      renderCurrentView(false);
    } catch (err) { toast(err.message, "error"); }
  });
  el.querySelector("#audit-tamper-btn")?.addEventListener("click", async () => {
    try {
      state.lastTamperResult = await api("/api/audit/simulate-tamper-check", { method: "POST" });
      toast("In-memory tamper check PASSED (DB untouched)", "ok");
      renderCurrentView(false);
    } catch (err) { toast(err.message, "error"); }
  });
}

// ---------------------------------------------------------------------------
// Red Team Simulator Drawer
// ---------------------------------------------------------------------------
async function loadScenarios() {
  try {
    const res = await api("/api/simulator/scenarios");
    state.scenarios = res.scenarios || [];
  } catch { state.scenarios = []; }
  renderSimulatorDrawer();
}

function renderSimulatorDrawer() {
  const canSim = hasRole("SOC Analyst");
  const note = document.getElementById("sim-role-note");
  if (!canSim) {
    note.textContent = "Read-only Viewer role cannot launch attack simulations. Sign in as SOC Analyst or Administrator.";
    note.classList.remove("hidden");
  } else {
    note.classList.add("hidden");
  }
  const box = document.getElementById("sim-scenarios");
  const injBtn = document.getElementById("inj-submit-btn");
  if (injBtn) injBtn.disabled = !canSim;
  populateInjectorHosts();
  box.innerHTML = state.scenarios.map((s) => `
    <div class="sim-card">
      <div class="sim-card-title">${esc(s.name)}</div>
      <p class="sim-card-desc">${esc(s.description)}</p>
      <div class="sim-card-foot">
        <div style="display:flex;gap:4px;flex-wrap:wrap;">
          ${s.mitre.map((m) => `<span class="badge badge-cyan">${esc(m)}</span>`).join("")}
          <span class="badge badge-neutral">${s.step_count} stages · ${s.duration_s}s</span>
        </div>
        <button class="btn btn-danger btn-sm" data-launch-sim="${esc(s.id)}" ${canSim ? "" : "disabled"}>Launch</button>
      </div>
    </div>
  `).join("");

  box.querySelectorAll("[data-launch-sim]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await api(`/api/simulator/launch/${encodeURIComponent(btn.dataset.launchSim)}`, { method: "POST" });
        toast(`Attack playbook launched: ${btn.dataset.launchSim}`, "warn");
      } catch (err) { toast(err.message, "error"); }
    });
  });
}

async function populateInjectorHosts() {
  const sel = document.getElementById("inj-host");
  if (!sel || sel.options.length > 0) return;
  try {
    const data = state.topologyData || (await api("/api/assets"));
    state.topologyData = data;
    const assets = data.assets || [];
    sel.innerHTML = assets
      .map((a) => `<option value="${esc(a.hostname)}">${esc(a.hostname)} (${esc(a.ip_address)})</option>`)
      .join("");
  } catch {
    sel.innerHTML = `<option value="AUTH-GW-01">AUTH-GW-01</option>`;
  }
}

async function submitCustomInject(e) {
  e.preventDefault();
  if (!hasRole("SOC Analyst")) {
    toast("Read-only Viewer cannot inject live events.", "warn");
    return;
  }
  const btn = document.getElementById("inj-submit-btn");
  const verdictEl = document.getElementById("inj-verdict");
  const payload = {
    asset_hostname: document.getElementById("inj-host").value,
    event_id: document.getElementById("inj-event-id").value,
    source_ip: document.getElementById("inj-source-ip").value.trim(),
    failed_logins: Number(document.getElementById("inj-failed").value || 0),
    bytes_out_mb: Number(document.getElementById("inj-bytes-mb").value || 0),
    off_hours: Boolean(document.getElementById("inj-off-hours").checked),
    message: document.getElementById("inj-message").value.trim() || null,
  };
  btn.disabled = true;
  btn.textContent = "Scoring...";
  try {
    const res = await api("/api/simulator/inject", { method: "POST", body: payload });
    const topXai = (res.xai_attributions || [])[0];
    const inc = res.incident;
    verdictEl.classList.remove("hidden");
    verdictEl.innerHTML = `
      <div class="verdict-row">
        <strong>VERDICT: ${sevBadge(res.risk?.severity)}</strong>
        <span class="accent">Risk ${res.risk?.score ?? 0}/100</span>
      </div>
      <div class="verdict-row">
        <span class="muted">ML Anomaly</span>
        <span>${Number(res.ml_anomaly_score || 0).toFixed(4)} (${res.ml_is_anomaly ? "ANOMALY" : "normal"})</span>
      </div>
      <div class="verdict-row">
        <span class="muted">Top XAI Driver</span>
        <span>${topXai ? `${esc(topXai.label)} (${topXai.contribution_pct}%)` : "None"}</span>
      </div>
      <div class="verdict-row">
        <span class="muted">MITRE / Latency</span>
        <span>${esc(res.mitre_technique || "—")} · ${Number(res.latency_ms || 0).toFixed(2)} ms</span>
      </div>
      ${res.normalized_event?.ipv6_malformed ? `<div style="color:var(--amber);">[PARSER] Malformed IPv6 handled safely (flagged)</div>` : ""}
      ${inc ? `<button type="button" class="btn btn-sm btn-ghost btn-block" id="inj-open-inc">Open Linked Incident ${esc(inc.incident_code)} →</button>` : `<div class="muted">No incident triggered (below threshold).</div>`}
    `;
    verdictEl.querySelector("#inj-open-inc")?.addEventListener("click", () => {
      state.selectedIncidentId = inc.id;
      document.getElementById("sim-drawer").classList.add("hidden");
      navigate("incidents");
    });
    toast(`Injected live event -> Risk ${res.risk?.score}/100 (${res.mitre_technique || "scored"})`, "ok");
    scheduleSoftRefresh(true);
  } catch (err) {
    toast(err.message, "error");
  } finally {
    btn.disabled = !hasRole("SOC Analyst");
    btn.textContent = "Inject Live Event";
  }
}

// ---------------------------------------------------------------------------
// Event Listeners & Boot
// ---------------------------------------------------------------------------
function init() {
  applyTheme(state.theme);
  bindTiltCards(document);

  document.getElementById("intro-skip-btn")?.addEventListener("click", () => dismissIntro(false));
  document.getElementById("intro-replay-btn")?.addEventListener("click", () => playIntro(true));
  playIntro(false);

  document.querySelectorAll("[data-fill-role]").forEach((pill) => {
    pill.addEventListener("click", () => {
      const c = DEMO_CREDS[pill.dataset.fillRole];
      document.getElementById("login-email").value = c.email;
      document.getElementById("login-password").value = c.pass;
    });
  });

  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errBox = document.getElementById("login-error");
    errBox.classList.add("hidden");
    const email = document.getElementById("login-email").value.trim();
    const password = document.getElementById("login-password").value;
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        throw new Error(j.detail || "Invalid credentials");
      }
      const data = await res.json();
      state.token = data.access_token;
      state.user = data.user;
      localStorage.setItem("sx_token", state.token);
      localStorage.setItem("sx_user", JSON.stringify(state.user));
      enterApp();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    }
  });

  document.querySelectorAll(".nav-item").forEach((b) => {
    b.addEventListener("click", () => navigate(b.dataset.view));
  });

  document.getElementById("theme-toggle").addEventListener("click", () => {
    applyTheme(state.theme === "obsidian" ? "daylight" : "obsidian");
  });

  document.getElementById("logout-btn").addEventListener("click", () => signOut("Signed out cleanly."));

  document.getElementById("sim-drawer-btn").addEventListener("click", () => {
    document.getElementById("asset-drawer").classList.add("hidden");
    document.getElementById("sim-drawer").classList.toggle("hidden");
  });
  document.getElementById("sim-close-btn").addEventListener("click", () => {
    document.getElementById("sim-drawer").classList.add("hidden");
  });
  document.getElementById("inj-ipv6-fill")?.addEventListener("click", () => {
    const inp = document.getElementById("inj-source-ip");
    if (inp) inp.value = "2001:db8:::bad::ip";
  });
  document.getElementById("injector-form")?.addEventListener("submit", submitCustomInject);
  document.getElementById("asset-close-btn").addEventListener("click", () => {
    document.getElementById("asset-drawer").classList.add("hidden");
  });

  // Escape dismisses intro or open drawers
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      dismissIntro(false);
      document.getElementById("sim-drawer")?.classList.add("hidden");
      document.getElementById("asset-drawer")?.classList.add("hidden");
      return;
    }
    if (!state.token || state.view !== "incidents" || !state.selectedIncidentId) return;
    const tag = (e.target.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || tag === "select") return;
    if (!hasRole("SOC Analyst")) return;
    const k = e.key.toLowerCase();
    if (k === "a") incidentAction(state.selectedIncidentId, { assigned_to_email: state.user.email }, "Shortcut [A]: Assigned to you");
    else if (k === "e") incidentAction(state.selectedIncidentId, { status: "Investigating" }, "Shortcut [E]: Escalated");
    else if (k === "r") incidentAction(state.selectedIncidentId, { status: "Resolved" }, "Shortcut [R]: Resolved");
  });

  if (state.token && state.user) {
    enterApp();
  }
}

init();
