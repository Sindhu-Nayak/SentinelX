// Pure inline SVG visualizations for SentinelX — Cypheir Neon Edition (Zero CDNs)

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function renderAnomalyTimeSeries(points = []) {
  const w = 640, h = 210, padL = 40, padR = 16, padT = 18, padB = 28;
  const innerW = w - padL - padR;
  const innerH = h - padT - padB;
  if (!points.length) {
    return `<div class="mono-dim" style="padding:40px 0;text-align:center;">No telemetry samples yet.</div>`;
  }

  const maxScore = 1.0;
  const coords = points.map((p, i) => {
    const x = padL + (points.length === 1 ? innerW / 2 : (i / (points.length - 1)) * innerW);
    const y = padT + innerH - (Math.min(maxScore, Math.max(0, Number(p.anomaly_score || 0))) / maxScore) * innerH;
    return { x, y, ...p };
  });

  const linePath = coords.map((c, i) => `${i === 0 ? "M" : "L"}${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");
  const areaPath = `${linePath} L${coords[coords.length - 1].x.toFixed(1)},${padT + innerH} L${coords[0].x.toFixed(1)},${padT + innerH} Z`;

  const gridLines = [0, 0.25, 0.5, 0.75, 1.0].map((val) => {
    const y = padT + innerH - val * innerH;
    return `
      <line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="var(--border)" stroke-dasharray="3 4"/>
      <text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="var(--text-dim)" font-family="var(--mono)" font-size="10">${val.toFixed(2)}</text>
    `;
  }).join("");

  const dots = coords.map((c) => {
    const color = c.severity === "critical" ? "var(--critical)" : c.severity === "high" ? "var(--amber)" : "var(--accent)";
    return `<circle cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="3.6" fill="${color}" stroke="var(--bg)" stroke-width="1.4" filter="url(#tsGlow)">
      <title>${esc(c.asset)} | EID:${esc(c.event_id)} | Score:${Number(c.anomaly_score).toFixed(2)} (${esc(c.severity)})</title>
    </circle>`;
  }).join("");

  return `
    <svg viewBox="0 0 ${w} ${h}" style="width:100%;height:auto;display:block;">
      <defs>
        <linearGradient id="anomFill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#00f0d0" stop-opacity="0.34"/>
          <stop offset="65%" stop-color="#6366f1" stop-opacity="0.10"/>
          <stop offset="100%" stop-color="#05070c" stop-opacity="0.01"/>
        </linearGradient>
        <linearGradient id="anomStroke" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stop-color="#00f0d0"/>
          <stop offset="55%" stop-color="#38bdf8"/>
          <stop offset="100%" stop-color="#6366f1"/>
        </linearGradient>
        <filter id="tsGlow" x="-40%" y="-40%" width="180%" height="180%">
          <feGaussianBlur stdDeviation="2.1" result="b"/>
          <feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
        </filter>
      </defs>
      ${gridLines}
      <line x1="${padL}" y1="${padT + innerH * 0.5}" x2="${w - padR}" y2="${padT + innerH * 0.5}" stroke="var(--amber)" stroke-opacity="0.45" stroke-dasharray="5 5"/>
      <path d="${areaPath}" fill="url(#anomFill)"/>
      <path d="${linePath}" fill="none" stroke="url(#anomStroke)" stroke-width="2.4" stroke-linejoin="round" filter="url(#tsGlow)"/>
      ${dots}
      <text x="${padL}" y="${h - 8}" fill="var(--text-dim)" font-family="var(--mono)" font-size="9.5">Oldest (${points.length} events)</text>
      <text x="${w - padR}" y="${h - 8}" text-anchor="end" fill="var(--text-dim)" font-family="var(--mono)" font-size="9.5">Latest Live Event</text>
    </svg>
  `;
}

export function renderSeverityBreakdown(breakdown = {}) {
  const items = [
    { key: "critical", label: "Critical", color: "linear-gradient(90deg, #ff3b5c, #ff7a45)" },
    { key: "high", label: "High", color: "linear-gradient(90deg, #ffb020, #ff6b00)" },
    { key: "medium", label: "Medium", color: "linear-gradient(90deg, #38bdf8, #6366f1)" },
    { key: "low", label: "Low", color: "linear-gradient(90deg, #10e08f, #00f0d0)" },
  ];
  const total = Math.max(1, items.reduce((acc, it) => acc + Number(breakdown[it.key] || 0), 0));
  return items.map((it) => {
    const val = Number(breakdown[it.key] || 0);
    const pct = Math.round((val / total) * 100);
    return `
      <div style="margin-bottom:12px;">
        <div style="display:flex;justify-content:space-between;font-family:var(--mono);font-size:11.5px;margin-bottom:4px;">
          <span>${it.label}</span>
          <span><strong>${val}</strong> <span class="muted">(${pct}%)</span></span>
        </div>
        <div class="xai-track" style="height:11px;">
          <div style="width:${pct}%;height:100%;background:${it.color};border-radius:4px;transition:width .35s cubic-bezier(.22,1,.36,1);"></div>
        </div>
      </div>
    `;
  }).join("");
}

export function renderXAIBars(attributions = []) {
  if (!attributions || !attributions.length) {
    return `<div class="mono-dim">No feature attributions recorded for this event.</div>`;
  }
  return attributions.map((attr) => {
    const pct = Math.min(100, Math.max(0, Number(attr.contribution_pct || 0)));
    const cls = attr.direction === "elevated" ? "elevated" : "";
    return `
      <div class="xai-row">
        <div class="xai-label-row">
          <span><strong>${esc(attr.label || attr.feature)}</strong> <span class="mono-dim">val=${esc(attr.value)} (base ${esc(attr.baseline_mean)})</span></span>
          <span class="mono" style="color:${attr.direction === "elevated" ? "var(--amber)" : "var(--accent)"}">${pct.toFixed(1)}% · z=${esc(attr.z_score)}</span>
        </div>
        <div class="xai-track"><div class="xai-fill ${cls}" style="width:${pct}%;"></div></div>
      </div>
    `;
  }).join("");
}

export function renderHistogram(histogram = []) {
  if (!histogram.length) {
    return `<div class="mono-dim">Histogram unavailable.</div>`;
  }
  const w = 600, h = 210, padL = 36, padR = 12, padT = 18, padB = 34;
  const innerW = w - padL - padR;
  const innerH = h - padT - padB;
  const maxVal = Math.max(1, ...histogram.map((b) => Math.max(b.normal || 0, b.attack || 0, b.total || 0)));
  const groupW = innerW / histogram.length;

  const bars = histogram.map((b, idx) => {
    const x0 = padL + idx * groupW + 4;
    const bw = Math.max(6, (groupW - 12) / 2);
    const nh = ((b.normal || 0) / maxVal) * innerH;
    const ah = ((b.attack || 0) / maxVal) * innerH;
    const ny = padT + innerH - nh;
    const ay = padT + innerH - ah;
    return `
      <rect x="${x0}" y="${ny}" width="${bw}" height="${nh}" rx="2" fill="url(#histNorm)" opacity="0.9">
        <title>Bin ${esc(b.bin)} Normal: ${b.normal}</title>
      </rect>
      <rect x="${x0 + bw + 2}" y="${ay}" width="${bw}" height="${ah}" rx="2" fill="url(#histAtk)" opacity="0.92">
        <title>Bin ${esc(b.bin)} Attack: ${b.attack}</title>
      </rect>
      <text x="${padL + idx * groupW + groupW / 2}" y="${h - 14}" text-anchor="middle" fill="var(--text-dim)" font-family="var(--mono)" font-size="9">${esc(b.bin)}</text>
    `;
  }).join("");

  return `
    <svg viewBox="0 0 ${w} ${h}" style="width:100%;height:auto;display:block;">
      <defs>
        <linearGradient id="histNorm" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#00f0d0"/><stop offset="100%" stop-color="#10e08f" stop-opacity="0.45"/>
        </linearGradient>
        <linearGradient id="histAtk" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#ff3b5c"/><stop offset="100%" stop-color="#6366f1" stop-opacity="0.5"/>
        </linearGradient>
      </defs>
      <line x1="${padL}" y1="${padT + innerH}" x2="${w - padR}" y2="${padT + innerH}" stroke="var(--border-strong)"/>
      ${bars}
      <g transform="translate(${padL}, 8)">
        <rect x="0" y="0" width="10" height="8" fill="#00f0d0" rx="1"/><text x="14" y="8" fill="var(--text-muted)" font-family="var(--mono)" font-size="10">Normal Telemetry</text>
        <rect x="135" y="0" width="10" height="8" fill="#ff3b5c" rx="1"/><text x="149" y="8" fill="var(--text-muted)" font-family="var(--mono)" font-size="10">Attack Vectors</text>
      </g>
    </svg>
  `;
}

export function renderTopologySVG(data, activeBeams = [], selectedHostname = null) {
  const assets = data.assets || [];
  const edges = data.edges || [];
  const actors = data.threat_actors || [];
  const byHost = {};
  assets.forEach((a) => { byHost[a.hostname] = a; });

  const edgeSvg = edges.map((e, i) => {
    const a = byHost[e.source];
    const b = byHost[e.target];
    if (!a || !b) return "";
    const pathId = `edge-p-${i}`;
    return `
      <path id="${pathId}" d="M ${a.node_x} ${a.node_y} L ${b.node_x} ${b.node_y}" stroke="rgba(56,189,248,0.28)" stroke-width="1.6" fill="none"/>
      <circle r="2.2" fill="#00f0d0" opacity="0.72" filter="url(#neonGlow)">
        <animateMotion dur="${(3.2 + (i % 3) * 0.85).toFixed(2)}s" repeatCount="indefinite" path="M ${a.node_x} ${a.node_y} L ${b.node_x} ${b.node_y}"/>
      </circle>
    `;
  }).join("");

  const fw = byHost["EDGE-FW-01"];
  const actorEdges = fw ? actors.map((act) =>
    `<line x1="${act.x}" y1="${act.y}" x2="${fw.node_x}" y2="${fw.node_y}" stroke="#ff3b5c" stroke-opacity="0.38" stroke-dasharray="5 6" stroke-width="1.5"/>`
  ).join("") : "";

  const beamSvg = activeBeams.slice(-6).map((beam, idx) => {
    const target = byHost[beam.to_asset];
    if (!target) return "";
    const fromActor = beam.from_ip?.startsWith("91.") ? actors[1] : actors[0];
    const sx = byHost[beam.from_ip] ? byHost[beam.from_ip].node_x : (fromActor?.x || 65);
    const sy = byHost[beam.from_ip] ? byHost[beam.from_ip].node_y : (fromActor?.y || 140);
    const color = beam.severity === "critical" ? "#ff3b5c" : beam.severity === "high" ? "#ffb020" : "#00f0d0";
    const d = `M ${sx} ${sy} L ${target.node_x} ${target.node_y}`;
    return `
      <path class="beam-line" d="${d}" stroke="${color}" stroke-width="2.8" stroke-linecap="round" fill="none" filter="url(#neonGlow)"/>
      <circle r="4.5" fill="${color}" filter="url(#neonGlow)" data-beam="${idx}">
        <animateMotion dur="0.95s" repeatCount="indefinite" path="${d}"/>
      </circle>
    `;
  }).join("");

  const actorNodes = actors.map((act) => `
    <g transform="translate(${act.x}, ${act.y})">
      <circle cx="0" cy="0" r="24" fill="none" stroke="rgba(255,59,92,0.3)" stroke-dasharray="4 4"/>
      <polygon points="0,-20 18,-8 12,18 -12,18 -18,-8" fill="rgba(255,59,92,0.18)" stroke="#ff3b5c" stroke-width="1.9" filter="url(#neonGlow)"/>
      <text x="0" y="3" text-anchor="middle" fill="#ff3b5c" font-family="var(--mono)" font-size="9" font-weight="700">EXT</text>
      <text x="0" y="33" text-anchor="middle" fill="var(--text)" font-family="var(--mono)" font-size="9.5">${esc(act.label)}</text>
      <text x="0" y="45" text-anchor="middle" fill="var(--text-dim)" font-family="var(--mono)" font-size="8.5">${esc(act.ip)}</text>
    </g>
  `).join("");

  const assetNodes = assets.map((a) => {
    const isQuar = Boolean(a.quarantined);
    const isSel = selectedHostname === a.hostname;
    const stroke = isQuar
      ? "#ffb020"
      : a.risk_score >= 80
      ? "#ff3b5c"
      : a.risk_score >= 55
      ? "#ffb020"
      : "#00f0d0";
    const fill = isQuar
      ? "rgba(255,176,32,0.20)"
      : a.risk_score >= 80
      ? "rgba(255,59,92,0.18)"
      : "rgba(11,16,27,0.88)";

    const pulse = (!isQuar && a.risk_score >= 70)
      ? `<circle class="risk-ring" cx="0" cy="0" r="28" fill="none" stroke="${stroke}" stroke-width="2" filter="url(#neonGlow)"/>`
      : `<circle cx="0" cy="0" r="32" fill="none" stroke="rgba(99,102,241,0.22)" stroke-dasharray="3 5"/>`;

    const lockOverlay = isQuar ? `
      <rect x="-44" y="-46" width="88" height="16" rx="4" fill="#ffb020" filter="url(#neonGlow)"/>
      <text x="0" y="-34.5" text-anchor="middle" fill="#05070c" font-family="var(--mono)" font-size="8.8" font-weight="800">QUARANTINED</text>
    ` : "";

    return `
      <g class="topo-node" data-asset="${esc(a.hostname)}" transform="translate(${a.node_x}, ${a.node_y})" style="cursor:pointer;">
        ${pulse}
        ${lockOverlay}
        <circle cx="0" cy="0" r="26" fill="${fill}" stroke="${stroke}" stroke-width="${isSel ? 3.6 : 2.2}" filter="url(#neonGlow)"/>
        <text x="0" y="3" text-anchor="middle" fill="${stroke}" font-family="var(--mono)" font-size="11.5" font-weight="800">${a.risk_score}</text>
        <text x="0" y="42" text-anchor="middle" fill="var(--text)" font-family="var(--mono)" font-size="10.2" font-weight="700">${esc(a.hostname)}</text>
        <text x="0" y="54" text-anchor="middle" fill="var(--text-dim)" font-family="var(--mono)" font-size="8.8">${esc(a.ip_address)} · crit ${Number(a.criticality).toFixed(2)}</text>
      </g>
    `;
  }).join("");

  return `
    <svg viewBox="0 0 960 500" class="topology-svg">
      <defs>
        <pattern id="topoGrid" width="32" height="32" patternUnits="userSpaceOnUse">
          <path d="M 32 0 L 0 0 0 32" fill="none" stroke="rgba(56,189,248,0.12)" stroke-width="0.6"/>
        </pattern>
        <filter id="neonGlow" x="-40%" y="-40%" width="180%" height="180%">
          <feGaussianBlur stdDeviation="2.6" result="blur"/>
          <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
        </filter>
      </defs>
      <rect width="960" height="500" fill="url(#topoGrid)"/>
      <text x="20" y="24" fill="var(--text-dim)" font-family="var(--mono)" font-size="10">EXTERNAL THREAT ZONE</text>
      <text x="200" y="24" fill="var(--text-dim)" font-family="var(--mono)" font-size="10">PERIMETER &amp; DMZ</text>
      <text x="530" y="24" fill="var(--text-dim)" font-family="var(--mono)" font-size="10">CORE IDENTITY &amp; DATA VAULT</text>
      <text x="765" y="24" fill="var(--text-dim)" font-family="var(--mono)" font-size="10">ENDPOINTS &amp; SOC</text>
      <line x1="150" y1="30" x2="150" y2="480" stroke="var(--border)" stroke-dasharray="4 6"/>
      ${actorEdges}
      ${edgeSvg}
      ${beamSvg}
      ${actorNodes}
      ${assetNodes}
    </svg>
  `;
}
