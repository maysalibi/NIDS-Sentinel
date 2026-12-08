(() => {
  "use strict";

  const TAB_TITLES = {
    realtime: "Security Overview & Telemetry",
    threats: "Threat Monitoring & Investigation",
    benchmark: "Cleartext vs. TLS Benchmark",
    pcap: "Offline PCAP Analysis Workspace",
  };

  let latestState = null;
  let lastBenchmarkResult = null;
  let selectedAlertId = null;
  let currentAlertsPool = [];

  function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  function getChartColors() {
    return {
      NORMAL: cssVar("--sev-normal") || "#2f7a61",
      SCAN: cssVar("--sev-medium") || "#b37714",
      DOS: cssVar("--sev-critical") || "#c43e4b",
      SUSPICIOUS: cssVar("--sig-color") || "#6b5b95",
      SCORE: cssVar("--score-color") || "#7a5c6e",
      SIGNATURE: cssVar("--sig-color") || "#6b5b95",
      ANOMALY: cssVar("--ano-color") || "#b56576",
      GRID: cssVar("--border-subtle") || "#efe7e2",
      TEXT: cssVar("--muted") || "#726870",
      INK: cssVar("--text") || "#262328",
      BYTES: cssVar("--accent") || "#7a5c6e",
    };
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtEpoch(ts) {
    if (!ts) return "N/A";
    const d = new Date(ts * 1000);
    return Number.isNaN(d.getTime()) ? "N/A" : d.toLocaleTimeString();
  }

  // Theme Toggle
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("nids_theme", theme);
    const lbl = document.getElementById("theme-label");
    if (lbl) lbl.textContent = theme === "dark" ? "Switch to Light Theme" : "Switch to Dark Theme";
    if (latestState) renderAll(latestState);
    if (lastBenchmarkResult) drawBenchmarkCharts(lastBenchmarkResult);
  }

  const savedTheme = localStorage.getItem("nids_theme") || "light";
  applyTheme(savedTheme);

  document.getElementById("btn-theme-toggle").addEventListener("click", () => {
    const curr = document.documentElement.getAttribute("data-theme") || "light";
    applyTheme(curr === "light" ? "dark" : "light");
  });

  // Tab navigation
  function switchTab(tabName) {
    document.querySelectorAll(".nav-item").forEach((b) => {
      const active = b.dataset.tab === tabName;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${tabName}`);
    });
    document.getElementById("page-title").textContent = TAB_TITLES[tabName] || "NIDS Sentinel";
    if (latestState) renderAll(latestState);
  }

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  async function postControl(payload) {
    await fetch("/api/control", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  }

  document.getElementById("btn-toggle-run").addEventListener("click", async () => {
    const running = latestState ? latestState.running : true;
    await postControl({ action: running ? "pause" : "start" });
  });

  document.getElementById("btn-reset").addEventListener("click", async () => {
    selectedAlertId = null;
    await postControl({ action: "reset" });
  });

  document.getElementById("chk-encrypted").addEventListener("change", async (e) => {
    await postControl({ action: "config", encrypted_mode: e.target.checked });
  });

  document.getElementById("rng-rate").addEventListener("input", async (e) => {
    const val = parseFloat(e.target.value);
    document.getElementById("rate-val").textContent = `${val.toFixed(1)}x`;
    await postControl({ action: "config", rate_multiplier: val });
  });

  document.querySelectorAll("[data-inject]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await postControl({ action: "inject", kind: btn.dataset.inject });
    });
  });

  ["filter-severity", "filter-category", "filter-protocol", "filter-engine", "filter-timerange"].forEach((id) => {
    document.getElementById(id).addEventListener("change", () => {
      if (latestState) renderAlerts(latestState.alerts || []);
    });
  });

  // Canvas Charts
  function drawTimeline(timeline) {
    const C = getChartColors();
    const canvas = document.getElementById("canvas-timeline");
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    const pad = { l: 42, r: 42, t: 18, b: 28 };
    const pw = w - pad.l - pad.r;
    const ph = h - pad.t - pad.b;
    const maxPkts = Math.max(15, ...timeline.map((d) => d.packets));

    ctx.strokeStyle = C.GRID;
    ctx.lineWidth = 1;
    ctx.font = '11px "IBM Plex Mono", monospace';
    ctx.fillStyle = C.TEXT;
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (ph * i) / 4;
      ctx.beginPath();
      ctx.moveTo(pad.l, y);
      ctx.lineTo(w - pad.r, y);
      ctx.stroke();
      ctx.fillText(String(Math.round(maxPkts * (1 - i / 4))), 6, y + 4);
    }

    if (!timeline.length) return;
    const stepW = pw / Math.max(20, timeline.length);
    const barW = Math.max(4, stepW * 0.72);

    timeline.forEach((pt, idx) => {
      const x = pad.l + idx * stepW;
      let yBottom = pad.t + ph;
      [
        [pt.normal, C.NORMAL],
        [pt.scan, C.SCAN],
        [pt.dos, C.DOS],
        [pt.suspicious, C.SUSPICIOUS],
      ].forEach(([val, col]) => {
        if (!val) return;
        const bh = (val / maxPkts) * ph;
        ctx.fillStyle = col;
        ctx.fillRect(x, yBottom - bh, barW, bh);
        yBottom -= bh;
      });
    });

    ctx.strokeStyle = C.SCORE;
    ctx.lineWidth = 2;
    ctx.beginPath();
    timeline.forEach((pt, idx) => {
      const x = pad.l + idx * stepW + barW / 2;
      const y = pad.t + ph * (1 - Math.min(1, pt.avg_anomaly_score || 0));
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();

    ctx.fillStyle = C.SCORE;
    ctx.fillText("1.0", w - 34, pad.t + 8);
    ctx.fillText("0.5", w - 34, pad.t + ph / 2 + 4);
    ctx.fillText("0.0", w - 34, pad.t + ph);

    ctx.fillStyle = C.TEXT;
    [0, Math.floor(timeline.length / 2), timeline.length - 1].forEach((i) => {
      if (timeline[i]) {
        const x = pad.l + i * stepW;
        ctx.fillText(timeline[i].ts, Math.min(w - 65, x), h - 8);
      }
    });
  }

  function drawBytesChart(timeline) {
    const C = getChartColors();
    const canvas = document.getElementById("canvas-bytes");
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    const pad = { l: 50, r: 16, t: 18, b: 26 };
    const pw = w - pad.l - pad.r;
    const ph = h - pad.t - pad.b;
    const maxKb = Math.max(4, ...timeline.map((d) => (d.bytes || 0) / 1024));

    ctx.strokeStyle = C.GRID;
    ctx.font = '10.5px "IBM Plex Mono", monospace';
    ctx.fillStyle = C.TEXT;
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (ph * i) / 4;
      ctx.beginPath();
      ctx.moveTo(pad.l, y);
      ctx.lineTo(w - pad.r, y);
      ctx.stroke();
      ctx.fillText(`${(maxKb * (1 - i / 4)).toFixed(0)}K`, 6, y + 4);
    }

    if (!timeline.length) return;
    const stepW = pw / Math.max(12, timeline.length - 1);
    ctx.strokeStyle = C.BYTES;
    ctx.lineWidth = 2;
    ctx.beginPath();
    timeline.forEach((pt, idx) => {
      const x = pad.l + idx * stepW;
      const kb = (pt.bytes || 0) / 1024;
      const y = pad.t + ph * (1 - Math.min(1, kb / maxKb));
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();
  }

  function drawCompare(comp) {
    const C = getChartColors();
    const canvas = document.getElementById("canvas-compare");
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    const sig = comp.signature;
    const ano = comp.anomaly;
    const metrics = [
      ["Precision", sig.precision, ano.precision],
      ["Recall", sig.recall, ano.recall],
      ["F1-Score", sig.f1_score, ano.f1_score],
      ["1 - FPR", 1 - sig.fpr, 1 - ano.fpr],
    ];

    const pad = { l: 42, r: 16, t: 32, b: 36 };
    const pw = w - pad.l - pad.r;
    const ph = h - pad.t - pad.b;

    ctx.strokeStyle = C.GRID;
    ctx.font = '11px "IBM Plex Mono", monospace';
    ctx.fillStyle = C.TEXT;
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (ph * i) / 4;
      ctx.beginPath();
      ctx.moveTo(pad.l, y);
      ctx.lineTo(w - pad.r, y);
      ctx.stroke();
      ctx.fillText(`${100 - i * 25}%`, 4, y + 4);
    }

    ctx.fillStyle = C.SIGNATURE;
    ctx.fillRect(pad.l, 10, 12, 10);
    ctx.fillStyle = C.INK;
    ctx.fillText("Signature", pad.l + 18, 19);
    ctx.fillStyle = C.ANOMALY;
    ctx.fillRect(pad.l + 100, 10, 12, 10);
    ctx.fillStyle = C.INK;
    ctx.fillText("Anomaly", pad.l + 118, 19);

    const groupW = pw / metrics.length;
    const barW = Math.min(32, groupW * 0.3);

    metrics.forEach(([label, sVal, aVal], idx) => {
      const cx = pad.l + idx * groupW + groupW * 0.18;
      const sh = sVal * ph;
      const ah = aVal * ph;

      ctx.fillStyle = C.SIGNATURE;
      ctx.fillRect(cx, pad.t + ph - sh, barW, sh);
      ctx.fillStyle = C.ANOMALY;
      ctx.fillRect(cx + barW + 6, pad.t + ph - ah, barW, ah);

      ctx.fillStyle = C.INK;
      ctx.fillText(`${Math.round(sVal * 100)}%`, cx, pad.t + ph - sh - 5);
      ctx.fillText(`${Math.round(aVal * 100)}%`, cx + barW + 6, pad.t + ph - ah - 5);

      ctx.fillStyle = C.TEXT;
      ctx.fillText(label, cx, h - 12);
    });
  }

  function drawClasses(state) {
    const C = getChartColors();
    const canvas = document.getElementById("canvas-classes");
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    const items = [
      ["Normal", state.truth_counts.NORMAL || 0, C.NORMAL],
      ["Scan", state.truth_counts.SCAN || 0, C.SCAN],
      ["DoS Flood", state.truth_counts.DOS || 0, C.DOS],
      ["Suspicious", state.truth_counts.SUSPICIOUS || 0, C.SUSPICIOUS],
      ["TCP", state.protocol_counts.TCP || 0, C.SIGNATURE],
      ["UDP / ICMP", (state.protocol_counts.UDP || 0) + (state.protocol_counts.ICMP || 0), C.BYTES],
    ];

    const maxVal = Math.max(1, ...items.map((x) => x[1]));
    ctx.font = '11px "IBM Plex Mono", monospace';
    items.forEach(([label, val, col], i) => {
      const y = 14 + i * 30;
      ctx.fillStyle = C.INK;
      ctx.fillText(label, 8, y + 12);
      const barMax = w - 175;
      const bw = Math.max(2, (val / maxVal) * barMax);
      ctx.fillStyle = col;
      ctx.fillRect(102, y, bw, 15);
      ctx.fillStyle = C.TEXT;
      ctx.fillText(String(val), 110 + bw, y + 12);
    });
  }

  function renderRankList(elId, items, suffix = "pkts") {
    const el = document.getElementById(elId);
    if (!items || !items.length) {
      el.innerHTML = '<li class="muted">No data yet</li>';
      return;
    }
    el.innerHTML = items
      .map((it) => `<li><span class="mono">${esc(it.key)}</span><strong class="mono">${esc(it.count)} ${esc(suffix)}</strong></li>`)
      .join("");
  }

  function openInvestigation(alertObj) {
    if (!alertObj) return;
    selectedAlertId = alertObj.alert_id;
    document.getElementById("inv-empty").classList.add("hidden");
    document.getElementById("inv-content").classList.remove("hidden");

    const badge = document.getElementById("inv-badge");
    badge.textContent = alertObj.severity;
    badge.className = `badge b-${esc(alertObj.severity)}`;

    document.getElementById("inv-what").textContent = alertObj.what_detected || alertObj.reason;
    document.getElementById("inv-flow").textContent =
      `${alertObj.src_ip}:${alertObj.src_port} → ${alertObj.dst_ip}:${alertObj.dst_port} (${alertObj.protocol})`;
    document.getElementById("inv-engine").textContent = `${alertObj.engine} · ${alertObj.rule_or_model}`;
    document.getElementById("inv-conf").textContent = `${Math.round((alertObj.confidence || 0) * 100)}% (score ${alertObj.score})`;
    document.getElementById("inv-assess").textContent = alertObj.assessment_type || "DETECTION";
    document.getElementById("inv-reason").textContent = alertObj.reason;

    const featEl = document.getElementById("inv-features");
    const feats = alertObj.contributing_features || [];
    featEl.innerHTML = feats.length
      ? feats
          .map((f) => {
            const z = f.z_score !== undefined ? ` (z=${f.z_score})` : "";
            return `<li class="mono">${esc(f.feature)}: ${esc(f.value)}${esc(z)}</li>`;
          })
          .join("")
      : '<li class="muted">Rule-based match (no statistical vector)</li>';

    const evEl = document.getElementById("inv-evidence");
    const evs = alertObj.evidence || [];
    evEl.innerHTML = evs.length
      ? evs.map((e) => `<li>${esc(e)}</li>`).join("")
      : `<li>${esc(alertObj.reason)}</li>`;

    document.getElementById("inv-action").textContent =
      alertObj.recommended_action || "Review host logs and correlate with adjacent flow activity.";
  }

  function renderAlerts(alerts) {
    currentAlertsPool = alerts || [];
    const sevF = document.getElementById("filter-severity").value;
    const catF = document.getElementById("filter-category").value;
    const proF = document.getElementById("filter-protocol").value;
    const engF = document.getElementById("filter-engine").value;
    const timeF = document.getElementById("filter-timerange").value;
    const nowSec = Date.now() / 1000;

    const filtered = currentAlertsPool.filter((a) => {
      if (sevF !== "ALL" && a.severity !== sevF) return false;
      if (catF !== "ALL" && a.predicted_class !== catF) return false;
      if (proF !== "ALL" && a.protocol !== proF) return false;
      if (engF !== "ALL" && a.engine !== engF) return false;
      if (timeF !== "ALL") {
        const win = parseFloat(timeF);
        if (nowSec - (a.timestamp || 0) > win) return false;
      }
      return true;
    });

    document.getElementById("threat-count-label").textContent = `${filtered.length} events shown`;

    const tbody = document.getElementById("alerts-tbody");
    tbody.innerHTML = filtered
      .slice(0, 50)
      .map((a) => {
        const sel = a.alert_id === selectedAlertId ? " selected-row" : "";
        return `
        <tr class="clickable-row${sel}" data-alert-id="${esc(a.alert_id)}">
          <td class="mono">${esc(fmtEpoch(a.timestamp))}</td>
          <td>${esc(a.what_detected || a.rule_or_model)}</td>
          <td><span class="badge b-${esc(a.severity)}">${esc(a.severity)}</span></td>
          <td><span class="badge b-${esc(a.predicted_class)}">${esc(a.predicted_class)}</span></td>
          <td class="mono">${esc(a.src_ip)}:${esc(a.src_port)} → ${esc(a.dst_ip)}:${esc(a.dst_port)}</td>
          <td class="mono">${esc(a.protocol)}${a.is_encrypted ? " · TLS" : ""}</td>
          <td><span class="badge b-${esc(a.engine)}">${esc(a.engine)}</span></td>
          <td class="mono">${esc(a.score)}</td>
          <td class="mono">${esc(a.assessment_type || "—")}</td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll("tr[data-alert-id]").forEach((row) => {
      row.addEventListener("click", () => {
        const found = currentAlertsPool.find((x) => x.alert_id === row.dataset.alertId);
        if (found) {
          openInvestigation(found);
          renderAlerts(currentAlertsPool);
        }
      });
    });
  }

  function renderFlows(flows) {
    const tbody = document.getElementById("flows-tbody");
    tbody.innerHTML = (flows || [])
      .slice(0, 25)
      .map(
        (f) => `
      <tr>
        <td class="mono">${esc(f.src_ip)}:${esc(f.src_port)} → ${esc(f.dst_ip)}:${esc(f.dst_port)} (${esc(f.protocol)})</td>
        <td class="mono">${esc(f.packet_count)} / ${esc(f.packets_per_sec)}/s</td>
        <td>${f.is_encrypted ? `<span class="badge b-TLS">TLS</span> ${esc(f.tls_sni || "-")}` : "Cleartext"}</td>
        <td class="mono">${esc(f.iat_cv)}</td>
        <td class="mono">${esc(f.syn_ack_ratio)}</td>
        <td><span class="badge b-${esc(f.sig_class || "NORMAL")}">${esc(f.sig_class || "NORMAL")}</span></td>
        <td><span class="badge b-${esc(f.ano_class || "NORMAL")}">${esc(f.ano_class || "NORMAL")} (${esc(f.ano_score)})</span></td>
        <td class="mono">${esc(f.priority || "P4_LOW")}</td>
      </tr>`
      )
      .join("");
  }

  function renderEngineAndHealth(state) {
    const sig = state.engine_status?.signature;
    const ano = state.engine_status?.anomaly;
    const health = state.system_health;

    if (sig) {
      const b = document.getElementById("eng-sig-status");
      b.textContent = sig.status;
      b.className = `badge b-${esc(sig.status)}`;
      document.getElementById("eng-sig-rules").textContent = `${sig.rule_count} documented rules`;
      document.getElementById("eng-sig-hits").textContent = sig.total_detections;
      document.getElementById("eng-sig-fanout").textContent = `${sig.configuration.port_fanout_threshold} ports`;
      document.getElementById("eng-sig-syn").textContent = `${sig.configuration.syn_flood_rate_threshold} SYN/s`;
      document.getElementById("eng-sig-last").textContent = fmtEpoch(sig.last_execution_ts);
    }

    if (ano) {
      const b = document.getElementById("eng-ano-status");
      b.textContent = ano.status;
      b.className = `badge b-${esc(ano.status)}`;
      document.getElementById("eng-ano-model").textContent = ano.model_version;
      document.getElementById("eng-ano-thresh").textContent = ano.configuration.threshold;
      document.getElementById("eng-ano-cfg").textContent =
        `${ano.configuration.n_trees} trees · ψ=${ano.configuration.effective_sample_size}`;
      document.getElementById("eng-ano-hits").textContent = ano.total_detections;
      document.getElementById("eng-ano-last").textContent = fmtEpoch(ano.last_execution_ts);
    }

    if (health) {
      document.getElementById("health-backend").textContent = health.backend_available ? "Available" : "Unavailable";
      document.getElementById("health-state").textContent = health.monitoring_state;
      document.getElementById("health-errors").textContent = health.processing_errors;
      document.getElementById("health-pcap").textContent = health.last_pcap_status;
      document.getElementById("health-last").textContent = fmtEpoch(health.last_analysis_ts);
    }
  }

  function renderAll(state) {
    latestState = state;
    const ov = state.overview || {};
    document.getElementById("btn-toggle-run").textContent = state.running ? "Pause Stream" : "Resume Stream";
    document.getElementById("chk-encrypted").checked = !!state.encrypted_mode;
    document.getElementById("monitoring-pill").textContent = `Monitoring: ${state.running ? "Active" : "Paused"}`;

    document.getElementById("kpi-packets").textContent = state.total_packets.toLocaleString();
    document.getElementById("kpi-bytes").textContent = `${(state.total_bytes / 1024).toFixed(1)} KB processed`;

    document.getElementById("kpi-flows").textContent = (ov.total_flows || 0).toLocaleString();
    document.getElementById("kpi-flows-sub").textContent = `${ov.active_flows || 0} active flows`;

    document.getElementById("kpi-alerts").textContent = (ov.total_alerts || 0).toLocaleString();
    document.getElementById("kpi-correlated-sub").textContent = `${ov.correlated_alerts || 0} correlated`;
    document.getElementById("nav-alert-count").textContent = (ov.total_alerts || 0).toLocaleString();

    document.getElementById("kpi-critical").textContent = (ov.critical_alerts || 0).toLocaleString();
    document.getElementById("kpi-high-risk").textContent = (ov.high_risk_flows || 0).toLocaleString();

    const enc = state.encryption_counts.encrypted || 0;
    const clr = state.encryption_counts.cleartext || 0;
    const encPct = Math.round((enc / Math.max(1, enc + clr)) * 100);
    document.getElementById("kpi-enc-sub").textContent = `${encPct}% TLS encrypted`;

    const bench = state.last_benchmark;
    const sigComp = state.comparison.signature;
    const anoComp = state.comparison.anomaly;
    if (bench) {
      document.getElementById("kpi-det-rate").textContent = `${bench.summary.anomaly_recall_encrypted_pct}%`;
      document.getElementById("kpi-det-sub").textContent = "Benchmark TLS Anomaly Recall";
    } else if (state.comparison.total_evaluated > 0) {
      const joint = Math.max(sigComp.recall, anoComp.recall);
      document.getElementById("kpi-det-rate").textContent = `${Math.round(joint * 100)}%`;
      document.getElementById("kpi-det-sub").textContent = `Sig ${Math.round(sigComp.recall * 100)}% · Ano ${Math.round(anoComp.recall * 100)}%`;
    } else {
      document.getElementById("kpi-det-rate").textContent = "N/A";
      document.getElementById("kpi-det-sub").textContent = "Awaiting benchmark/labels";
    }

    document.getElementById("kpi-mon-status").textContent = state.running ? "ACTIVE" : "PAUSED";
    document.getElementById("kpi-last-ts").textContent = fmtEpoch(ov.last_analysis_ts);
    document.getElementById("kpi-err-sub").textContent = `${state.system_health?.processing_errors || 0} processing errors`;

    document.getElementById("ag-both").textContent = state.comparison.agreement.both_detected;
    document.getElementById("ag-sig").textContent = state.comparison.agreement.signature_only;
    document.getElementById("ag-ano").textContent = state.comparison.agreement.anomaly_only;
    document.getElementById("ag-miss").textContent = state.comparison.agreement.both_missed;

    drawTimeline(state.timeline || []);
    drawBytesChart(state.timeline || []);
    drawCompare(state.comparison);
    drawClasses(state);

    renderRankList("list-top-src", state.analytics?.top_src_ips);
    renderRankList("list-top-dst", state.analytics?.top_dst_ips);
    renderRankList("list-top-ports", state.analytics?.top_dst_ports);

    renderEngineAndHealth(state);
    renderAlerts(state.alerts);
    renderFlows(state.flows);
  }

  // SSE stream
  function connectSSE() {
    const statusEl = document.getElementById("sse-status");
    const evtSource = new EventSource("/api/stream");
    evtSource.onopen = () => {
      statusEl.innerHTML = '<span class="status-dot"></span>SSE Connected';
      statusEl.className = "status-pill status-live";
    };
    evtSource.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data);
        renderAll(data);
      } catch (err) {
        console.error(err);
      }
    };
    evtSource.onerror = () => {
      statusEl.innerHTML = '<span class="status-dot"></span>SSE Reconnecting...';
      statusEl.className = "status-pill status-dead";
    };
  }

  // Benchmark charts
  function drawBenchmarkCharts(res) {
    lastBenchmarkResult = res;
    const C = getChartColors();

    const c1 = document.getElementById("canvas-bench-recall");
    const ctx1 = c1.getContext("2d");
    ctx1.clearRect(0, 0, c1.width, c1.height);

    const groups = [
      ["Cleartext", res.cleartext.signature.recall, res.cleartext.anomaly.recall],
      ["Encrypted TLS", res.encrypted.signature.recall, res.encrypted.anomaly.recall],
    ];
    const pad = { l: 44, r: 20, t: 32, b: 36 };
    const pw = c1.width - pad.l - pad.r;
    const ph = c1.height - pad.t - pad.b;

    ctx1.strokeStyle = C.GRID;
    ctx1.font = '11px "IBM Plex Mono", monospace';
    ctx1.fillStyle = C.TEXT;
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (ph * i) / 4;
      ctx1.beginPath();
      ctx1.moveTo(pad.l, y);
      ctx1.lineTo(c1.width - pad.r, y);
      ctx1.stroke();
      ctx1.fillText(`${100 - i * 25}%`, 6, y + 4);
    }

    ctx1.fillStyle = C.SIGNATURE;
    ctx1.fillRect(pad.l, 10, 12, 10);
    ctx1.fillStyle = C.INK;
    ctx1.fillText("Signature", pad.l + 18, 19);
    ctx1.fillStyle = C.ANOMALY;
    ctx1.fillRect(pad.l + 105, 10, 12, 10);
    ctx1.fillStyle = C.INK;
    ctx1.fillText("Anomaly", pad.l + 123, 19);

    groups.forEach(([lbl, sR, aR], idx) => {
      const gw = pw / 2;
      const x = pad.l + idx * gw + gw * 0.22;
      const bw = 54;
      const sh = sR * ph;
      const ah = aR * ph;
      ctx1.fillStyle = C.SIGNATURE;
      ctx1.fillRect(x, pad.t + ph - sh, bw, sh);
      ctx1.fillStyle = C.ANOMALY;
      ctx1.fillRect(x + bw + 14, pad.t + ph - ah, bw, ah);
      ctx1.fillStyle = C.INK;
      ctx1.fillText(`${(sR * 100).toFixed(1)}%`, x + 6, pad.t + ph - sh - 6);
      ctx1.fillText(`${(aR * 100).toFixed(1)}%`, x + bw + 20, pad.t + ph - ah - 6);
      ctx1.fillStyle = C.TEXT;
      ctx1.fillText(lbl, x + 16, c1.height - 10);
    });

    const c2 = document.getElementById("canvas-bench-classes");
    const ctx2 = c2.getContext("2d");
    ctx2.clearRect(0, 0, c2.width, c2.height);
    const encSig = res.encrypted.signature.per_class_recall;
    const encAno = res.encrypted.anomaly.per_class_recall;
    const classes = ["SCAN", "DOS", "SUSPICIOUS"];

    ctx2.strokeStyle = C.GRID;
    ctx2.font = '11px "IBM Plex Mono", monospace';
    ctx2.fillStyle = C.TEXT;
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (ph * i) / 4;
      ctx2.beginPath();
      ctx2.moveTo(pad.l, y);
      ctx2.lineTo(c2.width - pad.r, y);
      ctx2.stroke();
      ctx2.fillText(`${100 - i * 25}%`, 6, y + 4);
    }

    classes.forEach((cls, idx) => {
      const gw = pw / classes.length;
      const x = pad.l + idx * gw + gw * 0.2;
      const bw = 38;
      const sV = encSig[cls] || 0;
      const aV = encAno[cls] || 0;
      const sh = sV * ph;
      const ah = aV * ph;
      ctx2.fillStyle = C.SIGNATURE;
      ctx2.fillRect(x, pad.t + ph - sh, bw, sh);
      ctx2.fillStyle = C.ANOMALY;
      ctx2.fillRect(x + bw + 10, pad.t + ph - ah, bw, ah);
      ctx2.fillStyle = C.INK;
      ctx2.fillText(`${Math.round(sV * 100)}%`, x + 6, pad.t + ph - sh - 6);
      ctx2.fillText(`${Math.round(aV * 100)}%`, x + bw + 14, pad.t + ph - ah - 6);
      ctx2.fillStyle = C.TEXT;
      ctx2.fillText(cls, x + 16, c2.height - 10);
    });
  }

  document.getElementById("btn-run-benchmark").addEventListener("click", async () => {
    const btn = document.getElementById("btn-run-benchmark");
    const rounds = parseInt(document.getElementById("bench-rounds").value || "18", 10);
    btn.disabled = true;
    btn.textContent = "Running Benchmark...";
    try {
      const resp = await fetch("/api/benchmark", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rounds }),
      });
      const res = await resp.json();
      const s = res.summary;
      document.getElementById("b-sig-drop").textContent = `${s.signature_recall_cleartext_pct}% → ${s.signature_recall_encrypted_pct}%`;
      document.getElementById("b-sig-drop-sub").textContent = `Drop of ${s.signature_recall_drop_pct} pts under TLS`;
      document.getElementById("b-ano-delta").textContent = `${s.anomaly_recall_cleartext_pct}% → ${s.anomaly_recall_encrypted_pct}%`;
      document.getElementById("b-ano-delta-sub").textContent = `Delta ${s.anomaly_recall_delta_pct >= 0 ? "+" : ""}${s.anomaly_recall_delta_pct} pts encrypted`;
      document.getElementById("b-clear-pps").textContent = `${s.cleartext_pps.toLocaleString()} pkt/s`;
      document.getElementById("b-clear-mbps").textContent = `${res.cleartext.throughput_mbps} Mbps (${res.cleartext.elapsed_ms} ms)`;
      document.getElementById("b-enc-pps").textContent = `${s.encrypted_pps.toLocaleString()} pkt/s`;
      document.getElementById("b-enc-mbps").textContent = `${res.encrypted.throughput_mbps} Mbps (${res.encrypted.elapsed_ms} ms)`;

      const rows = [
        ["Cleartext — Signature", res.cleartext.signature],
        ["Cleartext — Anomaly", res.cleartext.anomaly],
        ["Encrypted TLS — Signature", res.encrypted.signature],
        ["Encrypted TLS — Anomaly", res.encrypted.anomaly],
      ];
      document.getElementById("bench-tbody").innerHTML = rows
        .map(
          ([name, m]) => `
        <tr>
          <td><strong>${esc(name)}</strong></td>
          <td>${(m.precision * 100).toFixed(1)}%</td>
          <td>${(m.recall * 100).toFixed(1)}%</td>
          <td>${(m.f1_score * 100).toFixed(1)}%</td>
          <td>${(m.fpr * 100).toFixed(2)}%</td>
          <td class="mono">${m.avg_latency_ms.toFixed(4)}</td>
          <td class="mono">${m.p95_latency_ms.toFixed(4)}</td>
        </tr>`
        )
        .join("");

      drawBenchmarkCharts(res);
    } finally {
      btn.disabled = false;
      btn.textContent = "Run Benchmark";
    }
  });

  // PCAP upload & workspace
  document.getElementById("pcap-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const banner = document.getElementById("pcap-status-banner");
    const maxBytes = 16 * 1024 * 1024;
    if (file.size > maxBytes) {
      banner.textContent = `File "${file.name}" exceeds the 16 MB upload limit.`;
      banner.classList.remove("hidden");
      return;
    }

    banner.textContent = `Analyzing "${file.name}" (${(file.size / 1024).toFixed(1)} KB)...`;
    banner.classList.remove("hidden");

    const buf = await file.arrayBuffer();
    const resp = await fetch("/api/analyze-pcap", {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Filename": file.name.replace(/[^A-Za-z0-9._-]/g, "_"),
      },
      body: buf,
    });
    const data = await resp.json();
    if (data.error) {
      banner.textContent = `PCAP Error: ${data.error}`;
      return;
    }

    banner.classList.add("hidden");
    document.getElementById("pcap-results").classList.remove("hidden");
    document.getElementById("p-pkts").textContent = data.packet_count;
    document.getElementById("p-enc").textContent = data.encrypted_packets;
    document.getElementById("p-flows").textContent = data.flow_count;
    document.getElementById("p-alerts").textContent = data.alerts.length;
    document.getElementById("p-corr").textContent = data.correlated_alerts || 0;
    document.getElementById("p-filename").textContent = data.filename || file.name;

    const ps = data.parse_stats || {};
    document.getElementById("p-parse-diag").textContent =
      ` · ${ps.malformed_packets || 0} malformed · ${ps.unsupported_packets || 0} unsupported · ${ps.truncated_records || 0} truncated`;

    renderRankList("p-top-src", data.analytics?.top_src_ips);
    renderRankList("p-top-dst", data.analytics?.top_dst_ips);
    renderRankList("p-top-ports", data.analytics?.top_dst_ports);

    const tbody = document.getElementById("pcap-alerts-tbody");
    tbody.innerHTML = data.alerts
      .map(
        (a) => `
      <tr class="clickable-row" data-pcap-alert-id="${esc(a.alert_id)}">
        <td><span class="badge b-${esc(a.engine)}">${esc(a.engine)}</span></td>
        <td><span class="badge b-${esc(a.severity)}">${esc(a.severity)}</span></td>
        <td><span class="badge b-${esc(a.predicted_class)}">${esc(a.predicted_class)}</span></td>
        <td class="mono">${esc(a.rule_or_model)}</td>
        <td class="mono">${esc(a.src_ip)} → ${esc(a.dst_ip)}:${esc(a.dst_port)}</td>
        <td>${a.is_encrypted ? '<span class="badge b-TLS">TLS</span>' : "Cleartext"}</td>
        <td>${esc(a.reason)}</td>
      </tr>`
      )
      .join("");

    tbody.querySelectorAll("tr[data-pcap-alert-id]").forEach((row) => {
      row.addEventListener("click", () => {
        const found = data.alerts.find((x) => x.alert_id === row.dataset.pcapAlertId);
        if (found) {
          switchTab("threats");
          openInvestigation(found);
        }
      });
    });
  });

  connectSSE();
})();
