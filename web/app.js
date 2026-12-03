(() => {
  "use strict";

  const COLORS = {
    NORMAL: "#6b9080",
    SCAN: "#d99a2b",
    DOS: "#c8553d",
    SUSPICIOUS: "#8a7fb0",
    SCORE: "#7aa6c2",
    SIGNATURE: "#7aa6c2",
    ANOMALY: "#d99a2b",
    GRID: "#2e3235",
    TEXT: "#8d9094",
    LIGHT: "#e4e1da",
  };

  let latestState = null;

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // Tab navigation
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
      if (latestState) renderAll(latestState);
    });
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

  document.getElementById("filter-engine").addEventListener("change", () => {
    if (latestState) renderAlerts(latestState.alerts);
  });

  // Canvas helpers
  function drawTimeline(timeline) {
    const canvas = document.getElementById("canvas-timeline");
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    const pad = { l: 42, r: 42, t: 18, b: 28 };
    const pw = w - pad.l - pad.r;
    const ph = h - pad.t - pad.b;

    const maxPkts = Math.max(15, ...timeline.map((d) => d.packets));

    // Grid
    ctx.strokeStyle = COLORS.GRID;
    ctx.lineWidth = 1;
    ctx.font = '11px "IBM Plex Mono", monospace';
    ctx.fillStyle = COLORS.TEXT;
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (ph * i) / 4;
      ctx.beginPath();
      ctx.moveTo(pad.l, y);
      ctx.lineTo(w - pad.r, y);
      ctx.stroke();
      const label = Math.round(maxPkts * (1 - i / 4));
      ctx.fillText(String(label), 8, y + 4);
    }

    if (!timeline.length) return;
    const stepW = pw / Math.max(20, timeline.length);
    const barW = Math.max(4, stepW * 0.72);

    timeline.forEach((pt, idx) => {
      const x = pad.l + idx * stepW;
      let yBottom = pad.t + ph;
      const segments = [
        [pt.normal, COLORS.NORMAL],
        [pt.scan, COLORS.SCAN],
        [pt.dos, COLORS.DOS],
        [pt.suspicious, COLORS.SUSPICIOUS],
      ];
      segments.forEach(([val, col]) => {
        if (!val) return;
        const bh = (val / maxPkts) * ph;
        ctx.fillStyle = col;
        ctx.fillRect(x, yBottom - bh, barW, bh);
        yBottom -= bh;
      });
    });

    // Anomaly score overlay curve (0..1)
    ctx.strokeStyle = COLORS.SCORE;
    ctx.lineWidth = 2;
    ctx.beginPath();
    timeline.forEach((pt, idx) => {
      const x = pad.l + idx * stepW + barW / 2;
      const y = pad.t + ph * (1 - Math.min(1, pt.avg_anomaly_score || 0));
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();

    // Right axis labels for anomaly score
    ctx.fillStyle = COLORS.SCORE;
    ctx.fillText("1.0", w - 34, pad.t + 8);
    ctx.fillText("0.5", w - 34, pad.t + ph / 2 + 4);
    ctx.fillText("0.0", w - 34, pad.t + ph);

    // X timestamps
    ctx.fillStyle = COLORS.TEXT;
    [0, Math.floor(timeline.length / 2), timeline.length - 1].forEach((i) => {
      if (timeline[i]) {
        const x = pad.l + i * stepW;
        ctx.fillText(timeline[i].ts, Math.min(w - 65, x), h - 8);
      }
    });
  }

  function drawCompare(comp) {
    const canvas = document.getElementById("canvas-compare");
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    const sig = comp.signature;
    const ano = comp.anomaly;
    const metrics = [
      ["Précision", sig.precision, ano.precision],
      ["Rappel", sig.recall, ano.recall],
      ["F1-Score", sig.f1_score, ano.f1_score],
      ["1 - FPR", 1 - sig.fpr, 1 - ano.fpr],
    ];

    const pad = { l: 42, r: 16, t: 32, b: 36 };
    const pw = w - pad.l - pad.r;
    const ph = h - pad.t - pad.b;

    ctx.strokeStyle = COLORS.GRID;
    ctx.font = '11px "IBM Plex Mono", monospace';
    ctx.fillStyle = COLORS.TEXT;
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (ph * i) / 4;
      ctx.beginPath();
      ctx.moveTo(pad.l, y);
      ctx.lineTo(w - pad.r, y);
      ctx.stroke();
      ctx.fillText(`${100 - i * 25}%`, 4, y + 4);
    }

    // Legend
    ctx.fillStyle = COLORS.SIGNATURE;
    ctx.fillRect(pad.l, 10, 12, 10);
    ctx.fillStyle = COLORS.LIGHT;
    ctx.fillText("Signatures", pad.l + 18, 19);
    ctx.fillStyle = COLORS.ANOMALY;
    ctx.fillRect(pad.l + 100, 10, 12, 10);
    ctx.fillStyle = COLORS.LIGHT;
    ctx.fillText("Anomalies", pad.l + 118, 19);

    const groupW = pw / metrics.length;
    const barW = Math.min(34, groupW * 0.3);

    metrics.forEach(([label, sVal, aVal], idx) => {
      const cx = pad.l + idx * groupW + groupW * 0.18;
      const sh = sVal * ph;
      const ah = aVal * ph;

      ctx.fillStyle = COLORS.SIGNATURE;
      ctx.fillRect(cx, pad.t + ph - sh, barW, sh);
      ctx.fillStyle = COLORS.ANOMALY;
      ctx.fillRect(cx + barW + 6, pad.t + ph - ah, barW, ah);

      ctx.fillStyle = COLORS.LIGHT;
      ctx.fillText(`${Math.round(sVal * 100)}%`, cx, pad.t + ph - sh - 5);
      ctx.fillText(`${Math.round(aVal * 100)}%`, cx + barW + 6, pad.t + ph - ah - 5);

      ctx.fillStyle = COLORS.TEXT;
      ctx.fillText(label, cx, h - 12);
    });
  }

  function drawClasses(state) {
    const canvas = document.getElementById("canvas-classes");
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    const items = [
      ["Normal", state.truth_counts.NORMAL || 0, COLORS.NORMAL],
      ["Scan Ports", state.truth_counts.SCAN || 0, COLORS.SCAN],
      ["DoS Flood", state.truth_counts.DOS || 0, COLORS.DOS],
      ["Suspect / C2", state.truth_counts.SUSPICIOUS || 0, COLORS.SUSPICIOUS],
      ["TCP", state.protocol_counts.TCP || 0, COLORS.SCORE],
      ["UDP / ICMP", (state.protocol_counts.UDP || 0) + (state.protocol_counts.ICMP || 0), COLORS.TEXT],
    ];

    const maxVal = Math.max(1, ...items.map((x) => x[1]));
    ctx.font = '11px "IBM Plex Mono", monospace';
    items.forEach(([label, val, col], i) => {
      const y = 18 + i * 31;
      ctx.fillStyle = COLORS.LIGHT;
      ctx.fillText(label, 8, y + 12);
      const barMax = w - 180;
      const bw = Math.max(2, (val / maxVal) * barMax);
      ctx.fillStyle = col;
      ctx.fillRect(110, y, bw, 16);
      ctx.fillStyle = COLORS.TEXT;
      ctx.fillText(String(val), 118 + bw, y + 12);
    });
  }

  function renderAlerts(alerts) {
    const filter = document.getElementById("filter-engine").value;
    const filtered = (alerts || []).filter((a) => filter === "ALL" || a.engine === filter);
    const tbody = document.getElementById("alerts-tbody");
    tbody.innerHTML = filtered
      .slice(0, 30)
      .map(
        (a) => `
      <tr>
        <td><span class="badge b-${esc(a.engine)}">${esc(a.engine)}</span></td>
        <td><span class="badge b-${esc(a.predicted_class)}">${esc(a.predicted_class)}</span></td>
        <td class="mono">${esc(a.rule_or_model)}</td>
        <td class="mono">${esc(a.src_ip)} → ${esc(a.dst_ip)}:${esc(a.dst_port)}</td>
        <td>${a.is_encrypted ? '<span class="badge b-TLS">TLS</span>' : "Clair"}</td>
        <td>${esc(a.reason)}</td>
      </tr>`
      )
      .join("");
  }

  function renderFlows(flows) {
    const tbody = document.getElementById("flows-tbody");
    tbody.innerHTML = (flows || [])
      .slice(0, 25)
      .map(
        (f) => `
      <tr>
        <td class="mono">${esc(f.src_ip)}:${esc(f.src_port)} → ${esc(f.dst_ip)}:${esc(f.dst_port)} (${esc(f.protocol)})</td>
        <td>${esc(f.packet_count)} / ${esc(f.packets_per_sec)}/s</td>
        <td>${f.is_encrypted ? `<span class="badge b-TLS">TLS</span> ${esc(f.tls_sni || "-")}` : "Clair"}</td>
        <td class="mono">${esc(f.iat_cv)}</td>
        <td><span class="badge b-${esc(f.sig_class || "NORMAL")}">${esc(f.sig_class || "NORMAL")}</span></td>
        <td><span class="badge b-${esc(f.ano_class || "NORMAL")}">${esc(f.ano_class || "NORMAL")} (${esc(f.ano_score)})</span></td>
      </tr>`
      )
      .join("");
  }

  function renderAll(state) {
    latestState = state;
    document.getElementById("btn-toggle-run").textContent = state.running ? "Pause" : "Reprendre";
    document.getElementById("chk-encrypted").checked = !!state.encrypted_mode;

    document.getElementById("kpi-packets").textContent = state.total_packets.toLocaleString("fr-FR");
    document.getElementById("kpi-bytes").textContent = `${(state.total_bytes / 1024).toFixed(1)} Ko traités`;

    const enc = state.encryption_counts.encrypted || 0;
    const clr = state.encryption_counts.cleartext || 0;
    const tot = Math.max(1, enc + clr);
    document.getElementById("kpi-enc-pct").textContent = `${Math.round((enc / tot) * 100)}%`;
    document.getElementById("kpi-enc-sub").textContent = `${enc} chiffrés / ${clr} en clair`;

    const sig = state.comparison.signature;
    const ano = state.comparison.anomaly;
    document.getElementById("kpi-sig-f1").textContent = `${Math.round(sig.recall * 100)}% / ${Math.round(sig.f1_score * 100)}%`;
    document.getElementById("kpi-sig-sub").textContent = `FPR: ${(sig.fpr * 100).toFixed(1)}% • Latence: ${sig.avg_latency_ms.toFixed(3)} ms`;
    document.getElementById("kpi-ano-f1").textContent = `${Math.round(ano.recall * 100)}% / ${Math.round(ano.f1_score * 100)}%`;
    document.getElementById("kpi-ano-sub").textContent = `FPR: ${(ano.fpr * 100).toFixed(1)}% • Latence: ${ano.avg_latency_ms.toFixed(3)} ms`;

    document.getElementById("ag-both").textContent = state.comparison.agreement.both_detected;
    document.getElementById("ag-sig").textContent = state.comparison.agreement.signature_only;
    document.getElementById("ag-ano").textContent = state.comparison.agreement.anomaly_only;
    document.getElementById("ag-miss").textContent = state.comparison.agreement.both_missed;

    drawTimeline(state.timeline || []);
    drawCompare(state.comparison);
    drawClasses(state);
    renderAlerts(state.alerts);
    renderFlows(state.flows);
  }

  // SSE stream
  function connectSSE() {
    const statusEl = document.getElementById("sse-status");
    const evtSource = new EventSource("/api/stream");
    evtSource.onopen = () => {
      statusEl.textContent = "● Flux SSE actif";
      statusEl.className = "pill pill-live";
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
      statusEl.textContent = "● Reconnexion SSE...";
      statusEl.className = "pill pill-dead";
    };
  }

  // Encrypted benchmark runner
  function drawBenchmarkCharts(res) {
    // 1. Recall Cleartext vs Encrypted
    const c1 = document.getElementById("canvas-bench-recall");
    const ctx1 = c1.getContext("2d");
    ctx1.clearRect(0, 0, c1.width, c1.height);

    const groups = [
      ["Trafic en Clair", res.cleartext.signature.recall, res.cleartext.anomaly.recall],
      ["Trafic Chiffré (TLS)", res.encrypted.signature.recall, res.encrypted.anomaly.recall],
    ];
    const pad = { l: 44, r: 20, t: 32, b: 36 };
    const pw = c1.width - pad.l - pad.r;
    const ph = c1.height - pad.t - pad.b;

    ctx1.strokeStyle = COLORS.GRID;
    ctx1.font = "11px sans-serif";
    ctx1.fillStyle = COLORS.TEXT;
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (ph * i) / 4;
      ctx1.beginPath();
      ctx1.moveTo(pad.l, y);
      ctx1.lineTo(c1.width - pad.r, y);
      ctx1.stroke();
      ctx1.fillText(`${100 - i * 25}%`, 6, y + 4);
    }
    ctx1.fillStyle = COLORS.SIGNATURE;
    ctx1.fillRect(pad.l, 10, 12, 10);
    ctx1.fillStyle = COLORS.LIGHT;
    ctx1.fillText("Signatures", pad.l + 18, 19);
    ctx1.fillStyle = COLORS.ANOMALY;
    ctx1.fillRect(pad.l + 105, 10, 12, 10);
    ctx1.fillStyle = COLORS.LIGHT;
    ctx1.fillText("Anomalies", pad.l + 123, 19);

    groups.forEach(([lbl, sR, aR], idx) => {
      const gw = pw / 2;
      const x = pad.l + idx * gw + gw * 0.22;
      const bw = 54;
      const sh = sR * ph;
      const ah = aR * ph;
      ctx1.fillStyle = COLORS.SIGNATURE;
      ctx1.fillRect(x, pad.t + ph - sh, bw, sh);
      ctx1.fillStyle = COLORS.ANOMALY;
      ctx1.fillRect(x + bw + 14, pad.t + ph - ah, bw, ah);
      ctx1.fillStyle = COLORS.LIGHT;
      ctx1.fillText(`${(sR * 100).toFixed(1)}%`, x + 8, pad.t + ph - sh - 6);
      ctx1.fillText(`${(aR * 100).toFixed(1)}%`, x + bw + 22, pad.t + ph - ah - 6);
      ctx1.fillStyle = COLORS.TEXT;
      ctx1.fillText(lbl, x + 12, c1.height - 10);
    });

    // 2. Per-class recall in Encrypted traffic
    const c2 = document.getElementById("canvas-bench-classes");
    const ctx2 = c2.getContext("2d");
    ctx2.clearRect(0, 0, c2.width, c2.height);
    const encSig = res.encrypted.signature.per_class_recall;
    const encAno = res.encrypted.anomaly.per_class_recall;
    const classes = ["SCAN", "DOS", "SUSPICIOUS"];

    ctx2.strokeStyle = COLORS.GRID;
    ctx2.font = "11px sans-serif";
    ctx2.fillStyle = COLORS.TEXT;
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
      ctx2.fillStyle = COLORS.SIGNATURE;
      ctx2.fillRect(x, pad.t + ph - sh, bw, sh);
      ctx2.fillStyle = COLORS.ANOMALY;
      ctx2.fillRect(x + bw + 10, pad.t + ph - ah, bw, ah);
      ctx2.fillStyle = COLORS.LIGHT;
      ctx2.fillText(`${Math.round(sV * 100)}%`, x + 6, pad.t + ph - sh - 6);
      ctx2.fillText(`${Math.round(aV * 100)}%`, x + bw + 14, pad.t + ph - ah - 6);
      ctx2.fillStyle = COLORS.TEXT;
      ctx2.fillText(cls, x + 18, c2.height - 10);
    });
  }

  document.getElementById("btn-run-benchmark").addEventListener("click", async () => {
    const btn = document.getElementById("btn-run-benchmark");
    const rounds = parseInt(document.getElementById("bench-rounds").value || "18", 10);
    btn.disabled = true;
    btn.textContent = "Exécution en cours...";
    try {
      const resp = await fetch("/api/benchmark", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rounds }),
      });
      const res = await resp.json();
      const s = res.summary;
      document.getElementById("b-sig-drop").textContent = `${s.signature_recall_cleartext_pct}% → ${s.signature_recall_encrypted_pct}%`;
      document.getElementById("b-sig-drop-sub").textContent = `Chute de ${s.signature_recall_drop_pct} pts sous chiffrement TLS`;
      document.getElementById("b-ano-delta").textContent = `${s.anomaly_recall_cleartext_pct}% → ${s.anomaly_recall_encrypted_pct}%`;
      document.getElementById("b-ano-delta-sub").textContent = `Variation ${s.anomaly_recall_delta_pct >= 0 ? "+" : ""}${s.anomaly_recall_delta_pct} pts en chiffré`;
      document.getElementById("b-clear-pps").textContent = `${s.cleartext_pps.toLocaleString("fr-FR")} pkt/s`;
      document.getElementById("b-clear-mbps").textContent = `${res.cleartext.throughput_mbps} Mbps (${res.cleartext.elapsed_ms} ms)`;
      document.getElementById("b-enc-pps").textContent = `${s.encrypted_pps.toLocaleString("fr-FR")} pkt/s`;
      document.getElementById("b-enc-mbps").textContent = `${res.encrypted.throughput_mbps} Mbps (${res.encrypted.elapsed_ms} ms)`;

      const rows = [
        ["Clair — Signatures", res.cleartext.signature],
        ["Clair — Anomalies", res.cleartext.anomaly],
        ["Chiffré TLS — Signatures", res.encrypted.signature],
        ["Chiffré TLS — Anomalies", res.encrypted.anomaly],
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
      btn.textContent = "Lancer le Benchmark";
    }
  });

  // PCAP upload
  document.getElementById("pcap-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const buf = await file.arrayBuffer();
    const resp = await fetch("/api/analyze-pcap", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: buf,
    });
    const data = await resp.json();
    if (data.error) {
      alert(`Erreur PCAP : ${data.error}`);
      return;
    }
    document.getElementById("pcap-results").classList.remove("hidden");
    document.getElementById("p-pkts").textContent = data.packet_count;
    document.getElementById("p-enc").textContent = data.encrypted_packets;
    document.getElementById("p-flows").textContent = data.flow_count;
    document.getElementById("p-alerts").textContent = data.alerts.length;
    document.getElementById("pcap-alerts-tbody").innerHTML = data.alerts
      .map(
        (a) => `
      <tr>
        <td><span class="badge b-${esc(a.engine)}">${esc(a.engine)}</span></td>
        <td><span class="badge b-${esc(a.predicted_class)}">${esc(a.predicted_class)}</span></td>
        <td class="mono">${esc(a.rule_or_model)}</td>
        <td class="mono">${esc(a.src_ip)} → ${esc(a.dst_ip)}:${esc(a.dst_port)}</td>
        <td>${a.is_encrypted ? '<span class="badge b-TLS">TLS</span>' : "Clair"}</td>
        <td>${esc(a.reason)}</td>
      </tr>`
      )
      .join("");
  });

  connectSSE();
})();
