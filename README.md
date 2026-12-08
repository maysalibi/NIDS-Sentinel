# NIDS Sentinel — Intelligent Network Intrusion Detection System

**NIDS Sentinel** is a pure-Python, zero-dependency Network Intrusion Detection System (NIDS) designed for cybersecurity research and university-level technical defense. It combines **deterministic Signature/DPI detection** with **unsupervised Machine Learning (Isolation Forest) + Z-score behavioral anomaly detection** and **Noisy-OR alert correlation**, with a focus on **TLS-encrypted traffic resilience** and **analyst explainability**.

---

## 1. Problem Statement & Project Objectives

Modern network traffic is predominantly encrypted (TLS 1.2/1.3). Traditional Deep Packet Inspection (DPI) engines lose visibility when application payloads are encrypted, causing signature recall to drop sharply.

**Objectives:**
1. Parse standard `libpcap` captures (Ethernet II / 802.1Q / IPv4 / TCP / UDP / ICMP) safely without crashing on malformed or truncated frames.
2. Reconstruct bidirectional 5-tuple network flows and compute sliding-window host behavioral features resilient to payload encryption.
3. Compare **Signature Detection** and **Unsupervised Anomaly Detection** side-by-side on equivalent cleartext and TLS-encrypted traffic.
4. Correlate findings with a mathematically justified confidence model (**Noisy-OR**) and present analyst-ready explanations, evidence, and exportable reports (JSON/CSV).

---

## 2. Conceptual Foundations

| Distinction | Explanation |
|---|---|
| **IDS vs. IPS** | An **IDS** (Intrusion Detection System) passively monitors traffic and raises alerts. An **IPS** (Intrusion Prevention System) sits inline and actively drops/blocks packets. **NIDS Sentinel is a passive IDS** and does not block traffic. |
| **NIDS vs. HIDS** | A **NIDS** inspects network packets and flows on the wire/PCAP. A **HIDS** (Host-based IDS) monitors OS logs, processes, and file integrity on endpoints. |
| **Signature vs. Anomaly Detection** | **Signature detection** matches known byte patterns, TCP flag anomalies, or IOCs (low false positives for known threats, blind to zero-days and encrypted payloads). **Anomaly detection** models normal baselines and flags statistical/behavioral deviations (resilient to encryption and novel patterns, higher risk of false positives on unusual benign traffic). |
| **Supervised vs. Unsupervised Learning** | **Supervised** models require labeled attack/benign datasets and struggle with unseen attack classes. **Unsupervised** models (such as **Isolation Forest**) learn from unlabeled/normal baseline data and isolate outliers without needing attack labels. |
| **Anomaly vs. Confirmed Intrusion** | A statistical anomaly or signature match is an **indicator of suspicious activity**, not proof of a successful compromise. Analyst triage and host-level verification are required. |
| **Detection Accuracy vs. Real-World Effectiveness** | High accuracy on synthetic or balanced benchmarks does not guarantee operational effectiveness: base-rate fallacy (high FPR under rare attacks), concept drift, adversarial evasion, and encrypted/tunneled payloads all impact real-world deployments. |

---

## 3. System Architecture

```mermaid
flowchart LR
    A["PCAP File / Simulated Stream"] --> B["L2-L4 + TLS Parser (pcap_io.py)"]
    B --> C["Bidirectional FlowTracker (flow_tracker.py)"]
    C --> D["Signature Engine (signature_engine.py)"]
    C --> E["Anomaly Engine: Isolation Forest + Z-Score (anomaly_engine.py)"]
    D --> F["Noisy-OR Correlator (correlator.py)"]
    E --> F
    F --> G["Reporting & JSON/CSV Export (reporting.py)"]
    F --> H["HTTP + SSE Server (server.py)"]
    H --> I["Web Security Console (web/)"]
```

---

## 4. Packet Processing Pipeline (`nids/pcap_io.py`)

- Supports little-endian and big-endian `libpcap` with microsecond (`0xA1B2C3D4`, `0xD4C3B2A1`) and nanosecond (`0xA1B23C4D`, `0x4D3CB2A1`) timestamps.
- Parses **Ethernet II** (`0x0800`), **802.1Q / QinQ VLAN** (`0x8100`, `0x88A8`), **IPv4** (validating `IHL >= 20` and clamping payload to `total_len` to strip Ethernet trailer padding), **TCP** (validating `data_offset >= 20`), **UDP**, and **ICMP**.
- Malformed headers, negative/non-finite timestamps, truncated EOF records, and oversized records (`> 256 KiB`) are safely counted in `PcapParseStats` without crashing.
- **TLS Metadata Extraction**: Parses TLS Record Layer (`0x16` Handshake ClientHello, `0x17` Application Data), filters GREASE values, extracts **SNI** (Server Name Indication), cipher/extension counts, and computes a simplified **JA3** MD5 fingerprint.

---

## 5. Bidirectional Flow Tracking (`nids/flow_tracker.py`)

- **Canonical 5-Tuple**: Orders `(src_ip, src_port)` and `(dst_ip, dst_port)` lexicographically so forward and reverse packets map to the same bidirectional flow.
- **Timeouts & Memory Bounds**: Enforces both idle timeout (`60s`), active timeout (`300s`), bounded `deque(maxlen=256)` buffers, and periodic eviction (`max_flows=10000`) plus stale host-window cleanup.
- **Out-of-Order Handling**: Detects packets with `timestamp < flow.last_time` without injecting artificial `0.0` inter-arrival times (IATs).
- **Extracted Features**: `packets_per_sec`, `bytes_per_sec`, `avg_packet_size`, `std_packet_size`, `syn_ack_ratio`, `upload_download_ratio`, `iat_mean`, `iat_cv` (low CV indicates periodic C2 beaconing), Shannon `payload_entropy`, and sliding-window (`5s`) host features (`host_unique_dst_ports`, `host_unique_dst_ips`, `host_packet_rate`, `host_syn_rate`).

---

## 6. Signature Detection Engine (`nids/signature_engine.py`)

Evaluates:
- **TCP Flag Scans**: `SIG-SCAN-XMAS` (`FIN+PSH+URG`), `SIG-SCAN-NULL` (no flags, empty payload), `SIG-SCAN-FIN` (`FIN` without `ACK`).
- **Volumetric & Fan-Out**: `SIG-SCAN-FANOUT` (`>= 12` unique dst ports), `SIG-SCAN-ICMP` (`>= 10` unique dst IPs), `SIG-DOS-SYNFLOOD` (`host_syn_rate >= 55/s` & `syn_ack_ratio >= 4.0`), `SIG-DOS-UDPFLOOD` (`>= 75 pkt/s`).
- **IOCs**: Known backdoor ports (`SIG-PORT-IOC`), malicious TLS SNI (`SIG-TLS-SNI`), malicious JA3 (`SIG-TLS-JA3`).
- **Cleartext DPI**: `SIG-SQLI-001`, `SIG-RCE-002`, `SIG-TRAV-003`, `SIG-C2-004`, `SIG-SCAN-005`, `SIG-DOS-006` (automatically bypassed on opaque encrypted TLS Application Data).

Every rule is documented in `STRUCTURAL_RULE_CATALOG` and `DEFAULT_PAYLOAD_RULES` (exposed via `GET /api/rules`) with rationale, known limitations, and recommended analyst action.

---

## 7. Anomaly Detection Mathematics (`nids/anomaly_engine.py`)

### Feature Engineering (10 Dimensions)
`[log1p(pps), log1p(bps), min(20, syn_ack_ratio), min(30, upload_download_ratio), min(60, unique_dst_ports), min(60, unique_dst_ips), log1p(host_pkt_rate), payload_entropy, avg_pkt_size/1500, min(3, iat_cv)]`

### Isolation Forest (Liu et al., 2008)
An ensemble of $T = 24$ binary isolation trees built on subsamples of size $\psi = \min(128, n)$. For a query vector $x$ with average path length $E(h(x))$:
$$s(x, \psi) = 2^{-\frac{E(h(x))}{c(\psi)}}, \quad c(\psi) = 2\left(\ln(\psi - 1) + \gamma\right) - \frac{2(\psi - 1)}{\psi}$$
where $\gamma \approx 0.5772156649$. Scores near $1.0$ indicate short paths (outliers); scores near $0.5$ indicate normal baseline points.

### Z-Score & Explainability
For each feature $i$, the signed Z-score $z_i = \frac{x_i - \mu_i}{\sigma_i}$ (with floor $\sigma_i \ge 0.15$) measures deviation from the calibrated normal baseline. The top 3 contributing features by $|z_i|$ are attached to every anomaly alert.

---

## 8. Detection Correlation (`nids/correlator.py`)

When both engines flag the same packet/flow, independent confidences $p_{\text{sig}}$ and $p_{\text{ano}}$ are combined using **Noisy-OR**:
$$P_{\text{corr}} = 1 - (1 - p_{\text{sig}})(1 - p_{\text{ano}})$$
The correlator explicitly distinguishes `SIGNATURE_MATCH`, `STATISTICAL_ANOMALY`, `CORRELATED_SUSPICIOUS`, and `BENIGN`.

---

## 9. Benchmark Methodology & Performance Metrics

The benchmark (`nids/benchmark.py`) generates paired cleartext and TLS-encrypted datasets across `NORMAL`, `SCAN`, `DOS`, and `SUSPICIOUS` classes, calibrates the Isolation Forest on clean normal HTTP/HTTPS flows, and measures Precision, Recall, F1-Score, FPR, throughput (`pkt/s`, `Mbps`), and average/p95 latency.

Observed run (`python run_nids.py benchmark --rounds 12`):
- **Cleartext**: Signature Recall `49.8%` vs. Anomaly Recall `71.6%` (`9275.4 pkt/s`)
- **Encrypted TLS**: Signature Recall drops to `8.8%` (`-41.0 pts`) while Anomaly Recall remains `82.5%` (`8666.4 pkt/s`, `0.00%` FPR on the synthetic baseline).

---

## 10. Security & Limitations

- **API Hardening**: Enforces body size limits (`64 KiB` JSON, `16 MiB` PCAP), `Content-Length` validation, filename sanitization, security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `CSP`), and HTML escaping in the UI.
- **Limitations**:
  - Offline PCAP & simulated telemetry only (no raw-socket live NIC capture).
  - Passive detection only (no packet dropping/blocking).
  - Encrypted TLS payloads are not decrypted; detection relies on handshake metadata and flow statistics.
  - IPv4 Ethernet only (IPv6 and non-IP L2 frames are counted as unsupported).
  - No built-in user authentication (intended for local/lab deployment on `127.0.0.1`).

---

## 11. Installation, Execution & Testing (PowerShell)

```powershell
# 1. Run the full unit & integration test suite (12 tests)
python -m unittest discover -s tests -v

# 2. Start the web dashboard (http://127.0.0.1:8080)
python run_nids.py serve --port 8080 --open

# 3. Run the Cleartext vs. TLS Encrypted benchmark
python run_nids.py benchmark --rounds 18

# 4. Generate and analyze a sample PCAP file
python run_nids.py generate-pcap --out sample.pcap --rounds 10
python run_nids.py analyze --pcap sample.pcap
```
