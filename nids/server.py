"""Real-time HTTP + Server-Sent Events (SSE) server for NIDS Sentinel."""

from __future__ import annotations

import json
import logging
import mimetypes
import queue
import re
import threading
import time
from collections import Counter, deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .anomaly_engine import AnomalyDetector
from .benchmark import run_encrypted_benchmark
from .comparator import EngineComparator
from .correlator import correlate_outcomes
from .flow_tracker import FlowTracker
from .models import FlowFeatures, PacketRecord, Severity, TrafficClass
from .pcap_io import encode_ethernet_frame, read_pcap_bytes_with_stats
from .reporting import build_csv_report_bytes, build_json_report_bytes
from .signature_engine import SignatureDetector
from .traffic_generator import TrafficGenerator

logger = logging.getLogger(__name__)

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
MAX_JSON_BODY_BYTES = 65_536
MAX_PCAP_BODY_BYTES = 16 * 1024 * 1024

_MIME_OVERRIDES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".json": "application/json; charset=utf-8",
}


def _safe_filename(name: str, default: str = "capture.pcap") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", (name or "").strip())
    return cleaned[:96] or default


def _top_counts(counter: Counter[Any], limit: int = 6) -> list[dict[str, Any]]:
    return [{"key": str(k), "count": v} for k, v in counter.most_common(limit)]


class LiveNIDSEngine:
    """Thread-safe real-time simulation & packet evaluation coordinator."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.tracker = FlowTracker(window_sec=5.0)
        self.sig_engine = SignatureDetector()
        self.ano_engine = AnomalyDetector()
        self.comparator = EngineComparator()
        self.generator = TrafficGenerator(seed=2026)

        self.running = True
        self.encrypted_mode = False
        self.rate_multiplier = 1.0
        self._sim_ts = time.time()
        self._tick_counter = 0

        self.recent_alerts: deque[dict[str, Any]] = deque(maxlen=150)
        self.recent_flows: dict[str, dict[str, Any]] = {}
        self.timeline: deque[dict[str, Any]] = deque(maxlen=60)
        self.protocol_counts: dict[str, int] = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
        self.encryption_counts: dict[str, int] = {"encrypted": 0, "cleartext": 0}
        self.truth_counts: dict[str, int] = {c.value: 0 for c in TrafficClass}
        self.total_packets = 0
        self.total_bytes = 0
        self.total_alerts = 0
        self.critical_alerts = 0
        self.correlated_alerts = 0
        self.processing_errors = 0
        self.last_analysis_ts: float | None = None
        self.last_pcap_status: str = "NO_CAPTURE_LOADED"
        self.last_pcap_filename: str | None = None
        self._last_pcap_result: dict[str, Any] | None = None
        self._src_ip_counts: Counter[str] = Counter()
        self._dst_ip_counts: Counter[str] = Counter()
        self._dst_port_counts: Counter[int] = Counter()

        self._queued_injections: deque[PacketRecord] = deque()
        self._subscribers: set[queue.Queue[str]] = set()
        self._last_benchmark: dict[str, Any] | None = None

        self._calibrate_baseline()

    def _calibrate_baseline(self) -> None:
        cal_tracker = FlowTracker()
        cal_gen = TrafficGenerator(seed=777)
        flows: list[FlowFeatures] = []
        ts = 1_700_000_000.0
        for i in range(30):
            for pkt in cal_gen.generate_normal_burst(ts, count=9, encrypted=(i % 2 == 0)):
                flows.append(cal_tracker.update(pkt))
            ts += 1.8
        self.ano_engine.fit_flows(flows)

    def subscribe(self) -> queue.Queue[str]:
        q: queue.Queue[str] = queue.Queue(maxsize=32)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: queue.Queue[str]) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def reset(self) -> None:
        with self._lock:
            self.tracker.reset()
            self.sig_engine.reset_stats()
            self.ano_engine.reset_stats()
            self.comparator.reset()
            self.recent_alerts.clear()
            self.recent_flows.clear()
            self.timeline.clear()
            self.protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
            self.encryption_counts = {"encrypted": 0, "cleartext": 0}
            self.truth_counts = {c.value: 0 for c in TrafficClass}
            self.total_packets = 0
            self.total_bytes = 0
            self.total_alerts = 0
            self.critical_alerts = 0
            self.correlated_alerts = 0
            self.processing_errors = 0
            self.last_analysis_ts = None
            self._src_ip_counts.clear()
            self._dst_ip_counts.clear()
            self._dst_port_counts.clear()
            self._queued_injections.clear()
            self._sim_ts = time.time()

    def inject(self, kind: str, encrypted: bool | None = None) -> int:
        with self._lock:
            enc = self.encrypted_mode if encrypted is None else encrypted
            base_ts = max(self._sim_ts, time.time())
            if kind == "scan":
                pkts = self.generator.generate_scan_burst(base_ts, port_count=18, encrypted=enc, stealth_flags=not enc)
            elif kind == "dos":
                pkts = self.generator.generate_dos_burst(base_ts, packet_count=34, encrypted=enc)
            elif kind == "suspicious_beacon":
                pkts = self.generator.generate_suspicious_burst(base_ts, variant="c2_beacon", encrypted=enc)
            elif kind == "suspicious_exfil":
                pkts = self.generator.generate_suspicious_burst(base_ts, variant="exfiltration", encrypted=enc)
            elif kind == "suspicious_exploit":
                pkts = self.generator.generate_suspicious_burst(base_ts, variant="exploit", encrypted=False)
            else:
                pkts = self.generator.generate_normal_burst(base_ts, count=10, encrypted=enc)
            for p in pkts:
                self._queued_injections.append(p)
            return len(pkts)

    def step(self) -> dict[str, Any]:
        """Advance simulation by one 0.5s tick and broadcast snapshot."""
        with self._lock:
            self._tick_counter += 1
            now = time.time()
            self._sim_ts = max(self._sim_ts + 0.5, now)

            batch: list[PacketRecord] = []
            # Drain up to 24 queued injected packets per tick so bursts stream smoothly
            for _ in range(24):
                if self._queued_injections:
                    batch.append(self._queued_injections.popleft())

            if self.running and not batch:
                enc = True if self.encrypted_mode else None
                burst_count = max(4, int(7 * self.rate_multiplier))
                batch.extend(self.generator.generate_normal_burst(self._sim_ts, count=burst_count, encrypted=enc))
                # Periodically mix organic background attacks so real-time charts stay informative
                if self._tick_counter % 14 == 4:
                    batch.extend(self.generator.generate_scan_burst(self._sim_ts + 0.05, port_count=15, encrypted=self.encrypted_mode))
                elif self._tick_counter % 14 == 9:
                    batch.extend(self.generator.generate_dos_burst(self._sim_ts + 0.05, packet_count=26, encrypted=self.encrypted_mode))
                elif self._tick_counter % 14 == 13:
                    var = "c2_beacon" if self.encrypted_mode else ["c2_beacon", "exfiltration", "exploit"][self._tick_counter % 3]
                    batch.extend(self.generator.generate_suspicious_burst(self._sim_ts + 0.05, variant=var, encrypted=self.encrypted_mode))

            tick_classes = {c.value: 0 for c in TrafficClass}
            tick_bytes = 0
            tick_sig_alerts = 0
            tick_ano_alerts = 0
            tick_ano_scores: list[float] = []

            for pkt in batch:
                try:
                    flow = self.tracker.update(pkt)
                    sig_out = self.sig_engine.evaluate(pkt, flow)
                    ano_out = self.ano_engine.evaluate(pkt, flow)
                    corr = correlate_outcomes(pkt, flow, sig_out, ano_out)
                    self.comparator.record(pkt.ground_truth, pkt.is_encrypted, sig_out, ano_out)

                    self.total_packets += 1
                    self.total_bytes += pkt.length
                    self.last_analysis_ts = time.time()
                    tick_bytes += pkt.length
                    self.protocol_counts[pkt.protocol] = self.protocol_counts.get(pkt.protocol, 0) + 1
                    self._src_ip_counts[pkt.src_ip] += 1
                    self._dst_ip_counts[pkt.dst_ip] += 1
                    if pkt.dst_port > 0:
                        self._dst_port_counts[pkt.dst_port] += 1
                    if pkt.is_encrypted:
                        self.encryption_counts["encrypted"] += 1
                    else:
                        self.encryption_counts["cleartext"] += 1

                    label = (
                        pkt.ground_truth.value
                        if pkt.ground_truth is not None
                        else (
                            ano_out.predicted_class.value
                            if ano_out.is_intrusion
                            else sig_out.predicted_class.value
                        )
                    )
                    self.truth_counts[label] = self.truth_counts.get(label, 0) + 1
                    tick_classes[label] = tick_classes.get(label, 0) + 1
                    tick_ano_scores.append(ano_out.score)

                    for al in sig_out.alerts:
                        tick_sig_alerts += 1
                        self.total_alerts += 1
                        if al.severity == Severity.CRITICAL:
                            self.critical_alerts += 1
                        self.recent_alerts.appendleft(al.to_dict())
                    for al in ano_out.alerts:
                        tick_ano_alerts += 1
                        self.total_alerts += 1
                        if al.severity == Severity.CRITICAL:
                            self.critical_alerts += 1
                        self.recent_alerts.appendleft(al.to_dict())
                    if corr.alert is not None:
                        self.correlated_alerts += 1
                        self.total_alerts += 1
                        if corr.alert.severity == Severity.CRITICAL:
                            self.critical_alerts += 1
                        self.recent_alerts.appendleft(corr.alert.to_dict())

                    flow_entry = flow.to_dict()
                    flow_entry["sig_class"] = sig_out.predicted_class.value
                    flow_entry["sig_rules"] = [a.rule_or_model for a in sig_out.alerts]
                    flow_entry["ano_class"] = ano_out.predicted_class.value
                    flow_entry["ano_score"] = round(ano_out.score, 3)
                    flow_entry["assessment"] = corr.status.value
                    flow_entry["priority"] = corr.investigation_priority
                    self.recent_flows[flow.flow_id] = flow_entry
                    if len(self.recent_flows) > 60:
                        oldest_key = next(iter(self.recent_flows))
                        del self.recent_flows[oldest_key]
                except Exception as exc:  # pragma: no cover - defensive runtime guard
                    self.processing_errors += 1
                    logger.warning("Packet processing error in live tick: %s", exc)

            point = {
                "ts": time.strftime("%H:%M:%S"),
                "packets": len(batch),
                "bytes": tick_bytes,
                "normal": tick_classes["NORMAL"],
                "scan": tick_classes["SCAN"],
                "dos": tick_classes["DOS"],
                "suspicious": tick_classes["SUSPICIOUS"],
                "sig_alerts": tick_sig_alerts,
                "ano_alerts": tick_ano_alerts,
                "avg_anomaly_score": round(sum(tick_ano_scores) / len(tick_ano_scores), 3) if tick_ano_scores else 0.0,
            }
            if batch or self.running:
                self.timeline.append(point)

            payload = self.get_state()
            msg = f"data: {json.dumps(payload)}\n\n"
            dead: list[queue.Queue[str]] = []
            for q in self._subscribers:
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._subscribers.discard(q)
            return payload

    def get_health(self) -> dict[str, Any]:
        with self._lock:
            return {
                "backend_available": True,
                "monitoring_state": "ACTIVE" if self.running else "PAUSED",
                "monitoring_mode": "SIMULATION_AND_OFFLINE_PCAP",
                "processing_errors": self.processing_errors,
                "active_flows": self.tracker.active_flow_count,
                "expired_flows": self.tracker.expired_flows,
                "out_of_order_packets": self.tracker.out_of_order_packets,
                "last_analysis_ts": self.last_analysis_ts,
                "last_pcap_status": self.last_pcap_status,
                "last_pcap_filename": self.last_pcap_filename,
                "engines": {
                    "signature": self.sig_engine.get_status(),
                    "anomaly": self.ano_engine.get_status(),
                },
            }

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            flows_list = list(self.recent_flows.values())[-25:][::-1]
            high_risk_flows = sum(
                1 for f in self.recent_flows.values()
                if f.get("sig_class", "NORMAL") != "NORMAL" or f.get("ano_class", "NORMAL") != "NORMAL"
            )
            return {
                "running": self.running,
                "encrypted_mode": self.encrypted_mode,
                "rate_multiplier": self.rate_multiplier,
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "protocol_counts": dict(self.protocol_counts),
                "encryption_counts": dict(self.encryption_counts),
                "truth_counts": dict(self.truth_counts),
                "timeline": list(self.timeline),
                "alerts": list(self.recent_alerts)[:60],
                "flows": flows_list,
                "comparison": self.comparator.snapshot(),
                "rule_hits": dict(self.sig_engine.rule_hits),
                "last_benchmark": self._last_benchmark,
                "overview": {
                    "total_flows": len(self.recent_flows) + self.tracker.expired_flows,
                    "active_flows": self.tracker.active_flow_count,
                    "total_alerts": self.total_alerts,
                    "critical_alerts": self.critical_alerts,
                    "correlated_alerts": self.correlated_alerts,
                    "high_risk_flows": high_risk_flows,
                    "last_analysis_ts": self.last_analysis_ts,
                },
                "analytics": {
                    "top_src_ips": _top_counts(self._src_ip_counts, 6),
                    "top_dst_ips": _top_counts(self._dst_ip_counts, 6),
                    "top_dst_ports": _top_counts(self._dst_port_counts, 8),
                },
                "engine_status": {
                    "signature": self.sig_engine.get_status(),
                    "anomaly": self.ano_engine.get_status(),
                },
                "system_health": self.get_health(),
            }

    def get_live_report_source(self) -> dict[str, Any]:
        with self._lock:
            return {
                "packet_count": self.total_packets,
                "total_bytes": self.total_bytes,
                "encrypted_packets": self.encryption_counts.get("encrypted", 0),
                "flow_count": len(self.recent_flows) + self.tracker.expired_flows,
                "class_counts": dict(self.truth_counts),
                "rule_hits": dict(self.sig_engine.rule_hits),
                "alerts": list(self.recent_alerts),
                "analytics": {
                    "protocol_counts": dict(self.protocol_counts),
                    "top_src_ips": _top_counts(self._src_ip_counts, 10),
                    "top_dst_ips": _top_counts(self._dst_ip_counts, 10),
                    "top_dst_ports": _top_counts(self._dst_port_counts, 10),
                },
            }

    def analyze_pcap(self, raw_bytes: bytes, filename: str = "capture.pcap") -> dict[str, Any]:
        safe_name = _safe_filename(filename)
        try:
            packets, parse_stats = read_pcap_bytes_with_stats(raw_bytes)
        except Exception:
            with self._lock:
                self.last_pcap_status = "PARSE_FAILED"
            raise

        tracker = FlowTracker()
        sig = SignatureDetector()
        ano = AnomalyDetector()
        alerts: list[dict[str, Any]] = []
        flows: dict[str, dict[str, Any]] = {}
        counts = {c.value: 0 for c in TrafficClass}
        proto_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
        src_ips: Counter[str] = Counter()
        dst_ips: Counter[str] = Counter()
        dst_ports: Counter[int] = Counter()
        enc_count = 0
        total_bytes = 0
        correlated_count = 0

        for pkt in packets:
            flow = tracker.update(pkt)
            s_out = sig.evaluate(pkt, flow)
            a_out = ano.evaluate(pkt, flow)
            corr = correlate_outcomes(pkt, flow, s_out, a_out)
            total_bytes += pkt.length
            proto_counts[pkt.protocol] = proto_counts.get(pkt.protocol, 0) + 1
            src_ips[pkt.src_ip] += 1
            dst_ips[pkt.dst_ip] += 1
            if pkt.dst_port > 0:
                dst_ports[pkt.dst_port] += 1
            if pkt.is_encrypted:
                enc_count += 1
            pred = (
                s_out.predicted_class.value
                if s_out.is_intrusion
                else (a_out.predicted_class.value if a_out.is_intrusion else TrafficClass.NORMAL.value)
            )
            counts[pred] = counts.get(pred, 0) + 1
            for al in s_out.alerts + a_out.alerts:
                alerts.append(al.to_dict())
            if corr.alert is not None:
                correlated_count += 1
                alerts.append(corr.alert.to_dict())
            fd = flow.to_dict()
            fd["sig_class"] = s_out.predicted_class.value
            fd["ano_class"] = a_out.predicted_class.value
            fd["ano_score"] = round(a_out.score, 3)
            fd["assessment"] = corr.status.value
            fd["priority"] = corr.investigation_priority
            flows[flow.flow_id] = fd

        result = {
            "filename": safe_name,
            "analyzed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "packet_count": len(packets),
            "total_bytes": total_bytes,
            "encrypted_packets": enc_count,
            "flow_count": len(flows),
            "correlated_alerts": correlated_count,
            "class_counts": counts,
            "rule_hits": dict(sig.rule_hits),
            "parse_stats": parse_stats.to_dict(),
            "analytics": {
                "protocol_counts": proto_counts,
                "top_src_ips": _top_counts(src_ips, 6),
                "top_dst_ips": _top_counts(dst_ips, 6),
                "top_dst_ports": _top_counts(dst_ports, 8),
            },
            "alerts": alerts[:150],
            "flows": list(flows.values())[:80],
        }
        with self._lock:
            self._last_pcap_result = {**result, "alerts": alerts}
            self.last_pcap_filename = safe_name
            self.last_pcap_status = "OK" if parse_stats.malformed_packets == 0 else "OK_WITH_WARNINGS"
        return result

    def run_benchmark(self, rounds: int = 16) -> dict[str, Any]:
        res = run_encrypted_benchmark(rounds=rounds)
        with self._lock:
            self._last_benchmark = res
        return res

    def build_sample_pcap(self) -> bytes:
        import struct
        gen = TrafficGenerator(seed=909)
        pkts = gen.generate_mixed_dataset(rounds=6, encrypted_only=False)
        buf = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for p in pkts:
            frame = encode_ethernet_frame(p)
            ts_s = int(p.timestamp)
            ts_us = int((p.timestamp - ts_s) * 1_000_000)
            buf.extend(struct.pack("<IIII", ts_s, ts_us, len(frame), len(frame)))
            buf.extend(frame)
        return bytes(buf)


def _make_handler(engine: LiveNIDSEngine):
    class NIDSHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; "
                "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'",
            )

        def _send_json(self, data: Any, status: int = 200) -> None:
            body = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self, max_bytes: int = MAX_JSON_BODY_BYTES) -> bytes:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header") from exc
            if length < 0:
                raise ValueError("Negative Content-Length header")
            if length > max_bytes:
                raise OverflowError(f"Request body exceeds maximum allowed size ({max_bytes} bytes)")
            return self.rfile.read(length) if length > 0 else b""

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/api/state":
                self._send_json(engine.get_state())
                return

            if path == "/api/health":
                self._send_json(engine.get_health())
                return

            if path == "/api/rules":
                self._send_json({"rules": engine.sig_engine.get_rule_catalog()})
                return

            if path == "/api/report":
                fmt = (qs.get("format", ["json"])[0] or "json").lower()
                src = engine.get_live_report_source()
                if fmt == "csv":
                    data = build_csv_report_bytes(src)
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/csv; charset=utf-8")
                    self.send_header("Content-Disposition", 'attachment; filename="nids_sentinel_report.csv"')
                else:
                    data = build_json_report_bytes(src, filename="live_session")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Disposition", 'attachment; filename="nids_sentinel_report.json"')
                self.send_header("Content-Length", str(len(data)))
                self._send_security_headers()
                self.end_headers()
                self.wfile.write(data)
                return

            if path == "/api/pcap-report":
                if engine._last_pcap_result is None:
                    self._send_json({"error": "No PCAP analysis has been run yet"}, status=404)
                    return
                fmt = (qs.get("format", ["json"])[0] or "json").lower()
                fname = engine.last_pcap_filename or "capture.pcap"
                if fmt == "csv":
                    data = build_csv_report_bytes(engine._last_pcap_result)
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/csv; charset=utf-8")
                    self.send_header("Content-Disposition", f'attachment; filename="{_safe_filename(fname)}.csv"')
                else:
                    data = build_json_report_bytes(engine._last_pcap_result, filename=fname)
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Disposition", f'attachment; filename="{_safe_filename(fname)}.json"')
                self.send_header("Content-Length", str(len(data)))
                self._send_security_headers()
                self.end_headers()
                self.wfile.write(data)
                return

            if path == "/api/benchmark":
                self._send_json(engine.run_benchmark(rounds=16))
                return

            if path == "/api/sample-pcap":
                data = engine.build_sample_pcap()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
                self.send_header("Content-Disposition", 'attachment; filename="nids_sample.pcap"')
                self.send_header("Content-Length", str(len(data)))
                self._send_security_headers()
                self.end_headers()
                self.wfile.write(data)
                return

            if path == "/api/stream":
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self._send_security_headers()
                self.end_headers()
                q = engine.subscribe()
                try:
                    initial = f"data: {json.dumps(engine.get_state())}\n\n"
                    self.wfile.write(initial.encode("utf-8"))
                    self.wfile.flush()
                    while True:
                        try:
                            msg = q.get(timeout=2.0)
                            self.wfile.write(msg.encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": heartbeat\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                    pass
                finally:
                    engine.unsubscribe(q)
                return

            # Static files from web/
            rel = "index.html" if path == "/" else path.lstrip("/")
            target = (WEB_DIR / rel).resolve()
            if not str(target).startswith(str(WEB_DIR.resolve())) or not target.is_file():
                self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
                return
            ext = target.suffix.lower()
            mime = _MIME_OVERRIDES.get(ext)
            if mime is None:
                guessed, _ = mimetypes.guess_type(str(target))
                mime = f"{guessed or 'application/octet-stream'}; charset=utf-8"
            content = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(content)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(content)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/control":
                try:
                    raw = self._read_body(MAX_JSON_BODY_BYTES)
                    payload = json.loads(raw.decode("utf-8") or "{}")
                except OverflowError as exc:
                    self._send_json({"error": str(exc)}, status=413)
                    return
                except (ValueError, json.JSONDecodeError):
                    self._send_json({"error": "Invalid JSON payload"}, status=400)
                    return

                action = payload.get("action")
                if action == "start":
                    engine.running = True
                elif action == "pause":
                    engine.running = False
                elif action == "reset":
                    engine.reset()
                elif action == "config":
                    if "encrypted_mode" in payload:
                        engine.encrypted_mode = bool(payload["encrypted_mode"])
                    if "rate_multiplier" in payload:
                        try:
                            engine.rate_multiplier = max(0.5, min(4.0, float(payload["rate_multiplier"])))
                        except (TypeError, ValueError):
                            self._send_json({"error": "Invalid rate_multiplier"}, status=400)
                            return
                elif action == "inject":
                    kind = str(payload.get("kind", "normal"))
                    enc = payload.get("encrypted")
                    count = engine.inject(kind, encrypted=enc if isinstance(enc, bool) else None)
                    self._send_json({"status": "ok", "queued_packets": count})
                    return
                else:
                    self._send_json({"error": "Unsupported action"}, status=400)
                    return

                self._send_json({"status": "ok", "state": engine.get_state()})
                return

            if path == "/api/benchmark":
                try:
                    raw = self._read_body(MAX_JSON_BODY_BYTES)
                    payload = json.loads(raw.decode("utf-8") or "{}")
                except OverflowError as exc:
                    self._send_json({"error": str(exc)}, status=413)
                    return
                except (ValueError, json.JSONDecodeError):
                    payload = {}
                try:
                    rounds = max(6, min(40, int(payload.get("rounds", 16))))
                except (TypeError, ValueError):
                    rounds = 16
                self._send_json(engine.run_benchmark(rounds=rounds))
                return

            if path == "/api/analyze-pcap":
                try:
                    raw = self._read_body(MAX_PCAP_BODY_BYTES)
                except OverflowError as exc:
                    self._send_json({"error": str(exc)}, status=413)
                    return
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=400)
                    return
                if not raw:
                    self._send_json({"error": "Empty PCAP payload"}, status=400)
                    return
                fname = self.headers.get("X-Filename", "uploaded.pcap")
                try:
                    result = engine.analyze_pcap(raw, filename=fname)
                    self._send_json(result)
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

    return NIDSHandler


def start_server(host: str = "127.0.0.1", port: int = 8080, open_browser: bool = False) -> None:
    """Start the real-time NIDS web server and background telemetry loop."""
    engine = LiveNIDSEngine()
    stop_event = threading.Event()

    def ticker() -> None:
        while not stop_event.is_set():
            engine.step()
            stop_event.wait(0.5)

    worker = threading.Thread(target=ticker, daemon=True)
    worker.start()

    candidate_ports = [port] + [p for p in (8081, 8088, 8888, 9090, 0) if p != port]
    server: ThreadingHTTPServer | None = None
    last_err: OSError | None = None
    for cand in candidate_ports:
        try:
            server = ThreadingHTTPServer((host, cand), _make_handler(engine))
            break
        except OSError as exc:
            last_err = exc
            if cand == port:
                print(f"[NIDS Sentinel] Port {port} indisponible ({exc}); recherche d'un port libre...")

    if server is None:
        stop_event.set()
        assert last_err is not None
        raise last_err

    actual_port = server.server_address[1]
    url = f"http://{host}:{actual_port}"
    print(f"[NIDS Sentinel] Serveur temps réel démarré sur {url}")
    print("[NIDS Sentinel] Appuyez sur Ctrl+C pour arrêter.")
    if open_browser:
        import webbrowser
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[NIDS Sentinel] Arrêt en cours...")
    finally:
        stop_event.set()
        server.server_close()
