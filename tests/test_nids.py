"""Unit and integration tests for NIDS Sentinel."""

from __future__ import annotations

import json
import struct
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from nids.anomaly_engine import AnomalyDetector, _extract_vector
from nids.benchmark import run_encrypted_benchmark
from nids.correlator import correlate_outcomes, noisy_or_confidence
from nids.flow_tracker import FlowTracker
from nids.models import AssessmentStatus, PacketRecord, TrafficClass
from nids.pcap_io import (
    build_tls_client_hello,
    parse_ethernet_frame,
    parse_tls_record,
    read_pcap_bytes_with_stats,
    read_pcap_file,
    write_pcap_file,
)
from nids.reporting import build_csv_report_bytes, build_json_report
from nids.server import LiveNIDSEngine, _make_handler
from nids.signature_engine import SignatureDetector
from nids.traffic_generator import TrafficGenerator


class TestPcapAndTLS(unittest.TestCase):
    def test_tls_client_hello_parse(self) -> None:
        ch = build_tls_client_hello("api.example.fr")
        meta = parse_tls_record(ch)
        self.assertIsNotNone(meta)
        assert meta is not None
        self.assertEqual(meta.sni, "api.example.fr")
        self.assertFalse(meta.is_application_data)
        self.assertEqual(len(meta.ja3_hash), 32)
        self.assertGreater(meta.cipher_count, 0)

    def test_pcap_roundtrip(self) -> None:
        gen = TrafficGenerator(seed=101)
        pkts = gen.generate_normal_burst(1_700_000_000.0, count=6, encrypted=True)
        pkts.extend(gen.generate_scan_burst(1_700_000_001.0, port_count=10, encrypted=False))

        with tempfile.TemporaryDirectory() as tmp:
            pcap_path = Path(tmp) / "test.pcap"
            write_pcap_file(pcap_path, pkts)
            loaded = read_pcap_file(pcap_path)

        self.assertEqual(len(loaded), len(pkts))
        tls_pkts = [p for p in loaded if p.tls and p.tls.sni]
        self.assertTrue(len(tls_pkts) >= 1)


class TestDetectionEngines(unittest.TestCase):
    def test_signature_vs_anomaly_on_cleartext_and_encrypted(self) -> None:
        gen = TrafficGenerator(seed=55)
        tracker = FlowTracker()
        sig = SignatureDetector()
        ano = AnomalyDetector()

        # Normal HTTPS should not trigger signatures or false anomalies
        normal_pkts = gen.generate_normal_burst(1_700_000_000.0, count=8, encrypted=True)
        for p in normal_pkts:
            f = tracker.update(p)
            self.assertFalse(sig.evaluate(p, f).is_intrusion)
            self.assertFalse(ano.evaluate(p, f).is_intrusion)

        # Cleartext SQLi / RCE must be caught by Signature engine
        exploit_pkts = gen.generate_suspicious_burst(1_700_000_010.0, variant="exploit", encrypted=False)
        sig_hits = 0
        for p in exploit_pkts:
            f = tracker.update(p)
            if sig.evaluate(p, f).is_intrusion:
                sig_hits += 1
        self.assertEqual(sig_hits, len(exploit_pkts))

        # Encrypted C2 Beaconing over TLS 443 evades payload signatures, caught by Anomaly engine
        beacon_pkts = gen.generate_suspicious_burst(1_700_000_020.0, variant="c2_beacon", encrypted=True)
        sig_beacon_hits = 0
        ano_beacon_hits = 0
        for p in beacon_pkts:
            f = tracker.update(p)
            if sig.evaluate(p, f).is_intrusion:
                sig_beacon_hits += 1
            if ano.evaluate(p, f).is_intrusion:
                ano_beacon_hits += 1
        self.assertEqual(sig_beacon_hits, 0)
        self.assertGreater(ano_beacon_hits, 0)

    def test_scan_and_dos_detection(self) -> None:
        gen = TrafficGenerator(seed=77)
        tracker = FlowTracker()
        sig = SignatureDetector()
        ano = AnomalyDetector()

        scan_pkts = gen.generate_scan_burst(1_700_000_050.0, port_count=16, encrypted=False, stealth_flags=True)
        scan_classes_ano = set()
        scan_classes_sig = set()
        for p in scan_pkts:
            f = tracker.update(p)
            so = sig.evaluate(p, f)
            ao = ano.evaluate(p, f)
            if so.is_intrusion:
                scan_classes_sig.add(so.predicted_class)
            if ao.is_intrusion:
                scan_classes_ano.add(ao.predicted_class)
        self.assertIn(TrafficClass.SCAN, scan_classes_sig)
        self.assertIn(TrafficClass.SCAN, scan_classes_ano)

        dos_pkts = gen.generate_dos_burst(1_700_000_060.0, packet_count=30, encrypted=True)
        dos_hits_ano = 0
        for p in dos_pkts:
            f = tracker.update(p)
            ao = ano.evaluate(p, f)
            if ao.predicted_class == TrafficClass.DOS:
                dos_hits_ano += 1
        self.assertGreater(dos_hits_ano, 15)


class TestEncryptedBenchmark(unittest.TestCase):
    def test_benchmark_metrics_and_encryption_drop(self) -> None:
        res = run_encrypted_benchmark(rounds=9, seed=321)
        s = res["summary"]
        self.assertGreater(s["signature_recall_drop_pct"], 15.0)
        self.assertGreater(res["encrypted"]["anomaly"]["recall"], res["encrypted"]["signature"]["recall"])
        self.assertGreater(s["cleartext_pps"], 0.0)
        self.assertGreater(s["encrypted_pps"], 0.0)


class TestHTTPServerAPI(unittest.TestCase):
    def test_api_endpoints(self) -> None:
        engine = LiveNIDSEngine()
        engine.step()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(engine))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{port}"
            with urlopen(f"{base}/api/state", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                state = json.loads(resp.read().decode("utf-8"))
                self.assertIn("comparison", state)
                self.assertGreater(state["total_packets"], 0)

            req = Request(
                f"{base}/api/control",
                data=json.dumps({"action": "inject", "kind": "scan"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(req, timeout=3) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["status"], "ok")
                self.assertGreater(body["queued_packets"], 0)

            pcap_bytes = engine.build_sample_pcap()
            req_pcap = Request(
                f"{base}/api/analyze-pcap",
                data=pcap_bytes,
                headers={"Content-Type": "application/octet-stream", "X-Filename": "sample.pcap"},
                method="POST",
            )
            with urlopen(req_pcap, timeout=5) as resp:
                rep = json.loads(resp.read().decode("utf-8"))
                self.assertGreater(rep["packet_count"], 10)
                self.assertGreater(rep["flow_count"], 1)
                self.assertIn("parse_stats", rep)
                self.assertIn("analytics", rep)

            # New endpoints: health, rules, reports, favicon
            with urlopen(f"{base}/api/health", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                health = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(health["backend_available"])

            with urlopen(f"{base}/api/rules", timeout=3) as resp:
                rules_data = json.loads(resp.read().decode("utf-8"))
                self.assertGreaterEqual(len(rules_data["rules"]), 10)

            with urlopen(f"{base}/api/pcap-report?format=json", timeout=3) as resp:
                json_rep = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(json_rep["report_metadata"]["source_filename"], "sample.pcap")

            with urlopen(f"{base}/api/pcap-report?format=csv", timeout=3) as resp:
                csv_text = resp.read().decode("utf-8")
                self.assertIn("alert_id,timestamp,engine", csv_text)

            with urlopen(f"{base}/favicon.svg", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn("image/svg+xml", resp.headers.get("Content-Type", ""))

            # Invalid JSON returns 400
            bad_req = Request(
                f"{base}/api/control",
                data=b"{not-json",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(HTTPError) as ctx:
                urlopen(bad_req, timeout=3)
            self.assertEqual(ctx.exception.code, 400)
        finally:
            srv.shutdown()
            srv.server_close()


class TestHardenedParsingAndFlows(unittest.TestCase):
    def test_malformed_and_unsupported_packets(self) -> None:
        # Truncated frame (< 34 bytes)
        self.assertIsNone(parse_ethernet_frame(b"\x00" * 20, 100.0))
        # Negative timestamp
        self.assertIsNone(parse_ethernet_frame(b"\x00" * 60, -1.0))
        # Unsupported ARP frame (0x0806)
        arp_frame = b"\xff" * 12 + struct.pack("!H", 0x0806) + b"\x00" * 28
        self.assertIsNone(parse_ethernet_frame(arp_frame, 100.0))
        # Malformed IPv4 IHL=2 (< 20 bytes)
        bad_ihl = b"\x00" * 12 + struct.pack("!H", 0x0800) + bytes([0x42]) + b"\x00" * 30
        self.assertIsNone(parse_ethernet_frame(bad_ihl, 100.0))

    def test_pcap_parse_stats_handles_truncated_and_arp(self) -> None:
        hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        arp_frame = b"\xff" * 12 + struct.pack("!H", 0x0806) + b"\x00" * 28
        rec_arp = struct.pack("<IIII", 1700000000, 0, len(arp_frame), len(arp_frame)) + arp_frame
        trunc_rec = struct.pack("<IIII", 1700000001, 0, 100, 100) + b"\x00" * 10
        pkts, stats = read_pcap_bytes_with_stats(hdr + rec_arp + trunc_rec)
        self.assertEqual(len(pkts), 0)
        self.assertEqual(stats.unsupported_packets, 1)
        self.assertEqual(stats.truncated_records, 1)

    def test_flow_bidirectional_expiration_and_out_of_order(self) -> None:
        tracker = FlowTracker(flow_timeout_sec=10.0, active_timeout_sec=30.0)
        p1 = PacketRecord(100.0, "10.0.0.1", "10.0.0.2", 50000, 80, "TCP", 60, tcp_flags=0x02)
        p2 = PacketRecord(100.5, "10.0.0.2", "10.0.0.1", 80, 50000, "TCP", 60, tcp_flags=0x12)
        p_ooo = PacketRecord(100.2, "10.0.0.1", "10.0.0.2", 50000, 80, "TCP", 52, tcp_flags=0x10)
        f1 = tracker.update(p1)
        f2 = tracker.update(p2)
        f3 = tracker.update(p_ooo)
        self.assertEqual(f1.flow_id, f2.flow_id)
        self.assertEqual(f3.fwd_packets, 2)
        self.assertEqual(f3.bwd_packets, 1)
        self.assertEqual(tracker.out_of_order_packets, 1)

        # Idle timeout expiration
        p_late = PacketRecord(115.0, "10.0.0.1", "10.0.0.2", 50000, 80, "TCP", 60, tcp_flags=0x02)
        f_late = tracker.update(p_late)
        self.assertEqual(f_late.packet_count, 1)
        self.assertGreaterEqual(tracker.expired_flows, 1)


class TestCorrelationAnomalyAndReports(unittest.TestCase):
    def test_tcp_flags_and_false_positive_resilience(self) -> None:
        tracker = FlowTracker()
        sig = SignatureDetector()
        ano = AnomalyDetector()

        fin_pkt = PacketRecord(100.0, "10.0.0.5", "10.0.0.10", 44444, 22, "TCP", 54, tcp_flags=0x01)
        f = tracker.update(fin_pkt)
        out = sig.evaluate(fin_pkt, f)
        self.assertTrue(any(a.rule_or_model == "SIG-SCAN-FIN" for a in out.alerts))

        # Normal HTTPS flow should not trigger false positives
        gen = TrafficGenerator(seed=123)
        for p in gen.generate_normal_burst(200.0, count=8, encrypted=True):
            fl = tracker.update(p)
            self.assertFalse(sig.evaluate(p, fl).is_intrusion)
            self.assertFalse(ano.evaluate(p, fl).is_intrusion)

    def test_isolation_forest_small_calibration_and_correlation(self) -> None:
        ano = AnomalyDetector(n_trees=12, sample_size=128)
        small_vecs = [_extract_vector(f) for f in []]
        # Fit on fewer vectors than sample_size (20 < 128)
        vecs = [(1.5, 6.0, 0.5, 0.4, 1.0, 1.0, 1.6, 4.5, 0.3, 1.0) for _ in range(20)]
        ano.fit_vectors(vecs)
        self.assertTrue(ano.initialized)
        status = ano.get_status()
        self.assertEqual(status["configuration"]["effective_sample_size"], 20)

        # Noisy-OR correlation
        joint = noisy_or_confidence(0.9, 0.8)
        self.assertAlmostEqual(joint, 0.98, places=4)

        tracker = FlowTracker()
        sig = SignatureDetector()
        pkt = PacketRecord(300.0, "172.16.0.9", "192.168.1.5", 45000, 80, "TCP", 60, tcp_flags=0x29)
        fl = tracker.update(pkt)
        so = sig.evaluate(pkt, fl)
        ao = ano.evaluate(pkt, fl)
        corr = correlate_outcomes(pkt, fl, so, ao)
        self.assertEqual(corr.status, AssessmentStatus.CORRELATED_SUSPICIOUS)
        self.assertIsNotNone(corr.alert)

    def test_report_generation(self) -> None:
        sample = {
            "packet_count": 42,
            "total_bytes": 4096,
            "encrypted_packets": 10,
            "flow_count": 5,
            "class_counts": {"NORMAL": 40, "SCAN": 2},
            "rule_hits": {"SIG-SCAN-XMAS": 2},
            "alerts": [
                {
                    "alert_id": "sig-1234",
                    "timestamp": 1700000000.0,
                    "engine": "SIGNATURE",
                    "assessment_type": "SIGNATURE_MATCH",
                    "severity": "HIGH",
                    "predicted_class": "SCAN",
                    "rule_or_model": "SIG-SCAN-XMAS",
                    "confidence": 0.98,
                    "score": 0.98,
                    "src_ip": "10.0.0.1",
                    "src_port": 40000,
                    "dst_ip": "10.0.0.2",
                    "dst_port": 80,
                    "protocol": "TCP",
                    "is_encrypted": False,
                    "what_detected": "Potential TCP XMAS Stealth Scan",
                    "reason": "XMAS flags",
                    "evidence": ["flags=FIN|PSH|URG"],
                    "recommended_action": "Check source host",
                }
            ],
        }
        rep = build_json_report(sample, filename="test.pcap")
        self.assertEqual(rep["summary"]["total_alerts"], 1)
        self.assertGreater(len(rep["limitations_and_warnings"]), 0)
        csv_bytes = build_csv_report_bytes(sample)
        self.assertIn(b"SIG-SCAN-XMAS", csv_bytes)


if __name__ == "__main__":
    unittest.main()
