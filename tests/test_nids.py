"""Unit and integration tests for NIDS Sentinel."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen

from nids.anomaly_engine import AnomalyDetector
from nids.benchmark import run_encrypted_benchmark
from nids.flow_tracker import FlowTracker
from nids.models import PacketRecord, TrafficClass
from nids.pcap_io import build_tls_client_hello, parse_tls_record, read_pcap_file, write_pcap_file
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
                headers={"Content-Type": "application/octet-stream"},
                method="POST",
            )
            with urlopen(req_pcap, timeout=5) as resp:
                rep = json.loads(resp.read().decode("utf-8"))
                self.assertGreater(rep["packet_count"], 10)
                self.assertGreater(rep["flow_count"], 1)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
