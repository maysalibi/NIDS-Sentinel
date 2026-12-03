"""Encrypted vs. Cleartext performance & detection benchmark suite."""

from __future__ import annotations

import time
from typing import Any

from .anomaly_engine import AnomalyDetector
from .comparator import EngineComparator
from .flow_tracker import FlowTracker
from .models import PacketRecord
from .pcap_io import parse_tls_record
from .signature_engine import SignatureDetector
from .traffic_generator import TrafficGenerator


def _evaluate_stream(
    packets: list[PacketRecord],
    sig_engine: SignatureDetector,
    ano_engine: AnomalyDetector,
) -> dict[str, Any]:
    tracker = FlowTracker(window_sec=5.0)
    comparator = EngineComparator()
    sig_engine.reset_stats()

    total_bytes = 0
    t_start = time.perf_counter()
    for pkt in packets:
        total_bytes += pkt.length
        # Re-run TLS parser on encrypted payloads to include real TLS parsing overhead
        if pkt.is_encrypted and pkt.payload and pkt.tls is None:
            pkt.tls = parse_tls_record(pkt.payload)
        flow = tracker.update(pkt)
        sig_out = sig_engine.evaluate(pkt, flow)
        ano_out = ano_engine.evaluate(pkt, flow)
        comparator.record(pkt.ground_truth, pkt.is_encrypted, sig_out, ano_out)
    elapsed_sec = max(1e-6, time.perf_counter() - t_start)

    snap = comparator.snapshot()
    pkt_count = len(packets)
    throughput_pps = pkt_count / elapsed_sec
    throughput_mbps = (total_bytes * 8.0) / (elapsed_sec * 1_000_000.0)

    return {
        "packets": pkt_count,
        "total_bytes": total_bytes,
        "elapsed_ms": round(elapsed_sec * 1000.0, 2),
        "throughput_pps": round(throughput_pps, 1),
        "throughput_mbps": round(throughput_mbps, 2),
        "signature": snap["signature"],
        "anomaly": snap["anomaly"],
        "agreement": snap["agreement"],
        "rule_hits": dict(sig_engine.rule_hits),
    }


def run_encrypted_benchmark(rounds: int = 18, seed: int = 2026) -> dict[str, Any]:
    """Run paired Cleartext vs. Encrypted TLS benchmarks comparing Signature vs. Anomaly engines."""
    gen_clear = TrafficGenerator(seed=seed)
    gen_enc = TrafficGenerator(seed=seed + 1)

    cleartext_pkts = gen_clear.generate_mixed_dataset(rounds=rounds, encrypted_only=False)
    encrypted_pkts = gen_enc.generate_mixed_dataset(rounds=rounds, encrypted_only=True)

    # Calibrate anomaly engine on clean normal baseline flows (both HTTP and HTTPS)
    cal_tracker = FlowTracker()
    cal_gen = TrafficGenerator(seed=seed + 99)
    normal_flows = []
    ts = 1_700_000_000.0
    for i in range(40):
        burst = cal_gen.generate_normal_burst(ts, count=10, encrypted=(i % 2 == 0))
        ts += 2.0
        for p in burst:
            normal_flows.append(cal_tracker.update(p))

    sig_engine = SignatureDetector()
    ano_engine = AnomalyDetector()
    ano_engine.fit_flows(normal_flows)

    clear_res = _evaluate_stream(cleartext_pkts, sig_engine, ano_engine)
    enc_res = _evaluate_stream(encrypted_pkts, sig_engine, ano_engine)

    sig_recall_drop = round(
        (clear_res["signature"]["recall"] - enc_res["signature"]["recall"]) * 100.0, 2
    )
    ano_recall_delta = round(
        (enc_res["anomaly"]["recall"] - clear_res["anomaly"]["recall"]) * 100.0, 2
    )

    return {
        "rounds": rounds,
        "cleartext": clear_res,
        "encrypted": enc_res,
        "summary": {
            "signature_recall_cleartext_pct": round(clear_res["signature"]["recall"] * 100.0, 1),
            "signature_recall_encrypted_pct": round(enc_res["signature"]["recall"] * 100.0, 1),
            "signature_recall_drop_pct": sig_recall_drop,
            "anomaly_recall_cleartext_pct": round(clear_res["anomaly"]["recall"] * 100.0, 1),
            "anomaly_recall_encrypted_pct": round(enc_res["anomaly"]["recall"] * 100.0, 1),
            "anomaly_recall_delta_pct": ano_recall_delta,
            "cleartext_pps": clear_res["throughput_pps"],
            "encrypted_pps": enc_res["throughput_pps"],
        },
    }
