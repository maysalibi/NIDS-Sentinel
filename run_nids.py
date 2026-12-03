"""CLI entry point for NIDS Sentinel."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from nids.anomaly_engine import AnomalyDetector
from nids.benchmark import run_encrypted_benchmark
from nids.flow_tracker import FlowTracker
from nids.models import TrafficClass
from nids.pcap_io import read_pcap_file, write_pcap_file
from nids.server import start_server
from nids.signature_engine import SignatureDetector
from nids.traffic_generator import TrafficGenerator


def cmd_serve(args: argparse.Namespace) -> None:
    start_server(host=args.host, port=args.port, open_browser=args.open)


def cmd_benchmark(args: argparse.Namespace) -> None:
    res = run_encrypted_benchmark(rounds=args.rounds)
    if args.json:
        print(json.dumps(res, indent=2))
        return

    s = res["summary"]
    print("=== NIDS Sentinel — Benchmark Trafic en Clair vs Trafic Chiffre (TLS) ===")
    print(f"Tours: {res['rounds']} | Clair: {res['cleartext']['packets']} pkts ({s['cleartext_pps']} pkt/s) | Chiffre: {res['encrypted']['packets']} pkts ({s['encrypted_pps']} pkt/s)")
    print("-" * 78)
    print(f"{'Configuration':<28} {'Prec.':>8} {'Rappel':>8} {'F1':>8} {'FPR':>8} {'Lat(ms)':>10}")
    print("-" * 78)
    rows = [
        ("Clair - Signatures", res["cleartext"]["signature"]),
        ("Clair - Anomalies", res["cleartext"]["anomaly"]),
        ("Chiffre TLS - Signatures", res["encrypted"]["signature"]),
        ("Chiffre TLS - Anomalies", res["encrypted"]["anomaly"]),
    ]
    for label, m in rows:
        print(
            f"{label:<28} {m['precision']*100:7.1f}% {m['recall']*100:7.1f}% "
            f"{m['f1_score']*100:7.1f}% {m['fpr']*100:7.2f}% {m['avg_latency_ms']:10.4f}"
        )
    print("-" * 78)
    print(
        f"Impact du chiffrement TLS -> Signatures: {s['signature_recall_cleartext_pct']}% -> {s['signature_recall_encrypted_pct']}% "
        f"(-{s['signature_recall_drop_pct']} pts)"
    )
    print(
        f"Resilience par metadonnees -> Anomalies: {s['anomaly_recall_cleartext_pct']}% -> {s['anomaly_recall_encrypted_pct']}% "
        f"({s['anomaly_recall_delta_pct']:+} pts)"
    )


def cmd_analyze(args: argparse.Namespace) -> None:
    packets = read_pcap_file(args.pcap)
    tracker = FlowTracker()
    sig = SignatureDetector()
    ano = AnomalyDetector()

    sig_alerts = []
    ano_alerts = []
    class_counts = {c.value: 0 for c in TrafficClass}
    enc_count = 0

    for pkt in packets:
        flow = tracker.update(pkt)
        s_out = sig.evaluate(pkt, flow)
        a_out = ano.evaluate(pkt, flow)
        if pkt.is_encrypted:
            enc_count += 1
        pred = (
            s_out.predicted_class.value
            if s_out.is_intrusion
            else (a_out.predicted_class.value if a_out.is_intrusion else TrafficClass.NORMAL.value)
        )
        class_counts[pred] = class_counts.get(pred, 0) + 1
        sig_alerts.extend(a.to_dict() for a in s_out.alerts)
        ano_alerts.extend(a.to_dict() for a in a_out.alerts)

    report = {
        "pcap": str(Path(args.pcap).resolve()),
        "packet_count": len(packets),
        "encrypted_packets": enc_count,
        "class_counts": class_counts,
        "signature_alerts_count": len(sig_alerts),
        "anomaly_alerts_count": len(ano_alerts),
        "rule_hits": sig.rule_hits,
        "sample_alerts": (sig_alerts + ano_alerts)[:20],
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"PCAP: {report['pcap']}")
        print(f"Paquets: {report['packet_count']} (TLS chiffres: {report['encrypted_packets']})")
        print(f"Repartition: {report['class_counts']}")
        print(f"Alertes Signatures: {report['signature_alerts_count']} | Alertes Anomalies: {report['anomaly_alerts_count']}")
        for al in report["sample_alerts"][:10]:
            print(f"  [{al['engine']}] {al['predicted_class']} {al['rule_or_model']} {al['src_ip']}->{al['dst_ip']}:{al['dst_port']} ({al['reason']})")


def cmd_generate_pcap(args: argparse.Namespace) -> None:
    gen = TrafficGenerator(seed=2026)
    enc = True if args.encrypted else None
    pkts = gen.generate_mixed_dataset(rounds=args.rounds, encrypted_only=enc)
    out = write_pcap_file(args.out, pkts)
    print(f"PCAP genere: {out} ({len(pkts)} paquets)")


def main() -> None:
    parser = argparse.ArgumentParser(description="NIDS Sentinel - Detection d'intrusion reseau")
    sub = parser.add_subparsers(dest="command", required=True)

    p_srv = sub.add_parser("serve", help="Demarrer le tableau de bord temps reel")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8080)
    p_srv.add_argument("--open", action="store_true", help="Ouvrir le navigateur")
    p_srv.set_defaults(func=cmd_serve)

    p_bench = sub.add_parser("benchmark", help="Tester les performances en trafic clair vs chiffre")
    p_bench.add_argument("--rounds", type=int, default=18)
    p_bench.add_argument("--json", action="store_true")
    p_bench.set_defaults(func=cmd_benchmark)

    p_ana = sub.add_parser("analyze", help="Analyser un fichier .pcap")
    p_ana.add_argument("--pcap", required=True)
    p_ana.add_argument("--json", action="store_true")
    p_ana.set_defaults(func=cmd_analyze)

    p_gen = sub.add_parser("generate-pcap", help="Generer un fichier .pcap multi-classes")
    p_gen.add_argument("--out", default="sample_traffic.pcap")
    p_gen.add_argument("--rounds", type=int, default=10)
    p_gen.add_argument("--encrypted", action="store_true")
    p_gen.set_defaults(func=cmd_generate_pcap)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
