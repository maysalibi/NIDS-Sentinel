"""Security report generation (JSON and CSV) from actual NIDS Sentinel analysis results."""

from __future__ import annotations

import csv
import io
import json
import time
from typing import Any

from . import __version__

REPORT_LIMITATIONS: list[str] = [
    "Offline PCAP and simulated telemetry analysis only; NIDS Sentinel is passive (IDS) and does not block traffic (IPS).",
    "Encrypted TLS payloads are not decrypted; detection on encrypted flows relies on handshake metadata (SNI/JA3) and flow statistics.",
    "A signature match or statistical anomaly indicates suspicious behavior requiring analyst verification, not proof of compromise.",
    "Only Ethernet II / IPv4 (with optional 802.1Q VLAN) frames are parsed; IPv6 and non-IP L2 frames are counted as unsupported.",
]


def build_json_report(analysis: dict[str, Any], filename: str = "capture.pcap") -> dict[str, Any]:
    """Build a structured JSON security report from PCAP or live analysis data."""
    alerts = analysis.get("alerts", [])
    sev_counts: dict[str, int] = {}
    cat_counts: dict[str, int] = {}
    eng_counts: dict[str, int] = {}
    for al in alerts:
        sev = str(al.get("severity", "UNKNOWN"))
        cat = str(al.get("predicted_class", "UNKNOWN"))
        eng = str(al.get("engine", "UNKNOWN"))
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        cat_counts[cat] = cat_counts.get(cat, 0) + 1
        eng_counts[eng] = eng_counts.get(eng, 0) + 1

    parse_stats = analysis.get("parse_stats", {})
    warnings = list(REPORT_LIMITATIONS)
    for w in parse_stats.get("warnings", []):
        warnings.append(f"PCAP parse warning: {w}")

    return {
        "report_metadata": {
            "product": "NIDS Sentinel",
            "version": __version__,
            "generated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "generated_at_epoch": round(time.time(), 3),
            "source_filename": filename,
        },
        "summary": {
            "packet_count": analysis.get("packet_count", 0),
            "total_bytes": analysis.get("total_bytes", 0),
            "encrypted_packets": analysis.get("encrypted_packets", 0),
            "flow_count": analysis.get("flow_count", 0),
            "total_alerts": len(alerts),
            "critical_alerts": sev_counts.get("CRITICAL", 0),
            "high_alerts": sev_counts.get("HIGH", 0),
            "class_counts": analysis.get("class_counts", {}),
        },
        "alert_breakdown": {
            "by_severity": sev_counts,
            "by_category": cat_counts,
            "by_engine": eng_counts,
            "rule_hits": analysis.get("rule_hits", {}),
        },
        "traffic_analytics": analysis.get("analytics", {}),
        "parse_diagnostics": parse_stats,
        "alerts": alerts,
        "limitations_and_warnings": warnings,
    }


def build_json_report_bytes(analysis: dict[str, Any], filename: str = "capture.pcap") -> bytes:
    return json.dumps(build_json_report(analysis, filename=filename), indent=2).encode("utf-8")


def build_csv_report_bytes(analysis: dict[str, Any]) -> bytes:
    """Serialize alerts from an analysis result into RFC 4180 CSV bytes."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "alert_id",
        "timestamp",
        "engine",
        "assessment_type",
        "severity",
        "predicted_class",
        "rule_or_model",
        "confidence",
        "score",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "protocol",
        "is_encrypted",
        "what_detected",
        "reason",
        "evidence",
        "recommended_action",
    ])
    for al in analysis.get("alerts", []):
        writer.writerow([
            al.get("alert_id", ""),
            al.get("timestamp", ""),
            al.get("engine", ""),
            al.get("assessment_type", ""),
            al.get("severity", ""),
            al.get("predicted_class", ""),
            al.get("rule_or_model", ""),
            al.get("confidence", ""),
            al.get("score", ""),
            al.get("src_ip", ""),
            al.get("src_port", ""),
            al.get("dst_ip", ""),
            al.get("dst_port", ""),
            al.get("protocol", ""),
            al.get("is_encrypted", False),
            al.get("what_detected", ""),
            al.get("reason", ""),
            " | ".join(al.get("evidence", [])),
            al.get("recommended_action", ""),
        ])
    return buf.getvalue().encode("utf-8")
