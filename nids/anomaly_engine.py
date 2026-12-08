"""Behavioral & ML Anomaly Detection Engine (Isolation Forest + Z-Score + Metadata Heuristics)."""

from __future__ import annotations

import logging
import math
import random
import time
import uuid
from dataclasses import dataclass
from typing import Any

from .models import (
    AssessmentStatus,
    DetectionAlert,
    EngineOutcome,
    EngineType,
    FlowFeatures,
    PacketRecord,
    Severity,
    TrafficClass,
)

logger = logging.getLogger(__name__)

FEATURE_NAMES: tuple[str, ...] = (
    "log_packets_per_sec",
    "log_bytes_per_sec",
    "syn_ack_ratio",
    "upload_download_ratio",
    "host_unique_dst_ports",
    "host_unique_dst_ips",
    "log_host_packet_rate",
    "payload_entropy",
    "norm_avg_packet_size",
    "iat_cv",
)


def _c_factor(n: int) -> float:
    """Average path length of unsuccessful search in a BST (Isolation Forest normalization)."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + 0.5772156649) - (2.0 * (n - 1) / n)


@dataclass(slots=True)
class _ITreeNode:
    split_idx: int = -1
    split_val: float = 0.0
    size: int = 0
    left: _ITreeNode | None = None
    right: _ITreeNode | None = None


def _build_itree(
    rows: list[tuple[float, ...]],
    depth: int,
    max_depth: int,
    rng: random.Random,
) -> _ITreeNode:
    n = len(rows)
    if depth >= max_depth or n <= 1:
        return _ITreeNode(size=n)

    dim = len(rows[0])
    # Pick a feature with non-zero variance
    indices = list(range(dim))
    rng.shuffle(indices)
    for idx in indices:
        col = [r[idx] for r in rows]
        lo, hi = min(col), max(col)
        if hi - lo > 1e-9:
            split_val = rng.uniform(lo, hi)
            left_rows = [r for r in rows if r[idx] < split_val]
            right_rows = [r for r in rows if r[idx] >= split_val]
            if left_rows and right_rows:
                return _ITreeNode(
                    split_idx=idx,
                    split_val=split_val,
                    size=n,
                    left=_build_itree(left_rows, depth + 1, max_depth, rng),
                    right=_build_itree(right_rows, depth + 1, max_depth, rng),
                )
    return _ITreeNode(size=n)


def _path_length(node: _ITreeNode, vec: tuple[float, ...], depth: int) -> float:
    if node.split_idx == -1:
        return depth + _c_factor(node.size)
    if vec[node.split_idx] < node.split_val:
        assert node.left is not None
        return _path_length(node.left, vec, depth + 1)
    assert node.right is not None
    return _path_length(node.right, vec, depth + 1)


def _extract_vector(flow: FlowFeatures) -> tuple[float, ...]:
    """Extract normalized numerical feature vector resilient to payload encryption."""
    return (
        math.log1p(max(0.0, flow.packets_per_sec)),
        math.log1p(max(0.0, flow.bytes_per_sec)),
        min(20.0, flow.syn_ack_ratio),
        min(30.0, flow.upload_download_ratio),
        float(min(60, flow.host_unique_dst_ports)),
        float(min(60, flow.host_unique_dst_ips)),
        math.log1p(max(0.0, flow.host_packet_rate)),
        flow.payload_entropy,
        flow.avg_packet_size / 1500.0,
        min(3.0, flow.iat_cv),
    )


def _default_baseline_vectors(seed: int = 42) -> list[tuple[float, ...]]:
    """Synthesize representative normal baseline flow vectors for initial calibration."""
    rng = random.Random(seed)
    vectors: list[tuple[float, ...]] = []
    for _ in range(240):
        # Mix of normal HTTP, HTTPS, DNS, SSH flows
        kind = rng.random()
        if kind < 0.65:  # Normal HTTP / HTTPS web session
            pps = rng.uniform(2.0, 22.0)
            bps = pps * rng.uniform(250.0, 1100.0)
            syn_ack = rng.uniform(0.1, 1.1)
            ul_dl = rng.uniform(0.08, 0.9)
            u_ports = rng.randint(1, 3)
            u_ips = rng.randint(1, 3)
            h_rate = rng.uniform(2.0, 28.0)
            entropy = rng.uniform(3.8, 7.9) if rng.random() < 0.5 else rng.uniform(3.5, 5.6)
            pkt_size = rng.uniform(180.0, 1250.0)
            iat_cv = rng.uniform(0.45, 1.6)
        elif kind < 0.85:  # Normal DNS / UDP query-response
            pps = rng.uniform(1.0, 10.0)
            bps = pps * rng.uniform(70.0, 220.0)
            syn_ack = 0.0
            ul_dl = rng.uniform(0.3, 1.2)
            u_ports = 1
            u_ips = rng.randint(1, 2)
            h_rate = rng.uniform(1.0, 12.0)
            entropy = rng.uniform(3.0, 5.5)
            pkt_size = rng.uniform(60.0, 200.0)
            iat_cv = rng.uniform(0.5, 1.5)
        else:  # Normal interactive SSH / API session
            pps = rng.uniform(1.5, 15.0)
            bps = pps * rng.uniform(100.0, 600.0)
            syn_ack = rng.uniform(0.1, 1.0)
            ul_dl = rng.uniform(0.2, 1.8)
            u_ports = rng.randint(1, 2)
            u_ips = 1
            h_rate = rng.uniform(1.5, 18.0)
            entropy = rng.uniform(6.5, 7.95)
            pkt_size = rng.uniform(80.0, 550.0)
            iat_cv = rng.uniform(0.5, 1.8)

        vectors.append((
            math.log1p(pps),
            math.log1p(bps),
            syn_ack,
            ul_dl,
            float(u_ports),
            float(u_ips),
            math.log1p(h_rate),
            entropy,
            pkt_size / 1500.0,
            iat_cv,
        ))
    return vectors


class AnomalyDetector:
    """Unsupervised Isolation Forest + statistical & behavioral metadata anomaly engine."""

    MODEL_VERSION = "IFOREST-BEHAVIORAL-V1.1"

    def __init__(
        self,
        n_trees: int = 24,
        sample_size: int = 128,
        threshold: float = 0.57,
        seed: int = 42,
    ) -> None:
        self.n_trees = n_trees
        self.sample_size = sample_size
        self.threshold = threshold
        self.seed = seed
        self._rng = random.Random(seed)
        self._trees: list[_ITreeNode] = []
        self._means: list[float] = []
        self._stds: list[float] = []
        self._effective_sample_size: int = sample_size
        self.calibration_samples: int = 0
        self.last_fit_ts: float | None = None
        self.last_execution_ts: float | None = None
        self.total_detections: int = 0
        self.initialized: bool = False
        self.init_error: str | None = None
        try:
            self.fit_vectors(_default_baseline_vectors(seed))
        except Exception as exc:  # pragma: no cover - defensive fallback
            self.initialized = False
            self.init_error = str(exc)
            logger.exception("Failed to initialize AnomalyDetector: %s", exc)

    def reset_stats(self) -> None:
        self.total_detections = 0
        self.last_execution_ts = None

    def get_status(self) -> dict[str, Any]:
        return {
            "engine": "ANOMALY",
            "status": "OPERATIONAL" if self.initialized and self._trees else "FAILED",
            "initialized": self.initialized,
            "init_error": self.init_error,
            "model_version": self.MODEL_VERSION,
            "total_detections": self.total_detections,
            "last_execution_ts": self.last_execution_ts,
            "last_fit_ts": self.last_fit_ts,
            "configuration": {
                "n_trees": self.n_trees,
                "sample_size": self.sample_size,
                "effective_sample_size": self._effective_sample_size,
                "threshold": self.threshold,
                "seed": self.seed,
                "calibration_samples": self.calibration_samples,
                "feature_count": len(FEATURE_NAMES),
            },
        }

    def fit_flows(self, normal_flows: list[FlowFeatures]) -> None:
        """Calibrate Isolation Forest and Z-score stats on verified normal flows."""
        vectors = [_extract_vector(f) for f in normal_flows]
        if len(vectors) < 16:
            vectors.extend(_default_baseline_vectors(self.seed))
        self.fit_vectors(vectors)

    def fit_vectors(self, vectors: list[tuple[float, ...]]) -> None:
        if not vectors:
            raise ValueError("Cannot fit Isolation Forest on empty vector list")
        dim = len(vectors[0])
        n = len(vectors)
        means = [sum(v[i] for v in vectors) / n for i in range(dim)]
        stds = [
            max(0.15, math.sqrt(sum((v[i] - means[i]) ** 2 for v in vectors) / n))
            for i in range(dim)
        ]
        self._means = means
        self._stds = stds
        self._effective_sample_size = min(self.sample_size, n)

        max_depth = math.ceil(math.log2(max(2, self._effective_sample_size)))
        self._trees = []
        for _ in range(self.n_trees):
            sub = self._rng.sample(vectors, self._effective_sample_size)
            self._trees.append(_build_itree(sub, 0, max_depth, self._rng))

        self.calibration_samples = n
        self.last_fit_ts = time.time()
        self.initialized = True
        self.init_error = None

    def isolation_score(self, vec: tuple[float, ...]) -> float:
        """Return Isolation Forest anomaly score in [0.0, 1.0]."""
        if not self._trees:
            return 0.0
        avg_path = sum(_path_length(tree, vec, 0) for tree in self._trees) / len(self._trees)
        cn = _c_factor(self._effective_sample_size)
        if cn <= 0:
            return 0.0
        return 2.0 ** (-avg_path / cn)

    def _feature_zscores(self, vec: tuple[float, ...]) -> list[tuple[str, float, float]]:
        """Return (feature_name, raw_value, signed_zscore) for all features."""
        if not self._means or not self._stds:
            return []
        out: list[tuple[str, float, float]] = []
        for i, name in enumerate(FEATURE_NAMES):
            z = (vec[i] - self._means[i]) / self._stds[i]
            out.append((name, vec[i], z))
        return out

    def _max_zscore(self, vec: tuple[float, ...]) -> float:
        # Focus Z-score on rate, fan-out, asymmetry, and syn/ack features (indices 0..6)
        if not self._means or not self._stds:
            return 0.0
        return max(abs(vec[i] - self._means[i]) / self._stds[i] for i in range(7))

    def evaluate(self, pkt: PacketRecord, flow: FlowFeatures) -> EngineOutcome:
        t0 = time.perf_counter()
        self.last_execution_ts = time.time()
        vec = _extract_vector(flow)
        if_score = self.isolation_score(vec)
        z_max = self._max_zscore(vec)

        reasons: list[str] = []
        evidence: list[str] = []
        candidate_class = TrafficClass.NORMAL
        behavioral_boost = 0.0

        # 1. Scan behavior (metadata-only: works even on encrypted probes)
        if flow.host_unique_dst_ports >= 6 or flow.host_unique_dst_ips >= 6:
            candidate_class = TrafficClass.SCAN
            behavioral_boost = max(behavioral_boost, min(0.45, 0.16 + 0.025 * max(flow.host_unique_dst_ports, flow.host_unique_dst_ips)))
            reasons.append(
                f"Abnormal host fan-out ({flow.host_unique_dst_ports} dst ports, {flow.host_unique_dst_ips} dst IPs)"
            )
            evidence.append(f"Unique dst ports={flow.host_unique_dst_ports}, unique dst IPs={flow.host_unique_dst_ips}")
        elif pkt.protocol == "TCP" and ((pkt.tcp_flags & 0x29) == 0x29 or (pkt.tcp_flags == 0 and len(pkt.payload) == 0)):
            candidate_class = TrafficClass.SCAN
            behavioral_boost = max(behavioral_boost, 0.35)
            reasons.append(f"Unusual TCP flag combination ({pkt.flags_str()})")
            evidence.append(f"TCP flags={pkt.flags_str()} (0x{pkt.tcp_flags:02x})")

        # 2. DoS behavior (volumetric rate / SYN-ACK imbalance — works on TLS & cleartext floods)
        if (
            flow.host_packet_rate >= 42.0
            or (flow.packet_count >= 8 and (flow.packets_per_sec >= 40.0 or flow.bytes_per_sec >= 120_000.0))
            or (flow.syn_ack_ratio >= 3.5 and flow.syn_count >= 5)
        ):
            if candidate_class == TrafficClass.NORMAL or flow.host_packet_rate >= 42.0 or flow.packets_per_sec >= 45.0:
                candidate_class = TrafficClass.DOS
            behavioral_boost = max(behavioral_boost, min(0.48, 0.22 + 0.04 * math.log1p(flow.host_packet_rate)))
            reasons.append(
                f"Volumetric spike / asymmetry ({flow.packets_per_sec:.1f} pkt/s, host rate {flow.host_packet_rate:.1f}/s)"
            )
            evidence.append(
                f"Flow rate={flow.packets_per_sec:.1f} pkt/s, host rate={flow.host_packet_rate:.1f} pkt/s, SYN/ACK={flow.syn_ack_ratio:.2f}"
            )

        # 3. Suspicious behavioral patterns (encryption-resilient metadata!)
        # 3a. Periodic C2 Beaconing (low IAT coefficient of variation over >= 4 packets)
        if flow.packet_count >= 4 and flow.iat_mean >= 0.04 and flow.iat_cv <= 0.22:
            if candidate_class == TrafficClass.NORMAL:
                candidate_class = TrafficClass.SUSPICIOUS
            behavioral_boost = max(behavioral_boost, 0.36)
            reasons.append(
                f"Periodic beaconing cadence detected (IAT={flow.iat_mean:.2f}s, CV={flow.iat_cv:.2f})"
            )
            evidence.append(f"IAT mean={flow.iat_mean:.3f}s, IAT CV={flow.iat_cv:.3f} (low jitter)")

        # 3b. Data Exfiltration (strong upload asymmetry + substantial outbound volume)
        if flow.upload_download_ratio >= 5.0 and flow.fwd_bytes >= 2200:
            if candidate_class == TrafficClass.NORMAL:
                candidate_class = TrafficClass.SUSPICIOUS
            behavioral_boost = max(behavioral_boost, 0.36)
            reasons.append(
                f"Outbound data asymmetry (upload/download ratio={flow.upload_download_ratio:.1f}, {flow.fwd_bytes} B sent)"
            )
            evidence.append(f"Upload/download ratio={flow.upload_download_ratio:.2f}, fwd_bytes={flow.fwd_bytes}")

        # 3c. Anomalous TLS / unusual encrypted port / high entropy non-TLS cleartext tunnel
        if flow.is_encrypted and pkt.tls and not pkt.tls.is_application_data:
            if not pkt.tls.sni and pkt.dst_port == 443:
                if candidate_class == TrafficClass.NORMAL:
                    candidate_class = TrafficClass.SUSPICIOUS
                behavioral_boost = max(behavioral_boost, 0.26)
                reasons.append("TLS ClientHello on port 443 without SNI extension")
                evidence.append("Missing SNI on TCP/443 ClientHello")
            elif pkt.tls.cipher_count > 0 and pkt.tls.cipher_count <= 2:
                if candidate_class == TrafficClass.NORMAL:
                    candidate_class = TrafficClass.SUSPICIOUS
                behavioral_boost = max(behavioral_boost, 0.24)
                reasons.append(f"Minimalist TLS cipher profile ({pkt.tls.cipher_count} suites)")
                evidence.append(f"TLS cipher_count={pkt.tls.cipher_count}")

        if not flow.is_encrypted and flow.payload_entropy >= 7.2 and flow.byte_count >= 600:
            if candidate_class == TrafficClass.NORMAL:
                candidate_class = TrafficClass.SUSPICIOUS
            behavioral_boost = max(behavioral_boost, 0.28)
            reasons.append(f"High payload entropy outside TLS ({flow.payload_entropy:.2f} bits/byte)")
            evidence.append(f"Payload Shannon entropy={flow.payload_entropy:.2f} bits/byte")

        # Combine Isolation Forest score, Z-score pressure, and behavioral signals
        z_component = min(0.30, max(0.0, (z_max - 2.3) * 0.06))
        combined_score = min(1.0, 0.62 * if_score + 0.38 * min(1.0, behavioral_boost + z_component + 0.25 * if_score))

        is_anomaly = combined_score >= self.threshold or behavioral_boost >= 0.34
        if is_anomaly and candidate_class == TrafficClass.NORMAL:
            candidate_class = TrafficClass.SUSPICIOUS
            reasons.append(f"Elevated Isolation Forest score (IF={if_score:.2f}, Z-max={z_max:.1f})")

        final_class = candidate_class if is_anomaly else TrafficClass.NORMAL
        alerts: list[DetectionAlert] = []
        latency_ms = (time.perf_counter() - t0) * 1000.0

        if is_anomaly:
            self.total_detections += 1
            sev = (
                Severity.CRITICAL if combined_score >= 0.80
                else Severity.HIGH if combined_score >= 0.68
                else Severity.MEDIUM
            )
            z_list = sorted(self._feature_zscores(vec), key=lambda x: abs(x[2]), reverse=True)[:3]
            contributing = [
                {"feature": name, "value": round(val, 3), "z_score": round(z, 2)}
                for name, val, z in z_list
            ]
            evidence.insert(0, f"Isolation Forest={if_score:.3f}, Z-max={z_max:.2f}, combined={combined_score:.3f}")
            next_action = (
                "Inspect destination ports and verify if authorized scanning is occurring."
                if final_class == TrafficClass.SCAN
                else "Verify traffic volume against expected baseline and check target availability."
                if final_class == TrafficClass.DOS
                else "Review host process activity, TLS SNI/JA3 metadata, and flow periodicity; statistical anomaly does not confirm compromise."
            )
            alerts.append(
                DetectionAlert(
                    alert_id=f"ano-{uuid.uuid4().hex[:8]}",
                    timestamp=pkt.timestamp,
                    engine=EngineType.ANOMALY,
                    predicted_class=final_class,
                    severity=sev,
                    rule_or_model=self.MODEL_VERSION,
                    confidence=round(min(0.99, combined_score), 3),
                    score=round(combined_score, 3),
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    src_port=pkt.src_port,
                    dst_port=pkt.dst_port,
                    protocol=pkt.protocol,
                    is_encrypted=pkt.is_encrypted or flow.is_encrypted,
                    reason=" ; ".join(reasons) if reasons else f"Statistical drift (IF={if_score:.2f})",
                    flow_id=flow.flow_id,
                    latency_ms=latency_ms,
                    what_detected=f"Statistical/Behavioral Anomaly ({final_class.value})",
                    evidence=evidence,
                    contributing_features=contributing,
                    recommended_action=next_action,
                    assessment_type=AssessmentStatus.STATISTICAL_ANOMALY.value,
                )
            )

        return EngineOutcome(
            predicted_class=final_class,
            is_intrusion=is_anomaly,
            score=combined_score,
            latency_ms=latency_ms,
            alerts=alerts,
        )
