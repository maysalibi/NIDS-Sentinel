"""Core data models for packets, network flows, alerts, and detection metrics."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class TrafficClass(str, Enum):
    NORMAL = "NORMAL"
    SCAN = "SCAN"
    DOS = "DOS"
    SUSPICIOUS = "SUSPICIOUS"


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EngineType(str, Enum):
    SIGNATURE = "SIGNATURE"
    ANOMALY = "ANOMALY"
    CORRELATION = "CORRELATION"


class AssessmentStatus(str, Enum):
    """Distinguishes deterministic rule matches from statistical anomalies and correlated findings."""

    BENIGN = "BENIGN"
    SIGNATURE_MATCH = "SIGNATURE_MATCH"
    STATISTICAL_ANOMALY = "STATISTICAL_ANOMALY"
    CORRELATED_SUSPICIOUS = "CORRELATED_SUSPICIOUS"


@dataclass(slots=True)
class TLSMetadata:
    """Metadata extracted from TLS ClientHello / encrypted record headers."""

    version: str = ""
    sni: str = ""
    ja3_hash: str = ""
    cipher_count: int = 0
    extension_count: int = 0
    is_application_data: bool = False


@dataclass(slots=True)
class PacketRecord:
    """Normalized representation of an individual network packet."""

    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str  # TCP, UDP, ICMP, OTHER
    length: int
    tcp_flags: int = 0  # Bitmask: FIN=1, SYN=2, RST=4, PSH=8, ACK=16, URG=32
    payload: bytes = b""
    is_encrypted: bool = False
    tls: TLSMetadata | None = None
    ground_truth: TrafficClass | None = None
    scenario_tag: str = ""

    @property
    def flow_key(self) -> tuple[str, str, int, int, str]:
        """Canonical bidirectional 5-tuple so forward and reverse packets share a flow."""
        fwd = (self.src_ip, self.src_port)
        rev = (self.dst_ip, self.dst_port)
        if fwd <= rev:
            return (self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol)
        return (self.dst_ip, self.src_ip, self.dst_port, self.src_port, self.protocol)

    def has_flag(self, flag_mask: int) -> bool:
        return (self.tcp_flags & flag_mask) != 0

    def flags_str(self) -> str:
        names = []
        if self.tcp_flags & 0x02:
            names.append("SYN")
        if self.tcp_flags & 0x10:
            names.append("ACK")
        if self.tcp_flags & 0x01:
            names.append("FIN")
        if self.tcp_flags & 0x04:
            names.append("RST")
        if self.tcp_flags & 0x08:
            names.append("PSH")
        if self.tcp_flags & 0x20:
            names.append("URG")
        return "|".join(names) if names else "-"


@dataclass(slots=True)
class FlowFeatures:
    """Aggregated flow-level and sliding-window host features used by detection engines."""

    flow_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    start_time: float
    last_time: float
    duration: float
    packet_count: int
    byte_count: int
    fwd_packets: int
    bwd_packets: int
    fwd_bytes: int
    bwd_bytes: int
    packets_per_sec: float
    bytes_per_sec: float
    avg_packet_size: float
    std_packet_size: float
    syn_count: int
    ack_count: int
    rst_count: int
    fin_count: int
    syn_ack_ratio: float
    upload_download_ratio: float
    iat_mean: float
    iat_cv: float  # Coefficient of variation of inter-arrival times (low -> periodic beacon)
    payload_entropy: float
    is_encrypted: bool
    tls_sni: str
    tls_ja3: str
    # Host-window contextual features (sliding window per src_ip)
    host_unique_dst_ports: int
    host_unique_dst_ips: int
    host_packet_rate: float
    host_syn_rate: float
    ground_truth: TrafficClass | None = None
    tls_version: str = ""
    tls_cipher_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "start_time": round(self.start_time, 3),
            "last_time": round(self.last_time, 3),
            "duration": round(self.duration, 4),
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "fwd_packets": self.fwd_packets,
            "bwd_packets": self.bwd_packets,
            "fwd_bytes": self.fwd_bytes,
            "bwd_bytes": self.bwd_bytes,
            "packets_per_sec": round(self.packets_per_sec, 2),
            "bytes_per_sec": round(self.bytes_per_sec, 2),
            "avg_packet_size": round(self.avg_packet_size, 1),
            "std_packet_size": round(self.std_packet_size, 1),
            "syn_count": self.syn_count,
            "ack_count": self.ack_count,
            "rst_count": self.rst_count,
            "fin_count": self.fin_count,
            "syn_ack_ratio": round(self.syn_ack_ratio, 2),
            "upload_download_ratio": round(self.upload_download_ratio, 2),
            "iat_mean": round(self.iat_mean, 4),
            "iat_cv": round(self.iat_cv, 3),
            "payload_entropy": round(self.payload_entropy, 2),
            "is_encrypted": self.is_encrypted,
            "tls_version": self.tls_version,
            "tls_sni": self.tls_sni,
            "tls_ja3": self.tls_ja3,
            "tls_cipher_count": self.tls_cipher_count,
            "host_unique_dst_ports": self.host_unique_dst_ports,
            "host_unique_dst_ips": self.host_unique_dst_ips,
            "host_packet_rate": round(self.host_packet_rate, 2),
            "host_syn_rate": round(self.host_syn_rate, 2),
            "ground_truth": self.ground_truth.value if self.ground_truth else None,
        }


@dataclass(slots=True)
class DetectionAlert:
    """Alert generated by Signature, Anomaly, or Correlation engine with analyst explainability."""

    alert_id: str
    timestamp: float
    engine: EngineType
    predicted_class: TrafficClass
    severity: Severity
    rule_or_model: str
    confidence: float
    score: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    is_encrypted: bool
    reason: str
    flow_id: str = ""
    latency_ms: float = 0.0
    what_detected: str = ""
    evidence: list[str] = field(default_factory=list)
    contributing_features: list[dict[str, Any]] = field(default_factory=list)
    recommended_action: str = ""
    assessment_type: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "timestamp": round(self.timestamp, 3),
            "engine": self.engine.value,
            "predicted_class": self.predicted_class.value,
            "severity": self.severity.value,
            "rule_or_model": self.rule_or_model,
            "confidence": round(self.confidence, 3),
            "score": round(self.score, 3),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "is_encrypted": self.is_encrypted,
            "reason": self.reason,
            "flow_id": self.flow_id,
            "latency_ms": round(self.latency_ms, 4),
            "what_detected": self.what_detected or self.reason,
            "evidence": list(self.evidence),
            "contributing_features": list(self.contributing_features),
            "recommended_action": self.recommended_action,
            "assessment_type": self.assessment_type or (
                AssessmentStatus.SIGNATURE_MATCH.value
                if self.engine == EngineType.SIGNATURE
                else AssessmentStatus.STATISTICAL_ANOMALY.value
                if self.engine == EngineType.ANOMALY
                else AssessmentStatus.CORRELATED_SUSPICIOUS.value
            ),
        }


@dataclass(slots=True)
class EngineOutcome:
    """Single-engine prediction outcome for an evaluated packet/flow event."""

    predicted_class: TrafficClass
    is_intrusion: bool
    score: float
    latency_ms: float
    alerts: list[DetectionAlert] = field(default_factory=list)
