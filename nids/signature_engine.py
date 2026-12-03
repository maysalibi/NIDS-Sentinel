"""Rule-based Signature Detection Engine (DPI + L3/L4 flags + TLS IOCs)."""

from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass

from .models import (
    DetectionAlert,
    EngineOutcome,
    EngineType,
    FlowFeatures,
    PacketRecord,
    Severity,
    TrafficClass,
)


@dataclass(frozen=True)
class PayloadRule:
    rule_id: str
    name: str
    traffic_class: TrafficClass
    severity: Severity
    pattern: re.Pattern[bytes]
    description: str


DEFAULT_PAYLOAD_RULES: tuple[PayloadRule, ...] = (
    PayloadRule(
        rule_id="SIG-SQLI-001",
        name="SQL Injection Attempt",
        traffic_class=TrafficClass.SUSPICIOUS,
        severity=Severity.HIGH,
        pattern=re.compile(rb"(?:union\s+select|'\s*or\s+1\s*=\s*1|drop\s+table|sleep\(\d+\))", re.IGNORECASE),
        description="Signature SQLi détectée dans la charge utile en clair",
    ),
    PayloadRule(
        rule_id="SIG-RCE-002",
        name="Reverse Shell / RCE Payload",
        traffic_class=TrafficClass.SUSPICIOUS,
        severity=Severity.CRITICAL,
        pattern=re.compile(rb"(?:/bin/(?:ba)?sh\s+-[ic]|nc\s+-e\s+|powershell\s+-enc|cmd\.exe\s+/c)", re.IGNORECASE),
        description="Signature d'exécution de commande à distance / reverse shell",
    ),
    PayloadRule(
        rule_id="SIG-TRAV-003",
        name="Directory Traversal",
        traffic_class=TrafficClass.SUSPICIOUS,
        severity=Severity.MEDIUM,
        pattern=re.compile(rb"(?:\.\./\.\./etc/passwd|\.\.\\\.\.\\windows\\)", re.IGNORECASE),
        description="Tentative de traversée de répertoire dans le flux applicatif",
    ),
    PayloadRule(
        rule_id="SIG-C2-004",
        name="Known C2 HTTP Beacon",
        traffic_class=TrafficClass.SUSPICIOUS,
        severity=Severity.CRITICAL,
        pattern=re.compile(rb"(?:beacon\?id=|cmd=whoami|CobaltStrike|X-Exfil-Chunk:|EXFIL_DATA:)", re.IGNORECASE),
        description="Motif C2 / exfiltration connu détecté par inspection DPI",
    ),
    PayloadRule(
        rule_id="SIG-SCAN-005",
        name="Automated Scanner User-Agent",
        traffic_class=TrafficClass.SCAN,
        severity=Severity.MEDIUM,
        pattern=re.compile(rb"(?:Nmap Scripting Engine|Masscan|Nikto|sqlmap/)", re.IGNORECASE),
        description="Bannière de scanner automatisé reconnue",
    ),
    PayloadRule(
        rule_id="SIG-DOS-006",
        name="HTTP Flood / Slowloris Pattern",
        traffic_class=TrafficClass.DOS,
        severity=Severity.HIGH,
        pattern=re.compile(rb"(?:GET /flood\?|X-a: b\r\nX-a: b|LOIC-HTTP-FLOOD)", re.IGNORECASE),
        description="Signature d'outil de déni de service applicatif HTTP",
    ),
)

KNOWN_BAD_PORTS = {4444, 31337, 1337, 6667, 5555}
KNOWN_BAD_SNIS = {"c2-known-bad.evil", "malware-drop.bad", "botnet-ctrl.xyz"}
KNOWN_BAD_JA3 = {"e7d705a3286e19ea42f587b344ee6865", "6734f37431670b3ab4292b8f60f29984"}


class SignatureDetector:
    """Signature-based NIDS engine matching DPI regexes, TCP anomalies, and known IOCs."""

    def __init__(self, payload_rules: tuple[PayloadRule, ...] = DEFAULT_PAYLOAD_RULES) -> None:
        self.payload_rules = payload_rules
        self.rule_hits: dict[str, int] = {}

    def reset_stats(self) -> None:
        self.rule_hits.clear()

    def evaluate(self, pkt: PacketRecord, flow: FlowFeatures) -> EngineOutcome:
        t0 = time.perf_counter()
        alerts: list[DetectionAlert] = []
        best_class = TrafficClass.NORMAL
        best_score = 0.0

        def add_alert(
            rule_id: str,
            t_class: TrafficClass,
            sev: Severity,
            conf: float,
            reason: str,
        ) -> None:
            nonlocal best_class, best_score
            self.rule_hits[rule_id] = self.rule_hits.get(rule_id, 0) + 1
            if conf > best_score:
                best_score = conf
                best_class = t_class
            alerts.append(
                DetectionAlert(
                    alert_id=f"sig-{uuid.uuid4().hex[:8]}",
                    timestamp=pkt.timestamp,
                    engine=EngineType.SIGNATURE,
                    predicted_class=t_class,
                    severity=sev,
                    rule_or_model=rule_id,
                    confidence=conf,
                    score=conf,
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    src_port=pkt.src_port,
                    dst_port=pkt.dst_port,
                    protocol=pkt.protocol,
                    is_encrypted=pkt.is_encrypted or flow.is_encrypted,
                    reason=reason,
                    flow_id=flow.flow_id,
                )
            )

        # 1. TCP flag scan signatures (XMAS / NULL)
        if pkt.protocol == "TCP":
            if (pkt.tcp_flags & 0x29) == 0x29:  # FIN + PSH + URG
                add_alert(
                    "SIG-SCAN-XMAS",
                    TrafficClass.SCAN,
                    Severity.HIGH,
                    0.98,
                    "Paquet TCP XMAS (FIN+PSH+URG) caractéristique d'un scan furtif",
                )
            elif pkt.tcp_flags == 0 and len(pkt.payload) == 0:
                add_alert(
                    "SIG-SCAN-NULL",
                    TrafficClass.SCAN,
                    Severity.HIGH,
                    0.96,
                    "Paquet TCP NULL (aucun drapeau) caractéristique d'un scan",
                )

        # 2. Port fan-out / volumetric L3-L4 signatures
        if flow.host_unique_dst_ports >= 12:
            add_alert(
                "SIG-SCAN-FANOUT",
                TrafficClass.SCAN,
                Severity.HIGH,
                0.95,
                f"Balayage de ports détecté ({flow.host_unique_dst_ports} ports distincts ciblés)",
            )
        elif pkt.protocol == "ICMP" and flow.host_unique_dst_ips >= 10:
            add_alert(
                "SIG-SCAN-ICMP",
                TrafficClass.SCAN,
                Severity.MEDIUM,
                0.92,
                f"Balayage réseau ICMP ({flow.host_unique_dst_ips} hôtes sondés)",
            )

        if pkt.protocol == "TCP" and flow.host_syn_rate >= 55.0 and flow.syn_ack_ratio >= 4.0:
            add_alert(
                "SIG-DOS-SYNFLOOD",
                TrafficClass.DOS,
                Severity.CRITICAL,
                0.97,
                f"Inondation TCP SYN détectée ({flow.host_syn_rate:.1f} SYN/s, ratio SYN/ACK={flow.syn_ack_ratio:.1f})",
            )
        elif pkt.protocol == "UDP" and flow.packets_per_sec >= 75.0 and flow.packet_count >= 15:
            add_alert(
                "SIG-DOS-UDPFLOOD",
                TrafficClass.DOS,
                Severity.CRITICAL,
                0.94,
                f"Inondation UDP détectée ({flow.packets_per_sec:.1f} paquets/s)",
            )

        # 3. Known bad ports & TLS IOCs
        if pkt.dst_port in KNOWN_BAD_PORTS or pkt.src_port in KNOWN_BAD_PORTS:
            add_alert(
                "SIG-PORT-IOC",
                TrafficClass.SUSPICIOUS,
                Severity.HIGH,
                0.90,
                f"Connexion sur port backdoor connu ({pkt.dst_port})",
            )

        if pkt.tls:
            if pkt.tls.sni in KNOWN_BAD_SNIS:
                add_alert(
                    "SIG-TLS-SNI",
                    TrafficClass.SUSPICIOUS,
                    Severity.CRITICAL,
                    0.96,
                    f"SNI TLS malveillant connu : {pkt.tls.sni}",
                )
            if pkt.tls.ja3_hash in KNOWN_BAD_JA3:
                add_alert(
                    "SIG-TLS-JA3",
                    TrafficClass.SUSPICIOUS,
                    Severity.HIGH,
                    0.91,
                    f"Empreinte JA3 malveillante connue : {pkt.tls.ja3_hash[:12]}...",
                )

        # 4. Payload DPI signatures — bypassed when payload is encrypted!
        is_opaque_tls = pkt.is_encrypted and (pkt.tls is None or pkt.tls.is_application_data)
        if pkt.payload and not is_opaque_tls:
            for rule in self.payload_rules:
                if rule.pattern.search(pkt.payload):
                    add_alert(
                        rule.rule_id,
                        rule.traffic_class,
                        rule.severity,
                        0.97,
                        f"{rule.name}: {rule.description}",
                    )

        latency_ms = (time.perf_counter() - t0) * 1000.0
        for al in alerts:
            al.latency_ms = latency_ms

        return EngineOutcome(
            predicted_class=best_class,
            is_intrusion=best_class != TrafficClass.NORMAL,
            score=best_score,
            latency_ms=latency_ms,
            alerts=alerts,
        )
