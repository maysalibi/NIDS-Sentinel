"""Rule-based Signature Detection Engine (DPI + L3/L4 flags + TLS IOCs)."""

from __future__ import annotations

import re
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


@dataclass(frozen=True)
class RuleMetadata:
    """Documentation metadata for a signature detection rule."""

    rule_id: str
    name: str
    attack_category: str
    detection_condition: str
    severity: Severity
    rationale: str
    known_limitations: str
    recommended_action: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "attack_category": self.attack_category,
            "detection_condition": self.detection_condition,
            "severity": self.severity.value,
            "rationale": self.rationale,
            "known_limitations": self.known_limitations,
            "recommended_action": self.recommended_action,
        }


@dataclass(frozen=True)
class PayloadRule:
    rule_id: str
    name: str
    traffic_class: TrafficClass
    severity: Severity
    pattern: re.Pattern[bytes]
    description: str
    rationale: str = ""
    known_limitations: str = "Bypassed by TLS/encrypted payloads; regex match indicates an attempt, not confirmed compromise."
    recommended_action: str = "Inspect full application logs and HTTP response codes on the destination host."


DEFAULT_PAYLOAD_RULES: tuple[PayloadRule, ...] = (
    PayloadRule(
        rule_id="SIG-SQLI-001",
        name="SQL Injection Indicator",
        traffic_class=TrafficClass.SUSPICIOUS,
        severity=Severity.HIGH,
        pattern=re.compile(rb"(?:union\s+select|'\s*or\s+1\s*=\s*1|drop\s+table|sleep\(\d+\))", re.IGNORECASE),
        description="Cleartext SQL injection pattern matched in application payload",
        rationale="Detects common SQLi tautologies, UNION queries, destructive DDL, and time-based probes.",
        known_limitations="Ineffective over HTTPS/TLS without decryption; may trigger on security testing or SQL tutorials in HTTP bodies.",
        recommended_action="Check web server/WAF logs for HTTP 200/500 responses and validate parameterized queries.",
    ),
    PayloadRule(
        rule_id="SIG-RCE-002",
        name="Remote Command / Reverse Shell Indicator",
        traffic_class=TrafficClass.SUSPICIOUS,
        severity=Severity.CRITICAL,
        pattern=re.compile(rb"(?:/bin/(?:ba)?sh\s+-[ic]|nc\s+-e\s+|powershell\s+-enc|cmd\.exe\s+/c)", re.IGNORECASE),
        description="Cleartext shell invocation or reverse-shell command pattern detected",
        rationale="Identifies explicit OS shell spawning patterns commonly used in RCE payloads.",
        known_limitations="Bypassed by TLS encryption or obfuscated/base64-wrapped payloads; does not confirm execution succeeded.",
        recommended_action="Isolate or audit the target host for unexpected child processes spawned by network services.",
    ),
    PayloadRule(
        rule_id="SIG-TRAV-003",
        name="Directory Traversal Indicator",
        traffic_class=TrafficClass.SUSPICIOUS,
        severity=Severity.MEDIUM,
        pattern=re.compile(rb"(?:\.\./\.\./etc/passwd|\.\.\\\.\.\\windows\\)", re.IGNORECASE),
        description="Path traversal sequence targeting sensitive OS files",
        rationale="Detects multi-level parent directory traversal targeting /etc/passwd or Windows system directories.",
        known_limitations="URL-encoded (%2e%2e%2f) or TLS-encrypted payloads are not matched by raw byte regex.",
        recommended_action="Review target web application access logs and verify path canonicalization.",
    ),
    PayloadRule(
        rule_id="SIG-C2-004",
        name="Known C2 / Exfiltration HTTP Indicator",
        traffic_class=TrafficClass.SUSPICIOUS,
        severity=Severity.CRITICAL,
        pattern=re.compile(rb"(?:beacon\?id=|cmd=whoami|CobaltStrike|X-Exfil-Chunk:|EXFIL_DATA:)", re.IGNORECASE),
        description="Cleartext C2 beacon URI/User-Agent or exfiltration marker matched",
        rationale="Flags known unencrypted C2 frameworks and explicit exfiltration headers/markers.",
        known_limitations="Modern C2 frameworks use TLS and malleable profiles that evade static cleartext signatures.",
        recommended_action="Check the source host for unauthorized processes, persistence mechanisms, and outbound DNS/TLS activity.",
    ),
    PayloadRule(
        rule_id="SIG-SCAN-005",
        name="Automated Scanner User-Agent",
        traffic_class=TrafficClass.SCAN,
        severity=Severity.MEDIUM,
        pattern=re.compile(rb"(?:Nmap Scripting Engine|Masscan|Nikto|sqlmap/)", re.IGNORECASE),
        description="Known automated vulnerability/port scanner banner observed",
        rationale="Detects default User-Agent banners emitted by common reconnaissance tools.",
        known_limitations="Trivially evaded by modifying User-Agent headers or using TLS.",
        recommended_action="Verify whether an authorized vulnerability scan is scheduled from the source IP.",
    ),
    PayloadRule(
        rule_id="SIG-DOS-006",
        name="HTTP Flood / Slowloris Pattern",
        traffic_class=TrafficClass.DOS,
        severity=Severity.HIGH,
        pattern=re.compile(rb"(?:GET /flood\?|X-a: b\r\nX-a: b|LOIC-HTTP-FLOOD)", re.IGNORECASE),
        description="Application-layer HTTP flood or Slowloris header pattern detected",
        rationale="Matches synthetic or tool-generated HTTP DoS request signatures.",
        known_limitations="Ineffective against TLS-encrypted HTTP/2 floods or distributed botnets using standard browser headers.",
        recommended_action="Check target web server connection pool saturation and rate-limit the source IP if unauthorized.",
    ),
)

STRUCTURAL_RULE_CATALOG: tuple[RuleMetadata, ...] = (
    RuleMetadata(
        rule_id="SIG-SCAN-XMAS",
        name="TCP XMAS Stealth Scan",
        attack_category="SCAN",
        detection_condition="TCP flags contain FIN (0x01) + PSH (0x08) + URG (0x20) simultaneously",
        severity=Severity.HIGH,
        rationale="RFC 793 compliant stacks never set FIN+PSH+URG together; used by Nmap -sX to probe port states.",
        known_limitations="Blocked or dropped by stateful firewalls; rarely used in modern external scans.",
        recommended_action="Check if the source host is conducting reconnaissance across other internal subnets.",
    ),
    RuleMetadata(
        rule_id="SIG-SCAN-NULL",
        name="TCP NULL Stealth Scan",
        attack_category="SCAN",
        detection_condition="TCP packet with tcp_flags == 0 and empty payload",
        severity=Severity.HIGH,
        rationale="Valid TCP segments always carry at least one control flag (SYN, ACK, FIN, RST).",
        known_limitations="Some buggy network appliances or custom packet crafters may emit flagless keepalives.",
        recommended_action="Correlate with port fan-out metrics for the source IP.",
    ),
    RuleMetadata(
        rule_id="SIG-SCAN-FIN",
        name="TCP FIN Stealth Scan",
        attack_category="SCAN",
        detection_condition="TCP packet with only FIN (0x01) set, no ACK/SYN/RST, and empty payload",
        severity=Severity.MEDIUM,
        rationale="Unsolicited FIN packets without ACK indicate Nmap -sF stealth port probing.",
        known_limitations="Delayed duplicate FINs after connection teardown may occasionally lack ACK on asymmetric paths.",
        recommended_action="Verify whether a prior established TCP session existed for this 5-tuple.",
    ),
    RuleMetadata(
        rule_id="SIG-SCAN-FANOUT",
        name="Port Fan-Out Scan",
        attack_category="SCAN",
        detection_condition="host_unique_dst_ports >= 12 within sliding window",
        severity=Severity.HIGH,
        rationale="Rapidly contacting many distinct destination ports from one source strongly indicates port enumeration.",
        known_limitations="Peer-to-peer apps, active FTP, or load-testing tools may legitimately contact many ports.",
        recommended_action="Inspect targeted destination ports and check for RST/ICMP unreachable responses.",
    ),
    RuleMetadata(
        rule_id="SIG-SCAN-ICMP",
        name="ICMP Host Sweep",
        attack_category="SCAN",
        detection_condition="ICMP traffic to >= 10 distinct destination IPs within sliding window",
        severity=Severity.MEDIUM,
        rationale="Enumerating multiple hosts via ICMP Echo suggests network discovery.",
        known_limitations="Monitoring/NMS systems (e.g., Nagios, Zabbix) legitimately ping many hosts.",
        recommended_action="Confirm if the source IP is an authorized network monitoring server.",
    ),
    RuleMetadata(
        rule_id="SIG-DOS-SYNFLOOD",
        name="TCP SYN Flood Indicator",
        attack_category="DOS",
        detection_condition="TCP host_syn_rate >= 55.0 SYN/s AND syn_ack_ratio >= 4.0",
        severity=Severity.CRITICAL,
        rationale="High rate of half-open SYN requests without matching ACKs indicates SYN flood resource exhaustion.",
        known_limitations="Burst microservice traffic to an overloaded backend can also elevate SYN/ACK ratios.",
        recommended_action="Check SYN backlog queue on destination server and enable SYN cookies if needed.",
    ),
    RuleMetadata(
        rule_id="SIG-DOS-UDPFLOOD",
        name="UDP Volumetric Flood Indicator",
        attack_category="DOS",
        detection_condition="UDP flow packets_per_sec >= 75.0 AND packet_count >= 15",
        severity=Severity.CRITICAL,
        rationale="Sustained high-rate UDP burst within a single flow indicates volumetric flooding or amplification.",
        known_limitations="High-throughput QUIC/WebRTC media streams may exceed 75 pkt/s.",
        recommended_action="Verify destination service (DNS/NTP/media) and inspect packet size distribution.",
    ),
    RuleMetadata(
        rule_id="SIG-PORT-IOC",
        name="Known Backdoor / C2 Port Indicator",
        attack_category="SUSPICIOUS",
        detection_condition="src_port or dst_port in {4444, 31337, 1337, 6667, 5555}",
        severity=Severity.HIGH,
        rationale="Ports historically associated with Metasploit, IRC bots, and trojan backdoors.",
        known_limitations="Ephemeral source ports can occasionally collide with 5555/6667; port alone does not prove malice.",
        recommended_action="Inspect process owning the socket on the internal host.",
    ),
    RuleMetadata(
        rule_id="SIG-TLS-SNI",
        name="Malicious TLS SNI IOC",
        attack_category="SUSPICIOUS",
        detection_condition="TLS ClientHello SNI matches known-bad C2/malware domain list",
        severity=Severity.CRITICAL,
        rationale="SNI is transmitted in cleartext during TLS 1.2/1.3 handshakes unless ECH is used.",
        known_limitations="Depends on threat-intel list freshness; trivially evaded by domain fronting or ECH.",
        recommended_action="Block or sinkhole the domain and audit the source host for compromise.",
    ),
    RuleMetadata(
        rule_id="SIG-TLS-JA3",
        name="Malicious TLS JA3 Fingerprint IOC",
        attack_category="SUSPICIOUS",
        detection_condition="TLS ClientHello JA3 MD5 hash matches known malware client fingerprint",
        severity=Severity.HIGH,
        rationale="JA3 fingerprints TLS client stack parameters (version, ciphers, extensions) regardless of SNI.",
        known_limitations="Modern clients randomize extension order (Chrome/Go), reducing static JA3 stability.",
        recommended_action="Correlate JA3 match with destination IP reputation and flow periodicity.",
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
        self.total_detections: int = 0
        self.last_execution_ts: float | None = None
        self.initialized: bool = True

    def reset_stats(self) -> None:
        self.rule_hits.clear()
        self.total_detections = 0
        self.last_execution_ts = None

    def get_rule_catalog(self) -> list[dict[str, str]]:
        catalog = [r.to_dict() for r in STRUCTURAL_RULE_CATALOG]
        for pr in self.payload_rules:
            catalog.append(
                {
                    "rule_id": pr.rule_id,
                    "name": pr.name,
                    "attack_category": pr.traffic_class.value,
                    "detection_condition": f"Regex match on cleartext payload: {pr.pattern.pattern.decode('latin1', errors='replace')}",
                    "severity": pr.severity.value,
                    "rationale": pr.rationale or pr.description,
                    "known_limitations": pr.known_limitations,
                    "recommended_action": pr.recommended_action,
                }
            )
        return catalog

    def get_status(self) -> dict[str, Any]:
        return {
            "engine": "SIGNATURE",
            "status": "OPERATIONAL" if self.initialized else "FAILED",
            "initialized": self.initialized,
            "rule_count": len(STRUCTURAL_RULE_CATALOG) + len(self.payload_rules),
            "total_detections": self.total_detections,
            "last_execution_ts": self.last_execution_ts,
            "rule_hits": dict(self.rule_hits),
            "configuration": {
                "port_fanout_threshold": 12,
                "icmp_sweep_threshold": 10,
                "syn_flood_rate_threshold": 55.0,
                "syn_ack_ratio_threshold": 4.0,
                "udp_flood_pps_threshold": 75.0,
                "dpi_bypassed_on_encrypted_appdata": True,
            },
        }

    def evaluate(self, pkt: PacketRecord, flow: FlowFeatures) -> EngineOutcome:
        t0 = time.perf_counter()
        self.last_execution_ts = time.time()
        alerts: list[DetectionAlert] = []
        best_class = TrafficClass.NORMAL
        best_score = 0.0

        def add_alert(
            rule_id: str,
            t_class: TrafficClass,
            sev: Severity,
            conf: float,
            reason: str,
            what_detected: str = "",
            evidence: list[str] | None = None,
            contributing_features: list[dict[str, Any]] | None = None,
            recommended_action: str = "",
        ) -> None:
            nonlocal best_class, best_score
            self.rule_hits[rule_id] = self.rule_hits.get(rule_id, 0) + 1
            self.total_detections += 1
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
                    what_detected=what_detected or reason,
                    evidence=evidence or [],
                    contributing_features=contributing_features or [],
                    recommended_action=recommended_action,
                    assessment_type=AssessmentStatus.SIGNATURE_MATCH.value,
                )
            )

        # 1. TCP flag scan signatures (XMAS / NULL / FIN)
        if pkt.protocol == "TCP":
            if (pkt.tcp_flags & 0x29) == 0x29:  # FIN + PSH + URG
                add_alert(
                    "SIG-SCAN-XMAS",
                    TrafficClass.SCAN,
                    Severity.HIGH,
                    0.98,
                    f"Potential TCP XMAS stealth scan packet ({pkt.flags_str()}) from {pkt.src_ip} to {pkt.dst_ip}:{pkt.dst_port}",
                    what_detected="Potential TCP XMAS Stealth Scan",
                    evidence=[f"TCP flags={pkt.flags_str()} (0x{pkt.tcp_flags:02x})", f"Target port={pkt.dst_port}"],
                    contributing_features=[{"feature": "tcp_flags", "value": pkt.flags_str()}],
                    recommended_action="Check if the source host is probing additional ports or subnets.",
                )
            elif pkt.tcp_flags == 0 and len(pkt.payload) == 0:
                add_alert(
                    "SIG-SCAN-NULL",
                    TrafficClass.SCAN,
                    Severity.HIGH,
                    0.96,
                    f"Potential TCP NULL scan packet (no flags set, empty payload) from {pkt.src_ip} to {pkt.dst_ip}:{pkt.dst_port}",
                    what_detected="Potential TCP NULL Stealth Scan",
                    evidence=["TCP flags=0x00 (none)", "Payload length=0"],
                    contributing_features=[{"feature": "tcp_flags", "value": "NONE"}],
                    recommended_action="Correlate with port fan-out metrics for the source IP.",
                )
            elif pkt.tcp_flags == 0x01 and len(pkt.payload) == 0:
                add_alert(
                    "SIG-SCAN-FIN",
                    TrafficClass.SCAN,
                    Severity.MEDIUM,
                    0.88,
                    f"Potential TCP FIN scan packet (FIN without ACK) from {pkt.src_ip} to {pkt.dst_ip}:{pkt.dst_port}",
                    what_detected="Potential TCP FIN Stealth Scan",
                    evidence=["TCP flags=FIN (0x01) without ACK", "Payload length=0"],
                    contributing_features=[{"feature": "tcp_flags", "value": "FIN"}],
                    recommended_action="Verify whether an established TCP flow preceded this FIN.",
                )

        # 2. Port fan-out / volumetric L3-L4 signatures
        if flow.host_unique_dst_ports >= 12:
            add_alert(
                "SIG-SCAN-FANOUT",
                TrafficClass.SCAN,
                Severity.HIGH,
                0.95,
                f"Potential Port Scan detected: {pkt.src_ip} contacted {flow.host_unique_dst_ports} distinct destination ports within the observation window",
                what_detected="Potential Port Scan (Horizontal/Vertical Fan-Out)",
                evidence=[
                    f"Unique destination ports={flow.host_unique_dst_ports} (threshold=12)",
                    f"Unique destination IPs={flow.host_unique_dst_ips}",
                    f"Host packet rate={flow.host_packet_rate:.1f} pkt/s",
                ],
                contributing_features=[
                    {"feature": "host_unique_dst_ports", "value": flow.host_unique_dst_ports},
                    {"feature": "host_packet_rate", "value": round(flow.host_packet_rate, 2)},
                ],
                recommended_action="Inspect targeted ports and check firewall/RST logs to determine if scan is authorized.",
            )
        elif pkt.protocol == "ICMP" and flow.host_unique_dst_ips >= 10:
            add_alert(
                "SIG-SCAN-ICMP",
                TrafficClass.SCAN,
                Severity.MEDIUM,
                0.92,
                f"Potential ICMP Host Sweep: {pkt.src_ip} probed {flow.host_unique_dst_ips} distinct destination IPs",
                what_detected="Potential ICMP Network Sweep",
                evidence=[f"Unique destination IPs={flow.host_unique_dst_ips} (threshold=10)"],
                contributing_features=[{"feature": "host_unique_dst_ips", "value": flow.host_unique_dst_ips}],
                recommended_action="Verify whether the source IP belongs to an authorized monitoring host.",
            )

        if pkt.protocol == "TCP" and flow.host_syn_rate >= 55.0 and flow.syn_ack_ratio >= 4.0:
            add_alert(
                "SIG-DOS-SYNFLOOD",
                TrafficClass.DOS,
                Severity.CRITICAL,
                0.97,
                f"Potential TCP SYN Flood detected from {pkt.src_ip}: {flow.host_syn_rate:.1f} SYN/s with SYN/ACK ratio={flow.syn_ack_ratio:.1f}",
                what_detected="Potential TCP SYN Flood",
                evidence=[
                    f"Host SYN rate={flow.host_syn_rate:.1f}/s (threshold=55.0/s)",
                    f"SYN/ACK ratio={flow.syn_ack_ratio:.1f} (threshold=4.0)",
                    f"Flow SYN count={flow.syn_count}, ACK count={flow.ack_count}",
                ],
                contributing_features=[
                    {"feature": "host_syn_rate", "value": round(flow.host_syn_rate, 2)},
                    {"feature": "syn_ack_ratio", "value": round(flow.syn_ack_ratio, 2)},
                ],
                recommended_action="Check target server SYN backlog and consider rate-limiting or SYN cookies.",
            )
        elif pkt.protocol == "UDP" and flow.packets_per_sec >= 75.0 and flow.packet_count >= 15:
            add_alert(
                "SIG-DOS-UDPFLOOD",
                TrafficClass.DOS,
                Severity.CRITICAL,
                0.94,
                f"Potential UDP Flood detected: {flow.packets_per_sec:.1f} pkt/s over {flow.packet_count} packets to {pkt.dst_ip}:{pkt.dst_port}",
                what_detected="Potential UDP Volumetric Flood",
                evidence=[
                    f"Flow rate={flow.packets_per_sec:.1f} pkt/s (threshold=75.0)",
                    f"Packet count={flow.packet_count}",
                ],
                contributing_features=[
                    {"feature": "packets_per_sec", "value": round(flow.packets_per_sec, 2)},
                    {"feature": "bytes_per_sec", "value": round(flow.bytes_per_sec, 2)},
                ],
                recommended_action="Verify whether destination service is legitimate high-rate UDP or under flood.",
            )

        # 3. Known bad ports & TLS IOCs
        matched_bad_port = (
            pkt.dst_port if pkt.dst_port in KNOWN_BAD_PORTS
            else (pkt.src_port if pkt.src_port in KNOWN_BAD_PORTS else None)
        )
        if matched_bad_port is not None:
            add_alert(
                "SIG-PORT-IOC",
                TrafficClass.SUSPICIOUS,
                Severity.HIGH,
                0.90,
                f"Traffic observed on known backdoor/C2 port {matched_bad_port} ({pkt.src_ip}:{pkt.src_port} -> {pkt.dst_ip}:{pkt.dst_port})",
                what_detected=f"Traffic on Known Suspicious Port ({matched_bad_port})",
                evidence=[f"Matched port={matched_bad_port}", f"Protocol={pkt.protocol}"],
                contributing_features=[{"feature": "port_ioc", "value": matched_bad_port}],
                recommended_action="Identify the local process bound to this port and verify legitimacy.",
            )

        if pkt.tls:
            if pkt.tls.sni in KNOWN_BAD_SNIS:
                add_alert(
                    "SIG-TLS-SNI",
                    TrafficClass.SUSPICIOUS,
                    Severity.CRITICAL,
                    0.96,
                    f"Known malicious TLS SNI indicator observed: {pkt.tls.sni}",
                    what_detected="Known Malicious TLS SNI Indicator",
                    evidence=[f"SNI={pkt.tls.sni}", f"TLS version={pkt.tls.version}"],
                    contributing_features=[{"feature": "tls_sni", "value": pkt.tls.sni}],
                    recommended_action="Block outbound connections to this SNI/IP and inspect the client host.",
                )
            if pkt.tls.ja3_hash in KNOWN_BAD_JA3:
                add_alert(
                    "SIG-TLS-JA3",
                    TrafficClass.SUSPICIOUS,
                    Severity.HIGH,
                    0.91,
                    f"Known suspicious TLS JA3 fingerprint observed: {pkt.tls.ja3_hash[:12]}...",
                    what_detected="Known Suspicious TLS JA3 Fingerprint",
                    evidence=[f"JA3={pkt.tls.ja3_hash}", f"Ciphers={pkt.tls.cipher_count}"],
                    contributing_features=[{"feature": "tls_ja3", "value": pkt.tls.ja3_hash}],
                    recommended_action="Correlate JA3 match with SNI and process telemetry on the source host.",
                )

        # 4. Payload DPI signatures — bypassed when payload is encrypted!
        is_opaque_tls = pkt.is_encrypted and (pkt.tls is None or pkt.tls.is_application_data)
        if pkt.payload and not is_opaque_tls:
            for rule in self.payload_rules:
                m = rule.pattern.search(pkt.payload)
                if m:
                    snippet = m.group(0)[:48].decode("latin1", errors="replace")
                    add_alert(
                        rule.rule_id,
                        rule.traffic_class,
                        rule.severity,
                        0.97,
                        f"{rule.name}: {rule.description}",
                        what_detected=rule.name,
                        evidence=[
                            f"Matched pattern={snippet!r}",
                            f"Payload bytes={len(pkt.payload)}",
                        ],
                        contributing_features=[{"feature": "payload_match", "value": snippet}],
                        recommended_action=rule.recommended_action,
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
