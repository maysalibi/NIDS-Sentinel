"""Detection correlation layer combining Signature and Anomaly engine outcomes."""

from __future__ import annotations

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


@dataclass(slots=True)
class CorrelatedAssessment:
    """Unified assessment for a single packet/flow evaluation across both engines."""

    status: AssessmentStatus
    predicted_class: TrafficClass
    combined_confidence: float
    investigation_priority: str  # P1_CRITICAL, P2_HIGH, P3_MEDIUM, P4_LOW
    signature_hit: bool
    anomaly_hit: bool
    alert: DetectionAlert | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "predicted_class": self.predicted_class.value,
            "combined_confidence": round(self.combined_confidence, 3),
            "investigation_priority": self.investigation_priority,
            "signature_hit": self.signature_hit,
            "anomaly_hit": self.anomaly_hit,
        }


def noisy_or_confidence(p_sig: float, p_ano: float) -> float:
    """Combine two independent detector confidences in [0, 1] via Noisy-OR: 1 - (1 - p1)(1 - p2)."""
    p1 = max(0.0, min(0.99, p_sig))
    p2 = max(0.0, min(0.99, p_ano))
    return 1.0 - (1.0 - p1) * (1.0 - p2)


def correlate_outcomes(
    pkt: PacketRecord,
    flow: FlowFeatures,
    sig_out: EngineOutcome,
    ano_out: EngineOutcome,
) -> CorrelatedAssessment:
    """Correlate Signature and Anomaly outcomes without conflating anomaly with confirmed attack."""
    sig_hit = sig_out.is_intrusion
    ano_hit = ano_out.is_intrusion

    if not sig_hit and not ano_hit:
        return CorrelatedAssessment(
            status=AssessmentStatus.BENIGN,
            predicted_class=TrafficClass.NORMAL,
            combined_confidence=0.0,
            investigation_priority="P4_LOW",
            signature_hit=False,
            anomaly_hit=False,
        )

    if sig_hit and ano_hit:
        joint_conf = noisy_or_confidence(sig_out.score, ano_out.score)
        pred_class = sig_out.predicted_class if sig_out.predicted_class != TrafficClass.NORMAL else ano_out.predicted_class
        sig_rules = [a.rule_or_model for a in sig_out.alerts]
        ano_reasons = [a.reason for a in ano_out.alerts]
        sev = Severity.CRITICAL if joint_conf >= 0.90 else Severity.HIGH
        priority = "P1_CRITICAL" if sev == Severity.CRITICAL else "P2_HIGH"

        corr_alert = DetectionAlert(
            alert_id=f"cor-{uuid.uuid4().hex[:8]}",
            timestamp=pkt.timestamp,
            engine=EngineType.CORRELATION,
            predicted_class=pred_class,
            severity=sev,
            rule_or_model="+".join(sig_rules[:2] + ["IFOREST"]),
            confidence=round(joint_conf, 3),
            score=round(joint_conf, 3),
            src_ip=pkt.src_ip,
            dst_ip=pkt.dst_ip,
            src_port=pkt.src_port,
            dst_port=pkt.dst_port,
            protocol=pkt.protocol,
            is_encrypted=pkt.is_encrypted or flow.is_encrypted,
            reason=(
                f"Correlated suspicious activity ({pred_class.value}): "
                f"Signature [{', '.join(sig_rules)}] + Anomaly score {ano_out.score:.2f}"
            ),
            flow_id=flow.flow_id,
            latency_ms=sig_out.latency_ms + ano_out.latency_ms,
            what_detected=f"Correlated Suspicious Activity ({pred_class.value})",
            evidence=[
                f"Signature match: {', '.join(sig_rules)} (conf={sig_out.score:.2f})",
                f"Statistical anomaly: {'; '.join(ano_reasons) or 'IF drift'} (score={ano_out.score:.2f})",
                f"Noisy-OR joint confidence: {joint_conf:.3f}",
            ],
            contributing_features=(ano_out.alerts[0].contributing_features if ano_out.alerts else []),
            recommended_action="Prioritize analyst triage: deterministic rule match corroborated by behavioral/statistical deviation.",
            assessment_type=AssessmentStatus.CORRELATED_SUSPICIOUS.value,
        )
        return CorrelatedAssessment(
            status=AssessmentStatus.CORRELATED_SUSPICIOUS,
            predicted_class=pred_class,
            combined_confidence=joint_conf,
            investigation_priority=priority,
            signature_hit=True,
            anomaly_hit=True,
            alert=corr_alert,
        )

    if sig_hit:
        top_sev = sig_out.alerts[0].severity if sig_out.alerts else Severity.MEDIUM
        priority = "P1_CRITICAL" if top_sev == Severity.CRITICAL else "P2_HIGH" if top_sev == Severity.HIGH else "P3_MEDIUM"
        return CorrelatedAssessment(
            status=AssessmentStatus.SIGNATURE_MATCH,
            predicted_class=sig_out.predicted_class,
            combined_confidence=sig_out.score,
            investigation_priority=priority,
            signature_hit=True,
            anomaly_hit=False,
        )

    # Anomaly only
    top_sev = ano_out.alerts[0].severity if ano_out.alerts else Severity.MEDIUM
    priority = "P2_HIGH" if top_sev in (Severity.CRITICAL, Severity.HIGH) else "P3_MEDIUM"
    return CorrelatedAssessment(
        status=AssessmentStatus.STATISTICAL_ANOMALY,
        predicted_class=ano_out.predicted_class,
        combined_confidence=ano_out.score,
        investigation_priority=priority,
        signature_hit=False,
        anomaly_hit=True,
    )
