"""Side-by-side evaluator comparing Signature-based and Anomaly-based NIDS engines."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import EngineOutcome, TrafficClass


@dataclass
class EngineMetrics:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    latencies_ms: list[float] = field(default_factory=list)
    class_total: dict[str, int] = field(default_factory=lambda: {c.value: 0 for c in TrafficClass})
    class_detected: dict[str, int] = field(default_factory=lambda: {c.value: 0 for c in TrafficClass})

    def record(self, truth: TrafficClass, outcome: EngineOutcome) -> None:
        truth_is_attack = truth != TrafficClass.NORMAL
        pred_is_attack = outcome.is_intrusion

        if truth_is_attack and pred_is_attack:
            self.tp += 1
        elif not truth_is_attack and pred_is_attack:
            self.fp += 1
        elif not truth_is_attack and not pred_is_attack:
            self.tn += 1
        else:
            self.fn += 1

        self.class_total[truth.value] = self.class_total.get(truth.value, 0) + 1
        if truth_is_attack:
            if outcome.predicted_class == truth or pred_is_attack:
                # Track detection of the attack; exact-class or intrusion match
                if outcome.predicted_class == truth:
                    self.class_detected[truth.value] = self.class_detected.get(truth.value, 0) + 1
        else:
            if not pred_is_attack:
                self.class_detected[truth.value] = self.class_detected.get(truth.value, 0) + 1

        self.latencies_ms.append(outcome.latency_ms)
        if len(self.latencies_ms) > 5000:
            self.latencies_ms.pop(0)

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom > 0 else 0.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom > 0 else 0.0

    @property
    def f1_score(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r) / (p + r) if (p + r) > 0 else 0.0

    @property
    def fpr(self) -> float:
        denom = self.fp + self.tn
        return self.fp / denom if denom > 0 else 0.0

    @property
    def accuracy(self) -> float:
        total = self.tp + self.fp + self.tn + self.fn
        return (self.tp + self.tn) / total if total > 0 else 0.0

    def avg_latency_ms(self) -> float:
        return sum(self.latencies_ms) / len(self.latencies_ms) if self.latencies_ms else 0.0

    def p95_latency_ms(self) -> float:
        if not self.latencies_ms:
            return 0.0
        ordered = sorted(self.latencies_ms)
        idx = min(len(ordered) - 1, int(0.95 * len(ordered)))
        return ordered[idx]

    def to_dict(self) -> dict[str, Any]:
        per_class_recall = {}
        for cls_name, total in self.class_total.items():
            per_class_recall[cls_name] = round(self.class_detected.get(cls_name, 0) / total, 4) if total > 0 else 0.0
        return {
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1_score": round(self.f1_score, 4),
            "fpr": round(self.fpr, 4),
            "accuracy": round(self.accuracy, 4),
            "avg_latency_ms": round(self.avg_latency_ms(), 4),
            "p95_latency_ms": round(self.p95_latency_ms(), 4),
            "per_class_recall": per_class_recall,
            "class_counts": dict(self.class_total),
        }


class EngineComparator:
    """Collects comparative statistics across cleartext and encrypted traffic."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.signature = EngineMetrics()
        self.anomaly = EngineMetrics()
        self.signature_cleartext = EngineMetrics()
        self.anomaly_cleartext = EngineMetrics()
        self.signature_encrypted = EngineMetrics()
        self.anomaly_encrypted = EngineMetrics()
        self.agreement = {
            "both_detected": 0,
            "signature_only": 0,
            "anomaly_only": 0,
            "both_missed": 0,
        }
        self.total_evaluated = 0

    def record(
        self,
        truth: TrafficClass | None,
        is_encrypted: bool,
        sig_outcome: EngineOutcome,
        ano_outcome: EngineOutcome,
    ) -> None:
        if truth is None:
            return
        self.total_evaluated += 1
        self.signature.record(truth, sig_outcome)
        self.anomaly.record(truth, ano_outcome)

        if is_encrypted:
            self.signature_encrypted.record(truth, sig_outcome)
            self.anomaly_encrypted.record(truth, ano_outcome)
        else:
            self.signature_cleartext.record(truth, sig_outcome)
            self.anomaly_cleartext.record(truth, ano_outcome)

        if truth != TrafficClass.NORMAL:
            s_hit = sig_outcome.is_intrusion
            a_hit = ano_outcome.is_intrusion
            if s_hit and a_hit:
                self.agreement["both_detected"] += 1
            elif s_hit and not a_hit:
                self.agreement["signature_only"] += 1
            elif not s_hit and a_hit:
                self.agreement["anomaly_only"] += 1
            else:
                self.agreement["both_missed"] += 1

    def snapshot(self) -> dict[str, Any]:
        return {
            "total_evaluated": self.total_evaluated,
            "signature": self.signature.to_dict(),
            "anomaly": self.anomaly.to_dict(),
            "cleartext": {
                "signature": self.signature_cleartext.to_dict(),
                "anomaly": self.anomaly_cleartext.to_dict(),
            },
            "encrypted": {
                "signature": self.signature_encrypted.to_dict(),
                "anomaly": self.anomaly_encrypted.to_dict(),
            },
            "agreement": dict(self.agreement),
        }
