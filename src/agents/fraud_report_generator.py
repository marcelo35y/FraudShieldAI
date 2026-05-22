"""
FraudReportGenerator Agent — Comprehensive fraud investigation report compilation.
Aggregates findings from all monitoring agents into structured investigation
reports with evidence chains, risk assessments, and recommended actions.
"""
import logging
import time
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class FraudReport:
    report_id: str
    investigation_type: str
    severity: str
    summary: str
    transactions_analyzed: int
    addresses_involved: int
    patterns_detected: int
    anomalies_detected: int
    alerts_generated: int
    clusters_found: int
    total_value_at_risk: float
    evidence_chain: list[dict] = field(default_factory=list)
    recommended_actions: list[str] = field(default_factory=list)
    timeline: list[dict] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_id": self.report_id, "type": self.investigation_type,
            "severity": self.severity, "summary": self.summary,
            "txs_analyzed": self.transactions_analyzed,
            "addresses": self.addresses_involved,
            "patterns": self.patterns_detected,
            "value_at_risk": self.total_value_at_risk,
            "actions": self.recommended_actions,
        }


class FraudReportGeneratorAgent:
    """Generates comprehensive fraud investigation reports."""

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.reports_generated = 0
        logger.info("FraudReportGeneratorAgent initialized")

    def generate_report(self, transaction_data: dict, pattern_data: dict,
                         anomaly_data: dict, alert_data: dict,
                         cluster_data: dict, profile_data: dict) -> FraudReport:
        """Compile all agent findings into a fraud investigation report."""
        self.reports_generated += 1
        total_patterns = pattern_data.get("total_patterns", 0)
        total_anomalies = anomaly_data.get("total", 0)
        critical_count = (pattern_data.get("critical_count", 0) +
                         anomaly_data.get("by_severity", {}).get("critical", 0))
        if critical_count > 0:
            severity = "critical"
        elif total_patterns > 5 or total_anomalies > 10:
            severity = "high"
        elif total_patterns > 0 or total_anomalies > 0:
            severity = "medium"
        else:
            severity = "low"
        value_at_risk = sum(p.get("total_value", 0) for p in pattern_data.get("by_type", {}).values() if isinstance(p, (int, float)))
        summary = self._generate_summary(severity, total_patterns, total_anomalies,
                                          alert_data.get("total", 0), cluster_data.get("total", 0))
        actions = self._recommend_actions(severity, pattern_data, anomaly_data)
        report = FraudReport(
            report_id=f"FRAUD-RPT-{self.reports_generated:06d}",
            investigation_type="comprehensive", severity=severity,
            summary=summary,
            transactions_analyzed=transaction_data.get("total", 0),
            addresses_involved=profile_data.get("total_profiled", 0),
            patterns_detected=total_patterns,
            anomalies_detected=total_anomalies,
            alerts_generated=alert_data.get("total", 0),
            clusters_found=cluster_data.get("total", 0),
            total_value_at_risk=value_at_risk,
            recommended_actions=actions,
        )
        return report

    def _generate_summary(self, severity: str, patterns: int, anomalies: int,
                           alerts: int, clusters: int) -> str:
        parts = [f"Investigation Severity: {severity.upper()}"]
        if patterns > 0:
            parts.append(f"{patterns} fraud patterns detected")
        if anomalies > 0:
            parts.append(f"{anomalies} statistical anomalies identified")
        if alerts > 0:
            parts.append(f"{alerts} active alerts generated")
        if clusters > 0:
            parts.append(f"{clusters} suspicious address clusters found")
        if patterns == 0 and anomalies == 0:
            parts.append("No significant fraud indicators detected")
        return ". ".join(parts) + "."

    def _recommend_actions(self, severity: str, patterns: dict, anomalies: dict) -> list[str]:
        actions = []
        if severity == "critical":
            actions.append("IMMEDIATE: Freeze related accounts/contracts")
            actions.append("Escalate to security team and legal counsel")
        if patterns.get("by_type", {}).get("wash_trading", 0) > 0:
            actions.append("Investigate wash trading participants for market manipulation")
        if patterns.get("by_type", {}).get("rug_pull", 0) > 0:
            actions.append("Monitor project deployer wallets for fund movement")
        if anomalies.get("total", 0) > 5:
            actions.append("Review anomaly triggers for coordinated attack patterns")
        if not actions:
            actions.append("Continue monitoring — no immediate action required")
        return actions

    def get_stats(self) -> dict[str, Any]:
        return {"reports_generated": self.reports_generated}
