"""
AlertManager Agent — Fraud alert generation and notification routing.
Manages alert lifecycle, escalation, deduplication, and multi-channel
notification delivery for detected fraud events.
"""
import logging
import time
from dataclasses import dataclass, field
from typing import Any
from collections import defaultdict

logger = logging.getLogger(__name__)


@dataclass
class FraudAlert:
    alert_id: str
    severity: str  # "critical", "high", "medium", "low"
    category: str
    title: str
    description: str
    source_agent: str
    related_addresses: list[str] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    status: str = "new"  # "new", "acknowledged", "investigating", "resolved", "false_positive"
    escalated: bool = False
    notifications_sent: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id, "severity": self.severity,
            "category": self.category, "title": self.title,
            "status": self.status, "created_at": self.created_at,
            "escalated": self.escalated, "notifications": len(self.notifications_sent),
        }


class AlertManagerAgent:
    """Manages fraud alert lifecycle and notifications."""

    ESCALATION_RULES = {
        "critical": {"timeout_minutes": 5, "channels": ["email", "sms", "slack", "pagerduty"]},
        "high": {"timeout_minutes": 15, "channels": ["email", "slack"]},
        "medium": {"timeout_minutes": 60, "channels": ["email"]},
        "low": {"timeout_minutes": 1440, "channels": ["dashboard"]},
    }

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.alerts_created = 0
        self.alerts_resolved = 0
        self.active_alerts: list[FraudAlert] = []
        self.alert_history: list[FraudAlert] = []
        self._dedup_window: dict[str, float] = {}
        logger.info("AlertManagerAgent initialized")

    def create_alert(self, category: str, title: str, description: str,
                      source_agent: str, severity: str = "medium",
                      addresses: list[str] | None = None,
                      evidence: list[dict] | None = None) -> FraudAlert | None:
        """Create a new fraud alert with deduplication."""
        dedup_key = f"{category}:{','.join(sorted(addresses or []))}"
        if dedup_key in self._dedup_window:
            last_time = self._dedup_window[dedup_key]
            if time.time() - last_time < 300:  # 5 min dedup
                logger.info("Duplicate alert suppressed: %s", dedup_key)
                return None
        self._dedup_window[dedup_key] = time.time()
        self.alerts_created += 1
        alert = FraudAlert(
            alert_id=f"ALERT-{self.alerts_created:06d}",
            severity=severity, category=category, title=title,
            description=description, source_agent=source_agent,
            related_addresses=addresses or [], evidence=evidence or [],
        )
        self.active_alerts.append(alert)
        self.alert_history.append(alert)
        # Auto-escalate critical
        if severity == "critical":
            alert.escalated = True
        logger.info("Alert %s created: [%s] %s", alert.alert_id, severity, title)
        return alert

    def update_alert_status(self, alert_id: str, new_status: str) -> bool:
        for alert in self.active_alerts:
            if alert.alert_id == alert_id:
                alert.status = new_status
                if new_status in ("resolved", "false_positive"):
                    self.alerts_resolved += 1
                    self.active_alerts = [a for a in self.active_alerts if a.alert_id != alert_id]
                return True
        return False

    def get_alerts_by_severity(self, severity: str) -> list[FraudAlert]:
        return [a for a in self.active_alerts if a.severity == severity]

    def get_alerts_by_status(self, status: str) -> list[FraudAlert]:
        return [a for a in self.alert_history if a.status == status]

    def get_unacknowledged_alerts(self) -> list[FraudAlert]:
        return [a for a in self.active_alerts if a.status == "new"]

    def cleanup_old_dedup(self):
        cutoff = time.time() - 3600
        self._dedup_window = {k: v for k, v in self._dedup_window.items() if v > cutoff}

    def get_stats(self) -> dict[str, Any]:
        return {
            "alerts_created": self.alerts_created,
            "alerts_resolved": self.alerts_resolved,
            "active_alerts": len(self.active_alerts),
            "history_size": len(self.alert_history),
        }
