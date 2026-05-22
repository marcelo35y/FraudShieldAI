"""Alert Manager Agent - Manages the lifecycle of fraud detection alerts."""

from __future__ import annotations

import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta
from typing import Any, Optional

from fraudshield.agents.base_agent import BaseAgent, AgentMessage
from fraudshield.models.alert import (
    Alert,
    AlertSeverity,
    AlertStatus,
    AlertCategory,
)


class AlertManager(BaseAgent):
    """Agent that manages the complete lifecycle of fraud detection alerts.

    Handles alert creation, deduplication, escalation, assignment,
    and provides querying and analytics capabilities.
    """

    DEFAULT_CONFIG = {
        "max_active_alerts": 10_000,
        "deduplication_window_hours": 1,
        "auto_escalate_age_hours": 24,
        "critical_escalate_age_hours": 1,
        "max_alerts_per_address_per_hour": 10,
        "severity_weights": {
            "critical": 1.0,
            "high": 0.8,
            "medium": 0.5,
            "low": 0.3,
            "info": 0.1,
        },
        "enable_deduplication": True,
        "enable_auto_escalation": True,
        "enable_rate_limiting": True,
        "notification_channels": ["internal"],
        "retention_days": 90,
    }

    def __init__(self, config: Optional[dict[str, Any]] = None):
        merged_config = {**self.DEFAULT_CONFIG, **(config or {})}
        super().__init__(
            name="AlertManager",
            description="Manages fraud detection alert lifecycle",
            config=merged_config,
        )
        self._alerts: dict[str, Alert] = {}
        self._alerts_by_address: dict[str, list[str]] = defaultdict(list)
        self._alerts_by_category: dict[AlertCategory, list[str]] = defaultdict(list)
        self._alerts_by_severity: dict[AlertSeverity, list[str]] = defaultdict(list)
        self._recent_alerts: deque[Alert] = deque(maxlen=1000)
        self._rate_limiter: dict[str, deque[datetime]] = defaultdict(
            lambda: deque(maxlen=100)
        )
        self._notification_queue: deque[dict[str, Any]] = deque(maxlen=5000)
        self._suppressed_alerts: list[dict[str, Any]] = []

    def _register_handlers(self) -> None:
        """Register message handlers."""
        self._handlers = {
            "create_alert": self._handle_create_alert,
            "acknowledge_alert": self._handle_acknowledge,
            "escalate_alert": self._handle_escalate,
            "resolve_alert": self._handle_resolve,
            "get_alert": self._handle_get_alert,
            "get_active_alerts": self._handle_get_active,
            "get_alerts_by_address": self._handle_get_by_address,
            "get_alerts_by_category": self._handle_get_by_category,
            "get_statistics": self._handle_get_statistics,
            "add_evidence": self._handle_add_evidence,
            "bulk_create": self._handle_bulk_create,
        }

    async def _handle_create_alert(self, message: AgentMessage) -> dict[str, Any]:
        """Handle alert creation."""
        alert_data = message.payload
        alert = self.create_alert(alert_data)
        if alert:
            return {"status": "created", "alert": alert.to_dict()}
        return {"status": "suppressed", "reason": "deduplication or rate limit"}

    async def _handle_acknowledge(self, message: AgentMessage) -> dict[str, Any]:
        """Handle alert acknowledgment."""
        alert_id = message.payload["alert_id"]
        assigned_to = message.payload.get("assigned_to")
        return self.acknowledge_alert(alert_id, assigned_to)

    async def _handle_escalate(self, message: AgentMessage) -> dict[str, Any]:
        """Handle alert escalation."""
        alert_id = message.payload["alert_id"]
        return self.escalate_alert(alert_id)

    async def _handle_resolve(self, message: AgentMessage) -> dict[str, Any]:
        """Handle alert resolution."""
        alert_id = message.payload["alert_id"]
        is_fp = message.payload.get("false_positive", False)
        return self.resolve_alert(alert_id, is_fp)

    async def _handle_get_alert(self, message: AgentMessage) -> dict[str, Any]:
        """Get a specific alert."""
        alert_id = message.payload["alert_id"]
        alert = self._alerts.get(alert_id)
        if alert:
            return {"alert": alert.to_dict()}
        return {"error": "Alert not found"}

    async def _handle_get_active(self, message: AgentMessage) -> dict[str, Any]:
        """Get all active alerts."""
        limit = message.payload.get("limit", 100)
        alerts = self.get_active_alerts(limit)
        return {"alerts": alerts, "count": len(alerts)}

    async def _handle_get_by_address(self, message: AgentMessage) -> dict[str, Any]:
        """Get alerts for a specific address."""
        address = message.payload["address"]
        alerts = self.get_alerts_for_address(address)
        return {"alerts": alerts, "count": len(alerts)}

    async def _handle_get_by_category(self, message: AgentMessage) -> dict[str, Any]:
        """Get alerts by category."""
        category = AlertCategory(message.payload["category"])
        alerts = self.get_alerts_by_category(category)
        return {"alerts": alerts, "count": len(alerts)}

    async def _handle_get_statistics(self, message: AgentMessage) -> dict[str, Any]:
        """Get alert statistics."""
        return self.get_statistics()

    async def _handle_add_evidence(self, message: AgentMessage) -> dict[str, Any]:
        """Add evidence to an alert."""
        alert_id = message.payload["alert_id"]
        evidence = message.payload["evidence"]
        return self.add_evidence(alert_id, evidence)

    async def _handle_bulk_create(self, message: AgentMessage) -> dict[str, Any]:
        """Create multiple alerts."""
        alerts_data = message.payload["alerts"]
        results = []
        for data in alerts_data:
            result = self.create_alert(data)
            results.append(result)
        created = sum(1 for r in results if r is not None)
        return {"created": created, "total": len(alerts_data)}

    async def process(self, data: dict[str, Any]) -> dict[str, Any]:
        """Process alert management requests.

        Args:
            data: Alert data or command

        Returns:
            Processing results
        """
        action = data.get("action", "create")

        if action == "create":
            alert = self.create_alert(data)
            if alert:
                return {"status": "created", "alert": alert.to_dict()}
            return {"status": "suppressed"}
        elif action == "acknowledge":
            return self.acknowledge_alert(data["alert_id"], data.get("assigned_to"))
        elif action == "escalate":
            return self.escalate_alert(data["alert_id"])
        elif action == "resolve":
            return self.resolve_alert(data["alert_id"], data.get("false_positive", False))
        elif action == "stats":
            return self.get_statistics()
        else:
            raise ValueError(f"Unknown action: {action}")

    def create_alert(self, alert_data: dict[str, Any]) -> Optional[Alert]:
        """Create a new alert with deduplication and rate limiting.

        Args:
            alert_data: Alert data dictionary

        Returns:
            Created Alert or None if suppressed
        """
        # Build alert from data
        if "title" not in alert_data:
            raise ValueError("Alert must have a title")

        alert = Alert(
            category=AlertCategory(alert_data.get("category", "other")),
            severity=AlertSeverity(alert_data.get("severity", "medium")),
            title=alert_data["title"],
            description=alert_data.get("description", ""),
            addresses=alert_data.get("addresses", []),
            transactions=alert_data.get("transactions", []),
            chain=alert_data.get("chain", "ethereum"),
            risk_score=alert_data.get("risk_score", 0.0),
            confidence=alert_data.get("confidence", 0.0),
            detected_by=alert_data.get("detected_by", ""),
            evidence=alert_data.get("evidence", []),
            recommended_actions=alert_data.get("recommended_actions", []),
            tags=alert_data.get("tags", []),
        )

        # Rate limiting
        if self.config["enable_rate_limiting"]:
            for address in alert.addresses:
                if not self._check_rate_limit(address):
                    self._suppressed_alerts.append({
                        "alert_title": alert.title,
                        "reason": "rate_limited",
                        "address": address,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    })
                    return None

        # Deduplication
        if self.config["enable_deduplication"]:
            if self._is_duplicate(alert):
                self._suppressed_alerts.append({
                    "alert_title": alert.title,
                    "reason": "duplicate",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })
                return None

        # Store alert
        self._alerts[alert.alert_id] = alert
        self._recent_alerts.append(alert)

        # Index by address
        for address in alert.addresses:
            self._alerts_by_address[address].append(alert.alert_id)

        # Index by category and severity
        self._alerts_by_category[alert.category].append(alert.alert_id)
        self._alerts_by_severity[alert.severity].append(alert.alert_id)

        # Queue notification
        self._queue_notification(alert)

        self.metrics.alerts_generated += 1
        self.metrics.last_activity = datetime.now(timezone.utc)

        return alert

    def acknowledge_alert(
        self, alert_id: str, assigned_to: Optional[str] = None
    ) -> dict[str, Any]:
        """Acknowledge an alert.

        Args:
            alert_id: Alert ID to acknowledge
            assigned_to: Optional analyst to assign

        Returns:
            Operation result
        """
        alert = self._alerts.get(alert_id)
        if not alert:
            return {"error": "Alert not found"}

        if not alert.is_active:
            return {"error": f"Alert is already {alert.status.value}"}

        alert.acknowledge(assigned_to)
        return {"status": "acknowledged", "alert_id": alert_id}

    def escalate_alert(self, alert_id: str) -> dict[str, Any]:
        """Escalate an alert.

        Args:
            alert_id: Alert ID to escalate

        Returns:
            Operation result
        """
        alert = self._alerts.get(alert_id)
        if not alert:
            return {"error": "Alert not found"}

        alert.escalate()
        self._queue_notification(alert)
        return {"status": "escalated", "alert_id": alert_id}

    def resolve_alert(
        self, alert_id: str, is_false_positive: bool = False
    ) -> dict[str, Any]:
        """Resolve an alert.

        Args:
            alert_id: Alert ID to resolve
            is_false_positive: Whether this is a false positive

        Returns:
            Operation result
        """
        alert = self._alerts.get(alert_id)
        if not alert:
            return {"error": "Alert not found"}

        alert.resolve(is_false_positive)
        status = "false_positive" if is_false_positive else "resolved"
        return {"status": status, "alert_id": alert_id}

    def add_evidence(self, alert_id: str, evidence: dict[str, Any]) -> dict[str, Any]:
        """Add evidence to an alert.

        Args:
            alert_id: Alert ID
            evidence: Evidence data

        Returns:
            Operation result
        """
        alert = self._alerts.get(alert_id)
        if not alert:
            return {"error": "Alert not found"}

        alert.add_evidence(evidence)
        return {"status": "evidence_added", "alert_id": alert_id}

    def get_active_alerts(self, limit: int = 100) -> list[dict[str, Any]]:
        """Get all active alerts sorted by severity and age.

        Args:
            limit: Maximum alerts to return

        Returns:
            List of active alert dictionaries
        """
        active = [a for a in self._alerts.values() if a.is_active]
        severity_order = {
            AlertSeverity.CRITICAL: 0,
            AlertSeverity.HIGH: 1,
            AlertSeverity.MEDIUM: 2,
            AlertSeverity.LOW: 3,
            AlertSeverity.INFO: 4,
        }
        active.sort(key=lambda a: (severity_order.get(a.severity, 5), a.created_at))
        return [a.to_dict() for a in active[:limit]]

    def get_alerts_for_address(self, address: str) -> list[dict[str, Any]]:
        """Get all alerts for a specific address.

        Args:
            address: Blockchain address

        Returns:
            List of alert dictionaries
        """
        alert_ids = self._alerts_by_address.get(address, [])
        alerts = [self._alerts[aid].to_dict() for aid in alert_ids if aid in self._alerts]
        return alerts

    def get_alerts_by_category(self, category: AlertCategory) -> list[dict[str, Any]]:
        """Get all alerts in a category.

        Args:
            category: Alert category

        Returns:
            List of alert dictionaries
        """
        alert_ids = self._alerts_by_category.get(category, [])
        alerts = [self._alerts[aid].to_dict() for aid in alert_ids if aid in self._alerts]
        return alerts

    def get_statistics(self) -> dict[str, Any]:
        """Get comprehensive alert statistics.

        Returns:
            Statistics dictionary
        """
        total = len(self._alerts)
        active = sum(1 for a in self._alerts.values() if a.is_active)
        resolved = sum(
            1 for a in self._alerts.values()
            if a.status in (AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE)
        )
        escalated = sum(
            1 for a in self._alerts.values()
            if a.status == AlertStatus.ESCALATED
        )

        severity_breakdown = {
            sev.value: len(ids)
            for sev, ids in self._alerts_by_severity.items()
        }

        category_breakdown = {
            cat.value: len(ids)
            for cat, ids in self._alerts_by_category.items()
        }

        # Calculate average resolution time
        resolution_times: list[float] = []
        for alert in self._alerts.values():
            if alert.resolved_at:
                delta = alert.resolved_at - alert.created_at
                resolution_times.append(delta.total_seconds() / 3600)

        avg_resolution_hours = (
            sum(resolution_times) / len(resolution_times)
            if resolution_times else 0
        )

        return {
            "total_alerts": total,
            "active_alerts": active,
            "resolved_alerts": resolved,
            "escalated_alerts": escalated,
            "suppressed_alerts": len(self._suppressed_alerts),
            "severity_breakdown": severity_breakdown,
            "category_breakdown": category_breakdown,
            "avg_resolution_hours": round(avg_resolution_hours, 2),
            "notification_queue_size": len(self._notification_queue),
            "metrics": self.metrics.to_dict(),
        }

    def _check_rate_limit(self, address: str) -> bool:
        """Check if an address has exceeded alert rate limit.

        Args:
            address: Blockchain address

        Returns:
            True if within rate limit, False if exceeded
        """
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(hours=1)
        window = self._rate_limiter[address]

        # Clean old entries
        while window and window[0] < cutoff:
            window.popleft()

        max_per_hour = self.config["max_alerts_per_address_per_hour"]
        if len(window) >= max_per_hour:
            return False

        window.append(now)
        return True

    def _is_duplicate(self, alert: Alert) -> bool:
        """Check if an alert is a duplicate of a recent alert.

        Args:
            alert: Alert to check

        Returns:
            True if duplicate
        """
        window_hours = self.config["deduplication_window_hours"]
        cutoff = datetime.now(timezone.utc) - timedelta(hours=window_hours)

        for recent in self._recent_alerts:
            if recent.created_at < cutoff:
                continue

            # Same category and similar title
            if recent.category == alert.category and recent.title == alert.title:
                # Same addresses involved
                if set(recent.addresses) == set(alert.addresses):
                    return True

        return False

    def _queue_notification(self, alert: Alert) -> None:
        """Queue a notification for an alert.

        Args:
            alert: Alert to notify about
        """
        severity_weights = self.config["severity_weights"]
        weight = severity_weights.get(alert.severity.value, 0.5)

        notification = {
            "alert_id": alert.alert_id,
            "severity": alert.severity.value,
            "title": alert.title,
            "description": alert.description,
            "weight": weight,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "channels": self.config["notification_channels"],
        }
        self._notification_queue.append(notification)

    def get_notification_queue(self, limit: int = 100) -> list[dict[str, Any]]:
        """Get pending notifications.

        Args:
            limit: Maximum notifications to return

        Returns:
            List of notification dictionaries
        """
        return list(self._notification_queue)[-limit:]

    def process_auto_escalation(self) -> list[str]:
        """Process auto-escalation for aged alerts.

        Returns:
            List of auto-escalated alert IDs
        """
        if not self.config["enable_auto_escalation"]:
            return []

        now = datetime.now(timezone.utc)
        escalated: list[str] = []

        for alert in self._alerts.values():
            if not alert.is_active:
                continue

            age_hours = (now - alert.created_at).total_seconds() / 3600

            if alert.severity == AlertSeverity.CRITICAL:
                threshold = self.config["critical_escalate_age_hours"]
            else:
                threshold = self.config["auto_escalate_age_hours"]

            if age_hours > threshold:
                alert.escalate()
                escalated.append(alert.alert_id)
                self._queue_notification(alert)

        return escalated

    def clear_state(self) -> None:
        """Clear all internal state."""
        self._alerts.clear()
        self._alerts_by_address.clear()
        self._alerts_by_category.clear()
        self._alerts_by_severity.clear()
        self._recent_alerts.clear()
        self._rate_limiter.clear()
        self._notification_queue.clear()
        self._suppressed_alerts.clear()
        self.reset_metrics()
