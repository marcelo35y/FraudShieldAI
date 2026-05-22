"""Alert data models."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class AlertSeverity(str, Enum):
    """Alert severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AlertStatus(str, Enum):
    """Alert lifecycle statuses."""

    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"
    ESCALATED = "escalated"


class AlertCategory(str, Enum):
    """Categories of fraud alerts."""

    WASH_TRADING = "wash_trading"
    PUMP_AND_DUMP = "pump_and_dump"
    RUG_PULL = "rug_pull"
    SYBIL_ATTACK = "sybil_attack"
    FLASH_LOAN_EXPLOIT = "flash_loan_exploit"
    SANDWICH_ATTACK = "sandwich_attack"
    FRONT_RUNNING = "front_running"
    MONEY_LAUNDERING = "money_laundering"
    SANCTIONS_VIOLATION = "sanctions_violation"
    UNUSUAL_ACTIVITY = "unusual_activity"
    ACCOUNT_TAKEOVER = "account_takeover"
    PHISHING = "phishing"
    MARKET_MANIPULATION = "market_manipulation"
    OTHER = "other"


class Alert(BaseModel):
    """Represents a fraud detection alert."""

    alert_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()), description="Unique alert ID"
    )
    category: AlertCategory = Field(
        default=AlertCategory.OTHER, description="Alert category"
    )
    severity: AlertSeverity = Field(
        default=AlertSeverity.MEDIUM, description="Alert severity"
    )
    status: AlertStatus = Field(
        default=AlertStatus.NEW, description="Current alert status"
    )
    title: str = Field(..., description="Short alert title")
    description: str = Field(default="", description="Detailed alert description")
    addresses: list[str] = Field(
        default_factory=list, description="Addresses involved"
    )
    transactions: list[str] = Field(
        default_factory=list, description="Transaction hashes involved"
    )
    chain: str = Field(default="ethereum", description="Blockchain network")
    risk_score: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Risk score (0-1)"
    )
    confidence: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Detection confidence (0-1)"
    )
    detected_by: str = Field(
        default="", description="Agent that detected the issue"
    )
    evidence: list[dict[str, Any]] = Field(
        default_factory=list, description="Supporting evidence"
    )
    recommended_actions: list[str] = Field(
        default_factory=list, description="Recommended response actions"
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Alert creation time",
    )
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Last update time",
    )
    resolved_at: Optional[datetime] = Field(
        default=None, description="Resolution time"
    )
    assigned_to: Optional[str] = Field(
        default=None, description="Assigned analyst/team"
    )
    tags: list[str] = Field(default_factory=list, description="Freeform tags")
    related_alerts: list[str] = Field(
        default_factory=list, description="Related alert IDs"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Additional metadata"
    )

    @property
    def is_active(self) -> bool:
        """Check if alert is in an active state."""
        return self.status in (
            AlertStatus.NEW,
            AlertStatus.ACKNOWLEDGED,
            AlertStatus.INVESTIGATING,
        )

    @property
    def is_critical(self) -> bool:
        """Check if alert is critical severity."""
        return self.severity == AlertSeverity.CRITICAL

    @property
    def age_hours(self) -> float:
        """Alert age in hours."""
        delta = datetime.now(timezone.utc) - self.created_at
        return delta.total_seconds() / 3600

    def acknowledge(self, assigned_to: Optional[str] = None) -> None:
        """Acknowledge the alert."""
        self.status = AlertStatus.ACKNOWLEDGED
        if assigned_to:
            self.assigned_to = assigned_to
        self.updated_at = datetime.now(timezone.utc)

    def escalate(self) -> None:
        """Escalate the alert."""
        self.status = AlertStatus.ESCALATED
        self.updated_at = datetime.now(timezone.utc)

    def resolve(self, is_false_positive: bool = False) -> None:
        """Resolve the alert."""
        if is_false_positive:
            self.status = AlertStatus.FALSE_POSITIVE
        else:
            self.status = AlertStatus.RESOLVED
        self.resolved_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)

    def add_evidence(self, evidence: dict[str, Any]) -> None:
        """Add evidence to the alert."""
        evidence["added_at"] = datetime.now(timezone.utc).isoformat()
        self.evidence.append(evidence)
        self.updated_at = datetime.now(timezone.utc)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        return self.model_dump(mode="json")
