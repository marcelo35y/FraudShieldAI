"""Models for fraud detection alerts and findings."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional
import uuid


class Severity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FraudType(Enum):
    WASH_TRADING = "wash_trading"
    PUMP_AND_DUMP = "pump_and_dump"
    RUG_PULL = "rug_pull"
    FLASH_LOAN_ATTACK = "flash_loan_attack"
    SYBIL_ATTACK = "sybil_attack"
    SANDWICH_ATTACK = "sandwich_attack"
    FRONT_RUNNING = "front_running"
    MONEY_LAUNDERING = "money_laundering"
    PHISHING = "phishing"
    ANOMALOUS_VOLUME = "anomalous_volume"
    ANOMALOUS_PRICE = "anomalous_price"
    SUSPICIOUS_PATTERN = "suspicious_pattern"


class AlertStatus(Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"
    ESCALATED = "escalated"


@dataclass
class FraudFinding:
    finding_id: str = field(default_factory=lambda: str(uuid.uuid4())[:12])
    fraud_type: FraudType = FraudType.SUSPICIOUS_PATTERN
    severity: Severity = Severity.MEDIUM
    title: str = ""
    description: str = ""
    evidence: list[str] = field(default_factory=list)
    addresses_involved: list[str] = field(default_factory=list)
    transactions: list[str] = field(default_factory=list)
    confidence_score: float = 0.0
    timestamp: datetime = field(default_factory=datetime.utcnow)
    chain: str = "ethereum"
    estimated_loss_usd: float = 0.0
    metadata: dict = field(default_factory=dict)

    @property
    def risk_level(self) -> str:
        if self.confidence_score >= 0.9:
            return "critical"
        if self.confidence_score >= 0.7:
            return "high"
        if self.confidence_score >= 0.4:
            return "medium"
        return "low"

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "fraud_type": self.fraud_type.value,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "confidence": self.confidence_score,
            "addresses": self.addresses_involved,
            "tx_count": len(self.transactions),
            "chain": self.chain,
            "estimated_loss": self.estimated_loss_usd,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass
class Alert:
    alert_id: str = field(default_factory=lambda: str(uuid.uuid4())[:12])
    finding: Optional[FraudFinding] = None
    severity: Severity = Severity.MEDIUM
    status: AlertStatus = AlertStatus.OPEN
    title: str = ""
    message: str = ""
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    assigned_to: Optional[str] = None
    escalation_level: int = 0
    notifications_sent: list[str] = field(default_factory=list)
    acknowledged: bool = False
    resolution_notes: str = ""
    tags: list[str] = field(default_factory=list)

    def escalate(self, reason: str = "") -> None:
        self.escalation_level += 1
        self.status = AlertStatus.ESCALATED
        self.updated_at = datetime.utcnow()
        if reason:
            self.resolution_notes += f"\nEscalation reason: {reason}"

    def acknowledge(self, user: str = "system") -> None:
        self.acknowledged = True
        self.assigned_to = user
        self.status = AlertStatus.INVESTIGATING
        self.updated_at = datetime.utcnow()

    def resolve(self, notes: str = "", false_positive: bool = False) -> None:
        self.status = AlertStatus.FALSE_POSITIVE if false_positive else AlertStatus.RESOLVED
        self.resolution_notes = notes
        self.updated_at = datetime.utcnow()

    @property
    def is_stale(self) -> bool:
        return (datetime.utcnow() - self.updated_at).total_seconds() > 3600

    @property
    def priority_score(self) -> float:
        sev_mult = {"low": 1.0, "medium": 2.0, "high": 4.0, "critical": 8.0}
        base = sev_mult.get(self.severity.value, 1.0)
        return base * (1 + self.escalation_level * 0.5)

    def to_dict(self) -> dict:
        return {
            "alert_id": self.alert_id,
            "title": self.title,
            "severity": self.severity.value,
            "status": self.status.value,
            "created": self.created_at.isoformat(),
            "escalation": self.escalation_level,
            "acknowledged": self.acknowledged,
        }


@dataclass
class InvestigationReport:
    report_id: str = field(default_factory=lambda: str(uuid.uuid4())[:12])
    title: str = ""
    summary: str = ""
    findings: list[FraudFinding] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)
    addresses_analyzed: list[str] = field(default_factory=list)
    total_transactions_analyzed: int = 0
    chains_covered: list[str] = field(default_factory=list)
    time_range_start: Optional[datetime] = None
    time_range_end: Optional[datetime] = None
    generated_at: datetime = field(default_factory=datetime.utcnow)
    recommendations: list[str] = field(default_factory=list)
    overall_risk_score: float = 0.0

    @property
    def critical_findings(self) -> list[FraudFinding]:
        return [f for f in self.findings if f.severity == Severity.CRITICAL]

    @property
    def total_estimated_loss(self) -> float:
        return sum(f.estimated_loss_usd for f in self.findings)

    def to_dict(self) -> dict:
        return {
            "report_id": self.report_id,
            "title": self.title,
            "summary": self.summary,
            "findings_count": len(self.findings),
            "critical_count": len(self.critical_findings),
            "total_loss": self.total_estimated_loss,
            "risk_score": self.overall_risk_score,
            "generated": self.generated_at.isoformat(),
        }
