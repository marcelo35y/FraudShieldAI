"""Address profiling data models."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class AddressTag(str, Enum):
    """Tags that can be associated with an address."""

    EXCHANGE = "exchange"
    MIXER = "mixer"
    DARKNET = "darknet"
    GAMBLING = "gambling"
    DEFI_PROTOCOL = "defi_protocol"
    BRIDGE = "bridge"
    SCAM = "scam"
    RUG_PULL = "rug_pull"
    PHISHING = "phishing"
    SANCTIONED = "sanctioned"
    WHALE = "whale"
    BOT = "bot"
    CONTRACT = "contract"
    EOA = "eoa"
    TREASURY = "treasury"
    STAKING = "staking"
    UNKNOWN = "unknown"


class RiskLevel(str, Enum):
    """Risk classification levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"


class AddressProfile(BaseModel):
    """Comprehensive profile of a blockchain address."""

    address: str = Field(..., description="Blockchain address")
    chain: str = Field(default="ethereum", description="Blockchain network")
    first_seen: Optional[datetime] = Field(
        default=None, description="First transaction timestamp"
    )
    last_seen: Optional[datetime] = Field(
        default=None, description="Last transaction timestamp"
    )
    tags: list[AddressTag] = Field(
        default_factory=list, description="Associated tags"
    )
    labels: list[str] = Field(
        default_factory=list, description="Human-readable labels"
    )
    risk_level: RiskLevel = Field(
        default=RiskLevel.NONE, description="Overall risk level"
    )
    risk_score: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Risk score (0-1)"
    )
    total_transactions: int = Field(
        default=0, ge=0, description="Total transaction count"
    )
    total_value_usd: float = Field(
        default=0.0, ge=0, description="Total USD value transacted"
    )
    balance_usd: float = Field(
        default=0.0, ge=0, description="Current balance in USD"
    )
    unique_counterparties: int = Field(
        default=0, ge=0, description="Number of unique counterparties"
    )
    avg_transaction_value: float = Field(
        default=0.0, ge=0, description="Average transaction value USD"
    )
    largest_transaction: float = Field(
        default=0.0, ge=0, description="Largest single transaction USD"
    )
    activity_hours: dict[int, int] = Field(
        default_factory=dict, description="Transaction count by hour of day"
    )
    associated_clusters: list[str] = Field(
        default_factory=list, description="Cluster IDs this address belongs to"
    )
    known_associates: list[str] = Field(
        default_factory=list, description="Known associated addresses"
    )
    compliance_flags: list[str] = Field(
        default_factory=list, description="Compliance-related flags"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Additional metadata"
    )
    analyzed_at: Optional[datetime] = Field(
        default=None, description="When this profile was last analyzed"
    )

    @property
    def age_days(self) -> Optional[int]:
        """Account age in days."""
        if self.first_seen is None:
            return None
        delta = datetime.now(timezone.utc) - self.first_seen
        return delta.days

    @property
    def is_dormant(self) -> bool:
        """Check if address has been inactive for 90+ days."""
        if self.last_seen is None:
            return True
        delta = datetime.now(timezone.utc) - self.last_seen
        return delta.days > 90

    @property
    def is_high_risk(self) -> bool:
        """Check if address is high or critical risk."""
        return self.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    @property
    def has_compliance_issues(self) -> bool:
        """Check if address has compliance flags."""
        return len(self.compliance_flags) > 0

    @property
    def tag_names(self) -> list[str]:
        """Get tag names as strings."""
        return [t.value for t in self.tags]

    def add_tag(self, tag: AddressTag) -> None:
        """Add a tag to the address."""
        if tag not in self.tags:
            self.tags.append(tag)

    def remove_tag(self, tag: AddressTag) -> None:
        """Remove a tag from the address."""
        if tag in self.tags:
            self.tags.remove(tag)

    def add_compliance_flag(self, flag: str) -> None:
        """Add a compliance flag."""
        if flag not in self.compliance_flags:
            self.compliance_flags.append(flag)

    def update_risk_score(self, score: float) -> None:
        """Update risk score and corresponding risk level."""
        self.risk_score = max(0.0, min(1.0, score))
        if self.risk_score >= 0.8:
            self.risk_level = RiskLevel.CRITICAL
        elif self.risk_score >= 0.6:
            self.risk_level = RiskLevel.HIGH
        elif self.risk_score >= 0.4:
            self.risk_level = RiskLevel.MEDIUM
        elif self.risk_score >= 0.2:
            self.risk_level = RiskLevel.LOW
        else:
            self.risk_level = RiskLevel.NONE

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        return self.model_dump(mode="json")
