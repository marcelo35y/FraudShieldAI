"""Cluster data models for grouping suspicious addresses."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class ClusterType(str, Enum):
    """Types of address clusters."""

    WASH_TRADING = "wash_trading"
    PUMP_AND_DUMP = "pump_and_dump"
    RUG_PULL = "rug_pull"
    SYBIL = "sybil"
    MONEY_LAUNDERING = "money_laundering"
    MIXER_SERVICE = "mixer_service"
    EXCHANGE_WALLET = "exchange_wallet"
    DEFI_PROTOCOL = "defi_protocol"
    UNKNOWN = "unknown"


class ClusterMember(BaseModel):
    """A member address within a cluster."""

    address: str = Field(..., description="Blockchain address")
    role: str = Field(default="member", description="Role in cluster")
    risk_score: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Individual risk score"
    )
    transaction_count: int = Field(
        default=0, ge=0, description="Transactions within cluster"
    )
    total_value_usd: float = Field(
        default=0.0, ge=0, description="Total value within cluster"
    )
    first_seen: Optional[datetime] = Field(
        default=None, description="First activity in cluster"
    )
    last_seen: Optional[datetime] = Field(
        default=None, description="Last activity in cluster"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Additional metadata"
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        return self.model_dump(mode="json")


class Cluster(BaseModel):
    """Represents a cluster of related addresses."""

    cluster_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()), description="Unique cluster ID"
    )
    cluster_type: ClusterType = Field(
        default=ClusterType.UNKNOWN, description="Type of cluster"
    )
    name: str = Field(default="", description="Human-readable cluster name")
    description: str = Field(default="", description="Cluster description")
    members: list[ClusterMember] = Field(
        default_factory=list, description="Cluster member addresses"
    )
    risk_score: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Overall cluster risk score"
    )
    total_value_usd: float = Field(
        default=0.0, ge=0, description="Total USD value in cluster"
    )
    transaction_count: int = Field(
        default=0, ge=0, description="Total transactions within cluster"
    )
    chain: str = Field(default="ethereum", description="Blockchain network")
    detected_by: str = Field(
        default="", description="Agent that detected the cluster"
    )
    detection_method: str = Field(
        default="", description="Method used for detection"
    )
    confidence: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Detection confidence"
    )
    tags: list[str] = Field(default_factory=list, description="Cluster tags")
    related_clusters: list[str] = Field(
        default_factory=list, description="Related cluster IDs"
    )
    alerts: list[str] = Field(
        default_factory=list, description="Associated alert IDs"
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Creation timestamp",
    )
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Last update timestamp",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Additional metadata"
    )

    @property
    def size(self) -> int:
        """Number of members in cluster."""
        return len(self.members)

    @property
    def unique_addresses(self) -> set[str]:
        """Get set of member addresses."""
        return {m.address for m in self.members}

    @property
    def avg_risk_score(self) -> float:
        """Average risk score of cluster members."""
        if not self.members:
            return 0.0
        return sum(m.risk_score for m in self.members) / len(self.members)

    @property
    def high_risk_members(self) -> list[ClusterMember]:
        """Get members with risk score >= 0.7."""
        return [m for m in self.members if m.risk_score >= 0.7]

    def add_member(self, member: ClusterMember) -> None:
        """Add a member to the cluster."""
        existing = {m.address for m in self.members}
        if member.address not in existing:
            self.members.append(member)
            self.updated_at = datetime.now(timezone.utc)

    def remove_member(self, address: str) -> bool:
        """Remove a member from the cluster."""
        original_count = len(self.members)
        self.members = [m for m in self.members if m.address != address]
        if len(self.members) < original_count:
            self.updated_at = datetime.now(timezone.utc)
            return True
        return False

    def get_member(self, address: str) -> Optional[ClusterMember]:
        """Get a specific member by address."""
        for member in self.members:
            if member.address == address:
                return member
        return None

    def merge(self, other: "Cluster") -> None:
        """Merge another cluster into this one."""
        existing = self.unique_addresses
        for member in other.members:
            if member.address not in existing:
                self.members.append(member)
                existing.add(member.address)
        for tag in other.tags:
            if tag not in self.tags:
                self.tags.append(tag)
        self.transaction_count += other.transaction_count
        self.total_value_usd += other.total_value_usd
        self.updated_at = datetime.now(timezone.utc)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        return self.model_dump(mode="json")
