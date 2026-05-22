"""Models for address profiling and clustering."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class AddressProfile:
    address: str
    chain: str = "ethereum"
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    total_transactions: int = 0
    total_value_sent: float = 0.0
    total_value_received: float = 0.0
    unique_counterparties: int = 0
    contract_address: bool = False
    token_holdings: dict = field(default_factory=dict)
    risk_score: float = 0.0
    tags: list[str] = field(default_factory=list)
    associated_addresses: list[str] = field(default_factory=list)
    behavior_flags: list[str] = field(default_factory=list)
    transaction_frequency: float = 0.0
    avg_transaction_value: float = 0.0
    max_transaction_value: float = 0.0
    gas_spent_total: float = 0.0
    failed_transactions: int = 0
    interaction_protocols: list[str] = field(default_factory=list)
    cluster_id: Optional[str] = None
    is_exchange: bool = False
    is_contract: bool = False

    @property
    def net_flow(self) -> float:
        return self.total_value_received - self.total_value_sent

    @property
    def activity_span_days(self) -> float:
        if self.first_seen and self.last_seen:
            return (self.last_seen - self.first_seen).total_seconds() / 86400
        return 0.0

    @property
    def failure_rate(self) -> float:
        if self.total_transactions == 0:
            return 0.0
        return self.failed_transactions / self.total_transactions

    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "chain": self.chain,
            "risk_score": self.risk_score,
            "total_txs": self.total_transactions,
            "total_sent": self.total_value_sent,
            "total_received": self.total_value_received,
            "unique_parties": self.unique_counterparties,
            "flags": self.behavior_flags,
            "tags": self.tags,
            "cluster_id": self.cluster_id,
        }


@dataclass
class ClusterInfo:
    cluster_id: str
    addresses: list[str] = field(default_factory=list)
    cluster_type: str = "unknown"
    risk_score: float = 0.0
    total_value_transferred: float = 0.0
    internal_transactions: int = 0
    external_transactions: int = 0
    creation_time: Optional[datetime] = None
    last_activity: Optional[datetime] = None
    associated_tokens: list[str] = field(default_factory=list)
    fraud_indicators: list[str] = field(default_factory=list)
    centrality_scores: dict = field(default_factory=dict)
    community_id: Optional[str] = None

    @property
    def size(self) -> int:
        return len(self.addresses)

    @property
    def internal_ratio(self) -> float:
        total = self.internal_transactions + self.external_transactions
        if total == 0:
            return 0.0
        return self.internal_transactions / total

    def to_dict(self) -> dict:
        return {
            "cluster_id": self.cluster_id,
            "size": self.size,
            "type": self.cluster_type,
            "risk_score": self.risk_score,
            "addresses": self.addresses[:10],
            "fraud_indicators": self.fraud_indicators,
        }
