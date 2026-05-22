"""Transaction data models."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator


class TransactionType(str, Enum):
    """Types of blockchain transactions."""

    TRANSFER = "transfer"
    SWAP = "swap"
    APPROVAL = "approval"
    MINT = "mint"
    BURN = "burn"
    BRIDGE = "bridge"
    CONTRACT_CALL = "contract_call"
    UNKNOWN = "unknown"


class Chain(str, Enum):
    """Supported blockchain networks."""

    ETHEREUM = "ethereum"
    BITCOIN = "bitcoin"
    BSC = "bsc"
    POLYGON = "polygon"
    ARBITRUM = "arbitrum"
    OPTIMISM = "optimism"
    SOLANA = "solana"
    AVALANCHE = "avalanche"


class Transaction(BaseModel):
    """Represents a single blockchain transaction."""

    tx_hash: str = Field(..., description="Transaction hash/ID")
    chain: Chain = Field(default=Chain.ETHEREUM, description="Blockchain network")
    from_address: str = Field(..., description="Sender address")
    to_address: str = Field(..., description="Recipient address")
    value: float = Field(default=0.0, ge=0, description="Transaction value")
    value_usd: float = Field(default=0.0, ge=0, description="USD value at time of tx")
    gas_used: int = Field(default=0, ge=0, description="Gas consumed")
    gas_price: float = Field(default=0.0, ge=0, description="Gas price in native token")
    block_number: int = Field(default=0, ge=0, description="Block number")
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Transaction timestamp",
    )
    tx_type: TransactionType = Field(
        default=TransactionType.TRANSFER, description="Type of transaction"
    )
    token_address: Optional[str] = Field(
        default=None, description="ERC-20 token contract address if applicable"
    )
    token_symbol: Optional[str] = Field(default=None, description="Token symbol")
    method_id: Optional[str] = Field(
        default=None, description="4-byte method identifier"
    )
    status: str = Field(default="confirmed", description="Transaction status")
    confirmations: int = Field(default=0, ge=0, description="Number of confirmations")
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Additional metadata"
    )
    risk_score: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Computed risk score (0-1)"
    )
    flags: list[str] = Field(
        default_factory=list, description="Fraud detection flags"
    )

    @field_validator("tx_hash")
    @classmethod
    def validate_tx_hash(cls, v: str) -> str:
        """Validate transaction hash format."""
        if not v or len(v) < 8:
            raise ValueError("Transaction hash must be at least 8 characters")
        return v.lower()

    @field_validator("from_address", "to_address")
    @classmethod
    def validate_address(cls, v: str) -> str:
        """Validate and normalize address."""
        if not v or len(v) < 8:
            raise ValueError("Address must be at least 8 characters")
        return v.lower()

    @property
    def is_high_value(self) -> bool:
        """Check if transaction is high value (>$10,000)."""
        return self.value_usd > 10_000

    @property
    def is_self_transfer(self) -> bool:
        """Check if sender and receiver are the same."""
        return self.from_address == self.to_address

    @property
    def gas_cost_usd(self) -> float:
        """Estimate gas cost in USD."""
        return self.gas_used * self.gas_price

    def to_feature_vector(self) -> list[float]:
        """Convert transaction to numerical feature vector for ML."""
        return [
            self.value,
            self.value_usd,
            float(self.gas_used),
            self.gas_price,
            float(self.block_number),
            float(self.timestamp.timestamp()),
            float(self.tx_type.value == "transfer"),
            float(self.tx_type.value == "swap"),
            float(self.tx_type.value == "approval"),
            float(self.is_self_transfer),
            float(self.confirmations),
        ]

    def add_flag(self, flag: str) -> None:
        """Add a fraud detection flag."""
        if flag not in self.flags:
            self.flags.append(flag)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        return self.model_dump(mode="json")


class TransactionBatch(BaseModel):
    """A batch of transactions for bulk processing."""

    batch_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()), description="Unique batch ID"
    )
    transactions: list[Transaction] = Field(
        default_factory=list, description="List of transactions"
    )
    source: str = Field(default="api", description="Source of transaction data")
    chain: Chain = Field(default=Chain.ETHEREUM, description="Blockchain network")
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Batch creation time",
    )

    @property
    def size(self) -> int:
        """Number of transactions in batch."""
        return len(self.transactions)

    @property
    def total_value_usd(self) -> float:
        """Total USD value of all transactions."""
        return sum(tx.value_usd for tx in self.transactions)

    @property
    def unique_addresses(self) -> set[str]:
        """Get all unique addresses in this batch."""
        addresses: set[str] = set()
        for tx in self.transactions:
            addresses.add(tx.from_address)
            addresses.add(tx.to_address)
        return addresses

    @property
    def flagged_transactions(self) -> list[Transaction]:
        """Get all transactions with flags."""
        return [tx for tx in self.transactions if tx.flags]

    def add_transaction(self, tx: Transaction) -> None:
        """Add a transaction to the batch."""
        self.transactions.append(tx)

    def filter_by_address(self, address: str) -> list[Transaction]:
        """Filter transactions involving a specific address."""
        addr = address.lower()
        return [
            tx
            for tx in self.transactions
            if tx.from_address == addr or tx.to_address == addr
        ]

    def filter_by_value_range(
        self, min_value: float = 0, max_value: float = float("inf")
    ) -> list[Transaction]:
        """Filter transactions by USD value range."""
        return [
            tx
            for tx in self.transactions
            if min_value <= tx.value_usd <= max_value
        ]

    def sort_by_value(self, descending: bool = True) -> list[Transaction]:
        """Sort transactions by USD value."""
        return sorted(
            self.transactions, key=lambda tx: tx.value_usd, reverse=descending
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        return self.model_dump(mode="json")
