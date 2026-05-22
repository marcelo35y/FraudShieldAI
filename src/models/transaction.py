"""Models for blockchain transaction data."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class TransactionType(Enum):
    TRANSFER = "transfer"
    SWAP = "swap"
    APPROVAL = "approval"
    MINT = "mint"
    BURN = "burn"
    BRIDGE = "bridge"
    CONTRACT_CALL = "contract_call"
    FLASH_LOAN = "flash_loan"


class ChainType(Enum):
    ETHEREUM = "ethereum"
    BSC = "bsc"
    POLYGON = "polygon"
    ARBITRUM = "arbitrum"
    SOLANA = "solana"
    AVALANCHE = "avalanche"


@dataclass
class Transaction:
    tx_hash: str
    from_address: str
    to_address: str
    value: float
    timestamp: datetime
    chain: ChainType
    block_number: int
    gas_used: int = 0
    gas_price: float = 0.0
    tx_type: TransactionType = TransactionType.TRANSFER
    token_address: Optional[str] = None
    token_symbol: Optional[str] = None
    contract_address: Optional[str] = None
    method_id: Optional[str] = None
    status: str = "success"
    nonce: int = 0
    input_data: str = ""
    logs: list = field(default_factory=list)

    @property
    def gas_cost(self) -> float:
        return self.gas_used * self.gas_price

    @property
    def is_contract_interaction(self) -> bool:
        return self.contract_address is not None or len(self.input_data) > 2

    def to_dict(self) -> dict:
        return {
            "tx_hash": self.tx_hash,
            "from": self.from_address,
            "to": self.to_address,
            "value": self.value,
            "timestamp": self.timestamp.isoformat(),
            "chain": self.chain.value,
            "block": self.block_number,
            "gas_used": self.gas_used,
            "gas_price": self.gas_price,
            "type": self.tx_type.value,
            "token": self.token_symbol,
            "status": self.status,
        }


@dataclass
class TokenTransfer:
    tx_hash: str
    from_address: str
    to_address: str
    token_address: str
    token_symbol: str
    amount: float
    decimals: int
    timestamp: datetime
    price_usd: float = 0.0

    @property
    def value_usd(self) -> float:
        return self.amount * self.price_usd


@dataclass
class Block:
    number: int
    timestamp: datetime
    chain: ChainType
    transactions: list[Transaction] = field(default_factory=list)
    miner: str = ""
    gas_limit: int = 0
    gas_used: int = 0
    base_fee: float = 0.0

    @property
    def tx_count(self) -> int:
        return len(self.transactions)

    @property
    def total_value(self) -> float:
        return sum(tx.value for tx in self.transactions)
