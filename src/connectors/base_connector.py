"""Base blockchain connector interface."""
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Optional
from models.transaction import Transaction, Block, ChainType


class BaseBlockchainConnector(ABC):
    """Abstract base class for blockchain connectors."""

    def __init__(self, chain: ChainType, rpc_url: str = ""):
        self.chain = chain
        self.rpc_url = rpc_url
        self._connected = False
        self._latest_block = 0

    @abstractmethod
    def connect(self) -> bool:
        """Connect to blockchain node."""
        pass

    @abstractmethod
    def get_block(self, block_number: int) -> Optional[Block]:
        """Fetch a block by number."""
        pass

    @abstractmethod
    def get_transaction(self, tx_hash: str) -> Optional[Transaction]:
        """Fetch a transaction by hash."""
        pass

    @abstractmethod
    def get_transactions_for_address(
        self, address: str, start_block: int = 0, end_block: int = 0, limit: int = 100
    ) -> list[Transaction]:
        """Fetch transactions for an address."""
        pass

    @abstractmethod
    def get_latest_block_number(self) -> int:
        """Get the latest block number."""
        pass

    @abstractmethod
    def get_balance(self, address: str) -> float:
        """Get native token balance for address."""
        pass

    @abstractmethod
    def get_token_transfers(
        self, address: str, token_address: Optional[str] = None, limit: int = 100
    ) -> list[dict]:
        """Get token transfers for an address."""
        pass

    @abstractmethod
    def get_contract_code(self, address: str) -> Optional[str]:
        """Get contract bytecode if address is a contract."""
        pass

    @property
    def is_connected(self) -> bool:
        return self._connected

    def disconnect(self) -> None:
        self._connected = False
