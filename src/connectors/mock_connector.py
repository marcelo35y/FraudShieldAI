"""Mock blockchain connector for testing."""
import random
import hashlib
from datetime import datetime, timedelta
from typing import Optional
from connectors.base_connector import BaseBlockchainConnector
from models.transaction import Transaction, Block, ChainType, TransactionType


class MockBlockchainConnector(BaseBlockchainConnector):
    """Mock blockchain connector that generates synthetic data for testing."""

    def __init__(self, chain: ChainType = ChainType.ETHEREUM, seed: int = 42):
        super().__init__(chain)
        self._rng = random.Random(seed)
        self._blocks: dict[int, Block] = {}
        self._transactions: dict[str, Transaction] = {}
        self._address_txs: dict[str, list[Transaction]] = {}
        self._balances: dict[str, float] = {}
        self._contracts: dict[str, str] = {}
        self._latest_block_num = 18000000

    def connect(self) -> bool:
        self._connected = True
        return True

    def get_latest_block_number(self) -> int:
        return self._latest_block_num

    def _generate_address(self) -> str:
        return "0x" + hashlib.sha256(
            str(self._rng.random()).encode()
        ).hexdigest()[:40]

    def _generate_tx_hash(self) -> str:
        return "0x" + hashlib.sha256(
            str(self._rng.random()).encode()
        ).hexdigest()

    def generate_sample_transactions(
        self, count: int = 100, base_time: Optional[datetime] = None
    ) -> list[Transaction]:
        """Generate sample transactions for testing."""
        if base_time is None:
            base_time = datetime.utcnow() - timedelta(hours=24)

        addresses = [self._generate_address() for _ in range(20)]
        tokens = ["ETH", "USDT", "USDC", "DAI", "WBTC", "UNI", "LINK", "AAVE"]
        tx_types = list(TransactionType)

        transactions = []
        for i in range(count):
            from_addr = self._rng.choice(addresses)
            to_addr = self._rng.choice(addresses)
            while to_addr == from_addr:
                to_addr = self._rng.choice(addresses)

            tx = Transaction(
                tx_hash=self._generate_tx_hash(),
                from_address=from_addr,
                to_address=to_addr,
                value=round(self._rng.uniform(0.001, 100.0), 6),
                timestamp=base_time + timedelta(seconds=self._rng.randint(0, 86400)),
                chain=self.chain,
                block_number=self._latest_block_num - self._rng.randint(0, 1000),
                gas_used=self._rng.randint(21000, 500000),
                gas_price=round(self._rng.uniform(10, 200), 2),
                tx_type=self._rng.choice(tx_types),
                token_symbol=self._rng.choice(tokens) if self._rng.random() > 0.3 else None,
                nonce=self._rng.randint(0, 10000),
                status="success" if self._rng.random() > 0.05 else "failed",
            )
            transactions.append(tx)
            self._transactions[tx.tx_hash] = tx
            self._address_txs.setdefault(from_addr, []).append(tx)
            self._address_txs.setdefault(to_addr, []).append(tx)

        return transactions

    def generate_wash_trading_data(
        self, address_a: str, address_b: str, count: int = 20
    ) -> list[Transaction]:
        """Generate wash trading pattern between two addresses."""
        base_time = datetime.utcnow() - timedelta(hours=6)
        transactions = []
        for i in range(count):
            sender = address_a if i % 2 == 0 else address_b
            receiver = address_b if i % 2 == 0 else address_a
            tx = Transaction(
                tx_hash=self._generate_tx_hash(),
                from_address=sender,
                to_address=receiver,
                value=round(self._rng.uniform(9.5, 10.5), 4),
                timestamp=base_time + timedelta(minutes=i * 15),
                chain=self.chain,
                block_number=self._latest_block_num - count + i,
                gas_used=21000,
                gas_price=50.0,
                tx_type=TransactionType.TRANSFER,
                token_symbol="ETH",
                status="success",
            )
            transactions.append(tx)
            self._transactions[tx.tx_hash] = tx
        return transactions

    def get_block(self, block_number: int) -> Optional[Block]:
        if block_number in self._blocks:
            return self._blocks[block_number]
        txs = self.generate_sample_transactions(
            count=self._rng.randint(50, 200),
            base_time=datetime.utcnow() - timedelta(hours=1),
        )
        block = Block(
            number=block_number,
            timestamp=datetime.utcnow() - timedelta(
                seconds=(self._latest_block_num - block_number) * 12
            ),
            chain=self.chain,
            transactions=txs[:10],
            miner=self._generate_address(),
            gas_limit=30000000,
            gas_used=self._rng.randint(15000000, 29000000),
            base_fee=round(self._rng.uniform(10, 100), 2),
        )
        self._blocks[block_number] = block
        return block

    def get_transaction(self, tx_hash: str) -> Optional[Transaction]:
        return self._transactions.get(tx_hash)

    def get_transactions_for_address(
        self, address: str, start_block: int = 0, end_block: int = 0, limit: int = 100
    ) -> list[Transaction]:
        txs = self._address_txs.get(address, [])
        if start_block:
            txs = [t for t in txs if t.block_number >= start_block]
        if end_block:
            txs = [t for t in txs if t.block_number <= end_block]
        return txs[:limit]

    def get_balance(self, address: str) -> float:
        if address not in self._balances:
            self._balances[address] = round(self._rng.uniform(0, 1000), 4)
        return self._balances[address]

    def get_token_transfers(
        self, address: str, token_address: Optional[str] = None, limit: int = 100
    ) -> list[dict]:
        transfers = []
        for _ in range(min(limit, 20)):
            transfers.append({
                "from": self._generate_address(),
                "to": address,
                "token": token_address or self._generate_address(),
                "amount": round(self._rng.uniform(100, 100000), 2),
                "timestamp": datetime.utcnow().isoformat(),
            })
        return transfers

    def get_contract_code(self, address: str) -> Optional[str]:
        return self._contracts.get(address)
