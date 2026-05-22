"""
TransactionMonitor Agent — Real-time blockchain transaction monitoring.
Watches mempool and confirmed transactions for suspicious patterns
including unusual volumes, rapid transfers, and known exploit signatures.
"""
import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class MonitoredTransaction:
    tx_hash: str
    chain: str
    from_address: str
    to_address: str
    value: float
    token: str
    gas_used: int
    timestamp: float
    suspicious_flags: list[str] = field(default_factory=list)
    risk_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "tx_hash": self.tx_hash, "chain": self.chain,
            "from": self.from_address, "to": self.to_address,
            "value": self.value, "token": self.token,
            "gas_used": self.gas_used, "flags": self.suspicious_flags,
            "risk_score": self.risk_score,
        }


class TransactionMonitorAgent:
    """Monitors blockchain transactions for suspicious activity."""

    SUSPICIOUS_THRESHOLDS = {
        "high_value_eth": 100.0,      # > 100 ETH single tx
        "high_value_usd": 500000.0,    # > $500K
        "rapid_transfers": 10,          # > 10 txs in 5 min
        "gas_spike_multiplier": 3.0,   # > 3x average gas
        "new_address_age": 3600,        # < 1 hour old
    }

    KNOWN_EXPLOIT_PATTERNS = {
        "tornado_cash_interaction": {"severity": "high", "description": "Interaction with Tornado Cash mixer"},
        "flash_loan_recipient": {"severity": "high", "description": "Address received flash loan"},
        "sandwich_attack": {"severity": "critical", "description": "Potential sandwich attack pattern"},
        "front_running": {"severity": "high", "description": "Front-running transaction detected"},
        "dust_attack": {"severity": "medium", "description": "Dust transaction (possible address poisoning)"},
    }

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.transactions_monitored = 0
        self.alerts_generated = 0
        self.monitored_addresses: dict[str, dict] = {}
        self.tx_history: list[MonitoredTransaction] = []
        logger.info("TransactionMonitorAgent initialized")

    async def monitor_transaction(self, tx_data: dict[str, Any]) -> MonitoredTransaction:
        """Analyze a single transaction for suspicious activity."""
        self.transactions_monitored += 1
        tx = MonitoredTransaction(
            tx_hash=tx_data.get("hash", ""),
            chain=tx_data.get("chain", "ethereum"),
            from_address=tx_data.get("from", ""),
            to_address=tx_data.get("to", ""),
            value=float(tx_data.get("value", 0)),
            token=tx_data.get("token", "ETH"),
            gas_used=int(tx_data.get("gas_used", 0)),
            timestamp=tx_data.get("timestamp", time.time()),
        )
        # Run all checks
        flags = []
        flags.extend(self._check_value_threshold(tx))
        flags.extend(self._check_rapid_transfers(tx))
        flags.extend(self._check_gas_anomaly(tx))
        flags.extend(self._check_known_patterns(tx, tx_data))
        flags.extend(self._check_address_age(tx))
        tx.suspicious_flags = flags
        tx.risk_score = self._calculate_risk_score(flags)
        self.tx_history.append(tx)
        if tx.risk_score > 0.5:
            self.alerts_generated += 1
            logger.warning("Suspicious TX %s: score=%.2f flags=%s", tx.tx_hash[:10], tx.risk_score, flags)
        return tx

    def _check_value_threshold(self, tx: MonitoredTransaction) -> list[str]:
        flags = []
        if tx.value > self.SUSPICIOUS_THRESHOLDS["high_value_eth"]:
            flags.append(f"high_value_transfer:{tx.value}ETH")
        return flags

    def _check_rapid_transfers(self, tx: MonitoredTransaction) -> list[str]:
        flags = []
        recent = [t for t in self.tx_history
                  if t.from_address == tx.from_address
                  and t.timestamp > time.time() - 300]
        if len(recent) >= self.SUSPICIOUS_THRESHOLDS["rapid_transfers"]:
            flags.append(f"rapid_transfers:{len(recent)}_in_5min")
        return flags

    def _check_gas_anomaly(self, tx: MonitoredTransaction) -> list[str]:
        flags = []
        if self.tx_history:
            avg_gas = sum(t.gas_used for t in self.tx_history[-100:]) / len(self.tx_history[-100:])
            if avg_gas > 0 and tx.gas_used > avg_gas * self.SUSPICIOUS_THRESHOLDS["gas_spike_multiplier"]:
                flags.append(f"gas_spike:{tx.gas_used}_vs_avg_{int(avg_gas)}")
        return flags

    def _check_known_patterns(self, tx: MonitoredTransaction, raw: dict) -> list[str]:
        flags = []
        if raw.get("is_flash_loan"):
            flags.append("flash_loan_recipient")
        if raw.get("input_data", "").startswith("0x23b872dd"):
            flags.append("erc20_transferFrom")
        return flags

    def _check_address_age(self, tx: MonitoredTransaction) -> list[str]:
        flags = []
        addr_info = self.monitored_addresses.get(tx.from_address)
        if addr_info and addr_info.get("age_seconds", float("inf")) < self.SUSPICIOUS_THRESHOLDS["new_address_age"]:
            flags.append("new_address_transfer")
        return flags

    def _calculate_risk_score(self, flags: list[str]) -> float:
        if not flags:
            return 0.0
        score = 0.0
        for flag in flags:
            if "critical" in flag or "sandwich" in flag or "flash_loan" in flag:
                score += 0.4
            elif "high" in flag or "rapid" in flag or "gas_spike" in flag:
                score += 0.25
            else:
                score += 0.1
        return min(score, 1.0)

    def get_recent_alerts(self, limit: int = 20) -> list[dict[str, Any]]:
        alerts = [tx for tx in self.tx_history if tx.risk_score > 0.5]
        return [tx.to_dict() for tx in alerts[-limit:]]

    def get_stats(self) -> dict[str, Any]:
        return {
            "transactions_monitored": self.transactions_monitored,
            "alerts_generated": self.alerts_generated,
            "monitored_addresses": len(self.monitored_addresses),
            "history_size": len(self.tx_history),
        }
