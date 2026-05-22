"""
PatternDetector Agent — Fraud pattern detection algorithms.
Detects wash trading, pump-and-dump schemes, rug pulls,
flash loan exploits, and other DeFi fraud patterns.
"""
import logging
import time
from dataclasses import dataclass, field
from typing import Any
from collections import defaultdict

logger = logging.getLogger(__name__)


@dataclass
class FraudPattern:
    pattern_id: str
    pattern_type: str
    severity: str  # "critical", "high", "medium", "low"
    confidence: float
    description: str
    involved_addresses: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    first_seen: float = 0.0
    last_seen: float = 0.0
    total_value: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "pattern_id": self.pattern_id, "type": self.pattern_type,
            "severity": self.severity, "confidence": self.confidence,
            "description": self.description,
            "addresses": self.involved_addresses[:10],
            "evidence_count": len(self.evidence),
            "total_value": self.total_value,
        }


class PatternDetectorAgent:
    """Detects various fraud patterns in blockchain transaction data."""

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.patterns_detected = 0
        self.transactions_analyzed = 0
        self.address_graph: dict[str, list[str]] = defaultdict(list)
        self.token_transfers: dict[str, list[dict]] = defaultdict(list)
        self.detected_patterns: list[FraudPattern] = []
        logger.info("PatternDetectorAgent initialized")

    def analyze_transaction_batch(self, transactions: list[dict[str, Any]]) -> list[FraudPattern]:
        """Analyze a batch of transactions for fraud patterns."""
        self.transactions_analyzed += len(transactions)
        patterns = []
        # Build address graph
        for tx in transactions:
            src = tx.get("from", "")
            dst = tx.get("to", "")
            if src and dst:
                self.address_graph[src].append(dst)
        # Detect wash trading
        wash_patterns = self._detect_wash_trading(transactions)
        patterns.extend(wash_patterns)
        # Detect pump and dump
        pump_patterns = self._detect_pump_and_dump(transactions)
        patterns.extend(pump_patterns)
        # Detect rug pull indicators
        rug_patterns = self._detect_rug_pull(transactions)
        patterns.extend(rug_patterns)
        # Detect flash loan attacks
        flash_patterns = self._detect_flash_loan_attacks(transactions)
        patterns.extend(flash_patterns)
        # Detect dust attacks (address poisoning)
        dust_patterns = self._detect_dust_attacks(transactions)
        patterns.extend(dust_patterns)
        self.patterns_detected += len(patterns)
        self.detected_patterns.extend(patterns)
        return patterns

    def _detect_wash_trading(self, txs: list[dict]) -> list[FraudPattern]:
        """Detect wash trading: same entity trading with itself."""
        patterns = []
        transfer_pairs: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for tx in txs:
            src = tx.get("from", "")
            dst = tx.get("to", "")
            value = float(tx.get("value", 0))
            if src and dst and value > 0:
                transfer_pairs[(src, dst)].append(tx)
        # Check for circular transfers (A->B, B->A)
        for (a, b), txs_ab in transfer_pairs.items():
            if (b, a) in transfer_pairs:
                txs_ba = transfer_pairs[(b, a)]
                circular_count = min(len(txs_ab), len(txs_ba))
                if circular_count >= 3:
                    total_value = sum(float(t.get("value", 0)) for t in txs_ab + txs_ba)
                    self.patterns_detected += 1
                    patterns.append(FraudPattern(
                        pattern_id=f"WASH-{self.patterns_detected:06d}",
                        pattern_type="wash_trading", severity="high",
                        confidence=min(circular_count / 20, 0.95),
                        description=f"Wash trading detected: {circular_count} circular transfers between {a[:8]}... and {b[:8]}...",
                        involved_addresses=[a, b],
                        evidence=[{"type": "circular_transfers", "count": circular_count, "value": total_value}],
                        total_value=total_value,
                    ))
        return patterns

    def _detect_pump_and_dump(self, txs: list[dict]) -> list[FraudPattern]:
        """Detect pump-and-dump: sudden volume spike followed by mass sells."""
        patterns = []
        token_activity: dict[str, list[dict]] = defaultdict(list)
        for tx in txs:
            token = tx.get("token", "")
            if token:
                token_activity[token].append(tx)
        for token, token_txs in token_activity.items():
            if len(token_txs) < 20:
                continue
            buys = [t for t in token_txs if t.get("direction") == "buy"]
            sells = [t for t in token_txs if t.get("direction") == "sell"]
            if len(buys) > 15 and len(sells) > 10:
                buy_value = sum(float(t.get("value", 0)) for t in buys)
                sell_value = sum(float(t.get("value", 0)) for t in sells)
                if sell_value > buy_value * 0.5 and len(buys) > len(sells) * 2:
                    self.patterns_detected += 1
                    patterns.append(FraudPattern(
                        pattern_id=f"PUMP-{self.patterns_detected:06d}",
                        pattern_type="pump_and_dump", severity="critical",
                        confidence=0.75,
                        description=f"Potential pump-and-dump on {token}: {len(buys)} buys then {len(sells)} sells",
                        involved_addresses=list(set(t.get("from", "") for t in sells[:10])),
                        evidence=[{"buy_count": len(buys), "sell_count": len(sells), "buy_value": buy_value}],
                        total_value=sell_value,
                    ))
        return patterns

    def _detect_rug_pull(self, txs: list[dict]) -> list[FraudPattern]:
        """Detect rug pull indicators: large liquidity removal, owner dumping."""
        patterns = []
        for tx in txs:
            if tx.get("is_liquidity_removal") and float(tx.get("value", 0)) > 10000:
                self.patterns_detected += 1
                patterns.append(FraudPattern(
                    pattern_id=f"RUG-{self.patterns_detected:06d}",
                    pattern_type="rug_pull", severity="critical",
                    confidence=0.6,
                    description=f"Large liquidity removal: {tx.get('value')} tokens",
                    involved_addresses=[tx.get("from", ""), tx.get("to", "")],
                    evidence=[{"tx_hash": tx.get("hash", ""), "value": tx.get("value")}],
                    total_value=float(tx.get("value", 0)),
                ))
        return patterns

    def _detect_flash_loan_attacks(self, txs: list[dict]) -> list[FraudPattern]:
        """Detect flash loan attack patterns."""
        patterns = []
        for tx in txs:
            if tx.get("is_flash_loan"):
                self.patterns_detected += 1
                patterns.append(FraudPattern(
                    pattern_id=f"FLASH-{self.patterns_detected:06d}",
                    pattern_type="flash_loan_attack", severity="critical",
                    confidence=0.7,
                    description=f"Flash loan transaction detected",
                    involved_addresses=[tx.get("from", "")],
                    evidence=[{"tx_hash": tx.get("hash", ""), "protocol": tx.get("protocol", "unknown")}],
                    total_value=float(tx.get("value", 0)),
                ))
        return patterns

    def _detect_dust_attacks(self, txs: list[dict]) -> list[FraudPattern]:
        """Detect dust/address poisoning attacks."""
        patterns = []
        dust_txs = [tx for tx in txs if 0 < float(tx.get("value", 0)) < 0.0001]
        if len(dust_txs) > 50:
            senders = set(tx.get("from", "") for tx in dust_txs)
            if len(senders) <= 3:  # Few senders, many dust txs
                self.patterns_detected += 1
                patterns.append(FraudPattern(
                    pattern_id=f"DUST-{self.patterns_detected:06d}",
                    pattern_type="dust_attack", severity="medium",
                    confidence=0.65,
                    description=f"Dust attack: {len(dust_txs)} micro-transactions from {len(senders)} addresses",
                    involved_addresses=list(senders),
                    evidence=[{"dust_count": len(dust_txs), "sender_count": len(senders)}],
                ))
        return patterns

    def get_pattern_summary(self) -> dict[str, Any]:
        type_counts = defaultdict(int)
        for p in self.detected_patterns:
            type_counts[p.pattern_type] += 1
        return {
            "total_patterns": len(self.detected_patterns),
            "by_type": dict(type_counts),
            "critical_count": sum(1 for p in self.detected_patterns if p.severity == "critical"),
        }

    def get_stats(self) -> dict[str, Any]:
        return {
            "patterns_detected": self.patterns_detected,
            "transactions_analyzed": self.transactions_analyzed,
            "addresses_tracked": len(self.address_graph),
        }
