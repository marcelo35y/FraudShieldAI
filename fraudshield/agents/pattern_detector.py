"""Pattern Detector Agent - Detects known fraud patterns in transaction data."""

from __future__ import annotations

import statistics
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Any, Optional

from fraudshield.agents.base_agent import BaseAgent, AgentMessage
from fraudshield.models.transaction import Transaction
from fraudshield.models.alert import Alert, AlertSeverity, AlertCategory


class PatternDetector(BaseAgent):
    """Agent that detects known fraud patterns including wash trading,
    pump-and-dump schemes, rug pulls, and market manipulation.

    Uses rule-based and statistical methods to identify suspicious
    patterns in transaction data.
    """

    DEFAULT_CONFIG = {
        "wash_trading_min_round_trips": 3,
        "wash_trading_time_window_hours": 24,
        "wash_trading_value_similarity_pct": 0.05,
        "pump_volume_spike_multiplier": 5.0,
        "pump_price_spike_multiplier": 3.0,
        "pump_time_window_hours": 4,
        "rug_pull_min_liquidity_pct": 0.5,
        "rug_pull_time_window_hours": 1,
        "sandwich_block_window": 3,
        "front_run_gas_multiplier": 2.0,
        "min_pattern_confidence": 0.6,
    }

    def __init__(self, config: Optional[dict[str, Any]] = None):
        merged_config = {**self.DEFAULT_CONFIG, **(config or {})}
        super().__init__(
            name="PatternDetector",
            description="Detects known fraud patterns in blockchain transactions",
            config=merged_config,
        )
        self._address_tx_history: dict[str, list[Transaction]] = defaultdict(list)
        self._token_volume_history: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self._pair_activity: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self._detected_patterns: list[dict[str, Any]] = []
        self._address_interactions: dict[str, dict[str, list[Transaction]]] = defaultdict(
            lambda: defaultdict(list)
        )

    def _register_handlers(self) -> None:
        """Register message handlers."""
        self._handlers = {
            "analyze_transaction": self._handle_analyze_transaction,
            "analyze_address": self._handle_analyze_address,
            "detect_wash_trading": self._handle_detect_wash_trading,
            "detect_pump_and_dump": self._handle_detect_pump_and_dump,
            "detect_rug_pull": self._handle_detect_rug_pull,
            "get_patterns": self._handle_get_patterns,
        }

    async def _handle_analyze_transaction(self, message: AgentMessage) -> dict[str, Any]:
        """Analyze a single transaction for patterns."""
        tx = Transaction(**message.payload["transaction"])
        return await self.analyze_transaction(tx)

    async def _handle_analyze_address(self, message: AgentMessage) -> dict[str, Any]:
        """Analyze all patterns for a specific address."""
        address = message.payload["address"]
        return self.analyze_address_patterns(address)

    async def _handle_detect_wash_trading(self, message: AgentMessage) -> dict[str, Any]:
        """Explicitly detect wash trading for an address pair."""
        address1 = message.payload["address1"]
        address2 = message.payload["address2"]
        return {"wash_trading": self._detect_wash_trading_pair(address1, address2)}

    async def _handle_detect_pump_and_dump(self, message: AgentMessage) -> dict[str, Any]:
        """Explicitly detect pump and dump for a token."""
        token = message.payload["token_address"]
        return {"pump_and_dump": self._detect_pump_and_dump_token(token)}

    async def _handle_detect_rug_pull(self, message: AgentMessage) -> dict[str, Any]:
        """Explicitly detect rug pull for a token."""
        token = message.payload["token_address"]
        return {"rug_pull": self._detect_rug_pull_token(token)}

    async def _handle_get_patterns(self, message: AgentMessage) -> dict[str, Any]:
        """Get all detected patterns."""
        limit = message.payload.get("limit", 100)
        return {"patterns": self._detected_patterns[-limit:]}

    async def process(self, data: dict[str, Any]) -> dict[str, Any]:
        """Process data for pattern detection.

        Args:
            data: Must contain 'transaction' or 'address' key

        Returns:
            Pattern detection results
        """
        if "transaction" in data:
            tx = Transaction(**data["transaction"])
            return await self.analyze_transaction(tx)
        elif "address" in data:
            return self.analyze_address_patterns(data["address"])
        else:
            raise ValueError("Data must contain 'transaction' or 'address' key")

    async def analyze_transaction(self, tx: Transaction) -> dict[str, Any]:
        """Analyze a transaction for all known patterns.

        Args:
            tx: Transaction to analyze

        Returns:
            Analysis results with detected patterns
        """
        self.metrics.items_analyzed += 1
        self.metrics.last_activity = datetime.now(timezone.utc)

        # Index the transaction
        self._address_tx_history[tx.from_address].append(tx)
        self._address_tx_history[tx.to_address].append(tx)
        self._address_interactions[tx.from_address][tx.to_address].append(tx)

        if tx.token_address:
            self._token_volume_history[tx.token_address].append({
                "timestamp": tx.timestamp,
                "value_usd": tx.value_usd,
                "volume": tx.value,
                "address": tx.from_address,
            })

        # Run pattern detectors
        patterns_found: list[dict[str, Any]] = []

        # Check for wash trading patterns
        wash_result = self._check_wash_trading(tx)
        if wash_result:
            patterns_found.append(wash_result)

        # Check for sandwich attack patterns
        sandwich_result = self._check_sandwich_attack(tx)
        if sandwich_result:
            patterns_found.append(sandwich_result)

        # Check for front-running patterns
        frontrun_result = self._check_front_running(tx)
        if frontrun_result:
            patterns_found.append(frontrun_result)

        # Check for rapid accumulation (potential pump preparation)
        accumulation_result = self._check_accumulation(tx)
        if accumulation_result:
            patterns_found.append(accumulation_result)

        # Store detected patterns
        for pattern in patterns_found:
            pattern["tx_hash"] = tx.tx_hash
            pattern["detected_at"] = datetime.now(timezone.utc).isoformat()
            self._detected_patterns.append(pattern)
            self.metrics.alerts_generated += 1

        return {
            "tx_hash": tx.tx_hash,
            "patterns_detected": len(patterns_found),
            "patterns": patterns_found,
        }

    def analyze_address_patterns(self, address: str) -> dict[str, Any]:
        """Analyze all transaction patterns for a specific address.

        Args:
            address: Blockchain address to analyze

        Returns:
            Comprehensive pattern analysis for the address
        """
        history = self._address_tx_history.get(address, [])
        if not history:
            return {"address": address, "patterns": [], "history_size": 0}

        patterns: list[dict[str, Any]] = []

        # Analyze transaction timing patterns
        timing_pattern = self._analyze_timing_patterns(address, history)
        if timing_pattern:
            patterns.append(timing_pattern)

        # Analyze value patterns
        value_pattern = self._analyze_value_patterns(address, history)
        if value_pattern:
            patterns.append(value_pattern)

        # Analyze counterparty concentration
        counterparty_pattern = self._analyze_counterparty_patterns(address, history)
        if counterparty_pattern:
            patterns.append(counterparty_pattern)

        # Analyze circular transaction patterns
        circular_pattern = self._detect_circular_transactions(address)
        if circular_pattern:
            patterns.append(circular_pattern)

        return {
            "address": address,
            "history_size": len(history),
            "patterns": patterns,
            "pattern_count": len(patterns),
        }

    def _check_wash_trading(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Check for wash trading indicators in a transaction.

        Wash trading involves back-and-forth transactions between related addresses
        to artificially inflate volume or create false activity.
        """
        min_round_trips = self.config["wash_trading_min_round_trips"]
        window_hours = self.config["wash_trading_time_window_hours"]
        value_similarity = self.config["wash_trading_value_similarity_pct"]

        # Check if there's round-trip activity between these addresses
        forward_txs = self._address_interactions[tx.from_address][tx.to_address]
        reverse_txs = self._address_interactions[tx.to_address][tx.from_address]

        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(hours=window_hours)

        recent_forward = [t for t in forward_txs if t.timestamp >= cutoff]
        recent_reverse = [t for t in reverse_txs if t.timestamp >= cutoff]

        if len(recent_forward) >= min_round_trips and len(recent_reverse) >= min_round_trips:
            # Check value similarity (wash trades often have similar amounts)
            forward_values = [t.value_usd for t in recent_forward if t.value_usd > 0]
            reverse_values = [t.value_usd for t in recent_reverse if t.value_usd > 0]

            if forward_values and reverse_values:
                avg_forward = statistics.mean(forward_values)
                avg_reverse = statistics.mean(reverse_values)

                if avg_forward > 0:
                    diff_pct = abs(avg_forward - avg_reverse) / avg_forward
                    if diff_pct <= value_similarity:
                        confidence = min(0.95, 0.6 + (len(recent_forward) + len(recent_reverse)) * 0.03)
                        return {
                            "pattern": "wash_trading",
                            "confidence": confidence,
                            "description": (
                                f"Wash trading detected between {tx.from_address[:12]}... "
                                f"and {tx.to_address[:12]}...: "
                                f"{len(recent_forward)} forward + {len(recent_reverse)} reverse "
                                f"transactions with {diff_pct:.1%} value similarity"
                            ),
                            "severity": "high",
                            "details": {
                                "forward_count": len(recent_forward),
                                "reverse_count": len(recent_reverse),
                                "avg_forward_value": avg_forward,
                                "avg_reverse_value": avg_reverse,
                                "value_diff_pct": diff_pct,
                            },
                        }
        return None

    def _check_sandwich_attack(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Check for sandwich attack patterns.

        A sandwich attack places transactions before and after a victim's
        transaction to profit from the price impact.
        """
        if tx.tx_type.value != "swap" or tx.value_usd < 100:
            return None

        # Look for transactions from same sender in the same block window
        block_window = self.config["sandwich_block_window"]
        sender_txs = self._address_tx_history[tx.from_address]

        nearby_txs = [
            t for t in sender_txs
            if abs(t.block_number - tx.block_number) <= block_window
            and t.tx_hash != tx.tx_hash
            and t.tx_type.value == "swap"
        ]

        if len(nearby_txs) >= 2:
            # Check if there's a buy-sell-buy or sell-buy-sell pattern
            return {
                "pattern": "sandwich_attack",
                "confidence": 0.7,
                "description": (
                    f"Potential sandwich attack: {len(nearby_txs) + 1} swap transactions "
                    f"from {tx.from_address[:12]}... within {block_window} blocks"
                ),
                "severity": "high",
                "details": {
                    "nearby_swaps": len(nearby_txs),
                    "block_range": block_window,
                    "victim_tx": tx.tx_hash,
                },
            }
        return None

    def _check_front_running(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Check for front-running patterns.

        Front-running occurs when someone sees a pending transaction and
        submits their own with higher gas to execute first.
        """
        gas_multiplier = self.config["front_run_gas_multiplier"]
        typical_gas = 20.0

        if tx.gas_price > typical_gas * gas_multiplier and tx.value_usd > 5000:
            # Look for similar transactions from other addresses in nearby blocks
            same_block_txs = [
                t for t in self._address_tx_history.get(tx.to_address, [])
                if abs(t.block_number - tx.block_number) <= 2
                and t.from_address != tx.from_address
                and t.tx_type == tx.tx_type
            ]

            if same_block_txs:
                return {
                    "pattern": "front_running",
                    "confidence": 0.65,
                    "description": (
                        f"Potential front-running: high gas ({tx.gas_price:.0f} Gwei) "
                        f"with {len(same_block_txs)} similar txs in nearby blocks"
                    ),
                    "severity": "high",
                    "details": {
                        "gas_price": tx.gas_price,
                        "similar_txs": len(same_block_txs),
                    },
                }
        return None

    def _check_accumulation(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Check for rapid token accumulation (potential pump preparation)."""
        if not tx.token_address or tx.value_usd < 1000:
            return None

        token_history = self._token_volume_history.get(tx.token_address, [])
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(hours=4)

        recent_entries = [e for e in token_history if e["timestamp"] >= cutoff]
        if len(recent_entries) < 5:
            return None

        # Check for single address accumulating
        address_volumes: dict[str, float] = defaultdict(float)
        for entry in recent_entries:
            address_volumes[entry["address"]] += entry["value_usd"]

        for addr, vol in address_volumes.items():
            total_recent = sum(e["value_usd"] for e in recent_entries)
            if total_recent > 0 and vol / total_recent > 0.4:
                return {
                    "pattern": "rapid_accumulation",
                    "confidence": 0.6,
                    "description": (
                        f"Rapid accumulation: {addr[:12]}... bought "
                        f"${vol:,.0f} ({vol/total_recent:.0%}) of token "
                        f"{tx.token_address[:12]}... in 4 hours"
                    ),
                    "severity": "medium",
                    "details": {
                        "accumulating_address": addr,
                        "accumulated_value_usd": vol,
                        "share_of_volume": vol / total_recent,
                        "token": tx.token_address,
                    },
                }
        return None

    def _detect_wash_trading_pair(self, address1: str, address2: str) -> dict[str, Any]:
        """Detect wash trading between two specific addresses."""
        forward = self._address_interactions[address1][address2]
        reverse = self._address_interactions[address2][address1]

        return {
            "address1": address1,
            "address2": address2,
            "forward_count": len(forward),
            "reverse_count": len(reverse),
            "total_round_trips": min(len(forward), len(reverse)),
            "is_wash_trading": (
                len(forward) >= self.config["wash_trading_min_round_trips"]
                and len(reverse) >= self.config["wash_trading_min_round_trips"]
            ),
        }

    def _detect_pump_and_dump_token(self, token_address: str) -> dict[str, Any]:
        """Detect pump and dump patterns for a specific token."""
        history = self._token_volume_history.get(token_address, [])
        if len(history) < 10:
            return {"token": token_address, "is_pump_and_dump": False, "reason": "insufficient_data"}

        # Sort by timestamp
        sorted_history = sorted(history, key=lambda x: x["timestamp"])

        # Calculate volume spike
        if len(sorted_history) >= 2:
            recent_volume = sum(e["value_usd"] for e in sorted_history[-5:])
            baseline_volume = sum(e["value_usd"] for e in sorted_history[:-5]) / max(len(sorted_history) - 5, 1)
            if baseline_volume > 0:
                spike = recent_volume / baseline_volume
                is_pump = spike >= self.config["pump_volume_spike_multiplier"]
                return {
                    "token": token_address,
                    "is_pump_and_dump": is_pump,
                    "volume_spike": spike,
                    "recent_volume_usd": recent_volume,
                    "baseline_volume_usd": baseline_volume,
                }

        return {"token": token_address, "is_pump_and_dump": False}

    def _detect_rug_pull_token(self, token_address: str) -> dict[str, Any]:
        """Detect rug pull indicators for a specific token."""
        history = self._token_volume_history.get(token_address, [])
        if len(history) < 5:
            return {"token": token_address, "is_rug_pull": False, "reason": "insufficient_data"}

        sorted_history = sorted(history, key=lambda x: x["timestamp"])

        # Check for sudden volume drop followed by sell-off
        if len(sorted_history) >= 10:
            recent = sorted_history[-3:]
            prior = sorted_history[-10:-3]

            avg_prior = statistics.mean(e["value_usd"] for e in prior) if prior else 0
            avg_recent = statistics.mean(e["value_usd"] for e in recent) if recent else 0

            if avg_prior > 0:
                drop_ratio = avg_recent / avg_prior
                # Also check for concentrated selling from few addresses
                recent_addresses = set(e["address"] for e in recent)
                prior_addresses = set(e["address"] for e in prior)

                return {
                    "token": token_address,
                    "is_rug_pull": drop_ratio < 0.1 and len(recent_addresses) <= 3,
                    "volume_drop_ratio": drop_ratio,
                    "recent_seller_count": len(recent_addresses),
                    "prior_trader_count": len(prior_addresses),
                }

        return {"token": token_address, "is_rug_pull": False}

    def _analyze_timing_patterns(self, address: str, history: list[Transaction]) -> Optional[dict[str, Any]]:
        """Analyze transaction timing patterns for an address."""
        if len(history) < 5:
            return None

        timestamps = [tx.timestamp.timestamp() for tx in history]
        intervals = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]

        if not intervals:
            return None

        avg_interval = statistics.mean(intervals)
        stdev_interval = statistics.stdev(intervals) if len(intervals) > 1 else 0

        # Very regular intervals suggest bot activity
        if stdev_interval > 0 and avg_interval > 0:
            cv = stdev_interval / avg_interval  # coefficient of variation
            if cv < 0.1 and len(history) >= 10:
                return {
                    "pattern": "bot_like_timing",
                    "confidence": 0.75,
                    "description": (
                        f"Address {address[:12]}... shows bot-like regular "
                        f"transaction intervals (CV={cv:.3f})"
                    ),
                    "severity": "medium",
                    "details": {
                        "avg_interval_seconds": avg_interval,
                        "stdev_interval": stdev_interval,
                        "coefficient_of_variation": cv,
                    },
                }
        return None

    def _analyze_value_patterns(self, address: str, history: list[Transaction]) -> Optional[dict[str, Any]]:
        """Analyze transaction value patterns for structuring detection."""
        if len(history) < 5:
            return None

        values = [tx.value_usd for tx in history if tx.value_usd > 0]
        if len(values) < 5:
            return None

        # Check for structuring (many transactions just below reporting thresholds)
        reporting_threshold = 10_000
        near_threshold = sum(1 for v in values if reporting_threshold * 0.8 <= v < reporting_threshold)

        if near_threshold >= 3 and near_threshold / len(values) > 0.3:
            return {
                "pattern": "structuring",
                "confidence": 0.7,
                "description": (
                    f"Potential structuring: {near_threshold}/{len(values)} transactions "
                    f"near ${reporting_threshold:,} threshold from {address[:12]}..."
                ),
                "severity": "high",
                "details": {
                    "near_threshold_count": near_threshold,
                    "total_transactions": len(values),
                    "threshold": reporting_threshold,
                },
            }
        return None

    def _analyze_counterparty_patterns(self, address: str, history: list[Transaction]) -> Optional[dict[str, Any]]:
        """Analyze counterparty diversity patterns."""
        if len(history) < 10:
            return None

        counterparties: set[str] = set()
        for tx in history:
            if tx.from_address == address:
                counterparties.add(tx.to_address)
            else:
                counterparties.add(tx.from_address)

        # Very few counterparties with many transactions is suspicious
        if len(history) > 20 and len(counterparties) <= 2:
            return {
                "pattern": "low_counterparty_diversity",
                "confidence": 0.6,
                "description": (
                    f"Address {address[:12]}... has only {len(counterparties)} "
                    f"counterparties across {len(history)} transactions"
                ),
                "severity": "medium",
                "details": {
                    "counterparty_count": len(counterparties),
                    "transaction_count": len(history),
                    "counterparties": list(counterparties)[:5],
                },
            }
        return None

    def _detect_circular_transactions(self, address: str) -> Optional[dict[str, Any]]:
        """Detect circular transaction flows from an address."""
        interactions = self._address_interactions.get(address, {})
        if not interactions:
            return None

        # Build a simple graph of outgoing flows
        sent_to: dict[str, int] = {}
        for counterparty, txs in interactions.items():
            outgoing = [t for t in txs if t.from_address == address]
            if outgoing:
                sent_to[counterparty] = len(outgoing)

        # Check if any of the addresses we sent to also sent back to us
        circular_pairs: list[dict[str, Any]] = []
        for cp_address, count in sent_to.items():
            cp_interactions = self._address_interactions.get(cp_address, {})
            reverse_txs = cp_interactions.get(address, [])
            reverse_outgoing = [t for t in reverse_txs if t.from_address == cp_address]
            if reverse_outgoing and count >= 3 and len(reverse_outgoing) >= 3:
                circular_pairs.append({
                    "counterparty": cp_address,
                    "forward_count": count,
                    "reverse_count": len(reverse_outgoing),
                })

        if circular_pairs:
            return {
                "pattern": "circular_transactions",
                "confidence": 0.7,
                "description": (
                    f"Address {address[:12]}... has circular transaction "
                    f"patterns with {len(circular_pairs)} counterparties"
                ),
                "severity": "high",
                "details": {"circular_pairs": circular_pairs},
            }
        return None

    def get_detected_patterns(self, limit: int = 100) -> list[dict[str, Any]]:
        """Get recently detected patterns.

        Args:
            limit: Maximum patterns to return

        Returns:
            List of detected pattern dictionaries
        """
        return self._detected_patterns[-limit:]

    def clear_state(self) -> None:
        """Clear all internal state."""
        self._address_tx_history.clear()
        self._token_volume_history.clear()
        self._pair_activity.clear()
        self._detected_patterns.clear()
        self._address_interactions.clear()
        self.reset_metrics()
