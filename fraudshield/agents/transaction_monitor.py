"""Transaction Monitor Agent - Real-time blockchain transaction monitoring."""

from __future__ import annotations

import asyncio
import hashlib
import statistics
from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta
from typing import Any, Optional

from fraudshield.agents.base_agent import BaseAgent, AgentMessage
from fraudshield.models.transaction import Transaction, TransactionBatch, TransactionType, Chain
from fraudshield.models.alert import Alert, AlertSeverity, AlertCategory


class TransactionMonitor(BaseAgent):
    """Agent responsible for real-time monitoring of blockchain transactions.

    This agent ingests transaction streams, performs initial triage, calculates
    velocity metrics, and flags transactions that meet threshold criteria for
    further analysis by downstream agents.
    """

    DEFAULT_CONFIG = {
        "high_value_threshold_usd": 50_000,
        "velocity_window_seconds": 300,
        "max_transactions_per_window": 50,
        "min_gas_price_multiplier": 3.0,
        "rapid_transfer_threshold": 10,
        "suspicious_method_ids": ["0x", "0xa9059cbb"],
        "monitored_chains": ["ethereum", "bsc", "polygon"],
        "batch_size": 100,
        "max_queue_size": 10_000,
        "alert_on_self_transfer": True,
        "round_value_threshold": 1000,
    }

    def __init__(self, config: Optional[dict[str, Any]] = None):
        merged_config = {**self.DEFAULT_CONFIG, **(config or {})}
        super().__init__(
            name="TransactionMonitor",
            description="Real-time blockchain transaction monitoring and triage",
            config=merged_config,
        )
        self._tx_buffer: deque[Transaction] = deque(maxlen=self.config["max_queue_size"])
        self._address_windows: dict[str, deque[datetime]] = defaultdict(
            lambda: deque(maxlen=200)
        )
        self._processed_hashes: set[str] = set()
        self._chain_stats: dict[str, dict[str, Any]] = defaultdict(
            lambda: {"count": 0, "total_value": 0.0, "flagged": 0}
        )
        self._recent_alerts: deque[Alert] = deque(maxlen=1000)
        self._running = False

    def _register_handlers(self) -> None:
        """Register message handlers for incoming commands."""
        self._handlers = {
            "ingest_transaction": self._handle_ingest_transaction,
            "ingest_batch": self._handle_ingest_batch,
            "get_stats": self._handle_get_stats,
            "get_buffer": self._handle_get_buffer,
            "clear_buffer": self._handle_clear_buffer,
            "update_thresholds": self._handle_update_thresholds,
        }

    async def _handle_ingest_transaction(self, message: AgentMessage) -> dict[str, Any]:
        """Handle single transaction ingestion."""
        tx_data = message.payload.get("transaction", {})
        tx = Transaction(**tx_data)
        result = await self.process_transaction(tx)
        return {"status": "processed", "result": result}

    async def _handle_ingest_batch(self, message: AgentMessage) -> dict[str, Any]:
        """Handle batch transaction ingestion."""
        batch_data = message.payload.get("batch", {})
        batch = TransactionBatch(**batch_data)
        results = await self.process_batch(batch)
        return {"status": "processed", "count": len(results), "results": results}

    async def _handle_get_stats(self, message: AgentMessage) -> dict[str, Any]:
        """Return current monitoring statistics."""
        return self.get_statistics()

    async def _handle_get_buffer(self, message: AgentMessage) -> dict[str, Any]:
        """Return current transaction buffer contents."""
        limit = message.payload.get("limit", 100)
        return {
            "buffer_size": len(self._tx_buffer),
            "transactions": [tx.to_dict() for tx in list(self._tx_buffer)[:limit]],
        }

    async def _handle_clear_buffer(self, message: AgentMessage) -> dict[str, Any]:
        """Clear the transaction buffer."""
        self._tx_buffer.clear()
        return {"status": "cleared"}

    async def _handle_update_thresholds(self, message: AgentMessage) -> dict[str, Any]:
        """Update monitoring thresholds."""
        thresholds = message.payload.get("thresholds", {})
        self.config.update(thresholds)
        return {"status": "updated", "updated_keys": list(thresholds.keys())}

    async def process(self, data: dict[str, Any]) -> dict[str, Any]:
        """Process incoming data (transaction or batch).

        Args:
            data: Must contain 'transaction' or 'batch' key

        Returns:
            Processing results
        """
        if "transaction" in data:
            tx = Transaction(**data["transaction"])
            return await self.process_transaction(tx)
        elif "batch" in data:
            batch = TransactionBatch(**data["batch"])
            return await self.process_batch(batch)
        else:
            raise ValueError("Data must contain 'transaction' or 'batch' key")

    async def process_transaction(self, tx: Transaction) -> dict[str, Any]:
        """Process a single transaction through all monitoring checks.

        Args:
            tx: Transaction to process

        Returns:
            Analysis results including flags and risk score
        """
        self.metrics.items_analyzed += 1
        self.metrics.last_activity = datetime.now(timezone.utc)

        # Skip duplicates
        if tx.tx_hash in self._processed_hashes:
            return {"status": "duplicate", "tx_hash": tx.tx_hash}
        self._processed_hashes.add(tx.tx_hash)

        # Buffer the transaction
        self._tx_buffer.append(tx)

        # Update chain statistics
        chain_stat = self._chain_stats[tx.chain.value]
        chain_stat["count"] += 1
        chain_stat["total_value"] += tx.value_usd

        # Run all monitoring checks
        flags: list[str] = []
        alerts: list[dict[str, Any]] = []

        # Check 1: High value transaction
        high_value_result = self._check_high_value(tx)
        if high_value_result:
            flags.append(high_value_result["flag"])
            alerts.append(high_value_result)

        # Check 2: Transaction velocity
        velocity_result = self._check_velocity(tx)
        if velocity_result:
            flags.append(velocity_result["flag"])
            alerts.append(velocity_result)

        # Check 3: Self-transfer detection
        if self.config["alert_on_self_transfer"] and tx.is_self_transfer:
            flags.append("self_transfer")
            alerts.append({
                "flag": "self_transfer",
                "description": f"Self-transfer detected: {tx.from_address}",
                "severity": "medium",
            })

        # Check 4: Round number detection
        round_result = self._check_round_numbers(tx)
        if round_result:
            flags.append(round_result["flag"])
            alerts.append(round_result)

        # Check 5: Gas price anomaly
        gas_result = self._check_gas_anomaly(tx)
        if gas_result:
            flags.append(gas_result["flag"])
            alerts.append(gas_result)

        # Check 6: Rapid successive transfers
        rapid_result = self._check_rapid_transfers(tx)
        if rapid_result:
            flags.append(rapid_result["flag"])
            alerts.append(rapid_result)

        # Check 7: Suspicious method call
        method_result = self._check_suspicious_method(tx)
        if method_result:
            flags.append(method_result["flag"])
            alerts.append(method_result)

        # Apply flags to transaction
        for flag in flags:
            tx.add_flag(flag)

        # Calculate initial risk score
        risk_score = self._calculate_risk_score(tx, flags)
        tx.risk_score = risk_score

        # Generate alerts for flagged transactions
        generated_alerts = []
        for alert_info in alerts:
            alert = self._create_alert(tx, alert_info)
            generated_alerts.append(alert)
            self._recent_alerts.append(alert)
            self.metrics.alerts_generated += 1

        if flags:
            chain_stat["flagged"] += 1

        return {
            "status": "processed",
            "tx_hash": tx.tx_hash,
            "flags": flags,
            "risk_score": risk_score,
            "alerts_generated": len(generated_alerts),
            "alert_ids": [a.alert_id for a in generated_alerts],
        }

    async def process_batch(self, batch: TransactionBatch) -> list[dict[str, Any]]:
        """Process a batch of transactions.

        Args:
            batch: TransactionBatch to process

        Returns:
            List of processing results
        """
        results = []
        for tx in batch.transactions:
            result = await self.process_transaction(tx)
            results.append(result)
        return results

    def _check_high_value(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Check if transaction exceeds high value threshold."""
        threshold = self.config["high_value_threshold_usd"]
        if tx.value_usd >= threshold:
            severity = "critical" if tx.value_usd >= threshold * 5 else "high"
            return {
                "flag": "high_value",
                "description": (
                    f"High value transaction: ${tx.value_usd:,.2f} "
                    f"(threshold: ${threshold:,.2f})"
                ),
                "severity": severity,
            }
        return None

    def _check_velocity(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Check transaction velocity for source and destination addresses."""
        window = self.config["velocity_window_seconds"]
        max_tx = self.config["max_transactions_per_window"]
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=window)

        # Check source address velocity
        source_window = self._address_windows[tx.from_address]
        source_window.append(now)
        recent_count = sum(1 for ts in source_window if ts >= cutoff)

        if recent_count >= max_tx:
            return {
                "flag": "high_velocity",
                "description": (
                    f"Address {tx.from_address[:12]}... sent {recent_count} "
                    f"transactions in {window}s (threshold: {max_tx})"
                ),
                "severity": "high",
            }
        return None

    def _check_round_numbers(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Check for suspiciously round transaction values."""
        threshold = self.config["round_value_threshold"]
        if tx.value > 0 and tx.value % threshold == 0 and tx.value >= threshold * 10:
            return {
                "flag": "round_value",
                "description": f"Round value transaction: {tx.value:,.0f}",
                "severity": "low",
            }
        return None

    def _check_gas_anomaly(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Check for abnormally high gas prices (potential front-running)."""
        if tx.gas_price > 0:
            # Simple heuristic: if gas is very high relative to typical values
            multiplier = self.config["min_gas_price_multiplier"]
            typical_gas = 20.0  # Gwei baseline
            if tx.gas_price > typical_gas * multiplier:
                return {
                    "flag": "gas_anomaly",
                    "description": (
                        f"Abnormally high gas price: {tx.gas_price:.2f} "
                        f"(>{typical_gas * multiplier:.0f} Gwei)"
                    ),
                    "severity": "medium",
                }
        return None

    def _check_rapid_transfers(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Check for rapid successive transfers from same address."""
        threshold = self.config["rapid_transfer_threshold"]
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=60)

        source_window = self._address_windows[tx.from_address]
        recent_count = sum(1 for ts in source_window if ts >= cutoff)

        if recent_count >= threshold:
            return {
                "flag": "rapid_transfers",
                "description": (
                    f"Rapid transfers: {recent_count} txs in 60s from "
                    f"{tx.from_address[:12]}..."
                ),
                "severity": "high",
            }
        return None

    def _check_suspicious_method(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Check for calls to suspicious contract methods."""
        if tx.method_id and tx.tx_type == TransactionType.CONTRACT_CALL:
            # Flag unknown or suspicious method calls with high value
            if tx.value_usd > 10_000 and tx.method_id not in [
                "0xa9059cbb",  # transfer
                "0x23b872dd",  # transferFrom
                "0x095ea7b3",  # approve
            ]:
                return {
                    "flag": "suspicious_method",
                    "description": (
                        f"Suspicious method call {tx.method_id} with "
                        f"${tx.value_usd:,.2f} value"
                    ),
                    "severity": "medium",
                }
        return None

    def _calculate_risk_score(self, tx: Transaction, flags: list[str]) -> float:
        """Calculate risk score based on triggered flags.

        Args:
            tx: The transaction
            flags: List of triggered flags

        Returns:
            Risk score between 0.0 and 1.0
        """
        if not flags:
            return 0.0

        flag_weights = {
            "high_value": 0.25,
            "high_velocity": 0.30,
            "self_transfer": 0.15,
            "round_value": 0.05,
            "gas_anomaly": 0.20,
            "rapid_transfers": 0.35,
            "suspicious_method": 0.20,
        }

        score = sum(flag_weights.get(flag, 0.1) for flag in flags)
        # Normalize: higher flag count = higher score, capped at 1.0
        score = min(1.0, score * (1 + 0.1 * len(flags)))

        # Additional weight for high value + flags
        if tx.value_usd > 100_000 and len(flags) >= 2:
            score = min(1.0, score + 0.15)

        return round(score, 4)

    def _create_alert(self, tx: Transaction, alert_info: dict[str, Any]) -> Alert:
        """Create an alert from transaction analysis.

        Args:
            tx: The flagged transaction
            alert_info: Alert information dict

        Returns:
            Alert instance
        """
        severity_map = {
            "critical": AlertSeverity.CRITICAL,
            "high": AlertSeverity.HIGH,
            "medium": AlertSeverity.MEDIUM,
            "low": AlertSeverity.LOW,
            "info": AlertSeverity.INFO,
        }

        return Alert(
            category=AlertCategory.UNUSUAL_ACTIVITY,
            severity=severity_map.get(alert_info.get("severity", "medium"), AlertSeverity.MEDIUM),
            title=f"TransactionMonitor: {alert_info['flag']}",
            description=alert_info["description"],
            addresses=[tx.from_address, tx.to_address],
            transactions=[tx.tx_hash],
            chain=tx.chain.value,
            risk_score=tx.risk_score,
            confidence=0.8,
            detected_by=self.name,
            evidence=[{
                "type": "transaction",
                "tx_hash": tx.tx_hash,
                "value_usd": tx.value_usd,
                "flag": alert_info["flag"],
            }],
        )

    def get_statistics(self) -> dict[str, Any]:
        """Get current monitoring statistics.

        Returns:
            Dictionary of monitoring statistics
        """
        total_count = sum(s["count"] for s in self._chain_stats.values())
        total_value = sum(s["total_value"] for s in self._chain_stats.values())
        total_flagged = sum(s["flagged"] for s in self._chain_stats.values())

        return {
            "total_processed": total_count,
            "total_value_usd": total_value,
            "total_flagged": total_flagged,
            "flag_rate": total_flagged / max(total_count, 1),
            "buffer_size": len(self._tx_buffer),
            "unique_hashes": len(self._processed_hashes),
            "active_addresses": len(self._address_windows),
            "recent_alerts": len(self._recent_alerts),
            "chain_breakdown": dict(self._chain_stats),
            "metrics": self.metrics.to_dict(),
        }

    def get_recent_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        """Get recent alerts.

        Args:
            limit: Maximum number of alerts to return

        Returns:
            List of recent alert dictionaries
        """
        return [a.to_dict() for a in list(self._recent_alerts)[-limit:]]

    def get_buffered_transactions(self, limit: int = 100) -> list[dict[str, Any]]:
        """Get buffered transactions.

        Args:
            limit: Maximum transactions to return

        Returns:
            List of transaction dictionaries
        """
        return [tx.to_dict() for tx in list(self._tx_buffer)[-limit:]]

    def clear_state(self) -> None:
        """Clear all internal state."""
        self._tx_buffer.clear()
        self._address_windows.clear()
        self._processed_hashes.clear()
        self._chain_stats.clear()
        self._recent_alerts.clear()
        self.reset_metrics()
