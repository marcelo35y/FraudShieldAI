"""Anomaly Detector Agent - Statistical anomaly detection for blockchain activity."""

from __future__ import annotations

import math
import statistics
from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta
from typing import Any, Optional

from fraudshield.agents.base_agent import BaseAgent, AgentMessage
from fraudshield.models.transaction import Transaction
from fraudshield.models.alert import Alert, AlertSeverity, AlertCategory


class AnomalyDetector(BaseAgent):
    """Agent that uses statistical methods to detect anomalies in blockchain
    transaction data, including z-score analysis, moving average deviations,
    and distribution-based outlier detection.
    """

    DEFAULT_CONFIG = {
        "z_score_threshold": 3.0,
        "rolling_window_size": 100,
        "min_samples_for_detection": 10,
        "value_outlier_multiplier": 5.0,
        "volume_spike_threshold": 3.0,
        "entropy_threshold": 2.0,
        "time_series_window_hours": 24,
        "ewma_alpha": 0.3,
        "seasonality_period_hours": 24,
        "min_confidence": 0.5,
    }

    def __init__(self, config: Optional[dict[str, Any]] = None):
        merged_config = {**self.DEFAULT_CONFIG, **(config or {})}
        super().__init__(
            name="AnomalyDetector",
            description="Statistical anomaly detection for blockchain activity",
            config=merged_config,
        )
        self._address_value_windows: dict[str, deque[float]] = defaultdict(
            lambda: deque(maxlen=self.config["rolling_window_size"])
        )
        self._global_value_window: deque[float] = deque(
            maxlen=self.config["rolling_window_size"] * 10
        )
        self._hourly_volumes: dict[int, list[float]] = defaultdict(list)
        self._address_frequency: dict[str, deque[datetime]] = defaultdict(
            lambda: deque(maxlen=self.config["rolling_window_size"])
        )
        self._token_volumes: dict[str, deque[float]] = defaultdict(
            lambda: deque(maxlen=self.config["rolling_window_size"])
        )
        self._detected_anomalies: list[dict[str, Any]] = []
        self._baseline_stats: dict[str, dict[str, float]] = {}

    def _register_handlers(self) -> None:
        """Register message handlers."""
        self._handlers = {
            "analyze_transaction": self._handle_analyze_tx,
            "detect_value_anomalies": self._handle_value_anomalies,
            "detect_volume_anomalies": self._handle_volume_anomalies,
            "detect_frequency_anomalies": self._handle_frequency_anomalies,
            "update_baseline": self._handle_update_baseline,
            "get_anomalies": self._handle_get_anomalies,
        }

    async def _handle_analyze_tx(self, message: AgentMessage) -> dict[str, Any]:
        """Handle transaction anomaly analysis."""
        tx = Transaction(**message.payload["transaction"])
        return await self.analyze_transaction(tx)

    async def _handle_value_anomalies(self, message: AgentMessage) -> dict[str, Any]:
        """Detect value anomalies for an address."""
        address = message.payload["address"]
        return {"anomalies": self._detect_value_anomalies(address)}

    async def _handle_volume_anomalies(self, message: AgentMessage) -> dict[str, Any]:
        """Detect volume anomalies."""
        return {"anomalies": self._detect_volume_anomalies()}

    async def _handle_frequency_anomalies(self, message: AgentMessage) -> dict[str, Any]:
        """Detect frequency anomalies for an address."""
        address = message.payload["address"]
        return {"anomalies": self._detect_frequency_anomalies(address)}

    async def _handle_update_baseline(self, message: AgentMessage) -> dict[str, Any]:
        """Update baseline statistics."""
        self._update_baselines()
        return {"status": "updated", "baselines": list(self._baseline_stats.keys())}

    async def _handle_get_anomalies(self, message: AgentMessage) -> dict[str, Any]:
        """Get detected anomalies."""
        limit = message.payload.get("limit", 100)
        return {"anomalies": self._detected_anomalies[-limit:]}

    async def process(self, data: dict[str, Any]) -> dict[str, Any]:
        """Process data for anomaly detection.

        Args:
            data: Must contain 'transaction' key

        Returns:
            Anomaly detection results
        """
        if "transaction" in data:
            tx = Transaction(**data["transaction"])
            return await self.analyze_transaction(tx)
        raise ValueError("Data must contain 'transaction' key")

    async def analyze_transaction(self, tx: Transaction) -> dict[str, Any]:
        """Analyze a transaction for anomalies.

        Args:
            tx: Transaction to analyze

        Returns:
            Anomaly analysis results
        """
        self.metrics.items_analyzed += 1
        self.metrics.last_activity = datetime.now(timezone.utc)

        # Update windows
        self._address_value_windows[tx.from_address].append(tx.value_usd)
        self._global_value_window.append(tx.value_usd)
        self._address_frequency[tx.from_address].append(tx.timestamp)
        hour = tx.timestamp.hour
        self._hourly_volumes[hour].append(tx.value_usd)

        if tx.token_address:
            self._token_volumes[tx.token_address].append(tx.value_usd)

        anomalies: list[dict[str, Any]] = []

        # Z-score analysis on value
        value_anomaly = self._z_score_anomaly(tx)
        if value_anomaly:
            anomalies.append(value_anomaly)

        # Per-address value anomaly
        addr_value_anomaly = self._address_value_z_score(tx)
        if addr_value_anomaly:
            anomalies.append(addr_value_anomaly)

        # Frequency anomaly
        freq_anomaly = self._frequency_anomaly(tx)
        if freq_anomaly:
            anomalies.append(freq_anomaly)

        # Volume time-series anomaly
        time_anomaly = self._time_series_anomaly(tx)
        if time_anomaly:
            anomalies.append(time_anomaly)

        # Token volume anomaly
        if tx.token_address:
            token_anomaly = self._token_volume_anomaly(tx)
            if token_anomaly:
                anomalies.append(token_anomaly)

        # EWMA anomaly
        ewma_anomaly = self._ewma_anomaly(tx)
        if ewma_anomaly:
            anomalies.append(ewma_anomaly)

        # Store anomalies
        for anomaly in anomalies:
            anomaly["tx_hash"] = tx.tx_hash
            anomaly["detected_at"] = datetime.now(timezone.utc).isoformat()
            self._detected_anomalies.append(anomaly)
            self.metrics.alerts_generated += 1

        # Update baselines periodically
        if self.metrics.items_analyzed % 50 == 0:
            self._update_baselines()

        return {
            "tx_hash": tx.tx_hash,
            "anomalies_detected": len(anomalies),
            "anomalies": anomalies,
        }

    def _z_score_anomaly(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Detect value anomalies using z-score on global distribution.

        Args:
            tx: Transaction to check

        Returns:
            Anomaly dict if detected, None otherwise
        """
        window = list(self._global_value_window)
        if len(window) < self.config["min_samples_for_detection"]:
            return None

        mean = statistics.mean(window)
        stdev = statistics.stdev(window) if len(window) > 1 else 0

        if stdev == 0:
            return None

        z_score = (tx.value_usd - mean) / stdev
        threshold = self.config["z_score_threshold"]

        if abs(z_score) > threshold:
            confidence = min(0.95, 0.5 + abs(z_score) * 0.1)
            return {
                "type": "global_value_outlier",
                "z_score": round(z_score, 4),
                "threshold": threshold,
                "value_usd": tx.value_usd,
                "mean_usd": round(mean, 2),
                "stdev_usd": round(stdev, 2),
                "confidence": round(confidence, 4),
                "description": (
                    f"Value ${tx.value_usd:,.2f} is {abs(z_score):.1f} "
                    f"standard deviations from mean (${mean:,.2f})"
                ),
                "severity": "high" if abs(z_score) > threshold * 2 else "medium",
            }
        return None

    def _address_value_z_score(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Detect anomalies in per-address transaction values.

        Args:
            tx: Transaction to check

        Returns:
            Anomaly dict if detected, None otherwise
        """
        window = list(self._address_value_windows[tx.from_address])
        if len(window) < self.config["min_samples_for_detection"]:
            return None

        mean = statistics.mean(window)
        stdev = statistics.stdev(window) if len(window) > 1 else 0

        if stdev == 0:
            # Check if this is a sudden large value
            if mean > 0 and tx.value_usd > mean * self.config["value_outlier_multiplier"]:
                return {
                    "type": "address_value_spike",
                    "value_usd": tx.value_usd,
                    "mean_usd": round(mean, 2),
                    "multiplier": round(tx.value_usd / mean, 2),
                    "confidence": 0.7,
                    "description": (
                        f"Transaction value ${tx.value_usd:,.2f} is "
                        f"{tx.value_usd / mean:.1f}x the address average"
                    ),
                    "severity": "medium",
                }
            return None

        z_score = (tx.value_usd - mean) / stdev
        threshold = self.config["z_score_threshold"]

        if abs(z_score) > threshold:
            return {
                "type": "address_value_outlier",
                "z_score": round(z_score, 4),
                "address": tx.from_address,
                "value_usd": tx.value_usd,
                "mean_usd": round(mean, 2),
                "confidence": min(0.9, 0.5 + abs(z_score) * 0.08),
                "description": (
                    f"Address {tx.from_address[:12]}... transaction "
                    f"${tx.value_usd:,.2f} is {abs(z_score):.1f}σ from its mean"
                ),
                "severity": "medium",
            }
        return None

    def _frequency_anomaly(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Detect anomalous transaction frequency for an address.

        Args:
            tx: Transaction to check

        Returns:
            Anomaly dict if detected, None otherwise
        """
        now = datetime.now(timezone.utc)
        window = self._address_frequency[tx.from_address]
        window.append(now)

        # Count transactions in last hour
        hour_cutoff = now - timedelta(hours=1)
        recent_count = sum(1 for ts in window if ts >= hour_cutoff)

        if recent_count < 10:
            return None

        # Compare with historical hourly rates
        if len(window) >= 24:
            # Calculate historical hourly rate
            historical_hours: dict[int, int] = defaultdict(int)
            for ts in window:
                if ts < hour_cutoff:
                    hour_key = ts.hour
                    historical_hours[hour_key] += 1

            if historical_hours:
                avg_hourly = statistics.mean(historical_hours.values())
                current_hour = now.hour
                expected = historical_hours.get(current_hour, avg_hourly)

                if expected > 0 and recent_count > expected * 3:
                    return {
                        "type": "frequency_spike",
                        "address": tx.from_address,
                        "recent_count": recent_count,
                        "expected_count": round(expected, 1),
                        "ratio": round(recent_count / expected, 2),
                        "confidence": 0.65,
                        "description": (
                            f"Address {tx.from_address[:12]}... has {recent_count} "
                            f"txs in last hour vs expected ~{expected:.0f}"
                        ),
                        "severity": "medium",
                    }
        elif recent_count >= 20:
            return {
                "type": "high_frequency_new_address",
                "address": tx.from_address,
                "recent_count": recent_count,
                "confidence": 0.6,
                "description": (
                    f"Relatively new address {tx.from_address[:12]}... "
                    f"made {recent_count} transactions in 1 hour"
                ),
                "severity": "medium",
            }
        return None

    def _time_series_anomaly(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Detect anomalies in hourly volume time series.

        Args:
            tx: Transaction to check

        Returns:
            Anomaly dict if detected, None otherwise
        """
        hour = tx.timestamp.hour
        volumes = self._hourly_volumes.get(hour, [])

        if len(volumes) < self.config["min_samples_for_detection"]:
            return None

        mean = statistics.mean(volumes)
        stdev = statistics.stdev(volumes) if len(volumes) > 1 else 0

        if stdev == 0 or mean == 0:
            return None

        current_volume = tx.value_usd
        z_score = (current_volume - mean) / stdev
        threshold = self.config["volume_spike_threshold"]

        if z_score > threshold:
            return {
                "type": "time_series_volume_spike",
                "hour": hour,
                "value_usd": current_volume,
                "expected_mean": round(mean, 2),
                "z_score": round(z_score, 4),
                "confidence": min(0.85, 0.5 + z_score * 0.05),
                "description": (
                    f"Volume spike at hour {hour}: ${current_volume:,.2f} "
                    f"vs expected ${mean:,.2f} (z={z_score:.1f})"
                ),
                "severity": "medium",
            }
        return None

    def _token_volume_anomaly(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Detect anomalies in token-specific volume.

        Args:
            tx: Transaction to check

        Returns:
            Anomaly dict if detected, None otherwise
        """
        if not tx.token_address:
            return None

        window = list(self._token_volumes[tx.token_address])
        if len(window) < self.config["min_samples_for_detection"]:
            return None

        mean = statistics.mean(window)
        stdev = statistics.stdev(window) if len(window) > 1 else 0

        if stdev == 0 or mean == 0:
            return None

        z_score = (tx.value_usd - mean) / stdev
        if abs(z_score) > self.config["z_score_threshold"]:
            return {
                "type": "token_volume_anomaly",
                "token": tx.token_address,
                "value_usd": tx.value_usd,
                "mean_usd": round(mean, 2),
                "z_score": round(z_score, 4),
                "confidence": min(0.85, 0.5 + abs(z_score) * 0.07),
                "description": (
                    f"Token {tx.token_address[:12]}... volume anomaly: "
                    f"${tx.value_usd:,.2f} (z={z_score:.1f})"
                ),
                "severity": "medium",
            }
        return None

    def _ewma_anomaly(self, tx: Transaction) -> Optional[dict[str, Any]]:
        """Detect anomalies using Exponentially Weighted Moving Average.

        Args:
            tx: Transaction to check

        Returns:
            Anomaly dict if detected, None otherwise
        """
        window = list(self._global_value_window)
        if len(window) < self.config["min_samples_for_detection"]:
            return None

        alpha = self.config["ewma_alpha"]
        ewma = window[0]
        ewma_var = 0.0

        for val in window[1:]:
            diff = val - ewma
            ewma = alpha * val + (1 - alpha) * ewma
            ewma_var = alpha * diff**2 + (1 - alpha) * ewma_var

        ewma_stdev = math.sqrt(ewma_var) if ewma_var > 0 else 0

        if ewma_stdev == 0:
            return None

        deviation = abs(tx.value_usd - ewma) / ewma_stdev
        threshold = self.config["z_score_threshold"]

        if deviation > threshold:
            return {
                "type": "ewma_anomaly",
                "value_usd": tx.value_usd,
                "ewma": round(ewma, 2),
                "ewma_stdev": round(ewma_stdev, 2),
                "deviation": round(deviation, 4),
                "confidence": min(0.9, 0.5 + deviation * 0.08),
                "description": (
                    f"EWMA anomaly: value ${tx.value_usd:,.2f} deviates "
                    f"{deviation:.1f}σ from EWMA ${ewma:,.2f}"
                ),
                "severity": "high" if deviation > threshold * 2 else "medium",
            }
        return None

    def _detect_value_anomalies(self, address: str) -> list[dict[str, Any]]:
        """Detect all value anomalies for an address."""
        window = list(self._address_value_windows.get(address, deque()))
        if len(window) < 3:
            return []

        anomalies = []
        mean = statistics.mean(window)
        stdev = statistics.stdev(window) if len(window) > 1 else 0

        if stdev > 0:
            for val in window[-10:]:
                z = (val - mean) / stdev
                if abs(z) > self.config["z_score_threshold"]:
                    anomalies.append({
                        "value": val,
                        "z_score": round(z, 4),
                        "mean": round(mean, 2),
                        "stdev": round(stdev, 2),
                    })

        return anomalies

    def _detect_volume_anomalies(self) -> list[dict[str, Any]]:
        """Detect global volume anomalies."""
        anomalies = []
        for hour, volumes in self._hourly_volumes.items():
            if len(volumes) < 3:
                continue
            mean = statistics.mean(volumes)
            stdev = statistics.stdev(volumes) if len(volumes) > 1 else 0
            if stdev > 0 and mean > 0:
                latest = volumes[-1]
                z = (latest - mean) / stdev
                if abs(z) > self.config["volume_spike_threshold"]:
                    anomalies.append({
                        "hour": hour,
                        "latest_volume": latest,
                        "mean_volume": round(mean, 2),
                        "z_score": round(z, 4),
                    })
        return anomalies

    def _detect_frequency_anomalies(self, address: str) -> list[dict[str, Any]]:
        """Detect frequency anomalies for an address."""
        window = self._address_frequency.get(address, deque())
        if len(window) < 5:
            return []

        now = datetime.now(timezone.utc)
        anomalies = []

        for hours, label in [(1, "1h"), (6, "6h"), (24, "24h")]:
            cutoff = now - timedelta(hours=hours)
            count = sum(1 for ts in window if ts >= cutoff)
            rate = count / hours
            anomalies.append({
                "window": label,
                "count": count,
                "rate_per_hour": round(rate, 2),
            })

        return anomalies

    def _update_baselines(self) -> None:
        """Update baseline statistics for anomaly detection."""
        if self._global_value_window:
            values = list(self._global_value_window)
            self._baseline_stats["global_value"] = {
                "mean": statistics.mean(values),
                "median": statistics.median(values),
                "stdev": statistics.stdev(values) if len(values) > 1 else 0,
                "min": min(values),
                "max": max(values),
                "count": len(values),
            }

        for hour, volumes in self._hourly_volumes.items():
            if len(volumes) >= 3:
                self._baseline_stats[f"hour_{hour}"] = {
                    "mean": statistics.mean(volumes),
                    "stdev": statistics.stdev(volumes) if len(volumes) > 1 else 0,
                }

    def get_detected_anomalies(self, limit: int = 100) -> list[dict[str, Any]]:
        """Get recently detected anomalies."""
        return self._detected_anomalies[-limit:]

    def get_baselines(self) -> dict[str, dict[str, float]]:
        """Get current baseline statistics."""
        return dict(self._baseline_stats)

    def clear_state(self) -> None:
        """Clear all internal state."""
        self._address_value_windows.clear()
        self._global_value_window.clear()
        self._hourly_volumes.clear()
        self._address_frequency.clear()
        self._token_volumes.clear()
        self._detected_anomalies.clear()
        self._baseline_stats.clear()
        self.reset_metrics()
