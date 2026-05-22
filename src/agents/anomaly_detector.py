"""
AnomalyDetector Agent — Statistical anomaly detection for blockchain data.
Uses z-score analysis, moving averages, isolation forest concepts,
and time-series analysis to detect unusual on-chain activity.
"""
import logging
import math
from dataclasses import dataclass, field
from typing import Any
from collections import defaultdict

logger = logging.getLogger(__name__)


@dataclass
class Anomaly:
    anomaly_id: str
    metric_name: str
    anomaly_type: str  # "spike", "drop", "trend_break", "outlier"
    severity: str
    observed_value: float
    expected_value: float
    z_score: float
    description: str
    timestamp: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "anomaly_id": self.anomaly_id, "metric": self.metric_name,
            "type": self.anomaly_type, "severity": self.severity,
            "observed": self.observed_value, "expected": self.expected_value,
            "z_score": round(self.z_score, 3),
        }


class AnomalyDetectorAgent:
    """Detects statistical anomalies in blockchain metrics."""

    Z_SCORE_THRESHOLD = 2.5
    MIN_SAMPLES = 10

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.anomalies_detected = 0
        self.metrics_tracked = 0
        self.metric_history: dict[str, list[float]] = defaultdict(list)
        self.detected_anomalies: list[Anomaly] = []
        logger.info("AnomalyDetectorAgent initialized")

    def update_metric(self, metric_name: str, value: float, timestamp: float = 0.0) -> Anomaly | None:
        """Update a metric and check for anomalies."""
        self.metrics_tracked += 1
        history = self.metric_history[metric_name]
        history.append(value)
        if len(history) < self.MIN_SAMPLES:
            return None
        z_score = self._calculate_z_score(value, history[:-1])
        if abs(z_score) > self.Z_SCORE_THRESHOLD:
            self.anomalies_detected += 1
            anomaly_type = "spike" if z_score > 0 else "drop"
            severity = "critical" if abs(z_score) > 4 else "high" if abs(z_score) > 3 else "medium"
            mean_val = sum(history[:-1]) / len(history[:-1])
            anomaly = Anomaly(
                anomaly_id=f"ANOM-{self.anomalies_detected:06d}",
                metric_name=metric_name, anomaly_type=anomaly_type,
                severity=severity, observed_value=value,
                expected_value=round(mean_val, 4), z_score=z_score,
                description=f"{anomaly_type.title()} in {metric_name}: {value:.2f} vs expected {mean_val:.2f} (z={z_score:.2f})",
                timestamp=timestamp,
            )
            self.detected_anomalies.append(anomaly)
            return anomaly
        return None

    def _calculate_z_score(self, value: float, history: list[float]) -> float:
        if len(history) < 2:
            return 0.0
        mean = sum(history) / len(history)
        variance = sum((x - mean) ** 2 for x in history) / len(history)
        std_dev = math.sqrt(variance) if variance > 0 else 0.0001
        return (value - mean) / std_dev

    def calculate_moving_average(self, metric_name: str, window: int = 20) -> list[float]:
        history = self.metric_history.get(metric_name, [])
        if len(history) < window:
            return history[:]
        ma = []
        for i in range(window - 1, len(history)):
            avg = sum(history[i - window + 1:i + 1]) / window
            ma.append(round(avg, 4))
        return ma

    def detect_trend_break(self, metric_name: str, lookback: int = 50) -> list[Anomaly]:
        history = self.metric_history.get(metric_name, [])
        if len(history) < lookback:
            return []
        recent = history[-lookback:]
        first_half = recent[:lookback // 2]
        second_half = recent[lookback // 2:]
        mean1 = sum(first_half) / len(first_half)
        mean2 = sum(second_half) / len(second_half)
        pct_change = abs(mean2 - mean1) / max(mean1, 0.0001) * 100
        if pct_change > 50:
            self.anomalies_detected += 1
            anomaly = Anomaly(
                anomaly_id=f"ANOM-{self.anomalies_detected:06d}",
                metric_name=metric_name, anomaly_type="trend_break",
                severity="high" if pct_change > 100 else "medium",
                observed_value=mean2, expected_value=mean1, z_score=0.0,
                description=f"Trend break in {metric_name}: {pct_change:.1f}% change",
            )
            self.detected_anomalies.append(anomaly)
            return [anomaly]
        return []

    def get_anomaly_summary(self) -> dict[str, Any]:
        type_counts = defaultdict(int)
        sev_counts = defaultdict(int)
        for a in self.detected_anomalies:
            type_counts[a.anomaly_type] += 1
            sev_counts[a.severity] += 1
        return {
            "total": len(self.detected_anomalies),
            "by_type": dict(type_counts), "by_severity": dict(sev_counts),
        }

    def get_stats(self) -> dict[str, Any]:
        return {
            "anomalies_detected": self.anomalies_detected,
            "metrics_tracked": self.metrics_tracked,
            "active_metrics": len(self.metric_history),
        }
