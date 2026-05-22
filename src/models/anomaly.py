"""Models for anomaly detection."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class AnomalyScore:
    metric_name: str
    value: float
    z_score: float = 0.0
    percentile: float = 0.0
    is_anomaly: bool = False
    threshold: float = 3.0
    window_size: int = 100
    mean: float = 0.0
    std_dev: float = 0.0
    timestamp: datetime = field(default_factory=datetime.utcnow)

    @property
    def deviation_magnitude(self) -> float:
        return abs(self.z_score)

    def to_dict(self) -> dict:
        return {
            "metric": self.metric_name,
            "value": self.value,
            "z_score": round(self.z_score, 4),
            "is_anomaly": self.is_anomaly,
            "threshold": self.threshold,
        }


@dataclass
class AnomalyReport:
    report_id: str = ""
    scores: list[AnomalyScore] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    analysis_window: str = "1h"
    total_metrics_analyzed: int = 0
    anomaly_count: int = 0
    isolation_forest_score: float = 0.0

    @property
    def anomaly_rate(self) -> float:
        if self.total_metrics_analyzed == 0:
            return 0.0
        return self.anomaly_count / self.total_metrics_analyzed

    @property
    def critical_anomalies(self) -> list[AnomalyScore]:
        return [s for s in self.scores if s.z_score > 5.0]

    def to_dict(self) -> dict:
        return {
            "report_id": self.report_id,
            "anomaly_rate": round(self.anomaly_rate, 4),
            "total_analyzed": self.total_metrics_analyzed,
            "anomaly_count": self.anomaly_count,
            "critical_count": len(self.critical_anomalies),
        }


@dataclass
class TimeSeriesPoint:
    timestamp: datetime
    value: float
    label: str = ""
    metadata: dict = field(default_factory=dict)
