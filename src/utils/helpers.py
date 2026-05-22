"""Helper utility functions for FraudShieldAI."""
import math
import re
from collections import Counter
from datetime import datetime, timedelta
from typing import Optional, Sequence


def normalize_address(address: str) -> str:
    """Normalize an Ethereum-style address to lowercase with 0x prefix."""
    if not address:
        return ""
    addr = address.strip().lower()
    if not addr.startswith("0x"):
        addr = "0x" + addr
    return addr


def is_valid_address(address: str) -> bool:
    """Check if a string looks like a valid Ethereum address."""
    if not address:
        return False
    pattern = r"^0x[0-9a-fA-F]{40}$"
    return bool(re.match(pattern, address))


def calculate_entropy(values: Sequence[float]) -> float:
    """Calculate Shannon entropy of a distribution of values."""
    if not values:
        return 0.0
    total = sum(values)
    if total == 0:
        return 0.0
    entropy = 0.0
    for v in values:
        if v > 0:
            p = v / total
            entropy -= p * math.log2(p)
    return entropy


def time_window_filter(
    items: list,
    start: Optional[datetime] = None,
    end: Optional[datetime] = None,
    timestamp_field: str = "timestamp",
) -> list:
    """Filter items by time window."""
    filtered = []
    for item in items:
        ts = getattr(item, timestamp_field, None)
        if ts is None and isinstance(item, dict):
            ts = item.get(timestamp_field)
        if ts is None:
            continue
        if start and ts < start:
            continue
        if end and ts > end:
            continue
        filtered.append(item)
    return filtered


def chunk_list(lst: list, chunk_size: int) -> list[list]:
    """Split a list into chunks of specified size."""
    if chunk_size <= 0:
        return [lst]
    return [lst[i:i + chunk_size] for i in range(0, len(lst), chunk_size)]


def safe_divide(numerator: float, denominator: float, default: float = 0.0) -> float:
    """Safe division that returns default on zero denominator."""
    if denominator == 0:
        return default
    return numerator / denominator


def format_value(value: float, decimals: int = 4) -> str:
    """Format a numeric value with appropriate precision."""
    if abs(value) >= 1e9:
        return f"{value / 1e9:.{decimals}f}B"
    if abs(value) >= 1e6:
        return f"{value / 1e6:.{decimals}f}M"
    if abs(value) >= 1e3:
        return f"{value / 1e3:.{decimals}f}K"
    return f"{value:.{decimals}f}"


def calculate_gini_coefficient(values: Sequence[float]) -> float:
    """Calculate Gini coefficient for a distribution."""
    if not values or len(values) < 2:
        return 0.0
    sorted_vals = sorted(values)
    n = len(sorted_vals)
    cumulative = sum((2 * (i + 1) - n - 1) * v for i, v in enumerate(sorted_vals))
    return safe_divide(cumulative, n * sum(sorted_vals))


def detect_round_numbers(values: Sequence[float], tolerance: float = 0.01) -> float:
    """Detect the proportion of round numbers in a sequence."""
    if not values:
        return 0.0
    round_count = 0
    for v in values:
        if v == 0:
            continue
        nearest_int = round(v)
        if abs(v - nearest_int) / max(abs(v), 1e-10) < tolerance:
            round_count += 1
            continue
        for power in [10, 100, 1000, 10000]:
            nearest = round(v / power) * power
            if abs(v - nearest) / max(abs(v), 1e-10) < tolerance:
                round_count += 1
                break
    return round_count / len(values) if values else 0.0


def calculate_velocity(
    timestamps: Sequence[datetime],
    window_seconds: float = 3600.0,
) -> float:
    """Calculate transaction velocity (transactions per time window)."""
    if len(timestamps) < 2:
        return 0.0
    sorted_ts = sorted(timestamps)
    span = (sorted_ts[-1] - sorted_ts[0]).total_seconds()
    if span <= 0:
        return float(len(timestamps))
    return len(timestamps) / (span / window_seconds)


def jaccard_similarity(set_a: set, set_b: set) -> float:
    """Calculate Jaccard similarity between two sets."""
    if not set_a and not set_b:
        return 0.0
    intersection = len(set_a & set_b)
    union = len(set_a | set_b)
    return intersection / union if union > 0 else 0.0


def sliding_window_stats(
    values: Sequence[float],
    window_size: int = 10,
) -> list[dict]:
    """Calculate sliding window statistics over a sequence."""
    if not values or window_size <= 0:
        return []
    results = []
    for i in range(len(values)):
        start_idx = max(0, i - window_size + 1)
        window = list(values[start_idx:i + 1])
        mean = sum(window) / len(window)
        variance = sum((x - mean) ** 2 for x in window) / len(window) if len(window) > 1 else 0.0
        std = math.sqrt(variance)
        results.append({
            "index": i,
            "mean": mean,
            "std": std,
            "min": min(window),
            "max": max(window),
            "count": len(window),
        })
    return results


def hex_to_int(hex_str: str) -> int:
    """Convert hex string to integer."""
    if not hex_str:
        return 0
    h = hex_str.strip()
    if h.startswith("0x") or h.startswith("0X"):
        h = h[2:]
    return int(h, 16) if h else 0


def rate_per_period(
    count: int,
    period_seconds: float,
    target_period: float = 86400.0,
) -> float:
    """Calculate rate per target period."""
    if period_seconds <= 0:
        return 0.0
    return count * (target_period / period_seconds)
