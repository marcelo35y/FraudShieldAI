"""
AddressProfiler Agent — Wallet address behavioral profiling.
Tracks transaction patterns, token holdings, DeFi interactions,
and generates risk profiles for blockchain addresses.
"""
import logging
import time
from dataclasses import dataclass, field
from typing import Any
from collections import defaultdict

logger = logging.getLogger(__name__)


@dataclass
class AddressProfile:
    address: str
    chain: str
    age_days: float
    total_transactions: int
    unique_counterparties: int
    total_value_transferred: float
    token_count: int
    defi_protocols_used: list[str] = field(default_factory=list)
    risk_indicators: list[str] = field(default_factory=list)
    risk_score: float = 0.0
    category: str = "unknown"  # "individual", "exchange", "contract", "mixer", "suspicious"
    labels: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address, "chain": self.chain,
            "age_days": self.age_days, "tx_count": self.total_transactions,
            "unique_partners": self.unique_counterparties,
            "total_value": self.total_value_transferred,
            "risk_score": self.risk_score, "category": self.category,
            "risk_indicators": self.risk_indicators,
        }


KNOWN_LABELS = {
    "0x7a250d5630b4cf539739df2c5dacb4c659f2488d": {"name": "Uniswap V2 Router", "type": "dex"},
    "0xe592427a0aece92de3edee1f18e0157c05861564": {"name": "Uniswap V3 Router", "type": "dex"},
    "0xd9e1ce17f2641f24ae83637ab66a2cca9c378b9f": {"name": "SushiSwap Router", "type": "dex"},
    "0x7fc66500c84a76ad7e9c93437bfc5ac33e2ddae9": {"name": "AAVE Token", "type": "token"},
}


class AddressProfilerAgent:
    """Profiles blockchain addresses for risk assessment."""

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.profiles_created = 0
        self.addresses_profiled: dict[str, AddressProfile] = {}
        self.transaction_log: dict[str, list[dict]] = defaultdict(list)
        logger.info("AddressProfilerAgent initialized")

    def profile_address(self, address: str, chain: str = "ethereum",
                         transactions: list[dict] | None = None) -> AddressProfile:
        """Generate a comprehensive profile for an address."""
        self.profiles_created += 1
        txs = transactions or self.transaction_log.get(address, [])
        counterparties = set()
        total_value = 0.0
        tokens = set()
        for tx in txs:
            counterparties.add(tx.get("from", ""))
            counterparties.add(tx.get("to", ""))
            total_value += float(tx.get("value", 0))
            if tx.get("token"):
                tokens.add(tx["token"])
        profile = AddressProfile(
            address=address, chain=chain,
            age_days=self._estimate_age(txs),
            total_transactions=len(txs),
            unique_counterparties=len(counterparties - {address, ""}),
            total_value_transferred=total_value,
            token_count=len(tokens),
        )
        # Known label check
        label_info = KNOWN_LABELS.get(address.lower())
        if label_info:
            profile.labels.append(label_info["name"])
            profile.category = label_info["type"]
        # Risk assessment
        profile.risk_indicators = self._assess_risks(profile, txs)
        profile.risk_score = self._calculate_risk(profile)
        self.addresses_profiled[address] = profile
        return profile

    def _estimate_age(self, txs: list[dict]) -> float:
        if not txs:
            return 0
        timestamps = [float(tx.get("timestamp", 0)) for tx in txs if tx.get("timestamp")]
        if not timestamps:
            return 0
        return (time.time() - min(timestamps)) / 86400

    def _assess_risks(self, profile: AddressProfile, txs: list[dict]) -> list[str]:
        risks = []
        if profile.age_days < 1 and profile.total_transactions > 10:
            risks.append("new_high_activity")
        if profile.unique_counterparties > 100:
            risks.append("high_counterparty_diversity")
        if profile.total_value_transferred > 1000000:
            risks.append("high_value_transfers")
        if profile.total_transactions > 0 and profile.unique_counterparties / profile.total_transactions > 0.8:
            risks.append("possible_mixing_pattern")
        mixer_interactions = [tx for tx in txs if tx.get("to_mixer")]
        if mixer_interactions:
            risks.append("mixer_interaction")
        return risks

    def _calculate_risk(self, profile: AddressProfile) -> float:
        score = 0.0
        if profile.age_days < 1: score += 0.2
        if "new_high_activity" in profile.risk_indicators: score += 0.3
        if "mixer_interaction" in profile.risk_indicators: score += 0.3
        if "possible_mixing_pattern" in profile.risk_indicators: score += 0.2
        if "high_value_transfers" in profile.risk_indicators: score += 0.1
        return min(score, 1.0)

    def batch_profile(self, addresses: list[str], chain: str = "ethereum") -> list[AddressProfile]:
        return [self.profile_address(addr, chain) for addr in addresses]

    def get_high_risk_addresses(self, threshold: float = 0.5) -> list[AddressProfile]:
        return [p for p in self.addresses_profiled.values() if p.risk_score >= threshold]

    def get_stats(self) -> dict[str, Any]:
        return {
            "profiles_created": self.profiles_created,
            "addresses_cached": len(self.addresses_profiled),
        }
