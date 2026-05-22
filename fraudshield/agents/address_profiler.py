"""Address Profiler Agent - Comprehensive blockchain address profiling."""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from typing import Any, Optional

from fraudshield.agents.base_agent import BaseAgent, AgentMessage
from fraudshield.models.transaction import Transaction
from fraudshield.models.address import AddressProfile, AddressTag, RiskLevel


class AddressProfiler(BaseAgent):
    """Agent that builds comprehensive profiles of blockchain addresses.

    Tracks transaction history, identifies behavioral patterns, assigns
    risk scores and tags, and maintains a database of known address profiles.
    """

    DEFAULT_CONFIG = {
        "whale_threshold_usd": 1_000_000,
        "high_activity_threshold": 100,
        "new_address_days": 30,
        "dormant_days": 90,
        "high_risk_score": 0.7,
        "min_transactions_for_profiling": 5,
        "counterparty_diversity_threshold": 0.1,
        "value_concentration_threshold": 0.8,
        "bot_interval_cv_threshold": 0.15,
        "max_profiles_cache": 10_000,
        "refresh_interval_hours": 24,
    }

    def __init__(self, config: Optional[dict[str, Any]] = None):
        merged_config = {**self.DEFAULT_CONFIG, **(config or {})}
        super().__init__(
            name="AddressProfiler",
            description="Comprehensive blockchain address profiling and risk assessment",
            config=merged_config,
        )
        self._profiles: dict[str, AddressProfile] = {}
        self._transaction_history: dict[str, list[Transaction]] = defaultdict(list)
        self._counterparties: dict[str, Counter] = defaultdict(Counter)
        self._hourly_activity: dict[str, Counter] = defaultdict(Counter)
        self._daily_volumes: dict[str, dict[str, float]] = defaultdict(dict)
        self._known_tags: dict[str, list[AddressTag]] = {}
        self._token_holdings: dict[str, dict[str, float]] = defaultdict(dict)

    def _register_handlers(self) -> None:
        """Register message handlers."""
        self._handlers = {
            "profile_address": self._handle_profile_address,
            "get_profile": self._handle_get_profile,
            "add_tags": self._handle_add_tags,
            "analyze_transaction": self._handle_analyze_tx,
            "bulk_profile": self._handle_bulk_profile,
            "search_by_tag": self._handle_search_by_tag,
            "get_risky_addresses": self._handle_get_risky,
        }

    async def _handle_profile_address(self, message: AgentMessage) -> dict[str, Any]:
        """Build or update profile for an address."""
        address = message.payload["address"]
        profile = await self.build_profile(address)
        return {"profile": profile.to_dict()}

    async def _handle_get_profile(self, message: AgentMessage) -> dict[str, Any]:
        """Get existing profile for an address."""
        address = message.payload["address"]
        profile = self.get_profile(address)
        if profile:
            return {"profile": profile.to_dict()}
        return {"profile": None, "error": "Profile not found"}

    async def _handle_add_tags(self, message: AgentMessage) -> dict[str, Any]:
        """Add tags to an address profile."""
        address = message.payload["address"]
        tags = [AddressTag(t) for t in message.payload["tags"]]
        self.add_known_tags(address, tags)
        return {"status": "updated", "address": address}

    async def _handle_analyze_tx(self, message: AgentMessage) -> dict[str, Any]:
        """Analyze a transaction for address profiling."""
        tx = Transaction(**message.payload["transaction"])
        return await self.ingest_transaction(tx)

    async def _handle_bulk_profile(self, message: AgentMessage) -> dict[str, Any]:
        """Build profiles for multiple addresses."""
        addresses = message.payload["addresses"]
        profiles = []
        for addr in addresses:
            profile = await self.build_profile(addr)
            profiles.append(profile.to_dict())
        return {"profiles": profiles, "count": len(profiles)}

    async def _handle_search_by_tag(self, message: AgentMessage) -> dict[str, Any]:
        """Search profiles by tag."""
        tag = AddressTag(message.payload["tag"])
        results = self.search_by_tag(tag)
        return {"results": results, "count": len(results)}

    async def _handle_get_risky(self, message: AgentMessage) -> dict[str, Any]:
        """Get high-risk address profiles."""
        min_score = message.payload.get("min_score", self.config["high_risk_score"])
        results = self.get_high_risk_addresses(min_score)
        return {"results": results, "count": len(results)}

    async def process(self, data: dict[str, Any]) -> dict[str, Any]:
        """Process data for address profiling.

        Args:
            data: Must contain 'transaction' or 'address' key

        Returns:
            Profiling results
        """
        if "transaction" in data:
            tx = Transaction(**data["transaction"])
            return await self.ingest_transaction(tx)
        elif "address" in data:
            profile = await self.build_profile(data["address"])
            return {"profile": profile.to_dict()}
        raise ValueError("Data must contain 'transaction' or 'address' key")

    async def ingest_transaction(self, tx: Transaction) -> dict[str, Any]:
        """Inest a transaction to update address profiles.

        Args:
            tx: Transaction to ingest

        Returns:
            Ingestion results
        """
        self.metrics.items_analyzed += 1
        self.metrics.last_activity = datetime.now(timezone.utc)

        # Update transaction history for both addresses
        self._transaction_history[tx.from_address].append(tx)
        self._transaction_history[tx.to_address].append(tx)

        # Update counterparty tracking
        self._counterparties[tx.from_address][tx.to_address] += 1
        self._counterparties[tx.to_address][tx.from_address] += 1

        # Update hourly activity
        self._hourly_activity[tx.from_address][tx.timestamp.hour] += 1
        self._hourly_activity[tx.to_address][tx.timestamp.hour] += 1

        # Update daily volumes
        day_key = tx.timestamp.strftime("%Y-%m-%d")
        self._daily_volumes[tx.from_address][day_key] = (
            self._daily_volumes[tx.from_address].get(day_key, 0) + tx.value_usd
        )
        self._daily_volumes[tx.to_address][day_key] = (
            self._daily_volumes[tx.to_address].get(day_key, 0) + tx.value_usd
        )

        # Track token holdings
        if tx.token_address:
            if tx.from_address in self._token_holdings:
                current = self._token_holdings[tx.from_address].get(tx.token_address, 0)
                self._token_holdings[tx.from_address][tx.token_address] = max(0, current - tx.value)
            if tx.to_address in self._token_holdings:
                current = self._token_holdings[tx.to_address].get(tx.token_address, 0)
                self._token_holdings[tx.to_address][tx.token_address] = current + tx.value

        # Invalidate cached profiles
        for addr in [tx.from_address, tx.to_address]:
            if addr in self._profiles:
                del self._profiles[addr]

        return {
            "status": "ingested",
            "tx_hash": tx.tx_hash,
            "addresses_updated": [tx.from_address, tx.to_address],
        }

    async def build_profile(self, address: str) -> AddressProfile:
        """Build a comprehensive profile for an address.

        Args:
            address: Blockchain address to profile

        Returns:
            Complete AddressProfile
        """
        # Check cache
        if address in self._profiles:
            cached = self._profiles[address]
            if cached.analyzed_at and (
                datetime.now(timezone.utc) - cached.analyzed_at
            ).total_seconds() < self.config["refresh_interval_hours"] * 3600:
                return cached

        history = self._transaction_history.get(address, [])
        counterparties = self._counterparties.get(address, Counter())
        hourly = self._hourly_activity.get(address, Counter())

        # Build profile
        profile = AddressProfile(
            address=address,
            chain="ethereum",
        )

        if not history:
            profile.analyzed_at = datetime.now(timezone.utc)
            self._profiles[address] = profile
            return profile

        # Basic statistics
        profile.total_transactions = len(history)
        values = [tx.value_usd for tx in history if tx.value_usd > 0]
        profile.total_value_usd = sum(values)
        profile.avg_transaction_value = statistics.mean(values) if values else 0
        profile.largest_transaction = max(values) if values else 0
        profile.unique_counterparties = len(counterparties)

        # Time tracking
        timestamps = sorted(tx.timestamp for tx in history)
        profile.first_seen = timestamps[0]
        profile.last_seen = timestamps[-1]

        # Activity patterns
        profile.activity_hours = dict(hourly)

        # Assign tags based on behavior
        tags = self._determine_tags(profile, history, counterparties)
        for tag in tags:
            profile.add_tag(tag)

        # Apply any known tags
        if address in self._known_tags:
            for tag in self._known_tags[address]:
                profile.add_tag(tag)

        # Calculate risk score
        risk_score = self._calculate_risk_score(profile, history, counterparties)
        profile.update_risk_score(risk_score)

        # Check compliance flags
        self._check_compliance(profile, history)

        # Associate known clusters
        profile.known_associates = [
            cp for cp, count in counterparties.most_common(10)
        ]

        profile.analyzed_at = datetime.now(timezone.utc)

        # Cache the profile
        self._profiles[address] = profile

        return profile

    def get_profile(self, address: str) -> Optional[AddressProfile]:
        """Get a cached profile for an address."""
        return self._profiles.get(address)

    def add_known_tags(self, address: str, tags: list[AddressTag]) -> None:
        """Add known tags for an address.

        Args:
            address: Blockchain address
            tags: List of tags to assign
        """
        if address not in self._known_tags:
            self._known_tags[address] = []
        for tag in tags:
            if tag not in self._known_tags[address]:
                self._known_tags[address].append(tag)
        # Invalidate cache
        if address in self._profiles:
            del self._profiles[address]

    def search_by_tag(self, tag: AddressTag) -> list[dict[str, Any]]:
        """Search all profiles with a specific tag.

        Args:
            tag: Tag to search for

        Returns:
            List of matching address profile summaries
        """
        results = []
        for address, profile in self._profiles.items():
            if tag in profile.tags:
                results.append({
                    "address": address,
                    "risk_score": profile.risk_score,
                    "risk_level": profile.risk_level.value,
                    "total_transactions": profile.total_transactions,
                    "tags": profile.tag_names,
                })
        return results

    def get_high_risk_addresses(self, min_score: float = 0.7) -> list[dict[str, Any]]:
        """Get addresses with high risk scores.

        Args:
            min_score: Minimum risk score threshold

        Returns:
            List of high-risk address summaries
        """
        results = []
        for address, profile in self._profiles.items():
            if profile.risk_score >= min_score:
                results.append({
                    "address": address,
                    "risk_score": profile.risk_score,
                    "risk_level": profile.risk_level.value,
                    "total_transactions": profile.total_transactions,
                    "tags": profile.tag_names,
                    "compliance_flags": profile.compliance_flags,
                })
        results.sort(key=lambda x: x["risk_score"], reverse=True)
        return results

    def _determine_tags(
        self,
        profile: AddressProfile,
        history: list[Transaction],
        counterparties: Counter,
    ) -> list[AddressTag]:
        """Determine appropriate tags based on behavior analysis.

        Args:
            profile: Address profile
            history: Transaction history
            counterparties: Counterparty counter

        Returns:
            List of determined tags
        """
        tags: list[AddressTag] = []

        # Check for whale status
        if profile.total_value_usd >= self.config["whale_threshold_usd"]:
            tags.append(AddressTag.WHALE)

        # Check for bot-like behavior
        if profile.total_transactions >= self.config["high_activity_threshold"]:
            hourly = profile.activity_hours
            if hourly:
                counts = list(hourly.values())
                if len(counts) > 3:
                    cv = statistics.stdev(counts) / statistics.mean(counts) if statistics.mean(counts) > 0 else 0
                    if cv < self.config["bot_interval_cv_threshold"]:
                        tags.append(AddressTag.BOT)

        # Check for mixer-like behavior (many small transactions, many counterparties)
        if profile.total_transactions > 50 and profile.unique_counterparties > 30:
            avg_val = profile.avg_transaction_value
            if avg_val < 100:
                tags.append(AddressTag.MIXER)

        # Check for EOA vs Contract (simplified heuristic)
        if profile.total_transactions > 0:
            # Heuristic: addresses with very high frequency are likely contracts
            if profile.total_transactions > 1000:
                tags.append(AddressTag.CONTRACT)
            else:
                tags.append(AddressTag.EOA)

        return tags

    def _calculate_risk_score(
        self,
        profile: AddressProfile,
        history: list[Transaction],
        counterparties: Counter,
    ) -> float:
        """Calculate risk score for an address.

        Args:
            profile: Address profile
            history: Transaction history
            counterparties: Counterparty counter

        Returns:
            Risk score between 0.0 and 1.0
        """
        score = 0.0

        # Factor 1: Known high-risk tags
        risk_tags = {
            AddressTag.MIXER: 0.3,
            AddressTag.DARKNET: 0.5,
            AddressTag.SCAM: 0.6,
            AddressTag.RUG_PULL: 0.5,
            AddressTag.PHISHING: 0.5,
            AddressTag.SANCTIONED: 0.7,
            AddressTag.GAMBLING: 0.2,
        }
        for tag in profile.tags:
            score += risk_tags.get(tag, 0.0)

        # Factor 2: Transaction pattern anomalies
        values = [tx.value_usd for tx in history if tx.value_usd > 0]
        if len(values) > 10:
            # High variance in transaction values
            cv = statistics.stdev(values) / statistics.mean(values) if statistics.mean(values) > 0 else 0
            if cv > 3:
                score += 0.1

        # Factor 3: Self-transfers
        self_transfers = sum(1 for tx in history if tx.from_address == tx.to_address)
        if history:
            self_transfer_ratio = self_transfers / len(history)
            if self_transfer_ratio > 0.1:
                score += 0.15

        # Factor 4: Counterparty concentration
        if counterparties and len(counterparties) > 0:
            top_count = counterparties.most_common(1)[0][1]
            total_count = sum(counterparties.values())
            concentration = top_count / total_count if total_count > 0 else 0
            if concentration > self.config["value_concentration_threshold"]:
                score += 0.1

        # Factor 5: Round value transactions
        round_count = sum(
            1 for v in values if v >= 1000 and v % 1000 == 0
        )
        if values:
            round_ratio = round_count / len(values)
            if round_ratio > 0.5:
                score += 0.1

        # Factor 6: New address with high value
        if profile.age_days is not None and profile.age_days < self.config["new_address_days"]:
            if profile.total_value_usd > 100_000:
                score += 0.15

        # Factor 7: Existing compliance flags
        score += len(profile.compliance_flags) * 0.1

        return min(1.0, round(score, 4))

    def _check_compliance(self, profile: AddressProfile, history: list[Transaction]) -> None:
        """Check for compliance-related flags.

        Args:
            profile: Address profile
            history: Transaction history
        """
        # Check for large cash transactions (CTR threshold)
        large_txs = [tx for tx in history if tx.value_usd >= 10_000]
        if large_txs:
            profile.add_compliance_flag(f"large_transactions:{len(large_txs)}")

        # Check for structuring (multiple transactions just below threshold)
        near_threshold = [
            tx for tx in history
            if 8_000 <= tx.value_usd < 10_000
        ]
        if len(near_threshold) >= 3:
            profile.add_compliance_flag(f"potential_structuring:{len(near_threshold)}")

        # Check for high-risk jurisdiction tags
        if AddressTag.SANCTIONED in profile.tags:
            profile.add_compliance_flag("sanctioned_entity")

        if AddressTag.DARKNET in profile.tags:
            profile.add_compliance_flag("darknet_associated")

    def get_profile_count(self) -> int:
        """Get the number of cached profiles."""
        return len(self._profiles)

    def get_all_profiles(self) -> list[dict[str, Any]]:
        """Get all cached profiles as dictionaries."""
        return [p.to_dict() for p in self._profiles.values()]

    def clear_state(self) -> None:
        """Clear all internal state."""
        self._profiles.clear()
        self._transaction_history.clear()
        self._counterparties.clear()
        self._hourly_activity.clear()
        self._daily_volumes.clear()
        self._known_tags.clear()
        self._token_holdings.clear()
        self.reset_metrics()
