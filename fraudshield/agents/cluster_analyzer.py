"""Cluster Analyzer Agent - Groups suspicious addresses into clusters."""

from __future__ import annotations

import statistics
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Optional

from fraudshield.agents.base_agent import BaseAgent, AgentMessage
from fraudshield.models.transaction import Transaction
from fraudshield.models.cluster import Cluster, ClusterMember, ClusterType


class ClusterAnalyzer(BaseAgent):
    """Agent that identifies and manages clusters of related addresses.

    Uses graph-based analysis to group addresses that exhibit coordinated
    behavior, shared funding sources, or other relationship indicators.
    """

    DEFAULT_CONFIG = {
        "min_cluster_size": 2,
        "max_cluster_size": 1000,
        "edge_weight_threshold": 3,
        "shared_funding_lookback_days": 30,
        "coordinated_timing_window_seconds": 60,
        "coordinated_min_transactions": 3,
        "merge_similarity_threshold": 0.7,
        "min_cluster_confidence": 0.5,
        "max_depth": 5,
        "max_clusters": 10_000,
    }

    def __init__(self, config: Optional[dict[str, Any]] = None):
        merged_config = {**self.DEFAULT_CONFIG, **(config or {})}
        super().__init__(
            name="ClusterAnalyzer",
            description="Graph-based clustering of suspicious blockchain addresses",
            config=merged_config,
        )
        self._clusters: dict[str, Cluster] = {}
        self._address_to_cluster: dict[str, str] = {}
        self._transaction_graph: dict[str, dict[str, list[Transaction]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self._funding_sources: dict[str, set[str]] = defaultdict(set)
        self._address_timestamps: dict[str, list[datetime]] = defaultdict(list)
        self._adjacency: dict[str, set[str]] = defaultdict(set)

    def _register_handlers(self) -> None:
        """Register message handlers."""
        self._handlers = {
            "analyze_transaction": self._handle_analyze_tx,
            "build_clusters": self._handle_build_clusters,
            "get_cluster": self._handle_get_cluster,
            "get_all_clusters": self._handle_get_all_clusters,
            "merge_clusters": self._handle_merge_clusters,
            "analyze_address": self._handle_analyze_address,
            "get_cluster_for_address": self._handle_get_cluster_for_address,
        }

    async def _handle_analyze_tx(self, message: AgentMessage) -> dict[str, Any]:
        """Analyze a transaction for clustering."""
        tx = Transaction(**message.payload["transaction"])
        return await self.ingest_transaction(tx)

    async def _handle_build_clusters(self, message: AgentMessage) -> dict[str, Any]:
        """Trigger cluster building."""
        clusters = self.build_clusters()
        return {"clusters": [c.to_dict() for c in clusters], "count": len(clusters)}

    async def _handle_get_cluster(self, message: AgentMessage) -> dict[str, Any]:
        """Get a specific cluster."""
        cluster_id = message.payload["cluster_id"]
        cluster = self._clusters.get(cluster_id)
        if cluster:
            return {"cluster": cluster.to_dict()}
        return {"error": "Cluster not found"}

    async def _handle_get_all_clusters(self, message: AgentMessage) -> dict[str, Any]:
        """Get all clusters."""
        return {
            "clusters": [c.to_dict() for c in self._clusters.values()],
            "count": len(self._clusters),
        }

    async def _handle_merge_clusters(self, message: AgentMessage) -> dict[str, Any]:
        """Merge two clusters."""
        cluster_id1 = message.payload["cluster_id1"]
        cluster_id2 = message.payload["cluster_id2"]
        result = self.merge_clusters(cluster_id1, cluster_id2)
        return {"merged": result is not None, "cluster": result.to_dict() if result else None}

    async def _handle_analyze_address(self, message: AgentMessage) -> dict[str, Any]:
        """Analyze clustering context for an address."""
        address = message.payload["address"]
        return self.analyze_address_cluster_context(address)

    async def _handle_get_cluster_for_address(self, message: AgentMessage) -> dict[str, Any]:
        """Get cluster for a specific address."""
        address = message.payload["address"]
        cluster = self.get_cluster_for_address(address)
        if cluster:
            return {"cluster": cluster.to_dict()}
        return {"cluster": None}

    async def process(self, data: dict[str, Any]) -> dict[str, Any]:
        """Process data for clustering.

        Args:
            data: Must contain 'transaction' or 'addresses' key

        Returns:
            Clustering results
        """
        if "transaction" in data:
            tx = Transaction(**data["transaction"])
            return await self.ingest_transaction(tx)
        elif "addresses" in data:
            return self._cluster_addresses(data["addresses"])
        raise ValueError("Data must contain 'transaction' or 'addresses' key")

    async def ingest_transaction(self, tx: Transaction) -> dict[str, Any]:
        """Ingest a transaction to update the relationship graph.

        Args:
            tx: Transaction to ingest

        Returns:
            Ingestion results
        """
        self.metrics.items_analyzed += 1
        self.metrics.last_activity = datetime.now(timezone.utc)

        # Build graph edges
        self._transaction_graph[tx.from_address][tx.to_address].append(tx)
        self._adjacency[tx.from_address].add(tx.to_address)
        self._adjacency[tx.to_address].add(tx.from_address)

        # Track timestamps for coordination detection
        self._address_timestamps[tx.from_address].append(tx.timestamp)
        self._address_timestamps[tx.to_address].append(tx.timestamp)

        # Track funding sources
        if tx.value_usd > 0:
            self._funding_sources[tx.to_address].add(tx.from_address)

        return {
            "status": "ingested",
            "tx_hash": tx.tx_hash,
            "graph_nodes": len(self._adjacency),
        }

    def build_clusters(self) -> list[Cluster]:
        """Build clusters from the current transaction graph.

        Uses connected components and behavioral analysis to group addresses.

        Returns:
            List of discovered clusters
        """
        # Find connected components using BFS
        visited: set[str] = set()
        components: list[set[str]] = []

        for node in self._adjacency:
            if node in visited:
                continue
            component = self._bfs_component(node, visited)
            if len(component) >= self.config["min_cluster_size"]:
                components.append(component)

        # Analyze each component for cluster type and build Cluster objects
        new_clusters: list[Cluster] = []
        for component in components:
            if len(component) > self.config["max_cluster_size"]:
                continue

            cluster = self._analyze_component(component)
            if cluster and cluster.confidence >= self.config["min_cluster_confidence"]:
                new_clusters.append(cluster)

        # Store clusters
        for cluster in new_clusters:
            self._clusters[cluster.cluster_id] = cluster
            for member in cluster.members:
                self._address_to_cluster[member.address] = cluster.cluster_id

        self.metrics.items_analyzed += len(components)
        return new_clusters

    def _bfs_component(self, start: str, visited: set[str]) -> set[str]:
        """Find connected component using BFS.

        Args:
            start: Starting node
            visited: Set of already visited nodes

        Returns:
            Set of nodes in the component
        """
        component: set[str] = set()
        queue = [start]

        while queue:
            node = queue.pop(0)
            if node in visited:
                continue
            visited.add(node)
            component.add(node)

            for neighbor in self._adjacency.get(node, set()):
                if neighbor not in visited:
                    queue.append(neighbor)

        return component

    def _analyze_component(self, component: set[str]) -> Optional[Cluster]:
        """Analyze a connected component to determine cluster type.

        Args:
            component: Set of addresses in the component

        Returns:
            Cluster object if valid, None otherwise
        """
        # Analyze transaction patterns within component
        all_txs: list[Transaction] = []
        intra_cluster_count = 0

        for addr1 in component:
            for addr2 in self._adjacency.get(addr1, set()):
                if addr2 in component:
                    txs = self._transaction_graph[addr1].get(addr2, [])
                    all_txs.extend(txs)
                    intra_cluster_count += len(txs)

        if not all_txs:
            return None

        # Determine cluster type based on behavior
        cluster_type = self._determine_cluster_type(component, all_txs)

        # Build cluster members
        members: list[ClusterMember] = []
        for addr in component:
            addr_txs = [tx for tx in all_txs if tx.from_address == addr or tx.to_address == addr]
            total_value = sum(tx.value_usd for tx in addr_txs)
            risk_scores = [tx.risk_score for tx in addr_txs if tx.risk_score > 0]
            avg_risk = statistics.mean(risk_scores) if risk_scores else 0.0

            timestamps = sorted(tx.timestamp for tx in addr_txs)
            member = ClusterMember(
                address=addr,
                role=self._determine_member_role(addr, component, all_txs),
                risk_score=round(avg_risk, 4),
                transaction_count=len(addr_txs),
                total_value_usd=total_value,
                first_seen=timestamps[0] if timestamps else None,
                last_seen=timestamps[-1] if timestamps else None,
            )
            members.append(member)

        # Calculate cluster-level metrics
        total_value = sum(tx.value_usd for tx in all_txs)
        avg_risk = statistics.mean([m.risk_score for m in members]) if members else 0.0
        confidence = self._calculate_cluster_confidence(component, all_txs)

        cluster = Cluster(
            cluster_type=cluster_type,
            name=f"{cluster_type.value}_{len(self._clusters) + 1}",
            description=self._generate_cluster_description(cluster_type, members, all_txs),
            members=members,
            risk_score=round(avg_risk, 4),
            total_value_usd=total_value,
            transaction_count=len(all_txs),
            detected_by=self.name,
            detection_method="graph_connected_components",
            confidence=round(confidence, 4),
        )

        return cluster

    def _determine_cluster_type(
        self, component: set[str], txs: list[Transaction]
    ) -> ClusterType:
        """Determine the type of a cluster based on behavior.

        Args:
            component: Set of addresses
            txs: Transactions within the cluster

        Returns:
            ClusterType classification
        """
        n_addresses = len(component)
        n_txs = len(txs)

        # Check for wash trading (back-and-forth patterns)
        pair_counts: dict[tuple[str, str], int] = defaultdict(int)
        for tx in txs:
            pair = tuple(sorted([tx.from_address, tx.to_address]))
            pair_counts[pair] += 1

        high_reciprocity = sum(
            1 for (a, b), count in pair_counts.items()
            if count >= self.config["edge_weight_threshold"]
            and self._transaction_graph[b].get(a, [])
        )

        if high_reciprocity >= 2:
            return ClusterType.WASH_TRADING

        # Check for coordinated timing
        timing_score = self._check_coordinated_timing(component, txs)
        if timing_score > 0.7:
            return ClusterType.PUMP_AND_DUMP

        # Check for common funding source
        common_funders = self._check_common_funding(component)
        if common_funders:
            return ClusterType.SYBIL

        # Check for mixer-like behavior
        if n_addresses > 10 and n_txs > n_addresses * 3:
            return ClusterType.MIXER_SERVICE

        return ClusterType.UNKNOWN

    def _check_coordinated_timing(
        self, component: set[str], txs: list[Transaction]
    ) -> float:
        """Check for coordinated timing patterns among cluster addresses.

        Args:
            component: Set of addresses
            txs: Transactions to analyze

        Returns:
            Coordination score (0-1)
        """
        window = self.config["coordinated_timing_window_seconds"]
        min_txs = self.config["coordinated_min_transactions"]

        if len(txs) < min_txs:
            return 0.0

        timestamps = sorted(tx.timestamp for tx in txs)
        coordinated_pairs = 0
        total_pairs = 0

        for i in range(len(timestamps)):
            for j in range(i + 1, len(timestamps)):
                total_pairs += 1
                diff = abs((timestamps[j] - timestamps[i]).total_seconds())
                if diff <= window:
                    coordinated_pairs += 1

        return coordinated_pairs / max(total_pairs, 1)

    def _check_common_funding(self, component: set[str]) -> list[str]:
        """Check for common funding sources across cluster addresses.

        Args:
            component: Set of addresses

        Returns:
            List of common funder addresses
        """
        if len(component) < 2:
            return []

        # Get funding sources for each address
        funders_per_address: list[set[str]] = []
        for addr in component:
            funders = self._funding_sources.get(addr, set())
            funders_per_address.append(funders - component)

        if not funders_per_address:
            return []

        # Find intersection of all funding sources
        common = funders_per_address[0]
        for funders in funders_per_address[1:]:
            common = common & funders

        return list(common)

    def _determine_member_role(
        self, address: str, component: set[str], txs: list[Transaction]
    ) -> str:
        """Determine the role of an address within a cluster.

        Args:
            address: Address to analyze
            component: All addresses in cluster
            txs: All cluster transactions

        Returns:
            Role description string
        """
        outgoing = sum(1 for tx in txs if tx.from_address == address)
        incoming = sum(1 for tx in txs if tx.to_address == address)
        total = outgoing + incoming

        if total == 0:
            return "member"

        # Hub: sends to many others
        unique_recipients = len(set(
            tx.to_address for tx in txs if tx.from_address == address
        ))
        if unique_recipients >= len(component) * 0.5:
            return "hub"

        # Sink: receives from many others
        unique_senders = len(set(
            tx.from_address for tx in txs if tx.to_address == address
        ))
        if unique_senders >= len(component) * 0.5:
            return "sink"

        # Relay: roughly equal send/receive
        if total > 5 and 0.4 <= outgoing / total <= 0.6:
            return "relay"

        # Source: mostly sending
        if outgoing > incoming * 2:
            return "source"

        # Destination: mostly receiving
        if incoming > outgoing * 2:
            return "destination"

        return "member"

    def _calculate_cluster_confidence(
        self, component: set[str], txs: list[Transaction]
    ) -> float:
        """Calculate confidence score for a cluster.

        Args:
            component: Set of addresses
            txs: Transactions within cluster

        Returns:
            Confidence score (0-1)
        """
        if not txs:
            return 0.0

        factors: list[float] = []

        # Factor 1: Transaction density
        n_nodes = len(component)
        n_edges = len(set(
            (tx.from_address, tx.to_address) for tx in txs
        ))
        max_edges = n_nodes * (n_nodes - 1) / 2
        density = n_edges / max_edges if max_edges > 0 else 0
        factors.append(min(1.0, density * 2))

        # Factor 2: Transaction volume within cluster
        if len(txs) >= 10:
            factors.append(0.7)
        elif len(txs) >= 5:
            factors.append(0.5)
        else:
            factors.append(0.3)

        # Factor 3: High-risk transactions
        flagged_count = sum(1 for tx in txs if tx.flags)
        flag_ratio = flagged_count / len(txs)
        factors.append(flag_ratio)

        # Factor 4: Temporal clustering
        if len(txs) >= 2:
            timestamps = sorted(tx.timestamp for tx in txs)
            time_span = (timestamps[-1] - timestamps[0]).total_seconds()
            if time_span > 0:
                tx_rate = len(txs) / (time_span / 3600)  # txs per hour
                if tx_rate > 10:
                    factors.append(0.8)
                elif tx_rate > 1:
                    factors.append(0.5)
                else:
                    factors.append(0.3)

        return statistics.mean(factors) if factors else 0.0

    def _generate_cluster_description(
        self,
        cluster_type: ClusterType,
        members: list[ClusterMember],
        txs: list[Transaction],
    ) -> str:
        """Generate a human-readable description for a cluster."""
        total_value = sum(tx.value_usd for tx in txs)
        descriptions = {
            ClusterType.WASH_TRADING: (
                f"Wash trading cluster with {len(members)} addresses and "
                f"{len(txs)} transactions (${total_value:,.2f} total)"
            ),
            ClusterType.PUMP_AND_DUMP: (
                f"Potential pump-and-dump cluster with {len(members)} addresses "
                f"showing coordinated activity"
            ),
            ClusterType.SYBIL: (
                f"Sybil attack cluster: {len(members)} addresses with shared "
                f"funding source"
            ),
            ClusterType.MIXER_SERVICE: (
                f"Mixer/tumbler service: {len(members)} addresses with complex "
                f"transaction flow"
            ),
            ClusterType.MONEY_LAUNDERING: (
                f"Potential money laundering: {len(members)} addresses with "
                f"${total_value:,.2f} in suspicious flows"
            ),
            ClusterType.UNKNOWN: (
                f"Unknown cluster: {len(members)} addresses with {len(txs)} "
                f"internal transactions"
            ),
        }
        return descriptions.get(
            cluster_type,
            f"Cluster of {len(members)} addresses with {len(txs)} transactions",
        )

    def _cluster_addresses(self, addresses: list[str]) -> dict[str, Any]:
        """Explicitly cluster a set of addresses."""
        if len(addresses) < self.config["min_cluster_size"]:
            return {"error": "Need at least 2 addresses", "clusters": []}

        # Check connectivity
        connected: dict[str, set[str]] = defaultdict(set)
        for addr in addresses:
            connected[addr] = self._adjacency.get(addr, set()) & set(addresses)

        # Build component
        visited: set[str] = set()
        components: list[set[str]] = []
        for addr in addresses:
            if addr not in visited:
                comp = self._bfs_component(addr, visited)
                if len(comp) >= self.config["min_cluster_size"]:
                    components.append(comp)

        clusters = []
        for comp in components:
            cluster = self._analyze_component(comp)
            if cluster:
                self._clusters[cluster.cluster_id] = cluster
                clusters.append(cluster.to_dict())

        return {"clusters": clusters, "count": len(clusters)}

    def get_cluster_for_address(self, address: str) -> Optional[Cluster]:
        """Get the cluster containing an address."""
        cluster_id = self._address_to_cluster.get(address)
        if cluster_id:
            return self._clusters.get(cluster_id)
        return None

    def merge_clusters(self, cluster_id1: str, cluster_id2: str) -> Optional[Cluster]:
        """Merge two clusters together.

        Args:
            cluster_id1: First cluster ID
            cluster_id2: Second cluster ID

        Returns:
            Merged cluster or None if clusters not found
        """
        cluster1 = self._clusters.get(cluster_id1)
        cluster2 = self._clusters.get(cluster_id2)

        if not cluster1 or not cluster2:
            return None

        cluster1.merge(cluster2)

        # Update address mappings
        for member in cluster1.members:
            self._address_to_cluster[member.address] = cluster1.cluster_id

        # Remove merged cluster
        del self._clusters[cluster_id2]

        return cluster1

    def analyze_address_cluster_context(self, address: str) -> dict[str, Any]:
        """Analyze the clustering context for an address.

        Args:
            address: Address to analyze

        Returns:
            Clustering context information
        """
        cluster = self.get_cluster_for_address(address)
        neighbors = self._adjacency.get(address, set())

        return {
            "address": address,
            "in_cluster": cluster is not None,
            "cluster_id": cluster.cluster_id if cluster else None,
            "cluster_type": cluster.cluster_type.value if cluster else None,
            "neighbor_count": len(neighbors),
            "neighbors": list(neighbors)[:20],
        }

    def get_all_clusters(self) -> list[dict[str, Any]]:
        """Get all clusters."""
        return [c.to_dict() for c in self._clusters.values()]

    def get_cluster_count(self) -> int:
        """Get number of clusters."""
        return len(self._clusters)

    def get_graph_stats(self) -> dict[str, Any]:
        """Get transaction graph statistics."""
        total_edges = sum(
            len(targets) for targets in self._adjacency.values()
        )
        return {
            "nodes": len(self._adjacency),
            "edges": total_edges // 2,  # undirected
            "clusters": len(self._clusters),
            "total_transactions": sum(
                len(txs)
                for targets in self._transaction_graph.values()
                for txs in targets.values()
            ),
        }

    def clear_state(self) -> None:
        """Clear all internal state."""
        self._clusters.clear()
        self._address_to_cluster.clear()
        self._transaction_graph.clear()
        self._funding_sources.clear()
        self._address_timestamps.clear()
        self._adjacency.clear()
        self.reset_metrics()
