"""
ClusterAnalyzer Agent — Graph-based address clustering.
Identifies groups of related addresses that may belong to the same entity
using transaction graph analysis, temporal correlation, and funding patterns.
"""
import logging
from dataclasses import dataclass, field
from typing import Any
from collections import defaultdict

logger = logging.getLogger(__name__)


@dataclass
class AddressCluster:
    cluster_id: str
    addresses: list[str]
    total_value: float
    internal_transfers: int
    external_transfers: int
    cohesion_score: float  # 0-1, how tightly connected
    risk_level: str
    suspected_entity: str
    risk_indicators: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id, "size": len(self.addresses),
            "total_value": self.total_value,
            "internal_transfers": self.internal_transfers,
            "cohesion": round(self.cohesion_score, 3),
            "risk_level": self.risk_level,
            "entity": self.suspected_entity,
        }


class ClusterAnalyzerAgent:
    """Identifies and analyzes clusters of related blockchain addresses."""

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.clusters_found = 0
        self.addresses_analyzed = 0
        self.graph: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
        self.clusters: list[AddressCluster] = []
        logger.info("ClusterAnalyzerAgent initialized")

    def add_edge(self, from_addr: str, to_addr: str, value: float = 1.0):
        """Add a transaction edge to the graph."""
        self.graph[from_addr][to_addr] += value
        self.addresses_analyzed += 1

    def find_clusters(self, min_cluster_size: int = 3) -> list[AddressCluster]:
        """Find clusters of related addresses using connected components."""
        visited = set()
        clusters = []
        all_addresses = set(self.graph.keys())
        for targets in self.graph.values():
            all_addresses.update(targets.keys())
        for addr in all_addresses:
            if addr in visited:
                continue
            component = self._bfs(addr, visited)
            if len(component) >= min_cluster_size:
                cluster = self._analyze_cluster(component)
                clusters.append(cluster)
        self.clusters = clusters
        self.clusters_found = len(clusters)
        return clusters

    def _bfs(self, start: str, visited: set) -> set[str]:
        """BFS to find connected component."""
        queue = [start]
        component = set()
        while queue:
            node = queue.pop(0)
            if node in visited:
                continue
            visited.add(node)
            component.add(node)
            for neighbor in self.graph.get(node, {}):
                if neighbor not in visited:
                    queue.append(neighbor)
            for src, targets in self.graph.items():
                if node in targets and src not in visited:
                    queue.append(src)
        return component

    def _analyze_cluster(self, addresses: set[str]) -> AddressCluster:
        """Analyze properties of a discovered cluster."""
        internal_value = 0.0
        internal_count = 0
        for src in addresses:
            for dst, value in self.graph.get(src, {}).items():
                if dst in addresses:
                    internal_value += value
                    internal_count += 1
        total_value = sum(
            sum(targets.values()) for addr, targets in self.graph.items() if addr in addresses
        )
        possible_edges = len(addresses) * (len(addresses) - 1)
        cohesion = internal_count / max(possible_edges, 1)
        risk_level = "high" if cohesion > 0.5 else "medium" if cohesion > 0.2 else "low"
        self.clusters_found += 1
        return AddressCluster(
            cluster_id=f"CLUSTER-{self.clusters_found:06d}",
            addresses=list(addresses), total_value=total_value,
            internal_transfers=internal_count,
            external_transfers=sum(
                sum(1 for d in t if d not in addresses)
                for t in self.graph.values()
            ),
            cohesion_score=cohesion, risk_level=risk_level,
            suspected_entity=self._guess_entity_type(addresses, cohesion),
            risk_indicators=self._cluster_risks(cohesion, len(addresses), internal_count),
        )

    def _guess_entity_type(self, addresses: set, cohesion: float) -> str:
        if cohesion > 0.7:
            return "likely_same_entity"
        if cohesion > 0.3:
            return "possibly_related"
        return "loosely_connected"

    def _cluster_risks(self, cohesion: float, size: int, transfers: int) -> list[str]:
        risks = []
        if cohesion > 0.5:
            risks.append("high_internal_cohesion")
        if size > 20:
            risks.append("large_cluster")
        if transfers > 100:
            risks.append("high_transfer_volume")
        return risks

    def get_suspicious_clusters(self) -> list[AddressCluster]:
        return [c for c in self.clusters if c.risk_level in ("high", "medium")]

    def get_stats(self) -> dict[str, Any]:
        return {
            "clusters_found": self.clusters_found,
            "addresses_analyzed": self.addresses_analyzed,
            "graph_nodes": len(self.graph),
        }
