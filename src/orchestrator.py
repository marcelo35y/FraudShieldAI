"""FraudShieldAI Orchestrator — Coordinates all fraud detection agents."""
import asyncio
import logging
import time
from typing import Any
from .agents.transaction_monitor import TransactionMonitorAgent
from .agents.pattern_detector import PatternDetectorAgent
from .agents.anomaly_detector import AnomalyDetectorAgent
from .agents.address_profiler import AddressProfilerAgent
from .agents.cluster_analyzer import ClusterAnalyzerAgent
from .agents.alert_manager import AlertManagerAgent
from .agents.fraud_report_generator import FraudReportGeneratorAgent
logger = logging.getLogger(__name__)

class FraudOrchestrator:
    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.tx_monitor = TransactionMonitorAgent(config)
        self.pattern_detector = PatternDetectorAgent(config)
        self.anomaly_detector = AnomalyDetectorAgent(config)
        self.address_profiler = AddressProfilerAgent(config)
        self.cluster_analyzer = ClusterAnalyzerAgent(config)
        self.alert_manager = AlertManagerAgent(config)
        self.report_generator = FraudReportGeneratorAgent(config)
        self.investigations = 0
        logger.info("FraudOrchestrator initialized with 7 agents")

    async def investigate(self, transactions: list[dict]) -> dict[str, Any]:
        self.investigations += 1
        start = time.time()
        # Step 1: Monitor transactions
        monitored = []
        for tx in transactions:
            result = await self.tx_monitor.monitor_transaction(tx)
            monitored.append(result)
        # Step 2: Detect patterns
        patterns = self.pattern_detector.analyze_transaction_batch(transactions)
        # Step 3: Update anomaly metrics
        for tx in transactions:
            self.anomaly_detector.update_metric("tx_value", float(tx.get("value", 0)))
            self.anomaly_detector.update_metric("gas_used", float(tx.get("gas_used", 0)))
        # Step 4: Profile addresses
        addresses = set()
        for tx in transactions:
            addresses.add(tx.get("from", ""))
            addresses.add(tx.get("to", ""))
        profiles = self.address_profiler.batch_profile(list(addresses - {""}))
        # Step 5: Build graph and find clusters
        for tx in transactions:
            self.cluster_analyzer.add_edge(tx.get("from", ""), tx.get("to", ""), float(tx.get("value", 0)))
        clusters = self.cluster_analyzer.find_clusters(min_cluster_size=2)
        # Step 6: Generate alerts
        for pattern in patterns:
            self.alert_manager.create_alert(
                category=pattern.pattern_type, title=f"Fraud Pattern: {pattern.pattern_type}",
                description=pattern.description, source_agent="pattern_detector",
                severity=pattern.severity, addresses=pattern.involved_addresses,
            )
        # Step 7: Generate report
        report = self.report_generator.generate_report(
            transaction_data={"total": len(transactions)},
            pattern_data=self.pattern_detector.get_pattern_summary(),
            anomaly_data=self.anomaly_detector.get_anomaly_summary(),
            alert_data=self.alert_manager.get_stats(),
            cluster_data={"total": len(clusters)},
            profile_data={"total_profiled": len(profiles)},
        )
        return {"report": report.to_dict(), "execution_time": round(time.time() - start, 2),
                "agents_used": 7, "investigation_id": self.investigations}

    def get_status(self) -> dict[str, Any]:
        return {"investigations": self.investigations, "agents": {
            "tx_monitor": self.tx_monitor.get_stats(),
            "pattern_detector": self.pattern_detector.get_stats(),
            "anomaly_detector": self.anomaly_detector.get_stats(),
            "address_profiler": self.address_profiler.get_stats(),
            "cluster_analyzer": self.cluster_analyzer.get_stats(),
            "alert_manager": self.alert_manager.get_stats(),
            "report_generator": self.report_generator.get_stats(),
        }}
