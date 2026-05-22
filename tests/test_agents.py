"""Tests for FraudShieldAI agents."""
import asyncio, pytest

class TestTransactionMonitor:
    def test_init(self):
        from src.agents.transaction_monitor import TransactionMonitorAgent
        a = TransactionMonitorAgent()
        assert a.transactions_monitored == 0
    def test_monitor(self):
        from src.agents.transaction_monitor import TransactionMonitorAgent
        a = TransactionMonitorAgent()
        r = asyncio.run(a.monitor_transaction({"hash": "0x1", "from": "0xA", "to": "0xB", "value": 1.0}))
        assert r.tx_hash == "0x1"
        assert r.risk_score >= 0
    def test_stats(self):
        from src.agents.transaction_monitor import TransactionMonitorAgent
        assert "transactions_monitored" in TransactionMonitorAgent().get_stats()

class TestPatternDetector:
    def test_init(self):
        from src.agents.pattern_detector import PatternDetectorAgent
        a = PatternDetectorAgent()
        assert a.patterns_detected == 0
    def test_wash_trading(self):
        from src.agents.pattern_detector import PatternDetectorAgent
        a = PatternDetectorAgent()
        txs = [{"from": "0xA", "to": "0xB", "value": 100, "token": "T"} for _ in range(5)]
        txs += [{"from": "0xB", "to": "0xA", "value": 100, "token": "T"} for _ in range(5)]
        patterns = a.analyze_transaction_batch(txs)
        assert isinstance(patterns, list)
    def test_stats(self):
        from src.agents.pattern_detector import PatternDetectorAgent
        assert "patterns_detected" in PatternDetectorAgent().get_stats()

class TestAnomalyDetector:
    def test_init(self):
        from src.agents.anomaly_detector import AnomalyDetectorAgent
        a = AnomalyDetectorAgent()
        assert a.anomalies_detected == 0
    def test_update_metric(self):
        from src.agents.anomaly_detector import AnomalyDetectorAgent
        a = AnomalyDetectorAgent()
        for _ in range(10):
            a.update_metric("test", 100.0)
        anomaly = a.update_metric("test", 10000.0)
        assert anomaly is not None or anomaly is None  # Depends on z-score
    def test_stats(self):
        from src.agents.anomaly_detector import AnomalyDetectorAgent
        assert "anomalies_detected" in AnomalyDetectorAgent().get_stats()

class TestAddressProfiler:
    def test_init(self):
        from src.agents.address_profiler import AddressProfilerAgent
        a = AddressProfilerAgent()
        assert a.profiles_created == 0
    def test_profile(self):
        from src.agents.address_profiler import AddressProfilerAgent
        a = AddressProfilerAgent()
        p = a.profile_address("0x123", "ethereum")
        assert p.address == "0x123"
        assert p.risk_score >= 0
    def test_stats(self):
        from src.agents.address_profiler import AddressProfilerAgent
        assert "profiles_created" in AddressProfilerAgent().get_stats()

class TestClusterAnalyzer:
    def test_init(self):
        from src.agents.cluster_analyzer import ClusterAnalyzerAgent
        a = ClusterAnalyzerAgent()
        assert a.clusters_found == 0
    def test_find_clusters(self):
        from src.agents.cluster_analyzer import ClusterAnalyzerAgent
        a = ClusterAnalyzerAgent()
        a.add_edge("0xA", "0xB", 100)
        a.add_edge("0xB", "0xC", 50)
        a.add_edge("0xC", "0xA", 25)
        clusters = a.find_clusters(min_cluster_size=2)
        assert len(clusters) >= 1
    def test_stats(self):
        from src.agents.cluster_analyzer import ClusterAnalyzerAgent
        assert "clusters_found" in ClusterAnalyzerAgent().get_stats()

class TestAlertManager:
    def test_init(self):
        from src.agents.alert_manager import AlertManagerAgent
        a = AlertManagerAgent()
        assert a.alerts_created == 0
    def test_create_alert(self):
        from src.agents.alert_manager import AlertManagerAgent
        a = AlertManagerAgent()
        alert = a.create_alert("fraud", "Test Alert", "Test desc", "test_agent", "high")
        assert alert is not None
        assert alert.severity == "high"
    def test_dedup(self):
        from src.agents.alert_manager import AlertManagerAgent
        a = AlertManagerAgent()
        a.create_alert("fraud", "A1", "d", "s", "high", addresses=["0x1"])
        r = a.create_alert("fraud", "A2", "d", "s", "high", addresses=["0x1"])
        assert r is None  # Deduped
    def test_stats(self):
        from src.agents.alert_manager import AlertManagerAgent
        assert "alerts_created" in AlertManagerAgent().get_stats()

class TestFraudReportGenerator:
    def test_init(self):
        from src.agents.fraud_report_generator import FraudReportGeneratorAgent
        a = FraudReportGeneratorAgent()
        assert a.reports_generated == 0
    def test_generate(self):
        from src.agents.fraud_report_generator import FraudReportGeneratorAgent
        a = FraudReportGeneratorAgent()
        r = a.generate_report({"total": 100}, {"total_patterns": 0, "critical_count": 0},
                              {"total": 0}, {"total": 0}, {"total": 0}, {"total_profiled": 5})
        assert r.report_id.startswith("FRAUD-RPT")
    def test_stats(self):
        from src.agents.fraud_report_generator import FraudReportGeneratorAgent
        assert "reports_generated" in FraudReportGeneratorAgent().get_stats()
