# FraudShieldAI

Multi-Agent Blockchain Fraud Detection System — 7 specialized agents for real-time monitoring,
pattern detection, anomaly analysis, address profiling, cluster analysis, alert management, and investigation reports.

## Architecture
| Agent | Role |
|-------|------|
| TransactionMonitor | Real-time transaction monitoring |
| PatternDetector | Wash trading, pump-and-dump, rug pull detection |
| AnomalyDetector | Statistical anomaly detection (z-score, moving averages) |
| AddressProfiler | Wallet behavioral profiling and risk scoring |
| ClusterAnalyzer | Graph-based address clustering |
| AlertManager | Alert lifecycle, escalation, deduplication |
| FraudReportGenerator | Investigation report compilation |

## Usage
```bash
python -m src.main investigate --input transactions.json
python -m src.main status
```

## Token Consumption
~15M tokens/day — continuous multi-chain monitoring, pattern analysis, report generation.

Built with: Hermes Agent, MiMo + Claude series
