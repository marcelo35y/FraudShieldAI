"""FraudShieldAI CLI."""
import argparse, asyncio, json, logging
from .orchestrator import FraudOrchestrator
def main():
    parser = argparse.ArgumentParser(description="FraudShieldAI — Blockchain Fraud Detection")
    sub = parser.add_subparsers(dest="cmd")
    inv = sub.add_parser("investigate", help="Run fraud investigation")
    inv.add_argument("--input", required=True, help="JSON file with transactions")
    sub.add_parser("status", help="Show system status")
    args = parser.parse_args()
    if args.cmd == "investigate":
        import json as j
        with open(args.input) as f:
            txs = j.load(f)
        orch = FraudOrchestrator()
        result = asyncio.run(orch.investigate(txs))
        print(json.dumps(result, indent=2))
    elif args.cmd == "status":
        print(json.dumps(FraudOrchestrator().get_status(), indent=2))
