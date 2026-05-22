"""Compliance Reporter Agent - Generates compliance reports and documentation."""

from __future__ import annotations

import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from typing import Any, Optional

from fraudshield.agents.base_agent import BaseAgent, AgentMessage
from fraudshield.models.alert import Alert, AlertSeverity, AlertStatus, AlertCategory
from fraudshield.models.address import AddressProfile, RiskLevel
from fraudshield.models.cluster import Cluster
from fraudshield.models.report import (
    ComplianceReport,
    ReportSection,
    ReportStatus,
    ReportType,
)


class ComplianceReporter(BaseAgent):
    """Agent that generates compliance reports including SARs, AML reports,
    and fraud summaries. Aggregates data from all other agents to produce
    comprehensive regulatory documentation.
    """

    DEFAULT_CONFIG = {
        "auto_generate_daily": True,
        "auto_generate_weekly": True,
        "sar_threshold_risk_score": 0.7,
        "sar_min_alerts": 3,
        "report_templates_dir": "templates/",
        "max_report_sections": 20,
        "include_transaction_details": True,
        "include_address_profiles": True,
        "include_cluster_analysis": True,
        "retention_days": 365,
        "compliance_framework": "BSA/AML",
        "jurisdiction": "US",
    }

    def __init__(self, config: Optional[dict[str, Any]] = None):
        merged_config = {**self.DEFAULT_CONFIG, **(config or {})}
        super().__init__(
            name="ComplianceReporter",
            description="Generates compliance reports and regulatory documentation",
            config=merged_config,
        )
        self._reports: dict[str, ComplianceReport] = {}
        self._alert_store: dict[str, Alert] = {}
        self._address_profiles: dict[str, AddressProfile] = {}
        self._clusters: dict[str, Cluster] = {}
        self._report_queue: list[dict[str, Any]] = []
        self._generation_stats: dict[str, int] = defaultdict(int)

    def _register_handlers(self) -> None:
        """Register message handlers."""
        self._handlers = {
            "generate_report": self._handle_generate_report,
            "generate_sar": self._handle_generate_sar,
            "generate_fraud_summary": self._handle_generate_fraud_summary,
            "get_report": self._handle_get_report,
            "get_all_reports": self._handle_get_all_reports,
            "submit_report": self._handle_submit_report,
            "ingest_alert": self._handle_ingest_alert,
            "ingest_profile": self._handle_ingest_profile,
            "ingest_cluster": self._handle_ingest_cluster,
            "get_statistics": self._handle_get_statistics,
        }

    async def _handle_generate_report(self, message: AgentMessage) -> dict[str, Any]:
        """Handle generic report generation."""
        report_type = ReportType(message.payload.get("report_type", "fraud_summary"))
        report = self.generate_report(
            report_type=report_type,
            title=message.payload.get("title", f"{report_type.value} Report"),
            time_range_start=message.payload.get("time_range_start"),
            time_range_end=message.payload.get("time_range_end"),
        )
        return {"report": report.to_dict()}

    async def _handle_generate_sar(self, message: AgentMessage) -> dict[str, Any]:
        """Handle SAR generation."""
        addresses = message.payload.get("addresses", [])
        report = self.generate_sar(addresses=addresses)
        return {"report": report.to_dict()}

    async def _handle_generate_fraud_summary(self, message: AgentMessage) -> dict[str, Any]:
        """Handle fraud summary generation."""
        report = self.generate_fraud_summary()
        return {"report": report.to_dict()}

    async def _handle_get_report(self, message: AgentMessage) -> dict[str, Any]:
        """Get a specific report."""
        report_id = message.payload["report_id"]
        report = self._reports.get(report_id)
        if report:
            return {"report": report.to_dict()}
        return {"error": "Report not found"}

    async def _handle_get_all_reports(self, message: AgentMessage) -> dict[str, Any]:
        """Get all reports."""
        limit = message.payload.get("limit", 50)
        reports = sorted(
            self._reports.values(),
            key=lambda r: r.generated_at,
            reverse=True,
        )[:limit]
        return {"reports": [r.to_dict() for r in reports], "count": len(self._reports)}

    async def _handle_submit_report(self, message: AgentMessage) -> dict[str, Any]:
        """Submit a report."""
        report_id = message.payload["report_id"]
        return self.submit_report(report_id)

    async def _handle_ingest_alert(self, message: AgentMessage) -> dict[str, Any]:
        """Ingest an alert for reporting."""
        alert = Alert(**message.payload["alert"])
        self.ingest_alert(alert)
        return {"status": "ingested", "alert_id": alert.alert_id}

    async def _handle_ingest_profile(self, message: AgentMessage) -> dict[str, Any]:
        """Ingest an address profile."""
        profile = AddressProfile(**message.payload["profile"])
        self.ingest_address_profile(profile)
        return {"status": "ingested", "address": profile.address}

    async def _handle_ingest_cluster(self, message: AgentMessage) -> dict[str, Any]:
        """Ingest a cluster."""
        cluster = Cluster(**message.payload["cluster"])
        self.ingest_cluster(cluster)
        return {"status": "ingested", "cluster_id": cluster.cluster_id}

    async def _handle_get_statistics(self, message: AgentMessage) -> dict[str, Any]:
        """Get reporting statistics."""
        return self.get_statistics()

    async def process(self, data: dict[str, Any]) -> dict[str, Any]:
        """Process compliance reporting requests.

        Args:
            data: Command data

        Returns:
            Processing results
        """
        action = data.get("action", "generate")

        if action == "generate":
            report_type = ReportType(data.get("report_type", "fraud_summary"))
            report = self.generate_report(
                report_type=report_type,
                title=data.get("title", f"{report_type.value} Report"),
            )
            return {"report": report.to_dict()}
        elif action == "sar":
            report = self.generate_sar(addresses=data.get("addresses", []))
            return {"report": report.to_dict()}
        elif action == "fraud_summary":
            report = self.generate_fraud_summary()
            return {"report": report.to_dict()}
        elif action == "stats":
            return self.get_statistics()
        else:
            raise ValueError(f"Unknown action: {action}")

    def ingest_alert(self, alert: Alert) -> None:
        """Ingest an alert for compliance reporting.

        Args:
            alert: Alert to ingest
        """
        self._alert_store[alert.alert_id] = alert
        self.metrics.items_analyzed += 1
        self.metrics.last_activity = datetime.now(timezone.utc)

    def ingest_address_profile(self, profile: AddressProfile) -> None:
        """Ingest an address profile for compliance reporting.

        Args:
            profile: Address profile to ingest
        """
        self._address_profiles[profile.address] = profile

    def ingest_cluster(self, cluster: Cluster) -> None:
        """Ingest a cluster for compliance reporting.

        Args:
            cluster: Cluster to ingest
        """
        self._clusters[cluster.cluster_id] = cluster

    def generate_report(
        self,
        report_type: ReportType,
        title: str,
        time_range_start: Optional[datetime] = None,
        time_range_end: Optional[datetime] = None,
    ) -> ComplianceReport:
        """Generate a compliance report.

        Args:
            report_type: Type of report
            title: Report title
            time_range_start: Start of reporting period
            time_range_end: End of reporting period

        Returns:
            Generated ComplianceReport
        """
        if not time_range_end:
            time_range_end = datetime.now(timezone.utc)
        if not time_range_start:
            time_range_start = time_range_end - timedelta(days=7)

        # Filter data within time range
        relevant_alerts = [
            a for a in self._alert_store.values()
            if a.created_at >= time_range_start and a.created_at <= time_range_end
        ]

        report = ComplianceReport(
            report_type=report_type,
            title=title,
            time_range_start=time_range_start,
            time_range_end=time_range_end,
            alerts_included=[a.alert_id for a in relevant_alerts],
            addresses_analyzed=list(self._address_profiles.keys()),
            transactions_analyzed=sum(
                p.total_transactions for p in self._address_profiles.values()
            ),
            chains=list(set(a.chain for a in relevant_alerts)),
        )

        # Generate sections based on report type
        if report_type == ReportType.SAR:
            self._generate_sar_sections(report, relevant_alerts)
        elif report_type == ReportType.FRAUD_SUMMARY:
            self._generate_fraud_summary_sections(report, relevant_alerts)
        elif report_type == ReportType.RISK_ASSESSMENT:
            self._generate_risk_assessment_sections(report)
        elif report_type == ReportType.INVESTIGATION:
            self._generate_investigation_sections(report, relevant_alerts)
        elif report_type == ReportType.AUDIT:
            self._generate_audit_sections(report)
        elif report_type in (ReportType.DAILY_SUMMARY, ReportType.WEEKLY_SUMMARY):
            self._generate_periodic_summary_sections(report, relevant_alerts)
        else:
            self._generate_generic_sections(report, relevant_alerts)

        # Generate executive summary
        report.summary = self._generate_executive_summary(report, relevant_alerts)

        # Generate recommendations
        report.recommendations = self._generate_recommendations(report, relevant_alerts)

        # Calculate aggregate risk
        if relevant_alerts:
            report.total_risk_score = sum(a.risk_score for a in relevant_alerts) / len(relevant_alerts)
        report.findings_count = len(relevant_alerts)

        # Store report
        self._reports[report.report_id] = report
        self._generation_stats[report_type.value] += 1
        self.metrics.items_analyzed += 1

        return report

    def generate_sar(self, addresses: Optional[list[str]] = None) -> ComplianceReport:
        """Generate a Suspicious Activity Report (SAR).

        Args:
            addresses: Specific addresses to investigate

        Returns:
            SAR ComplianceReport
        """
        title = "Suspicious Activity Report"
        if addresses:
            title += f" - {len(addresses)} Addresses"

        report = self.generate_report(
            report_type=ReportType.SAR,
            title=title,
        )

        # Add specific address sections
        if addresses:
            for addr in addresses:
                profile = self._address_profiles.get(addr)
                if profile:
                    section = ReportSection(
                        title=f"Address Analysis: {addr[:16]}...",
                        content=self._format_address_analysis(profile),
                        data=profile.to_dict(),
                    )
                    report.add_section(section)

        return report

    def generate_fraud_summary(self) -> ComplianceReport:
        """Generate a fraud activity summary report.

        Returns:
            Fraud summary ComplianceReport
        """
        now = datetime.now(timezone.utc)
        return self.generate_report(
            report_type=ReportType.FRAUD_SUMMARY,
            title=f"Fraud Activity Summary - {now.strftime('%Y-%m-%d')}",
            time_range_start=now - timedelta(days=7),
            time_range_end=now,
        )

    def submit_report(self, report_id: str) -> dict[str, Any]:
        """Submit a report for review or filing.

        Args:
            report_id: Report ID to submit

        Returns:
            Submission result
        """
        report = self._reports.get(report_id)
        if not report:
            return {"error": "Report not found"}

        if report.status == ReportStatus.DRAFT:
            report.status = ReportStatus.REVIEW
            return {"status": "submitted_for_review", "report_id": report_id}
        elif report.status == ReportStatus.APPROVED:
            report.submit()
            return {"status": "submitted", "report_id": report_id}
        else:
            return {"error": f"Cannot submit report in {report.status.value} status"}

    def _generate_sar_sections(
        self, report: ComplianceReport, alerts: list[Alert]
    ) -> None:
        """Generate sections for a SAR report."""
        # Section 1: Summary of suspicious activities
        critical_alerts = [a for a in alerts if a.severity in (AlertSeverity.CRITICAL, AlertSeverity.HIGH)]
        report.add_section(ReportSection(
            title="Summary of Suspicious Activities",
            content=self._format_alerts_summary(critical_alerts),
            data={"alert_count": len(critical_alerts)},
        ))

        # Section 2: Detailed findings
        for i, alert in enumerate(critical_alerts[:10]):
            report.add_section(ReportSection(
                title=f"Finding {i+1}: {alert.title}",
                content=self._format_alert_detail(alert),
                data=alert.to_dict(),
            ))

        # Section 3: Address analysis
        involved_addresses: set[str] = set()
        for alert in alerts:
            involved_addresses.update(alert.addresses)

        if involved_addresses:
            report.add_section(ReportSection(
                title="Involved Addresses",
                content=self._format_addresses_section(list(involved_addresses)),
                data={"addresses": list(involved_addresses)},
            ))

        # Section 4: Cluster analysis
        if self._clusters:
            report.add_section(ReportSection(
                title="Network Analysis",
                content=self._format_clusters_section(),
                data={"cluster_count": len(self._clusters)},
            ))

    def _generate_fraud_summary_sections(
        self, report: ComplianceReport, alerts: list[Alert]
    ) -> None:
        """Generate sections for a fraud summary report."""
        # Section 1: Overview metrics
        report.add_section(ReportSection(
            title="Overview Metrics",
            content=self._format_overview_metrics(alerts),
            data={
                "total_alerts": len(alerts),
                "categories": dict(Counter(a.category.value for a in alerts)),
                "severity_distribution": dict(Counter(a.severity.value for a in alerts)),
            },
        ))

        # Section 2: Alert breakdown by category
        categories = defaultdict(list)
        for alert in alerts:
            categories[alert.category].append(alert)

        for category, cat_alerts in categories.items():
            report.add_section(ReportSection(
                title=f"Category: {category.value.replace('_', ' ').title()}",
                content=self._format_category_section(cat_alerts),
                data={
                    "category": category.value,
                    "count": len(cat_alerts),
                },
            ))

        # Section 3: Risk landscape
        high_risk = [
            p for p in self._address_profiles.values()
            if p.is_high_risk
        ]
        if high_risk:
            report.add_section(ReportSection(
                title="High-Risk Addresses",
                content=self._format_high_risk_section(high_risk),
                data={"count": len(high_risk)},
            ))

    def _generate_risk_assessment_sections(self, report: ComplianceReport) -> None:
        """Generate sections for a risk assessment report."""
        # Address risk distribution
        risk_distribution: dict[str, int] = Counter()
        for profile in self._address_profiles.values():
            risk_distribution[profile.risk_level.value] += 1

        report.add_section(ReportSection(
            title="Risk Distribution Analysis",
            content=f"""## Risk Distribution

Total addresses analyzed: {len(self._address_profiles)}

Risk level breakdown:
""" + "\n".join(
                f"- **{level}**: {count} addresses"
                for level, count in sorted(risk_distribution.items())
            ),
            data={"distribution": dict(risk_distribution)},
        ))

        # Compliance flags section
        flagged_addresses = [
            p for p in self._address_profiles.values()
            if p.has_compliance_issues
        ]
        if flagged_addresses:
            report.add_section(ReportSection(
                title="Compliance Flag Analysis",
                content=self._format_compliance_flags(flagged_addresses),
                data={"flagged_count": len(flagged_addresses)},
            ))

    def _generate_investigation_sections(
        self, report: ComplianceReport, alerts: list[Alert]
    ) -> None:
        """Generate sections for an investigation report."""
        # Timeline
        report.add_section(ReportSection(
            title="Investigation Timeline",
            content=self._format_timeline(alerts),
        ))

        # Evidence summary
        evidence_count = sum(len(a.evidence) for a in alerts)
        report.add_section(ReportSection(
            title="Evidence Summary",
            content=f"Total evidence items collected: {evidence_count}",
            data={"evidence_count": evidence_count},
        ))

    def _generate_audit_sections(self, report: ComplianceReport) -> None:
        """Generate sections for an audit report."""
        report.add_section(ReportSection(
            title="System Activity Audit",
            content=f"""## System Activity Audit

### Alert Manager Statistics
- Total alerts processed: {len(self._alert_store)}
- Active alerts: {sum(1 for a in self._alert_store.values() if a.is_active)}

### Address Profiles
- Total profiles: {len(self._address_profiles)}
- High-risk profiles: {sum(1 for p in self._address_profiles.values() if p.is_high_risk)}

### Cluster Analysis
- Active clusters: {len(self._clusters)}
""",
            data={
                "total_alerts": len(self._alert_store),
                "total_profiles": len(self._address_profiles),
                "total_clusters": len(self._clusters),
            },
        ))

    def _generate_periodic_summary_sections(
        self, report: ComplianceReport, alerts: list[Alert]
    ) -> None:
        """Generate sections for daily/weekly summaries."""
        report.add_section(ReportSection(
            title="Period Summary",
            content=self._format_overview_metrics(alerts),
        ))

        # Top findings
        top_alerts = sorted(alerts, key=lambda a: a.risk_score, reverse=True)[:10]
        if top_alerts:
            report.add_section(ReportSection(
                title="Top Findings",
                content="\n\n".join(
                    f"### {i+1}. {a.title}\n{a.description}\nRisk: {a.risk_score:.2f}"
                    for i, a in enumerate(top_alerts)
                ),
            ))

    def _generate_generic_sections(
        self, report: ComplianceReport, alerts: list[Alert]
    ) -> None:
        """Generate generic report sections."""
        report.add_section(ReportSection(
            title="Overview",
            content=self._format_overview_metrics(alerts),
        ))

    def _generate_executive_summary(
        self, report: ComplianceReport, alerts: list[Alert]
    ) -> str:
        """Generate executive summary."""
        critical = sum(1 for a in alerts if a.severity == AlertSeverity.CRITICAL)
        high = sum(1 for a in alerts if a.severity == AlertSeverity.HIGH)
        resolved = sum(
            1 for a in alerts
            if a.status in (AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE)
        )

        summary = (
            f"This report covers the period from "
            f"{report.time_range_start.strftime('%Y-%m-%d') if report.time_range_start else 'N/A'} "
            f"to {report.time_range_end.strftime('%Y-%m-%d') if report.time_range_end else 'N/A'}. "
            f"\n\nDuring this period, {len(alerts)} alerts were generated, "
            f"including {critical} critical and {high} high severity alerts. "
            f"{resolved} alerts have been resolved. "
            f"{len(self._address_profiles)} unique addresses were analyzed, "
            f"and {len(self._clusters)} suspicious clusters were identified."
        )

        if report.total_risk_score > 0.7:
            summary += (
                "\n\n**Overall risk assessment: HIGH** - Immediate attention required."
            )
        elif report.total_risk_score > 0.4:
            summary += (
                "\n\n**Overall risk assessment: MEDIUM** - Continued monitoring recommended."
            )
        else:
            summary += (
                "\n\n**Overall risk assessment: LOW** - Normal activity levels."
            )

        return summary

    def _generate_recommendations(
        self, report: ComplianceReport, alerts: list[Alert]
    ) -> list[str]:
        """Generate recommendations based on report findings."""
        recommendations: list[str] = []

        critical = sum(1 for a in alerts if a.severity == AlertSeverity.CRITICAL)
        if critical > 0:
            recommendations.append(
                f"Investigate {critical} critical alerts immediately"
            )

        # Check for SAR filing criteria
        high_risk_alerts = [
            a for a in alerts
            if a.risk_score >= self.config["sar_threshold_risk_score"]
        ]
        if len(high_risk_alerts) >= self.config["sar_min_alerts"]:
            recommendations.append(
                f"Consider filing SAR for {len(high_risk_alerts)} high-risk activities"
            )

        # Address-specific recommendations
        flagged = [p for p in self._address_profiles.values() if p.has_compliance_issues]
        if flagged:
            recommendations.append(
                f"Review {len(flagged)} addresses with compliance flags"
            )

        # Cluster recommendations
        large_clusters = [c for c in self._clusters.values() if c.size >= 5]
        if large_clusters:
            recommendations.append(
                f"Investigate {len(large_clusters)} large suspicious clusters"
            )

        unresolved = sum(
            1 for a in alerts
            if a.is_active
        )
        if unresolved > 10:
            recommendations.append(
                f"Address {unresolved} unresolved alerts in queue"
            )

        if not recommendations:
            recommendations.append("Continue standard monitoring procedures")

        return recommendations

    def _format_alerts_summary(self, alerts: list[Alert]) -> str:
        """Format alerts into a summary section."""
        if not alerts:
            return "No critical or high severity alerts in this period."

        lines = [
            f"## Alert Summary",
            f"",
            f"Total alerts: {len(alerts)}",
            "",
        ]

        by_category = Counter(a.category.value for a in alerts)
        lines.append("### By Category")
        for cat, count in by_category.most_common():
            lines.append(f"- {cat.replace('_', ' ').title()}: {count}")

        return "\n".join(lines)

    def _format_alert_detail(self, alert: Alert) -> str:
        """Format a single alert detail."""
        return f"""## {alert.title}

**Alert ID:** {alert.alert_id}
**Severity:** {alert.severity.value}
**Status:** {alert.status.value}
**Risk Score:** {alert.risk_score:.2f}
**Confidence:** {alert.confidence:.2f}
**Detected by:** {alert.detected_by}

### Description
{alert.description}

### Addresses Involved
{', '.join(a[:16] + '...' for a in alert.addresses[:5])}

### Evidence Items: {len(alert.evidence)}
"""

    def _format_addresses_section(self, addresses: list[str]) -> str:
        """Format addresses section."""
        lines = ["## Involved Addresses", ""]
        for addr in addresses[:20]:
            profile = self._address_profiles.get(addr)
            if profile:
                lines.append(
                    f"- `{addr[:16]}...` - Risk: {profile.risk_level.value} "
                    f"({profile.risk_score:.2f}), "
                    f"Txns: {profile.total_transactions}"
                )
            else:
                lines.append(f"- `{addr[:16]}...` - No profile available")
        return "\n".join(lines)

    def _format_clusters_section(self) -> str:
        """Format cluster analysis section."""
        lines = ["## Network Analysis", "", f"Identified {len(self._clusters)} clusters:", ""]
        for cluster in list(self._clusters.values())[:10]:
            lines.append(
                f"- **{cluster.name}** ({cluster.cluster_type.value}): "
                f"{cluster.size} members, Risk: {cluster.risk_score:.2f}"
            )
        return "\n".join(lines)

    def _format_overview_metrics(self, alerts: list[Alert]) -> str:
        """Format overview metrics section."""
        if not alerts:
            return "No alerts in reporting period."

        severity = Counter(a.severity.value for a in alerts)
        categories = Counter(a.category.value for a in alerts)

        lines = [
            "## Overview",
            "",
            f"**Total Alerts:** {len(alerts)}",
            f"**Addresses Under Watch:** {len(self._address_profiles)}",
            f"**Active Clusters:** {len(self._clusters)}",
            "",
            "### Severity Distribution",
        ]
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = severity.get(sev, 0)
            if count > 0:
                lines.append(f"- {sev.title()}: {count}")

        lines.append("")
        lines.append("### Category Distribution")
        for cat, count in categories.most_common():
            lines.append(f"- {cat.replace('_', ' ').title()}: {count}")

        return "\n".join(lines)

    def _format_category_section(self, alerts: list[Alert]) -> str:
        """Format a category section."""
        lines = [f"Found {len(alerts)} alerts in this category.", ""]
        for alert in alerts[:5]:
            lines.append(
                f"- {alert.title} (Severity: {alert.severity.value}, "
                f"Risk: {alert.risk_score:.2f})"
            )
        return "\n".join(lines)

    def _format_high_risk_section(self, profiles: list[AddressProfile]) -> str:
        """Format high-risk addresses section."""
        lines = [f"## High-Risk Addresses ({len(profiles)} total)", ""]
        for profile in sorted(profiles, key=lambda p: p.risk_score, reverse=True)[:10]:
            lines.append(
                f"- `{profile.address[:16]}...` - Score: {profile.risk_score:.2f}, "
                f"Level: {profile.risk_level.value}, "
                f"Tags: {', '.join(profile.tag_names)}"
            )
        return "\n".join(lines)

    def _format_address_analysis(self, profile: AddressProfile) -> str:
        """Format detailed address analysis."""
        return f"""## Address Analysis: {profile.address}

**Risk Level:** {profile.risk_level.value} (Score: {profile.risk_score:.2f})
**Total Transactions:** {profile.total_transactions}
**Total Value:** ${profile.total_value_usd:,.2f}
**Unique Counterparties:** {profile.unique_counterparties}
**Age (days):** {profile.age_days or 'Unknown'}
**Tags:** {', '.join(profile.tag_names) or 'None'}
**Compliance Flags:** {', '.join(profile.compliance_flags) or 'None'}
"""

    def _format_compliance_flags(self, profiles: list[AddressProfile]) -> str:
        """Format compliance flags section."""
        lines = [f"## Compliance Flag Analysis ({len(profiles)} flagged addresses)", ""]
        all_flags: Counter = Counter()
        for profile in profiles:
            for flag in profile.compliance_flags:
                all_flags[flag] += 1
        for flag, count in all_flags.most_common():
            lines.append(f"- {flag}: {count} addresses")
        return "\n".join(lines)

    def _format_timeline(self, alerts: list[Alert]) -> str:
        """Format investigation timeline."""
        sorted_alerts = sorted(alerts, key=lambda a: a.created_at)
        lines = ["## Investigation Timeline", ""]
        for alert in sorted_alerts[:20]:
            lines.append(
                f"- {alert.created_at.strftime('%Y-%m-%d %H:%M')} - "
                f"{alert.title} [{alert.severity.value}]"
            )
        return "\n".join(lines)

    def get_report(self, report_id: str) -> Optional[ComplianceReport]:
        """Get a specific report."""
        return self._reports.get(report_id)

    def get_all_reports(self, limit: int = 50) -> list[ComplianceReport]:
        """Get all reports."""
        return sorted(
            self._reports.values(),
            key=lambda r: r.generated_at,
            reverse=True,
        )[:limit]

    def get_statistics(self) -> dict[str, Any]:
        """Get reporting statistics."""
        return {
            "total_reports": len(self._reports),
            "reports_by_type": dict(self._generation_stats),
            "alerts_stored": len(self._alert_store),
            "profiles_stored": len(self._address_profiles),
            "clusters_stored": len(self._clusters),
            "metrics": self.metrics.to_dict(),
        }

    def clear_state(self) -> None:
        """Clear all internal state."""
        self._reports.clear()
        self._alert_store.clear()
        self._address_profiles.clear()
        self._clusters.clear()
        self._report_queue.clear()
        self._generation_stats.clear()
        self.reset_metrics()
