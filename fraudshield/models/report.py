"""Compliance report data models."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class ReportType(str, Enum):
    """Types of compliance reports."""

    SAR = "sar"  # Suspicious Activity Report
    CTR = "ctr"  # Currency Transaction Report
    KYC = "kyc"  # Know Your Customer
    AML = "aml"  # Anti-Money Laundering
    FRAUD_SUMMARY = "fraud_summary"
    RISK_ASSESSMENT = "risk_assessment"
    INVESTIGATION = "investigation"
    AUDIT = "audit"
    DAILY_SUMMARY = "daily_summary"
    WEEKLY_SUMMARY = "weekly_summary"


class ReportStatus(str, Enum):
    """Report lifecycle statuses."""

    DRAFT = "draft"
    REVIEW = "review"
    APPROVED = "approved"
    SUBMITTED = "submitted"
    ARCHIVED = "archived"


class ReportSection(BaseModel):
    """A section within a compliance report."""

    section_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()), description="Section ID"
    )
    title: str = Field(..., description="Section title")
    content: str = Field(default="", description="Section content (markdown)")
    data: dict[str, Any] = Field(
        default_factory=dict, description="Structured data for this section"
    )
    order: int = Field(default=0, description="Display order")
    include_charts: bool = Field(
        default=False, description="Whether section includes charts"
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        return self.model_dump(mode="json")


class ComplianceReport(BaseModel):
    """Represents a compliance report."""

    report_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()), description="Unique report ID"
    )
    report_type: ReportType = Field(
        default=ReportType.FRAUD_SUMMARY, description="Type of report"
    )
    status: ReportStatus = Field(
        default=ReportStatus.DRAFT, description="Report status"
    )
    title: str = Field(..., description="Report title")
    summary: str = Field(default="", description="Executive summary")
    sections: list[ReportSection] = Field(
        default_factory=list, description="Report sections"
    )
    addresses_analyzed: list[str] = Field(
        default_factory=list, description="Addresses covered in report"
    )
    transactions_analyzed: int = Field(
        default=0, ge=0, description="Number of transactions analyzed"
    )
    alerts_included: list[str] = Field(
        default_factory=list, description="Alert IDs included in report"
    )
    chains: list[str] = Field(
        default_factory=list, description="Blockchain networks covered"
    )
    time_range_start: Optional[datetime] = Field(
        default=None, description="Report period start"
    )
    time_range_end: Optional[datetime] = Field(
        default=None, description="Report period end"
    )
    generated_by: str = Field(
        default="FraudShieldAI", description="Report generator"
    )
    generated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Generation timestamp",
    )
    reviewed_by: Optional[str] = Field(
        default=None, description="Reviewer name"
    )
    total_risk_score: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Aggregate risk score"
    )
    findings_count: int = Field(
        default=0, ge=0, description="Number of findings"
    )
    recommendations: list[str] = Field(
        default_factory=list, description="Report recommendations"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Additional metadata"
    )

    @property
    def section_count(self) -> int:
        """Number of sections in report."""
        return len(self.sections)

    @property
    def is_finalized(self) -> bool:
        """Check if report is approved or submitted."""
        return self.status in (ReportStatus.APPROVED, ReportStatus.SUBMITTED)

    def add_section(self, section: ReportSection) -> None:
        """Add a section to the report."""
        section.order = len(self.sections)
        self.sections.append(section)

    def get_section(self, title: str) -> Optional[ReportSection]:
        """Get a section by title."""
        for section in self.sections:
            if section.title.lower() == title.lower():
                return section
        return None

    def finalize(self, reviewer: Optional[str] = None) -> None:
        """Mark report as approved."""
        self.status = ReportStatus.APPROVED
        if reviewer:
            self.reviewed_by = reviewer

    def submit(self) -> None:
        """Mark report as submitted."""
        if self.status != ReportStatus.APPROVED:
            raise ValueError("Report must be approved before submission")
        self.status = ReportStatus.SUBMITTED

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        return self.model_dump(mode="json")

    def to_markdown(self) -> str:
        """Generate markdown representation of report."""
        lines = [
            f"# {self.title}",
            "",
            f"**Report ID:** {self.report_id}",
            f"**Type:** {self.report_type.value}",
            f"**Generated:** {self.generated_at.isoformat()}",
            f"**Status:** {self.status.value}",
            "",
            "## Executive Summary",
            "",
            self.summary,
            "",
        ]

        for section in sorted(self.sections, key=lambda s: s.order):
            lines.append(f"## {section.title}")
            lines.append("")
            lines.append(section.content)
            lines.append("")

        if self.recommendations:
            lines.append("## Recommendations")
            lines.append("")
            for i, rec in enumerate(self.recommendations, 1):
                lines.append(f"{i}. {rec}")
            lines.append("")

        return "\n".join(lines)
