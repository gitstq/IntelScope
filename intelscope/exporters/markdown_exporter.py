"""Markdown report exporter.

Exports IntelReport data to a structured Markdown document
with tables, sections, and formatted content.
"""

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Optional

from .base import BaseExporter

if TYPE_CHECKING:
    from ..models import IntelReport, RiskScore


class MarkdownExporter(BaseExporter):
    """Export intelligence reports to Markdown format.

    Produces a structured Markdown document with headings,
    tables, risk assessment sections, and recommendations.
    """

    name: str = "markdown"
    format_extension: str = ".md"
    description: str = "Export report to Markdown format"

    def export(self, report: "IntelReport", output_path: str) -> str:
        """Export the report to a Markdown file.

        Args:
            report: The IntelReport to export.
            output_path: Destination file path.

        Returns:
            Absolute path to the written Markdown file.
        """
        resolved_path = self._resolve_path(output_path)
        self._ensure_directory(resolved_path)

        lines: list = []
        lines.append(self._render_header(report))
        lines.append(self._render_summary(report))
        lines.append(self._render_risk_section(report.risk_score))
        lines.append(self._render_items_table(report))
        lines.append(self._render_analysis_section(report))
        lines.append(self._render_recommendations(report))
        lines.append(self._render_footer(report))

        content = "\n\n".join(lines) + "\n"

        with open(resolved_path, "w", encoding="utf-8") as f:
            f.write(content)

        return resolved_path

    def _render_header(self, report: "IntelReport") -> str:
        """Render the report header section.

        Args:
            report: The IntelReport instance.

        Returns:
            Markdown string for the header.
        """
        created = datetime.fromtimestamp(
            report.created_at, tz=timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S UTC")
        lines = [
            f"# {report.title or 'Intelligence Report'}",
            "",
            f"**Target:** {report.target or 'N/A'}",
            f"**Generated:** {created}",
            f"**Total Items:** {len(report.items)}",
        ]
        return "\n".join(lines)

    def _render_summary(self, report: "IntelReport") -> str:
        """Render the summary statistics section.

        Args:
            report: The IntelReport instance.

        Returns:
            Markdown string for the summary.
        """
        type_counts = report._count_item_types()
        if not type_counts:
            return "## Summary\n\nNo intelligence items collected."

        lines = ["## Summary", "", "| Type | Count |", "|------|-------|"]
        for intel_type, count in sorted(type_counts.items()):
            lines.append(f"| {intel_type.upper()} | {count} |")

        lines.append("")
        lines.append(f"**Total items:** {len(report.items)}")
        lines.append(f"**Total analyses:** {len(report.analysis_results)}")
        return "\n".join(lines)

    def _render_risk_section(self, risk_score: Optional["RiskScore"]) -> str:
        """Render the risk assessment section.

        Args:
            risk_score: The RiskScore instance or None.

        Returns:
            Markdown string for the risk section.
        """
        if risk_score is None:
            return "## Risk Assessment\n\nNo risk assessment available."

        level_badge = self._risk_badge(risk_score.level.value)
        lines = [
            "## Risk Assessment",
            "",
            f"| Metric | Value |",
            "|--------|-------|",
            f"| **Score** | {risk_score.score}/100 {level_badge} |",
            f"| **Level** | {risk_score.level.value.upper()} |",
        ]

        if risk_score.details:
            lines.append(f"| **Details** | {risk_score.details} |")

        if risk_score.factors:
            lines.append("")
            lines.append("### Risk Factors")
            lines.append("")
            for factor in risk_score.factors:
                lines.append(f"- {factor}")

        return "\n".join(lines)

    def _render_items_table(self, report: "IntelReport") -> str:
        """Render the intelligence items as a Markdown table.

        Args:
            report: The IntelReport instance.

        Returns:
            Markdown string for the items table.
        """
        if not report.items:
            return "## Intelligence Items\n\nNo items collected."

        lines = [
            "## Intelligence Items",
            "",
            "| # | Type | Value | Source | Confidence |",
            "|---|------|-------|--------|------------|",
        ]

        for idx, item in enumerate(report.items, start=1):
            conf_badge = self._confidence_badge(item.confidence.value)
            value_display = item.value if len(item.value) <= 60 else item.value[:57] + "..."
            lines.append(
                f"| {idx} | {item.intel_type.value.upper()} "
                f"| `{value_display}` | {item.source or 'N/A'} "
                f"| {conf_badge} |"
            )

        return "\n".join(lines)

    def _render_analysis_section(self, report: "IntelReport") -> str:
        """Render the analysis results section.

        Args:
            report: The IntelReport instance.

        Returns:
            Markdown string for the analysis section.
        """
        if not report.analysis_results:
            return ""

        lines = ["## Analysis Results", ""]

        for ar in report.analysis_results:
            lines.append(f"### {ar.analyzer_name or 'Unknown Analyzer'}")
            lines.append(f"**Type:** {ar.result_type or 'N/A'}")
            lines.append(f"**Confidence:** {ar.confidence.value}")
            if ar.summary:
                lines.append(f"\n{ar.summary}")
            lines.append("")

        return "\n".join(lines)

    def _render_recommendations(self, report: "IntelReport") -> str:
        """Render recommendations based on the report data.

        Args:
            report: The IntelReport instance.

        Returns:
            Markdown string for recommendations.
        """
        lines = ["## Recommendations", ""]
        recommendations: list = []

        if report.risk_score and report.risk_score.score >= 60:
            recommendations.append(
                "**HIGH RISK:** Immediate investigation and mitigation recommended."
            )
        elif report.risk_score and report.risk_score.score >= 40:
            recommendations.append(
                "**MEDIUM RISK:** Further analysis and monitoring advised."
            )

        if len(report.items) == 0:
            recommendations.append(
                "No intelligence items were collected. Verify collector configuration."
            )

        if not recommendations:
            recommendations.append(
                "No specific recommendations at this time."
            )

        for rec in recommendations:
            lines.append(f"- {rec}")

        return "\n".join(lines)

    def _render_footer(self, report: "IntelReport") -> str:
        """Render the report footer.

        Args:
            report: The IntelReport instance.

        Returns:
            Markdown string for the footer.
        """
        created = datetime.fromtimestamp(
            report.created_at, tz=timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S UTC")
        return (
            "---\n\n"
            f"*Report generated by IntelScope on {created}.*"
        )

    @staticmethod
    def _risk_badge(level: str) -> str:
        """Return a text badge for a risk level.

        Args:
            level: Risk level string.

        Returns:
            Badge string with emoji indicator.
        """
        badges = {
            "critical": "[!! CRITICAL !!]",
            "high": "[! HIGH !]",
            "medium": "[~ MEDIUM ~]",
            "low": "[LOW]",
            "info": "[INFO]",
            "unknown": "[UNKNOWN]",
        }
        return badges.get(level, f"[{level.upper()}]")

    @staticmethod
    def _confidence_badge(confidence: str) -> str:
        """Return a text badge for a confidence level.

        Args:
            confidence: Confidence level string.

        Returns:
            Badge string.
        """
        badges = {
            "high": "**HIGH**",
            "medium": "*MEDIUM*",
            "low": "_LOW_",
            "unverified": "`UNVERIFIED`",
        }
        return badges.get(confidence, confidence)
