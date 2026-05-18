"""TUI dashboard for rendering intelligence reports.

Provides the IntelDashboard class that composes TUI widgets
to display a complete intelligence report view in the terminal.
"""

import shutil
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Optional

from ..utils.colors import Colors, colorize, risk_color, style
from .widgets import Panel, ProgressBar, Table, print_header, print_separator, print_status

if TYPE_CHECKING:
    from ..models import IntelReport


class IntelDashboard:
    """Terminal dashboard for displaying intelligence reports.

    Composes TUI widgets to render a full report view including
    title area, statistics summary, intelligence items table,
    risk assessment panel, and analysis results.

    Attributes:
        width: Dashboard display width in characters.
    """

    def __init__(self, width: Optional[int] = None) -> None:
        """Initialize the dashboard.

        Args:
            width: Display width, or None for auto-detect from terminal.
        """
        self.width = width or shutil.get_terminal_size(fallback=(100, 30)).columns

    def render_report(self, report: "IntelReport") -> None:
        """Render a complete intelligence report in the terminal.

        Args:
            report: The IntelReport to display.
        """
        self._render_title(report)
        self._render_stats_summary(report)
        self._render_risk_panel(report)
        self._render_items_table(report)
        self._render_analysis_results(report)
        print()  # trailing blank line

    def _render_title(self, report: "IntelReport") -> None:
        """Render the report title banner.

        Args:
            report: The IntelReport instance.
        """
        print()
        print_header(report.title or "Intelligence Report", self.width)

        created = datetime.fromtimestamp(
            report.created_at, tz=timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S UTC")

        info_lines = [
            f"  Target:     {colorize(report.target or 'N/A', Colors.BRIGHT_WHITE)}",
            f"  Generated:  {colorize(created, Colors.DIM)}",
            f"  Items:      {colorize(str(len(report.items)), Colors.BRIGHT_CYAN)}",
            f"  Analyses:   {colorize(str(len(report.analysis_results)), Colors.BRIGHT_CYAN)}",
        ]
        for line in info_lines:
            print(line)
        print()

    def _render_stats_summary(self, report: "IntelReport") -> None:
        """Render the statistics summary panel.

        Args:
            report: The IntelReport instance.
        """
        type_counts = report._count_item_types()

        if not type_counts:
            print_status("INFO", "No intelligence items collected.", Colors.BRIGHT_BLUE)
            print()
            return

        # Build stats content
        content_lines: list = []
        for intel_type, count in sorted(type_counts.items(), key=lambda x: -x[1]):
            bar_width = min(count * 3, 30)
            bar = colorize("#" * bar_width, Colors.BRIGHT_CYAN)
            content_lines.append(
                f"  {intel_type.upper():<10} {bar} {count}"
            )

        content_lines.append("")
        content_lines.append(
            f"  {'TOTAL':<10} {colorize(str(len(report.items)), Colors.BOLD_WHITE)}"
        )

        panel = Panel(title="Statistics Summary", width=self.width)
        panel.print("\n".join(content_lines))
        print()

    def _render_risk_panel(self, report: "IntelReport") -> None:
        """Render the risk assessment panel with progress bar.

        Args:
            report: The IntelReport instance.
        """
        if report.risk_score is None:
            print_status("INFO", "No risk assessment available.", Colors.BRIGHT_BLUE)
            print()
            return

        score = report.risk_score.score
        level = report.risk_score.level.value.upper()
        color = risk_color(score)

        # Build risk content
        progress = ProgressBar(total=100, width=40)
        bar_line = progress.render(score, label=level)

        content_lines: list = [
            f"  Score:  {colorize(str(score), color)} / 100",
            f"  Level:  {colorize(level, color)}",
            f"  {bar_line}",
        ]

        if report.risk_score.details:
            content_lines.append(f"  Details: {report.risk_score.details}")

        if report.risk_score.factors:
            content_lines.append("")
            content_lines.append(colorize("  Risk Factors:", Colors.BOLD_YELLOW))
            for factor in report.risk_score.factors:
                content_lines.append(f"    - {factor}")

        panel = Panel(title="Risk Assessment", width=self.width, border_color=color)
        panel.print("\n".join(content_lines))
        print()

    def _render_items_table(self, report: "IntelReport") -> None:
        """Render the intelligence items as a table.

        Args:
            report: The IntelReport instance.
        """
        if not report.items:
            print_status("INFO", "No intelligence items to display.", Colors.BRIGHT_BLUE)
            print()
            return

        print_header("Intelligence Items", self.width)

        table = Table(
            headers=["#", "Type", "Value", "Source", "Confidence"],
            column_alignments=["right", "left", "left", "left", "center"],
            column_colors=[
                None,
                Colors.BRIGHT_CYAN,
                Colors.BRIGHT_WHITE,
                Colors.DIM,
                None,
            ],
        )

        for idx, item in enumerate(report.items, start=1):
            value_display = (
                item.value if len(item.value) <= 50 else item.value[:47] + "..."
            )
            conf = item.confidence.value.upper()

            # Color-code confidence
            conf_colors = {
                "HIGH": Colors.BRIGHT_GREEN,
                "MEDIUM": Colors.BRIGHT_YELLOW,
                "LOW": Colors.BRIGHT_RED,
                "UNVERIFIED": Colors.DIM,
            }
            conf_color = conf_colors.get(conf, Colors.DIM)

            row = [
                str(idx),
                item.intel_type.value.upper(),
                value_display,
                item.source or "N/A",
                colorize(conf, conf_color),
            ]
            table.add_row(row)

        table.print()
        print()

    def _render_analysis_results(self, report: "IntelReport") -> None:
        """Render the analysis results section.

        Args:
            report: The IntelReport instance.
        """
        if not report.analysis_results:
            return

        print_header("Analysis Results", self.width)

        for ar in report.analysis_results:
            name = ar.analyzer_name or "Unknown"
            result_type = ar.result_type or "N/A"
            conf = ar.confidence.value.upper()

            conf_colors = {
                "HIGH": Colors.BRIGHT_GREEN,
                "MEDIUM": Colors.BRIGHT_YELLOW,
                "LOW": Colors.BRIGHT_RED,
                "UNVERIFIED": Colors.DIM,
            }
            conf_color = conf_colors.get(conf, Colors.DIM)

            content_lines: list = [
                f"  Type:       {colorize(result_type, Colors.BRIGHT_CYAN)}",
                f"  Confidence: {colorize(conf, conf_color)}",
            ]

            if ar.summary:
                content_lines.append(f"  Summary:    {ar.summary}")

            panel = Panel(title=name, width=self.width)
            panel.print("\n".join(content_lines))
            print()
