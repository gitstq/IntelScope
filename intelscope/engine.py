"""IntelScope Core Engine - Orchestrates collection, analysis, and export.

Provides the IntelScopeEngine class that serves as the central orchestrator
for the full OSINT workflow: target scanning, data collection, analysis,
and report export.
"""

import os
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

from .models import IntelItem, IntelReport, IntelType, AnalysisResult, RiskScore
from .collectors import CollectorRegistry
from .analyzers import AnalyzerRegistry
from .exporters import ExporterRegistry
from .utils.validators import Validators
from .utils.config import Config
from .utils.colors import info, success, warning, error, header, dim, bold


class IntelScopeEngine:
    """Core engine that orchestrates the full OSINT workflow.

    Manages the lifecycle of intelligence collection, analysis, and
    export. Automatically detects target types, selects appropriate
    collectors, runs analyzers, and produces formatted reports.

    Attributes:
        config: Application configuration instance.
        collectors: Registry of available collectors.
        analyzers: Registry of available analyzers.
        exporters: Registry of available exporters.
    """

    def __init__(self, config: Optional[Config] = None) -> None:
        """Initialize the engine with registries.

        Args:
            config: Optional configuration instance. Uses defaults if None.
        """
        self.config = config or Config()
        self.collectors = CollectorRegistry()
        self.analyzers = AnalyzerRegistry()
        self.exporters = ExporterRegistry()

    def scan(
        self,
        target: str,
        collector_names: Optional[List[str]] = None,
        verbose: bool = False,
    ) -> IntelReport:
        """Scan a target using appropriate collectors.

        Detects the target type automatically, selects matching collectors,
        collects intelligence data, runs all analyzers, and returns a
        complete IntelReport.

        Args:
            target: The target string to scan (IP, domain, URL, etc.).
            collector_names: Optional list of specific collector names to use.
                If None, all collectors matching the detected target type are used.
            verbose: If True, print detailed progress information.

        Returns:
            An IntelReport containing collected items and analysis results.

        Raises:
            ValueError: If the target is empty or no collectors are available.
        """
        if not target or not target.strip():
            raise ValueError("Target must not be empty.")

        target = target.strip()

        # Step 1: Detect target type
        target_type = Validators.detect_target_type(target)
        print(info(f"[*] Target: {bold(target)}"))
        print(info(f"[*] Detected type: {bold(target_type.upper())}"))
        print()

        # Step 2: Find matching collectors
        if collector_names:
            # Use explicitly specified collectors
            selected_collectors = []
            for name in collector_names:
                collector = self.collectors.get(name)
                if collector:
                    selected_collectors.append(collector)
                else:
                    print(warning(f"[!] Unknown collector: {name}"))
            if not selected_collectors:
                print(error("[!] No valid collectors found from the specified names."))
                return self._create_empty_report(target, target_type)
        else:
            # Auto-select collectors based on target type
            selected_collectors = self.collectors.get_by_type(target_type)

        if not selected_collectors:
            print(warning(f"[!] No collectors available for target type '{target_type}'."))
            return self._create_empty_report(target, target_type)

        print(info(f"[*] Using {len(selected_collectors)} collector(s): "
                    f"{', '.join(c.name for c in selected_collectors)}"))
        print()

        # Step 3: Run collectors with progress indication
        report = IntelReport(
            title=f"IntelScope Report - {target}",
            target=target,
            metadata={"target_type": target_type, "scan_time": datetime.utcnow().isoformat()},
        )

        total_collectors = len(selected_collectors)
        for idx, collector in enumerate(selected_collectors, start=1):
            print(info(f"[{idx}/{total_collectors}] Running {bold(collector.name)}..."))
            start_time = time.time()

            try:
                items = collector.collect(target)
                elapsed = time.time() - start_time

                if items:
                    for item in items:
                        report.add_item(item)
                    print(success(f"    [+] Collected {len(items)} item(s) in {elapsed:.2f}s"))
                    if verbose and items:
                        for item in items:
                            print(dim(f"        - {item}"))
                else:
                    print(dim(f"    [-] No results ({elapsed:.2f}s)"))

            except Exception as exc:
                elapsed = time.time() - start_time
                print(error(f"    [!] Collector '{collector.name}' failed: {exc} "
                            f"({elapsed:.2f}s)"))
                if verbose:
                    import traceback
                    traceback.print_exc()

        print()
        print(info(f"[*] Total items collected: {bold(str(len(report.items)))}"))

        # Step 4: Run analyzers
        if report.items:
            print(info("[*] Running analyzers..."))
            self._run_analyzers(report, verbose)
            print()
        else:
            print(warning("[!] No items collected, skipping analysis."))

        # Step 5: Print summary
        self._print_report_summary(report)

        return report

    def analyze_file(self, file_path: str) -> IntelReport:
        """Load and analyze existing intelligence data from a JSON file.

        Reads a previously saved IntelReport JSON file, runs all
        registered analyzers on the existing items, and returns
        the updated report with new analysis results.

        Args:
            file_path: Path to a JSON file containing an IntelReport.

        Returns:
            The updated IntelReport with fresh analysis results.

        Raises:
            FileNotFoundError: If the specified file does not exist.
            ValueError: If the file cannot be parsed as an IntelReport.
        """
        if not os.path.isfile(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")

        print(info(f"[*] Loading report from: {bold(file_path)}"))

        try:
            report = IntelReport.from_json_file(file_path)
        except Exception as exc:
            raise ValueError(f"Failed to parse report from '{file_path}': {exc}") from exc

        print(info(f"[*] Loaded report: {bold(report.title or 'Untitled')}"))
        print(info(f"[*] Target: {bold(report.target or 'N/A')}"))
        print(info(f"[*] Items: {bold(str(len(report.items)))}"))
        print()

        if not report.items:
            print(warning("[!] No intelligence items found in the report."))
            return report

        # Clear existing analysis results and re-run all analyzers
        report.analysis_results.clear()
        report.risk_score = None

        print(info("[*] Running analyzers..."))
        self._run_analyzers(report, verbose=False)
        print()

        self._print_report_summary(report)

        return report

    def export_report(
        self,
        report: IntelReport,
        output_path: str,
        format_name: str = "json",
    ) -> str:
        """Export a report to the specified format.

        If format_name is 'auto', the format is inferred from the
        output file extension. Falls back to JSON if no matching
        exporter is found.

        Args:
            report: The IntelReport to export.
            output_path: Destination file path for the exported file.
            format_name: Export format name (json, html, md, csv, or auto).

        Returns:
            The absolute path to the exported file.

        Raises:
            ValueError: If no exporter is found for the given format.
        """
        # Auto-detect format from file extension if format_name is 'auto'
        if format_name == "auto":
            _, ext = os.path.splitext(output_path)
            if ext:
                exporter = self.exporters.get_by_extension(ext.lstrip("."))
                if exporter:
                    format_name = exporter.name
                else:
                    print(warning(f"[!] No exporter found for extension '{ext}', "
                                  f"falling back to JSON."))
                    format_name = "json"
            else:
                format_name = "json"

        # Find the exporter
        exporter = self.exporters.get(format_name)
        if not exporter:
            available = ", ".join(self.exporters.list_names())
            raise ValueError(
                f"Unknown export format '{format_name}'. "
                f"Available formats: {available}"
            )

        print(info(f"[*] Exporting report as {bold(format_name.upper())}..."))

        try:
            result_path = exporter.export(report, output_path)
            abs_path = os.path.abspath(result_path)
            print(success(f"[+] Report exported to: {bold(abs_path)}"))
            return abs_path
        except Exception as exc:
            raise ValueError(f"Export failed: {exc}") from exc

    def list_collectors(self) -> List[Dict[str, str]]:
        """List all available collectors with their metadata.

        Returns:
            List of dictionaries containing collector name, description,
            and supported target types.
        """
        result = []
        for collector in self.collectors.get_all():
            meta = collector.info()
            result.append({
                "name": meta.get("name", collector.name),
                "description": meta.get("description", ""),
                "supported_types": ", ".join(meta.get("supported_types", [])),
            })
        return result

    def list_analyzers(self) -> List[Dict[str, str]]:
        """List all available analyzers with their metadata.

        Returns:
            List of dictionaries containing analyzer name and description.
        """
        result = []
        for analyzer in self.analyzers.get_all():
            meta = analyzer.info()
            result.append({
                "name": meta.get("name", analyzer.name),
                "description": meta.get("description", ""),
            })
        return result

    def list_exporters(self) -> List[Dict[str, str]]:
        """List all available exporters with their metadata.

        Returns:
            List of dictionaries containing exporter name, format extension,
            and description.
        """
        result = []
        for exporter in self.exporters.get_all():
            meta = exporter.info()
            result.append({
                "name": meta.get("name", exporter.name),
                "format_extension": meta.get("format_extension", ""),
                "description": meta.get("description", ""),
            })
        return result

    # ------------------------------------------------------------------
    # Private helper methods
    # ------------------------------------------------------------------

    def _run_analyzers(self, report: IntelReport, verbose: bool = False) -> None:
        """Run all registered analyzers on the report's items.

        Each analyzer is executed independently; a failure in one analyzer
        does not prevent others from running.

        Args:
            report: The IntelReport whose items will be analyzed.
            verbose: If True, print detailed analyzer output.
        """
        analyzers = self.analyzers.get_all()
        if not analyzers:
            print(warning("[!] No analyzers registered."))
            return

        for analyzer in analyzers:
            try:
                result = analyzer.analyze(report.items)

                # Normalize result: handle both dict and RiskScore risk_score values
                summary_text = ""
                data_dict = {}

                if isinstance(result, dict):
                    # Extract risk score if present (may be RiskScore object or dict)
                    if "risk_score" in result:
                        rs_data = result["risk_score"]
                        if isinstance(rs_data, RiskScore):
                            report.risk_score = rs_data
                        elif isinstance(rs_data, dict):
                            report.risk_score = RiskScore(
                                score=rs_data.get("score", 0),
                                details=rs_data.get("details", ""),
                                factors=rs_data.get("factors", []),
                            )

                    # Build summary from various result formats
                    if "summary" in result:
                        summary_text = str(result["summary"])
                    elif "risk_score" in result:
                        rs = result["risk_score"]
                        if isinstance(rs, RiskScore):
                            summary_text = f"Risk score: {rs.score}/100 ({rs.level.value})"
                        elif isinstance(rs, dict):
                            summary_text = f"Risk score: {rs.get('score', 'N/A')}/100"

                    # Collect all non-special keys as data
                    special_keys = {"risk_score", "type", "summary", "confidence"}
                    data_dict = {k: v for k, v in result.items() if k not in special_keys}
                    if not data_dict:
                        data_dict = result

                # Build an AnalysisResult
                analysis = AnalysisResult(
                    analyzer_name=analyzer.name,
                    result_type=result.get("type", analyzer.name) if isinstance(result, dict) else analyzer.name,
                    data=data_dict,
                    summary=summary_text or "done",
                )

                # Handle confidence if provided by analyzer
                if isinstance(result, dict):
                    conf_str = result.get("confidence", "medium")
                    from .models import Confidence
                    try:
                        analysis.confidence = Confidence(conf_str)
                    except ValueError:
                        analysis.confidence = Confidence.MEDIUM

                report.add_analysis(analysis)
                print(success(f"    [+] {analyzer.name}: {analysis.summary}"))

                if verbose and data_dict:
                    print(dim(f"        Data keys: {list(data_dict.keys()) if isinstance(data_dict, dict) else type(data_dict).__name__}"))

            except Exception as exc:
                print(error(f"    [!] Analyzer '{analyzer.name}' failed: {exc}"))

    def _create_empty_report(self, target: str, target_type: str) -> IntelReport:
        """Create an empty IntelReport for a target with no results.

        Args:
            target: The target string.
            target_type: The detected target type.

        Returns:
            An IntelReport with no items or analysis results.
        """
        return IntelReport(
            title=f"IntelScope Report - {target}",
            target=target,
            metadata={
                "target_type": target_type,
                "scan_time": datetime.utcnow().isoformat(),
                "status": "no_collectors_available",
            },
        )

    def _print_report_summary(self, report: IntelReport) -> None:
        """Print a brief summary of the report to the terminal.

        Args:
            report: The IntelReport to summarize.
        """
        print(header("=" * 60))
        print(header("  REPORT SUMMARY"))
        print(header("=" * 60))

        print(f"  Target:   {bold(report.target or 'N/A')}")
        print(f"  Items:    {bold(str(len(report.items)))}")
        print(f"  Analyses: {bold(str(len(report.analysis_results)))}")

        if report.risk_score:
            rs = report.risk_score
            print(f"  Risk:     {bold(f'{rs.score}/100 ({rs.level.value})')}")

        type_counts = report._count_item_types()
        if type_counts:
            type_str = ", ".join(f"{t}: {c}" for t, c in sorted(type_counts.items()))
            print(f"  Types:    {dim(type_str)}")

        print(header("=" * 60))
