"""IntelScope CLI Entry Point.

Provides the command-line interface for IntelScope, supporting multiple
subcommands: scan, analyze, report, dashboard, and collectors.

Usage:
    python -m intelscope scan <target> [options]
    python -m intelscope analyze <file> [options]
    python -m intelscope report <file> [options]
    python -m intelscope dashboard [file]
    python -m intelscope collectors
"""

import argparse
import os
import sys

# Format alias mapping: CLI shorthand -> internal exporter name
_FORMAT_ALIASES = {
    "md": "markdown",
    "markdown": "markdown",
    "json": "json",
    "html": "html",
    "csv": "csv",
}


def _resolve_format(fmt: str) -> str:
    """Resolve a format string to its internal exporter name.

    Args:
        fmt: User-provided format string (e.g. 'md', 'html').

    Returns:
        Internal exporter name (e.g. 'markdown', 'html').
    """
    return _FORMAT_ALIASES.get(fmt.lower(), fmt.lower())


def _build_parser() -> argparse.ArgumentParser:
    """Build and return the argument parser with all subcommands.

    Returns:
        Configured ArgumentParser instance.
    """
    parser = argparse.ArgumentParser(
        prog="intelscope",
        description=(
            "IntelScope - Lightweight Terminal OSINT Intelligence "
            "Aggregation & Visualization CLI Engine"
        ),
        epilog="Use 'intelscope <command> --help' for more information on a command.",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # ---- scan command ----
    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a target for intelligence",
        description="Scan a target (IP, domain, URL, email, hash, username) "
                    "using OSINT collectors and analyzers.",
    )
    scan_parser.add_argument(
        "target",
        help="Target to scan (IP/domain/URL/email/hash/username)",
    )
    scan_parser.add_argument(
        "-c", "--collectors",
        nargs="+",
        help="Specific collectors to use (default: auto-detect)",
    )
    scan_parser.add_argument(
        "-o", "--output",
        help="Output file path for the report",
    )
    scan_parser.add_argument(
        "-f", "--format",
        choices=["json", "html", "md", "csv"],
        default="json",
        help="Output format (default: json)",
    )
    scan_parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output",
    )
    scan_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )

    # ---- analyze command ----
    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Analyze existing intelligence data",
        description="Load a JSON intelligence report and run analyzers on it.",
    )
    analyze_parser.add_argument(
        "file",
        help="JSON file with intelligence data",
    )
    analyze_parser.add_argument(
        "-o", "--output",
        help="Output file path for the updated report",
    )
    analyze_parser.add_argument(
        "-f", "--format",
        choices=["json", "html", "md", "csv"],
        default="json",
        help="Output format (default: json)",
    )

    # ---- report command ----
    report_parser = subparsers.add_parser(
        "report",
        help="Generate report from intelligence data",
        description="Load a JSON intelligence report and export it to a "
                    "specified format (HTML, Markdown, CSV, or JSON).",
    )
    report_parser.add_argument(
        "file",
        help="JSON file with intelligence data",
    )
    report_parser.add_argument(
        "-f", "--format",
        choices=["json", "html", "md", "csv"],
        default="html",
        help="Output format (default: html)",
    )
    report_parser.add_argument(
        "-o", "--output",
        help="Output file path (auto-generated if not specified)",
    )

    # ---- dashboard command ----
    dash_parser = subparsers.add_parser(
        "dashboard",
        help="Launch TUI dashboard",
        description="Launch the terminal dashboard to visualize an "
                    "intelligence report interactively.",
    )
    dash_parser.add_argument(
        "file",
        nargs="?",
        help="JSON file to visualize (optional)",
    )

    # ---- collectors command ----
    subparsers.add_parser(
        "collectors",
        help="List available collectors",
        description="Display all registered intelligence collectors and "
                    "their supported target types.",
    )

    # ---- global flags ----
    parser.add_argument(
        "-V", "--version",
        action="version",
        version="IntelScope v1.0.0",
    )

    return parser


def _handle_scan(args: argparse.Namespace) -> int:
    """Handle the 'scan' subcommand.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code (0 for success, 1 for error).
    """
    from .engine import IntelScopeEngine
    from .utils.colors import error, success, info

    try:
        engine = IntelScopeEngine()
        report = engine.scan(
            target=args.target,
            collector_names=args.collectors,
            verbose=args.verbose,
        )

        # Export if output path is specified
        if args.output:
            engine.export_report(report, args.output, format_name=_resolve_format(args.format))
            return 0

        # Auto-save JSON if no output specified
        output_dir = engine.config.get("general.output_dir", "./output")
        os.makedirs(output_dir, exist_ok=True)
        safe_target = args.target.replace("/", "_").replace(":", "_")
        default_path = os.path.join(output_dir, f"{safe_target}.json")
        engine.export_report(report, default_path, format_name="json")
        return 0

    except ValueError as exc:
        print(error(f"[!] {exc}"))
        return 1
    except KeyboardInterrupt:
        print()
        print(error("[!] Scan interrupted by user."))
        return 130
    except Exception as exc:
        print(error(f"[!] Unexpected error: {exc}"))
        return 1


def _handle_analyze(args: argparse.Namespace) -> int:
    """Handle the 'analyze' subcommand.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code (0 for success, 1 for error).
    """
    from .engine import IntelScopeEngine
    from .utils.colors import error

    try:
        engine = IntelScopeEngine()
        report = engine.analyze_file(args.file)

        # Export if output path is specified
        if args.output:
            engine.export_report(report, args.output, format_name=_resolve_format(args.format))

        return 0

    except FileNotFoundError as exc:
        print(error(f"[!] {exc}"))
        return 1
    except ValueError as exc:
        print(error(f"[!] {exc}"))
        return 1
    except KeyboardInterrupt:
        print()
        print(error("[!] Analysis interrupted by user."))
        return 130
    except Exception as exc:
        print(error(f"[!] Unexpected error: {exc}"))
        return 1


def _handle_report(args: argparse.Namespace) -> int:
    """Handle the 'report' subcommand.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code (0 for success, 1 for error).
    """
    from .engine import IntelScopeEngine
    from .models import IntelReport
    from .utils.colors import error

    try:
        # Load the report from JSON file
        if not os.path.isfile(args.file):
            print(error(f"[!] File not found: {args.file}"))
            return 1

        report = IntelReport.from_json_file(args.file)

        # Determine output path
        output_path = args.output
        if not output_path:
            # Auto-generate output path based on format
            base_name = os.path.splitext(os.path.basename(args.file))[0]
            output_dir = "./output"
            os.makedirs(output_dir, exist_ok=True)
            ext_map = {"json": ".json", "html": ".html", "md": ".md", "csv": ".csv"}
            ext = ext_map.get(args.format, ".json")
            output_path = os.path.join(output_dir, f"{base_name}_report{ext}")

        # Export
        engine = IntelScopeEngine()
        engine.export_report(report, output_path, format_name=_resolve_format(args.format))
        return 0

    except ValueError as exc:
        print(error(f"[!] {exc}"))
        return 1
    except Exception as exc:
        print(error(f"[!] Unexpected error: {exc}"))
        return 1


def _handle_dashboard(args: argparse.Namespace) -> int:
    """Handle the 'dashboard' subcommand.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code (0 for success, 1 for error).
    """
    from .tui.dashboard import IntelDashboard
    from .models import IntelReport
    from .utils.colors import error, info

    try:
        dashboard = IntelDashboard()

        if args.file:
            if not os.path.isfile(args.file):
                print(error(f"[!] File not found: {args.file}"))
                return 1

            print(info(f"[*] Loading report from: {args.file}"))
            report = IntelReport.from_json_file(args.file)
            dashboard.render_report(report)
        else:
            # Launch dashboard with an empty report placeholder
            print(info("[*] No file specified. Launching empty dashboard."))
            print(info("[*] Use 'intelscope dashboard <file>' to visualize a report."))
            from .models import IntelReport
            empty_report = IntelReport(
                title="IntelScope Dashboard",
                target="No target loaded",
            )
            dashboard.render_report(empty_report)

        return 0

    except Exception as exc:
        print(error(f"[!] Failed to launch dashboard: {exc}"))
        return 1


def _handle_collectors(args: argparse.Namespace) -> int:
    """Handle the 'collectors' subcommand.

    Lists all available collectors, analyzers, and exporters with
    their metadata in a formatted table.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code (0 for success, 1 for error).
    """
    from .engine import IntelScopeEngine
    from .utils.colors import header, bold, dim

    try:
        engine = IntelScopeEngine()

        # Print collectors
        collectors = engine.list_collectors()
        print(header("=" * 70))
        print(header("  AVAILABLE COLLECTORS"))
        print(header("=" * 70))
        if collectors:
            for c in collectors:
                print(f"  {bold(c['name']):<16} {c['description']}")
                print(f"  {'':<16} {dim('Types: ' + c['supported_types'])}")
                print()
        else:
            print(dim("  No collectors registered."))
            print()

        # Print analyzers
        analyzers = engine.list_analyzers()
        print(header("=" * 70))
        print(header("  AVAILABLE ANALYZERS"))
        print(header("=" * 70))
        if analyzers:
            for a in analyzers:
                print(f"  {bold(a['name']):<16} {a['description']}")
                print()
        else:
            print(dim("  No analyzers registered."))
            print()

        # Print exporters
        exporters = engine.list_exporters()
        print(header("=" * 70))
        print(header("  AVAILABLE EXPORTERS"))
        print(header("=" * 70))
        if exporters:
            for e in exporters:
                print(f"  {bold(e['name']):<16} {e['description']} "
                      f"{dim('(' + e['format_extension'] + ')')}")
                print()
        else:
            print(dim("  No exporters registered."))
            print()

        return 0

    except Exception as exc:
        print(f"[!] Error listing components: {exc}")
        return 1


def main() -> int:
    """Main entry point for the IntelScope CLI.

    Parses command-line arguments, sets up the runtime environment,
    and dispatches to the appropriate subcommand handler.

    Returns:
        Exit code (0 for success, non-zero for errors).
    """
    parser = _build_parser()
    args = parser.parse_args()

    # Handle --no-color globally
    if hasattr(args, "no_color") and args.no_color:
        os.environ["NO_COLOR"] = "1"

    # Dispatch to subcommand handler
    if args.command == "scan":
        return _handle_scan(args)
    elif args.command == "analyze":
        return _handle_analyze(args)
    elif args.command == "report":
        return _handle_report(args)
    elif args.command == "dashboard":
        return _handle_dashboard(args)
    elif args.command == "collectors":
        return _handle_collectors(args)
    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
