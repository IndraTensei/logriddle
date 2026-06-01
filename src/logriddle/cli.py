#!/usr/bin/env python3
"""
Logriddle — Terminal Log Analyzer with Pattern Detection & Anomaly Insights.

Parses log files, detects patterns, groups errors, visualizes timelines,
and highlights anomalies right in your terminal. Zero external dependencies.
"""

import argparse
import json
import sys

from .core import analyze_file
from .renderers import (
    render_summary, render_level_breakdown, render_patterns,
    render_timeline, render_anomalies, render_errors,
    RESET, BOLD, DIM, RED, GREEN, YELLOW, BLUE, MAGENTA, CYAN, WHITE, BG_RED,
)
from . import __version__


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logriddle",
        description="🔍 Logriddle — Terminal log analyzer with pattern detection & anomaly insights",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  logriddle app.log                            # Full analysis report
  logriddle --tail 500 access.log              # Last 500 lines
  logriddle --level ERROR syslog               # Filter to ERROR only
  logriddle --format errors production.log     # Show errors only
  logriddle --format json app.log              # JSON output
  logriddle --format timeline server.log       # Timeline only
  logriddle --no-color app.log                 # Plain text output
""",
    )
    p.add_argument("file", help="Path to the log file to analyze")
    p.add_argument("-t", "--tail", type=int, metavar="N",
                   help="Analyze only the last N lines")
    p.add_argument("-l", "--level",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR", "FATAL", "CRITICAL", "TRACE"],
                   help="Filter to a specific log level")
    p.add_argument("--top", type=int, default=10, metavar="N",
                   help="Number of top patterns to show (default: 10)")
    p.add_argument("--anomaly-limit", type=int, default=15, metavar="N",
                   help="Number of anomaly lines to show (default: 15)")
    p.add_argument("--error-limit", type=int, default=10, metavar="N",
                   help="Number of error entries to show (default: 10)")
    p.add_argument("--format", choices=["report", "errors", "patterns", "timeline", "json"],
                   default="report", help="Output format (default: report)")
    p.add_argument("--no-color", action="store_true", help="Disable colored output")
    p.add_argument("-v", "--version", action="version", version=f"logriddle {__version__}")
    return p


def _strip_colors():
    """Disable all color codes globally."""
    import logriddle.renderers as r
    for name in ("RESET", "BOLD", "DIM", "RED", "GREEN", "YELLOW", "BLUE",
                 "MAGENTA", "CYAN", "WHITE", "BG_RED"):
        setattr(r, name, "")


def main():
    parser = _build_parser()
    args = parser.parse_args()

    if args.no_color:
        _strip_colors()

    try:
        analysis = analyze_file(args.file, tail=args.tail, level_filter=args.level)
    except FileNotFoundError as exc:
        print(f"{RED}Error: {exc}{RESET}", file=sys.stderr)
        sys.exit(1)

    if args.format == "json":
        data = {
            "total_lines": analysis.total_lines,
            "parsed_timestamps": analysis.parsed_with_ts,
            "error_count": analysis.error_count,
            "anomaly_count": analysis.anomaly_count,
            "unique_patterns": analysis.unique_patterns,
            "level_breakdown": dict(analysis.level_counts),
            "top_patterns": [
                {"pattern": p, "count": c}
                for p, c in analysis.pattern_counts.most_common(args.top)
            ],
            "error_lines": [
                {"line": ln, "text": t}
                for ln, t in analysis.error_lines[:args.error_limit]
            ],
            "anomaly_lines": [
                {"line": ln, "text": t}
                for ln, t in analysis.anomaly_lines[:args.anomaly_limit]
            ],
        }
        print(json.dumps(data, indent=2, default=str))
        return

    if args.format == "errors":
        render_errors(analysis, limit=args.error_limit)
        print()
        return

    if args.format == "patterns":
        render_patterns(analysis, top_n=args.top)
        print()
        return

    if args.format == "timeline":
        render_timeline(analysis)
        print()
        return

    # Full report mode
    render_summary(analysis)
    render_level_breakdown(analysis)
    render_patterns(analysis, top_n=args.top)
    render_timeline(analysis)
    render_anomalies(analysis, limit=args.anomaly_limit)
    render_errors(analysis, limit=args.error_limit)
    print()
    print(f"  {GREEN}✓{RESET} Analysis complete.")
    print()


if __name__ == "__main__":
    main()
