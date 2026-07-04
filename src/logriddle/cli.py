#!/usr/bin/env python3
"""
Logriddle — Terminal Log Analyzer with Pattern Detection & Anomaly Insights.

Parses log files, detects patterns, groups errors, visualizes timelines,
highlights anomalies, computes health scores, detects spikes, and compares
log files — right in your terminal. Zero external dependencies.
"""

import argparse
import json
import sys

from .core import analyze_file, compare_files, LogAnalysis
from .renderers import (
    render_summary, render_level_breakdown, render_patterns,
    render_timeline, render_anomalies, render_errors,
    render_health_score, render_spikes, render_compare_report,
    RESET, BOLD, DIM, RED, GREEN, YELLOW, BLUE, MAGENTA, CYAN, WHITE, BG_RED,
)
from . import __version__


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logriddle",
        description="\U0001f50d Logriddle — Terminal log analyzer with pattern detection & anomaly insights",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  logriddle app.log                              # Full analysis report
  logriddle --tail 500 access.log                # Last 500 lines
  logriddle --level ERROR syslog                 # Filter to ERROR only
  logriddle --format errors production.log       # Show errors only
  logriddle --format json app.log                # JSON output
  logriddle --format timeline server.log         # Timeline only
  logriddle --no-color app.log                  # Plain text output
  logriddle --health app.log                    # Show health score
  logriddle --spikes app.log                   # Show spike/error-surge detection
  logriddle --compare before.log after.log      # Compare two log files
""",
    )
    # Positional: one file (normal mode) or two files (compare mode)
    p.add_argument("files", nargs="+", metavar="FILE",
                   help="Path(s) to log file(s). Pass one for analysis, two for --compare.")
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
    # New flags
    p.add_argument("--health", action="store_true",
                   help="Show the log health score (0-100) and interpretation")
    p.add_argument("--spikes", action="store_true",
                   help="Detect and display volume spikes and error surges")
    p.add_argument("--compare", action="store_true",
                   help="Compare two log files (pass two FILE arguments)")
    p.add_argument("--fail-under", type=int, metavar="N",
                   help="Exit with code 1 if health score is below N (0-100). Useful for CI/CD.")
    p.add_argument("--export-html", type=str, metavar="FILE",
                   help="Export analysis as a standalone HTML report to FILE")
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

    # ── Compare mode ─────────────────────────────────────────────────────────

    if args.compare or len(args.files) == 2:
        if len(args.files) < 2:
            print(f"{RED}Error: --compare requires two log files.{RESET}", file=sys.stderr)
            sys.exit(1)

        before_path, after_path = args.files[0], args.files[1]
        try:
            comparison = compare_files(before_path, after_path, tail=args.tail)
        except FileNotFoundError as exc:
            print(f"{RED}Error: {exc}{RESET}", file=sys.stderr)
            sys.exit(1)

        if args.format == "json":
            data = _compare_to_json(comparison)
            print(json.dumps(data, indent=2, default=str))
            return

        render_compare_report(comparison)
        print()
        return

    # ── Single-file analysis ────────────────────────────────────────────────

    if len(args.files) > 1:
        print(f"{YELLOW}Warning: multiple files given, analyzing only the first: {args.files[0]}{RESET}", file=sys.stderr)

    filepath = args.files[0]

    try:
        analysis = analyze_file(filepath, tail=args.tail, level_filter=args.level)
    except FileNotFoundError as exc:
        print(f"{RED}Error: {exc}{RESET}", file=sys.stderr)
        sys.exit(1)

    # Health-only mode
    if args.health:
        render_health_score(analysis)
        print()
        return

    # Spikes-only mode
    if args.spikes:
        render_spikes(analysis)
        print()
        return

    # JSON output
    if args.format == "json":
        data = _analysis_to_json(analysis, args)
        print(json.dumps(data, indent=2, default=str))
        return

    # Format-specific modes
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
    render_health_score(analysis, brief=True)
    render_level_breakdown(analysis)
    render_patterns(analysis, top_n=args.top)
    render_timeline(analysis)
    render_spikes(analysis, brief=True)
    render_anomalies(analysis, limit=args.anomaly_limit)
    render_errors(analysis, limit=args.error_limit)
    print()
    print(f"  {GREEN}\u2713{RESET} Analysis complete.")
    print()

    # HTML export
    if args.export_html:
        from .renderers import export_html
        export_html(analysis, args.export_html, args)
        print(f"  {GREEN}HTML report exported to: {args.export_html}{RESET}")
        print()

    # CI/CD fail-under check
    if args.fail_under is not None:
        if analysis.health_score < args.fail_under:
            print(f"  {RED}Health score {analysis.health_score} is below threshold {args.fail_under}. Exiting with code 1.{RESET}")
            sys.exit(1)
        else:
            print(f"  {GREEN}Health score {analysis.health_score} meets threshold {args.fail_under}.{RESET}")
            print()


# ── JSON helpers ─────────────────────────────────────────────────────────────

def _analysis_to_json(a: LogAnalysis, args) -> dict:
    return {
        "total_lines": a.total_lines,
        "parsed_timestamps": a.parsed_with_ts,
        "error_count": a.error_count,
        "anomaly_count": a.anomaly_count,
        "unique_patterns": a.unique_patterns,
        "health_score": a.health_score,
        "health_label": a.health_label,
        "level_breakdown": dict(a.level_counts),
        "top_patterns": [
            {"pattern": p, "count": c}
            for p, c in a.pattern_counts.most_common(args.top)
        ],
        "error_lines": [
            {"line": ln, "text": t}
            for ln, t in a.error_lines[:args.error_limit]
        ],
        "anomaly_lines": [
            {"line": ln, "text": t}
            for ln, t in a.anomaly_lines[:args.anomaly_limit]
        ],
        "spikes": [
            {"hour": s["hour"], "count": s["count"], "type": s["type"], "ratio": round(s["ratio"], 2)}
            for s in a.spikes
        ],
    }


def _compare_to_json(c) -> dict:
    return {
        "before": {
            "total_lines": c.before.total_lines,
            "error_count": c.before.error_count,
            "anomaly_count": c.before.anomaly_count,
            "health_score": c.before.health_score,
            "health_label": c.before.health_label,
        },
        "after": {
            "total_lines": c.after.total_lines,
            "error_count": c.after.error_count,
            "anomaly_count": c.after.anomaly_count,
            "health_score": c.after.health_score,
            "health_label": c.after.health_label,
        },
        "deltas": {
            "error_delta": c.error_delta,
            "anomaly_delta": c.anomaly_delta,
            "volume_delta": c.volume_delta,
            "health_delta": c.health_delta,
        },
        "new_patterns": c.new_patterns[:10],
        "resolved_patterns": c.resolved_patterns[:10],
        "top_pattern_changes": c.pattern_changes[:10],
    }


if __name__ == "__main__":
    main()
