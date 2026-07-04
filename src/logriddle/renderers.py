"""
Terminal rendering for Logriddle analysis output.

Produces colorful, structured reports with ASCII bar charts,
timelines, highlighted anomalies, health scores, spike detection,
and log file comparisons.
"""

import re as _re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .core import LogAnalysis, CompareResult

# ── ANSI color codes ─────────────────────────────────────────────────────────

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
CYAN = "\033[96m"
WHITE = "\033[97m"
BG_RED = "\033[41m"
BG_GREEN = "\033[42m"
BG_YELLOW = "\033[43m"

_ANOMALY_RE = _re.compile(
    r"\b(exception|crash|timeout|refused|unreachable|panic|fatal|abort|"
    r"segfault|out of memory|stack trace|oom|killed|denied|overflow|"
    r"corrupt|broken|pipe|reset|not found|permission denied|full|exhausted)\b",
    _re.IGNORECASE,
)

_LEVEL_RE = _re.compile(
    r"\b(DEBUG|INFO|WARNING|WARN|ERROR|ERR|CRITICAL|FATAL|TRACE|NOTICE)\b",
    _re.IGNORECASE,
)


def c(text: str, *codes: str) -> str:
    """Apply ANSI color codes to text."""
    return f"{''.join(codes)}{text}{RESET}"


def strip_ansi(text: str) -> str:
    return _re.sub(r"\033\[[0-9;]*m", "", text)


# ── Bar chart helper ─────────────────────────────────────────────────────────

def make_bar(value: int, max_val: int, width: int = 20) -> str:
    """Create a colored ASCII bar."""
    if max_val == 0:
        return c(" " * width, DIM)
    ratio = value / max_val
    filled = int(ratio * width)
    bar = "\u2588" * filled + "\u2591" * (width - filled)
    if ratio > 0.75:
        return c(bar, RED)
    elif ratio > 0.4:
        return c(bar, YELLOW)
    return c(bar, GREEN)


# ── Renderers ────────────────────────────────────────────────────────────────

SECTION = 68


def render_summary(a: "LogAnalysis"):
    """Print the summary section."""
    print()
    line = "\u2500" * SECTION
    title = "LOGRIDDLE \u2014 Log Analysis Report"
    print(c(f"\u250c{line}\u2510", CYAN))
    pad_left = (SECTION - len(title)) // 2
    pad_right = SECTION - pad_left - len(title)
    print(c("\u2502", CYAN) + " " * pad_left + c(title, BOLD + WHITE) + " " * pad_right + c("\u2502", CYAN))
    print(c(f"\u2514{line}\u2518", CYAN))
    print()

    err_color = RED if a.error_count > 0 else GREEN
    dup_color = GREEN
    if a.total_lines > 0 and (a.total_lines - a.unique_patterns) / a.total_lines > 0.3:
        dup_color = YELLOW

    _kv("Total lines", f"{a.total_lines:,}", err_color)
    _kv("Timestamps parsed", f"{a.parsed_with_ts:,} / {a.total_lines:,}", BLUE)
    if a._time_min and a._time_max:
        _kv("Time range", f"{a._time_min}  \u2192  {a._time_max}", CYAN)
    _kv("Errors found", str(a.error_count), RED if a.error_count > 0 else GREEN)
    _kv("Anomalies found", str(a.anomaly_count), RED if a.anomaly_count > 0 else GREEN)
    _kv("Unique patterns", f"{a.unique_patterns:,}", MAGENTA)

    if a.total_lines > 0:
        dup_rate = (a.total_lines - a.unique_patterns) / a.total_lines * 100
        _kv("Duplication rate", f"{dup_rate:.1f}%", dup_color)


def render_level_breakdown(a: "LogAnalysis"):
    """Print colored bar chart of log levels."""
    if not a.level_counts:
        _subheader("Level Breakdown")
        print(f"    {c('(no standard log levels detected)', DIM)}")
        return

    _subheader("Level Breakdown")
    max_count = max(a.level_counts.values())
    level_colors = {
        "DEBUG": BLUE, "TRACE": DIM, "INFO": GREEN, "NOTICE": CYAN,
        "WARNING": YELLOW, "ERROR": RED, "CRITICAL": RED + BOLD,
        "FATAL": RED + BOLD,
    }
    for level, count in a.level_counts.most_common():
        bar = make_bar(count, max_count)
        pct = count / a.total_lines * 100
        lc = level_colors.get(level, WHITE)
        count_label = f"{count:>7,}"
        print(f"    {c(level.rjust(10), lc)}  {bar}  {c(count_label, WHITE)}  ({pct:5.1f}%)")


def render_patterns(a: "LogAnalysis", top_n: int = 10):
    """Print top recurring log patterns."""
    _subheader(f"Top {top_n} Patterns")
    if not a.pattern_counts:
        print(f"    {c('(no patterns detected)', DIM)}")
        return
    max_count = max(a.pattern_counts.values()) if a.pattern_counts else 0
    for pattern, count in a.pattern_counts.most_common(top_n):
        bar = make_bar(count, max_count)
        pct = count / a.total_lines * 100
        display = pattern[:60] + "\u2026" if len(pattern) > 60 else pattern
        count_label = f"{count:>6,}"
        print(f"    {bar}  {c(count_label, WHITE)}  ({pct:4.1f}%)  {c(display, DIM)}")


def render_timeline(a: "LogAnalysis"):
    """Print hourly timeline bar chart."""
    if not a.hourly_counts:
        _subheader("Hourly Timeline")
        print(f"    {c('(no timestamps parsed)', DIM)}")
        return

    _subheader("Hourly Timeline")
    hours = sorted(a.hourly_counts.keys())
    max_hourly = max(a.hourly_counts.values())

    for hour in hours:
        count = a.hourly_counts[hour]
        bar = make_bar(count, max_hourly)
        ts = hour.strftime("%m-%d %H:%M")
        count_label = f"{count:>6,}"
        print(f"    {c(ts, CYAN)}  {bar}  {c(count_label, WHITE)}")

    # Level distribution across time
    if a.hourly_levels:
        _subheader("Level Trends (hourly)")
        for level in sorted(a.hourly_levels.keys()):
            counts = a.hourly_levels[level]
            total = sum(counts.values())
            total_str = f"{total:,}"
            print(f"    {c(level.rjust(10), CYAN)}  \u25b8 {c(total_str, WHITE)} occurrences")


def render_anomalies(a: "LogAnalysis", limit: int = 15):
    """Print highlighted anomaly lines."""
    anomalies = a.anomaly_lines
    if not anomalies:
        return

    count_str = f"showing first {min(limit, a.anomaly_count)}"
    _subheader(f"Anomalies Detected ({a.anomaly_count} total, {count_str})")

    for line_no, text in anomalies[:limit]:
        highlighted = _ANOMALY_RE.sub(lambda m: c(m.group(0), BG_RED + WHITE + BOLD), text)
        truncated = highlighted[:130]
        ln_label = f"L{line_no}"
        print(f"    {c(ln_label, DIM):>8} {truncated}")
    if a.anomaly_count > limit:
        remaining = f"... and {a.anomaly_count - limit} more"
        print(f"    {c(remaining, DIM)}")


def render_errors(a: "LogAnalysis", limit: int = 10):
    """Print error entries."""
    errors = a.error_lines
    if not errors:
        return

    _subheader(f"Error Entries (showing first {min(limit, len(errors))})")
    for line_no, text in errors[:limit]:
        highlighted = _LEVEL_RE.sub(lambda m: c(m.group(0), RED + BOLD), text)
        cross = "\u2716"
        print(f"    {c(cross, RED)} L{line_no}: {highlighted[:120]}")


# ── Health Score ──────────────────────────────────────────────────────────────

def render_health_score(a: "LogAnalysis", brief: bool = False):
    """Print the log health score with visual gauge."""
    if not brief:
        _subheader("Log Health Score")
    else:
        print()

    score = a.health_score
    label = a.health_label

    # Build a visual gauge: 20 chars, filled █, empty ░
    gauge_width = 20
    filled = int((score / 100) * gauge_width)
    gauge = "\u2588" * filled + "\u2591" * (gauge_width - filled)

    if score >= 80:
        gauge_color = GREEN
        label_color = GREEN + BOLD
    elif score >= 60:
        gauge_color = YELLOW
        label_color = YELLOW
    elif score >= 40:
        gauge_color = MAGENTA
        label_color = MAGENTA + BOLD
    else:
        gauge_color = RED
        label_color = RED + BOLD

    score_str = f"{score}/100"
    indent = "    "
    if brief:
        indent = "  "
    print(f"{indent}{c(gauge, gauge_color)}  {c(score_str, BOLD + WHITE)}  {c(f'[{label}]', label_color)}")


# ── Spike Detection ───────────────────────────────────────────────────────────

def render_spikes(a: "LogAnalysis", brief: bool = False):
    """Print detected volume spikes and error surges."""
    spikes = a.spikes
    if not spikes:
        if brief:
            # In brief mode, only print if there are spikes
            return
        _subheader("Spike Detection")
        print(f"    {c('(no significant spikes or surges detected)', DIM)}")
        return

    if not brief:
        _subheader(f"Spike Detection ({len(spikes)} detected)")
    else:
        print()

    for s in spikes:
        hour_str = s["hour"].strftime("%m-%d %H:%M") if hasattr(s["hour"], "strftime") else str(s["hour"])
        ratio_str = f"{s['ratio']:.1f}\u00d7"

        if s["type"] == "volume_spike":
            icon = "\u26a1"
            type_color = YELLOW + BOLD
        else:
            icon = "\ud83d\udd25"
            type_color = RED + BOLD

        indent = "    " if not brief else "  "
        spike_type = s["type"].replace("_", " ").title()
        print(f'{indent}{c(icon, type_color)} {c(hour_str, CYAN)}  '
              f'{c(str(s["count"]), WHITE)} lines  '
              f'{c(f"({ratio_str} above mean)", DIM)}  '
              f'{c(f"[{spike_type}]", type_color)}')

    if brief:
        print()


# ── Compare Report ───────────────────────────────────────────────────────────

def render_compare_report(cmp: "CompareResult"):
    """Print a side-by-side comparison of two log analyses."""
    line = "\u2500" * SECTION
    title = "LOGRIDDLE \u2014 File Comparison"
    print(c(f"\u250c{line}\u2510", CYAN))
    pad_left = (SECTION - len(title)) // 2
    pad_right = SECTION - pad_left - len(title)
    print(c("\u2502", CYAN) + " " * pad_left + c(title, BOLD + WHITE) + " " * pad_right + c("\u2502", CYAN))
    print(c(f"\u2514{line}\u2518", CYAN))
    print()

    # Overview
    before_path = cmp.before._filepath if hasattr(cmp.before, '_filepath') else 'File A'
    after_path = cmp.after._filepath if hasattr(cmp.after, '_filepath') else 'File B'
    print(f"  {c('Before:', DIM)} {c(before_path, BOLD)}"
          f"  {c(BOLD + '\u2192', WHITE)}  "
          f"{c('After:', DIM)} {c(after_path, BOLD)}")
    print()

    # Key metrics side-by-side
    _subheader("Metrics Comparison")
    _compare_kv("Lines", f"{cmp.before.total_lines:,}", f"{cmp.after.total_lines:,}",
                cmp.volume_delta, fmt="{:+,}")
    _compare_kv("Errors", str(cmp.before.error_count), str(cmp.after.error_count),
                cmp.error_delta, fmt="{:+,}")
    _compare_kv("Anomalies", str(cmp.before.anomaly_count), str(cmp.after.anomaly_count),
                cmp.anomaly_delta, fmt="{:+,}")

    # Health score comparison
    b_color = GREEN if cmp.before.health_score >= 80 else YELLOW if cmp.before.health_score >= 60 else RED
    a_color = GREEN if cmp.after.health_score >= 80 else YELLOW if cmp.after.health_score >= 60 else RED
    delta_str = f"{cmp.health_delta:+d}"
    delta_color = GREEN if cmp.health_delta > 0 else RED if cmp.health_delta < 0 else DIM
    _kv("Health score (before)", str(cmp.before.health_score), b_color)
    _kv("Health score (after)", str(cmp.after.health_score), a_color)
    _kv("Health delta", delta_str, delta_color)
    print()

    # Pattern changes
    if cmp.new_patterns:
        _subheader(f"New Patterns ({len(cmp.new_patterns)})")
        for p in cmp.new_patterns[:10]:
            display = p[:65] + "\u2026" if len(p) > 65 else p
            print(f"    {c('+', GREEN + BOLD)} {c(display, DIM)}")
        if len(cmp.new_patterns) > 10:
            print(f"    {c(f'... and {len(cmp.new_patterns) - 10} more', DIM)}")

    if cmp.resolved_patterns:
        _subheader(f"Resolved Patterns ({len(cmp.resolved_patterns)})")
        for p in cmp.resolved_patterns[:10]:
            display = p[:65] + "\u2026" if len(p) > 65 else p
            print(f"    {c('\u2212', RED + BOLD)} {c(display, DIM)}")
        if len(cmp.resolved_patterns) > 10:
            print(f"    {c(f'... and {len(cmp.resolved_patterns) - 10} more', DIM)}")

    # Top pattern changes
    if cmp.pattern_changes:
        _subheader("Top Pattern Frequency Changes")
        for change in cmp.pattern_changes[:10]:
            delta = change["delta"]
            if delta > 0:
                arrow = c("\u2191", RED)
            else:
                arrow = c("\u2193", GREEN)
            direction = c(f"{delta:+d}", RED if delta > 0 else GREEN)
            display = change["pattern"][:50] + "\u2026" if len(change["pattern"]) > 50 else change["pattern"]
            before_str = f"{change['before']:,}"
            after_str = f"{change['after']:,}"
            print(f"    {arrow} {c(before_str, DIM)} \u2192 "
                  f"{c(after_str, WHITE)}  "
                  f"({direction})  {c(display, DIM)}")

    print()
    verdict = _compare_verdict(cmp)
    print(f"  {c('\u25b8', MAGENTA)} {c('Verdict:', BOLD)} {verdict}")
    print()


def _compare_verdict(cmp) -> str:
    """Generate a human-readable verdict for a comparison."""
    parts = []
    if cmp.health_delta > 10:
        parts.append(f"{c('Health improved significantly', GREEN + BOLD)}")
    elif cmp.health_delta > 0:
        parts.append(f"{c('Health slightly improved', GREEN)}")
    elif cmp.health_delta < -10:
        parts.append(f"{c('Health degraded significantly', RED + BOLD)}")
    elif cmp.health_delta < 0:
        parts.append(f"{c('Health slightly degraded', RED)}")
    else:
        parts.append(f"{c('Health unchanged', DIM)}")

    if cmp.error_delta > 0:
        parts.append(f"{c(f'{cmp.error_delta:+d} new errors', RED)}")
    elif cmp.error_delta < 0:
        parts.append(f"{c(f'{abs(cmp.error_delta)} fewer errors', GREEN)}")

    if len(cmp.new_patterns) > 5:
        parts.append(f"{c(f'{len(cmp.new_patterns)} new patterns appeared', YELLOW)}")

    return " \u2022 ".join(parts) if parts else c("No significant changes detected", DIM)


# ── Helpers ──────────────────────────────────────────────────────────────────

def _subheader(text: str):
    print(f"\n  {c('\u25b8', MAGENTA)} {c(text, BOLD)}")


def _kv(label: str, value, color=WHITE):
    label_colon = label + ":"
    padded = label_colon.ljust(22)
    print(f"    {c(padded, DIM)} {c(value, color)}")


def _compare_kv(label: str, before_val: str, after_val: str, delta, fmt: str = "{:+,}"):
    """Print a before/after comparison line with delta."""
    label_colon = label + ":"
    padded = label_colon.ljust(18)
    delta_str = fmt.format(delta)
    delta_color = GREEN if delta > 0 else RED if delta < 0 else DIM
    print(f"    {c(padded, DIM)} "
          f"{c(before_val, WHITE)}  {c('\u2192', CYAN)}  "
          f"{c(after_val, WHITE)}  "
          f"({c(delta_str, delta_color)})")


def export_html(a, filepath: str, args):
    """Export analysis as a standalone HTML report."""
    import html

    # Build HTML content
    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Logriddle Analysis Report</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 0; padding: 20px; background: #1a1a1a; color: #e0e0e0; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        h1 {{ color: #00d4ff; border-bottom: 2px solid #00d4ff; padding-bottom: 10px; }}
        h2 {{ color: #00ff88; margin-top: 30px; }}
        .summary {{ background: #2a2a2a; padding: 15px; border-radius: 8px; margin: 20px 0; }}
        .summary-item {{ margin: 8px 0; }}
        .label {{ color: #888; display: inline-block; width: 200px; }}
        .value {{ color: #fff; font-weight: bold; }}
        .error {{ color: #ff4444; }}
        .warning {{ color: #ffaa00; }}
        .good {{ color: #44ff44; }}
        .bar {{ background: #333; height: 20px; border-radius: 10px; overflow: hidden; margin: 5px 0; }}
        .bar-fill {{ height: 100%; border-radius: 10px; transition: width 0.3s; }}
        .bar-fill-high {{ background: #ff4444; }}
        .bar-fill-mid {{ background: #ffaa00; }}
        .bar-fill-low {{ background: #44ff44; }}
        .pattern-list, .error-list, .anomaly-list {{ background: #2a2a2a; padding: 15px; border-radius: 8px; margin: 10px 0; }}
        .pattern-item, .error-item, .anomaly-item {{ padding: 8px; border-bottom: 1px solid #333; }}
        .pattern-item:last-child, .error-item:last-child, .anomaly-item:last-child {{ border-bottom: none; }}
        .health-score {{ font-size: 48px; font-weight: bold; text-align: center; margin: 20px 0; }}
        .health-label {{ text-align: center; font-size: 24px; margin-bottom: 20px; }}
        pre {{ background: #1a1a1a; padding: 10px; border-radius: 5px; overflow-x: auto; }}
        .timeline {{ background: #2a2a2a; padding: 15px; border-radius: 8px; margin: 10px 0; }}
        .timeline-bar {{ display: flex; align-items: center; margin: 5px 0; }}
        .timeline-label {{ width: 120px; color: #888; }}
        .timeline-chart {{ flex: 1; margin: 0 10px; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Logriddle Analysis Report</h1>
"""

    # Summary section
    health_class = "good" if a.health_score >= 80 else "warning" if a.health_score >= 60 else "error"
    html_content += f"""
        <div class="summary">
            <div class="health-score {health_class}">{a.health_score}/100</div>
            <div class="health-label {health_class}">{a.health_label}</div>
            <div class="summary-item"><span class="label">Total lines:</span><span class="value">{a.total_lines:,}</span></div>
            <div class="summary-item"><span class="label">Timestamps parsed:</span><span class="value">{a.parsed_with_ts:,} / {a.total_lines:,}</span></div>
"""
    if a._time_min and a._time_max:
        html_content += f"""            <div class="summary-item"><span class="label">Time range:</span><span class="value">{html.escape(str(a._time_min))} -> {html.escape(str(a._time_max))}</span></div>
"""
    html_content += f"""            <div class="summary-item"><span class="label">Errors found:</span><span class="value {'error' if a.error_count > 0 else 'good'}">{a.error_count}</span></div>
            <div class="summary-item"><span class="label">Anomalies found:</span><span class="value {'error' if a.anomaly_count > 0 else 'good'}">{a.anomaly_count}</span></div>
            <div class="summary-item"><span class="label">Unique patterns:</span><span class="value">{a.unique_patterns:,}</span></div>
        </div>
"""

    # Level breakdown
    if a.level_counts:
        html_content += """        <h2>Level Breakdown</h2>
        <div class="pattern-list">
"""
        max_count = max(a.level_counts.values())
        level_colors = {
            "DEBUG": "#4488ff", "TRACE": "#888888", "INFO": "#44ff44", "NOTICE": "#44ffaa",
            "WARNING": "#ffaa00", "ERROR": "#ff4444", "CRITICAL": "#ff4444", "FATAL": "#ff4444"
        }
        for level, count in a.level_counts.most_common():
            pct = count / a.total_lines * 100
            bar_width = int(count / max_count * 100)
            color = level_colors.get(level, "#ffffff")
            html_content += f"""            <div class="pattern-item">
                <span style="color: {color}; font-weight: bold;">{html.escape(level)}</span>
                <div class="bar"><div class="bar-fill" style="width: {bar_width}%; background: {color};"></div></div>
                <span style="color: #fff;">{count:,} ({pct:.1f}%)</span>
            </div>
"""
        html_content += "        </div>\n"

    # Top patterns
    html_content += f"""        <h2>Top {args.top} Patterns</h2>
        <div class="pattern-list">
"""
    for pattern, count in a.pattern_counts.most_common(args.top):
        pct = count / a.total_lines * 100
        display = html.escape(pattern[:80] + "..." if len(pattern) > 80 else pattern)
        html_content += f"""            <div class="pattern-item">
                <span style="color: #fff; font-weight: bold;">{count:,}</span> ({pct:.1f}%) - {display}
            </div>
"""
    html_content += "        </div>\n"

    # Anomalies
    if a.anomaly_lines:
        html_content += f"""        <h2>Anomalies Detected ({len(a.anomaly_lines)} total, showing first {args.anomaly_limit})</h2>
        <div class="anomaly-list">
"""
        for line_no, line in a.anomaly_lines[:args.anomaly_limit]:
            html_content += f"""            <div class="anomaly-item"><span style="color: #ff4444;">L{line_no}</span> {html.escape(line)}</div>
"""
        html_content += "        </div>\n"

    # Errors
    if a.error_lines:
        html_content += f"""        <h2>Error Entries ({len(a.error_lines)} total, showing first {args.error_limit})</h2>
        <div class="error-list">
"""
        for line_no, line in a.error_lines[:args.error_limit]:
            html_content += f"""            <div class="error-item"><span style="color: #ff4444;">L{line_no}</span> {html.escape(line)}</div>
"""
        html_content += "        </div>\n"

    # Close HTML
    html_content += """    </div>
</body>
</html>"""

    # Write to file
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(html_content)