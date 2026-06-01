"""
Terminal rendering for Logriddle analysis output.

Produces colorful, structured reports with ASCII bar charts,
timelines, and highlighted anomalies.
"""

import re as _re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .core import LogAnalysis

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
    bar = "█" * filled + "░" * (width - filled)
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
    line = "─" * SECTION
    title = "LOGRIDDLE — Log Analysis Report"
    print(c(f"┌{line}┐", CYAN))
    pad_left = (SECTION - len(title)) // 2
    pad_right = SECTION - pad_left - len(title)
    print(c("│", CYAN) + " " * pad_left + c(title, BOLD + WHITE) + " " * pad_right + c("│", CYAN))
    print(c(f"└{line}┘", CYAN))
    print()

    err_color = RED if a.error_count > 0 else GREEN
    dup_color = GREEN
    if a.total_lines > 0 and (a.total_lines - a.unique_patterns) / a.total_lines > 0.3:
        dup_color = YELLOW

    _kv("Total lines", f"{a.total_lines:,}", err_color)
    _kv("Timestamps parsed", f"{a.parsed_with_ts:,} / {a.total_lines:,}", BLUE)
    if a._time_min and a._time_max:
        _kv("Time range", f"{a._time_min}  →  {a._time_max}", CYAN)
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
    max_count = max(a.pattern_counts.values()) if a.pattern_counts else 0
    for pattern, count in a.pattern_counts.most_common(top_n):
        bar = make_bar(count, max_count)
        pct = count / a.total_lines * 100
        display = pattern[:60] + "…" if len(pattern) > 60 else pattern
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
            print(f"    {c(level.rjust(10), CYAN)}  ▸ {c(total_str, WHITE)} occurrences")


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
        print(f"    {c('✖', RED)} L{line_no}: {highlighted[:120]}")


# ── Helpers ──────────────────────────────────────────────────────────────────

def _subheader(text: str):
    print(f"\n  {c('▸', MAGENTA)} {c(text, BOLD)}")


def _kv(label: str, value, color=WHITE):
    label_colon = label + ":"
    padded = label_colon.ljust(22)
    print(f"    {c(padded, DIM)} {c(value, color)}")
