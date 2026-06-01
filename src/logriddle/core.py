"""
Core parsing and analysis engine for Logriddle.

Handles timestamp extraction, log level detection, pattern grokking,
and aggregates statistics across log entries.
"""

import re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Optional


# ── Timestamp formats we can extract ─────────────────────────────────────────

TIMESTAMP_PATTERNS = [
    # ISO 8601: 2024-01-15T10:30:45, 2024-01-15 10:30:45, with optional tz
    (re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?"),
     "%Y-%m-%dT%H:%M:%S"),
    # Apache/Nginx: 15/Jan/2024:10:30:45
    (re.compile(r"^\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}"),
     "%d/%b/%Y:%H:%M:%S"),
    # Syslog: Jan 15 10:30:45
    (re.compile(r"^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"),
     "%b %d %H:%M:%S"),
    # European date: 15-01-2024 10:30:45
    (re.compile(r"^\d{2}-\d{2}-\d{4}\s+\d{2}:\d{2}:\d{2}"),
     "%d-%m-%Y %H:%M:%S"),
]

# Regex to find standard log levels in a line
LEVEL_RE = re.compile(
    r"\b(DEBUG|INFO|WARNING|WARN|ERROR|ERR|CRITICAL|FATAL|TRACE|NOTICE)\b",
    re.IGNORECASE,
)

ANOMALY_RE = re.compile(
    r"\b(exception|crash|timeout|refused|unreachable|panic|fatal|abort|"
    r"segfault|out of memory|stack trace|oom|killed|denied|overflow|"
    r"corrupt|broken|broken pipe|reset by peer|connection reset|refused|"
    r"not found|permission denied|disk full|exhausted)\b",
    re.IGNORECASE,
)


class LogEntry:
    """Represents a single parsed log line."""

    __slots__ = ("raw", "line_no", "timestamp", "level", "message")

    def __init__(self, raw: str, line_no: int):
        self.raw: str = raw.rstrip("\n")
        self.line_no: int = line_no
        self.timestamp: Optional[datetime] = None
        self.level: Optional[str] = None
        self.message: str = self.raw
        self._parse()

    def _parse(self):
        # Try to extract timestamp from the beginning of the line
        for pattern, fmt in TIMESTAMP_PATTERNS:
            m = pattern.match(self.raw)
            if m:
                ts_str = m.group(0)
                # For ISO-like formats, normalize space to T for strptime
                if "T" in fmt and " " in ts_str and "T" not in ts_str:
                    ts_str = ts_str.replace(" ", "T", 1)
                try:
                    # Truncate before timezone suffix (+00:00, .123, Z) for strptime
                    core = ts_str.split("+")[0].split("Z")[0].split(".")[0]
                    self.timestamp = datetime.strptime(core, fmt)
                    self.message = self.raw[m.end():].strip()
                    break
                except ValueError:
                    pass

        # Extract log level
        level_match = LEVEL_RE.search(self.raw)
        if level_match:
            level = level_match.group(1).upper()
            # Normalize aliases
            if level == "WARN":
                level = "WARNING"
            elif level == "ERR":
                level = "ERROR"
            self.level = level

    @property
    def is_anomaly(self) -> bool:
        return bool(ANOMALY_RE.search(self.raw))

    @property
    def is_error(self) -> bool:
        return self.level in ("ERROR", "FATAL", "CRITICAL")


# ── Pattern grokking ─────────────────────────────────────────────────────────
# Normalize dynamic parts of log lines to discover repeated patterns.

_GROKKING_REPLACEMENTS = [
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<UUID>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<HEX>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?\b"), "<TS>"),
    (re.compile(r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"), "<TS>"),
    (re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"), "<EMAIL>"),
    (re.compile(r"'[^']*'"), "'<S>'"),
    (re.compile(r'"[^"]*"'), '"<S>"'),
    (re.compile(r"/(?:[^\s,;:\"'<>|*?\\]+/)*[^\s,;:\"'<>|*?\\]+"), "<PATH>"),
    (re.compile(r"\b\d+\b"), "<N>"),
]


def grok(line: str) -> str:
    """Normalize a log line into a pattern template."""
    result = line
    for pattern, replacement in _GROKKING_REPLACEMENTS:
        result = pattern.sub(replacement, result)
    return result


# ── Analysis aggregation ─────────────────────────────────────────────────────

class LogAnalysis:
    """Aggregates statistics over parsed log entries."""

    def __init__(self):
        self.entries: list[LogEntry] = []
        self.level_counts: Counter = Counter()
        self.pattern_counts: Counter = Counter()
        self.source_counts: Counter = Counter()
        self.hourly_counts: Counter = Counter()
        self.hourly_levels: dict[str, Counter] = defaultdict(Counter)
        self._time_min: Optional[datetime] = None
        self._time_max: Optional[datetime] = None

    def add_entry(self, entry: LogEntry):
        self.entries.append(entry)

        if entry.level:
            self.level_counts[entry.level] += 1

        if entry.timestamp:
            hour_key = entry.timestamp.replace(minute=0, second=0, microsecond=0)
            self.hourly_counts[hour_key] += 1
            if entry.level:
                self.hourly_levels[entry.level][hour_key] += 1

            if self._time_min is None or entry.timestamp < self._time_min:
                self._time_min = entry.timestamp
            if self._time_max is None or entry.timestamp > self._time_max:
                self._time_max = entry.timestamp

        fingerprint = grok(entry.raw)
        self.pattern_counts[fingerprint] += 1

    @property
    def total_lines(self) -> int:
        return len(self.entries)

    @property
    def parsed_with_ts(self) -> int:
        return sum(1 for e in self.entries if e.timestamp is not None)

    @property
    def error_count(self) -> int:
        return sum(1 for e in self.entries if e.is_error)

    @property
    def anomaly_count(self) -> int:
        return sum(1 for e in self.entries if e.is_anomaly)

    @property
    def unique_patterns(self) -> int:
        return len(self.pattern_counts)

    @property
    def anomaly_lines(self) -> list[tuple[int, str]]:
        return [(e.line_no, e.raw) for e in self.entries if e.is_anomaly]

    @property
    def error_lines(self) -> list[tuple[int, str]]:
        return [(e.line_no, e.raw) for e in self.entries if e.is_error]


def analyze_file(filepath: str, tail: Optional[int] = None, level_filter: Optional[str] = None) -> LogAnalysis:
    """Read a log file and return a LogAnalysis object."""
    from pathlib import Path
    p = Path(filepath)
    if not p.exists():
        raise FileNotFoundError(f"Log file not found: {filepath}")

    lines = p.read_text(errors="replace").splitlines()
    if tail and tail > 0:
        lines = lines[-tail:]

    analysis = LogAnalysis()
    for i, line in enumerate(lines, 1):
        entry = LogEntry(line, i)
        if level_filter and entry.level and entry.level != level_filter.upper():
            continue
        analysis.add_entry(entry)

    return analysis
