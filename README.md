#  Logriddle

**Terminal log analyzer with pattern detection & anomaly insights.**

Logriddle parses your log files, detects recurring patterns, groups errors,
visualizes timelines, and highlights anomalies — all right in your terminal.
Zero external dependencies. Python 3.8+.

---

##  Features

- **Pattern Detection** — Normalizes dynamic parts (UUIDs, IPs, numbers, paths) to reveal the true shape of your log messages and find duplicates
- **Anomaly Highlighting** — Automatically flags lines containing crash indicators, stack traces, timeouts, and other red flags
- **Hourly Timeline** — ASCII bar chart showing log volume over time, with per-level breakdown
- **Log Level Breakdown** — Color-coded distribution of DEBUG, INFO, WARNING, ERROR, etc.
- **Multiple Formats** — Full report, errors-only, patterns-only, timeline-only, or JSON output
- **Smart Filtering** — Filter by log level, analyze only the last N lines, or target specific time windows
- **Zero Dependencies** — Just Python 3.8+. No pip install needed to use it.

---

##  Quick Start

### Installation

```bash
pip install logriddle
```

Or run directly from source:

```bash
git clone https://github.com/IndraTensei/logriddle.git
cd logriddle
python -m logriddle your-log-file.log
```

### Basic Usage

```bash
# Full analysis of a log file
logriddle app.log

# Analyze only the last 500 lines
logriddle --tail 500 access.log

# Show only ERROR-level lines
logriddle --level ERROR --format errors syslog

# Export as JSON for further processing
logriddle --format json production.log > report.json

# Show the hourly timeline only
logriddle --format timeline server.log

# Show top 20 recurring patterns
logriddle --top 20 app.log
```

---

##  Command Reference

```
logriddle [OPTIONS] FILE

Options:
  FILE                  Path to the log file(s) to analyze
  -t, --tail N          Analyze only the last N lines
  -l, --level LEVEL     Filter to a specific log level
                        (DEBUG, INFO, WARNING, ERROR, FATAL, CRITICAL, TRACE)
  --top N               Number of top patterns to show (default: 10)
  --anomaly-limit N     Number of anomaly lines to show (default: 15)
  --error-limit N       Number of error entries to show (default: 10)
  --format FORMAT       Output format:
                        report    — Full analysis (default)
                        errors    — Error entries only
                        patterns  — Top patterns only
                        timeline  — Hourly timeline only
                        json      — Machine-readable JSON
  --health              Show the log health score (0-100) only
  --spikes              Detect and display volume spikes and error surges
  --compare             Compare two log files (pass two FILE arguments)
  --fail-under N        Exit with code 1 if health score is below N (0-100)
                        Useful for CI/CD pipelines
  --export-html FILE    Export analysis as a standalone HTML report to FILE
  --no-color            Disable colored output
  -v, --version         Show version
```

---

##  How Pattern Detection Works

Logriddle uses a technique called **log grokking** — it replaces dynamic parts
in each log line with placeholders:

- `User 12345 logged in from 192.168.1.100` → `User <N> logged in from <IP>`
- `Request abc-123-def timed out after 30s` → `Request <UUID> timed out after <N>s`

Lines that normalize to the same pattern are grouped together, so you instantly
see which log messages dominate your output and which are one-off events.

---

##  Python API

```python
from logriddle import analyze_file

analysis = analyze_file("app.log", tail=1000)

print(f"Total lines: {analysis.total_lines}")
print(f"Errors: {analysis.error_count}")
print(f"Anomalies: {analysis.anomaly_count}")
print(f"Unique patterns: {analysis.unique_patterns}")

for level, count in analysis.level_counts.most_common():
    print(f"  {level}: {count}")

for pattern, count in analysis.pattern_counts.most_common(5):
    print(f"  {count:>6,} — {pattern}")
```

---

##  Supported Log Formats

Logriddle auto-detects timestamps in these formats:

- ISO 8601: `2024-01-15T10:30:45`
- Apache/Nginx: `15/Jan/2024:10:30:45`
- Syslog: `Jan 15 10:30:45`
- European: `15-01-2024 10:30:45`

Log levels recognized: `DEBUG`, `INFO`, `NOTICE`, `WARNING`/`WARN`, `ERROR`/`ERR`, `CRITICAL`, `FATAL`, `TRACE`.

---

##  Contributing

Contributions are welcome! Here's how:

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-idea`
3. Make your changes and add tests if applicable
4. Ensure your code runs cleanly: `python -m logriddle sample.log`
5. Commit and push: `git commit -m "Add feature" && git push`
6. Open a Pull Request

---

##  License

This project is licensed under the [MIT License](LICENSE).

---

Made with love by [IndraTensei](https://github.com/IndraTensei)
