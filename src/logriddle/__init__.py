"""Logriddle — Terminal Log Analyzer with Pattern Detection."""

__version__ = "1.0.0"

from .core import analyze_file, LogAnalysis, LogEntry, grok  # noqa: E402

__all__ = ["__version__", "analyze_file", "LogAnalysis", "LogEntry", "grok"]
