"""Logriddle — Terminal Log Analyzer with Pattern Detection."""

__version__ = "1.1.0"

from .core import analyze_file, compare_files, LogAnalysis, CompareResult, LogEntry, grok  # noqa: E402

__all__ = ["__version__", "analyze_file", "compare_files", "LogAnalysis", "CompareResult", "LogEntry", "grok"]