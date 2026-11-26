"""Log parsers and format auto-detection for LogGuard."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from logguard.models import ParseResult
from logguard.parsers.linux_auth import LinuxAuthParser
from logguard.parsers.windows_events import WindowsCsvParser, WindowsJsonParser

LogFormat = Literal["auto", "linux", "windows_csv", "windows_json"]


def detect_log_format(content: str, filename: str | None = None) -> Literal["linux", "windows_csv", "windows_json"]:
    """Infer log format from filename extension and content sniff."""
    if filename:
        suffix = Path(filename).suffix.lower()
        if suffix == ".json" or suffix == ".ndjson" or suffix == ".jsonl":
            return "windows_json"
        if suffix == ".csv":
            return "windows_csv"
        if suffix == ".log":
            return "linux"

    sample = content.lstrip("\ufeff \t\r\n")
    if sample.startswith("{") or sample.startswith("["):
        return "windows_json"

    first_line = sample.splitlines()[0] if sample else ""
    if "," in first_line and any(
        token in first_line.lower() for token in ("eventid", "event_id", "timecreated", "targetusername")
    ):
        return "windows_csv"

    return "linux"


def parse_text(
    content: str,
    *,
    log_format: LogFormat = "auto",
    filename: str | None = None,
    default_year: int | None = None,
) -> ParseResult:
    """Parse raw log text using an explicit or auto-detected parser."""
    resolved = detect_log_format(content, filename=filename) if log_format == "auto" else log_format

    if resolved == "linux":
        return LinuxAuthParser(default_year=default_year).parse_text(content)
    if resolved == "windows_csv":
        return WindowsCsvParser().parse_text(content)
    if resolved == "windows_json":
        return WindowsJsonParser().parse_text(content)

    raise ValueError(f"Unsupported log_format: {log_format}")


def parse_file(
    path: str | Path,
    *,
    log_format: LogFormat = "auto",
    default_year: int | None = None,
) -> ParseResult:
    """Read and parse a log file from disk."""
    file_path = Path(path)
    content = file_path.read_text(encoding="utf-8", errors="replace")
    return parse_text(
        content,
        log_format=log_format,
        filename=file_path.name,
        default_year=default_year,
    )


__all__ = [
    "LinuxAuthParser",
    "LogFormat",
    "WindowsCsvParser",
    "WindowsJsonParser",
    "detect_log_format",
    "parse_file",
    "parse_text",
]
