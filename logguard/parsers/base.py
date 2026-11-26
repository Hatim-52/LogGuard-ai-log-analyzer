"""Shared parsing and normalization helpers."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Protocol

from dateutil import parser as dateutil_parser

from logguard.models import ParseResult


class LogParser(Protocol):
    """Protocol implemented by all LogGuard format parsers."""

    def parse_text(self, content: str) -> ParseResult:
        """Parse raw log text into normalized AuthEvent records."""
        ...


def normalize_ip(ip_str: str | None) -> str | None:
    """Validate and canonicalize an IPv4 or IPv6 address; return None if invalid."""
    if not ip_str:
        return None
    candidate = ip_str.strip()
    if not candidate or candidate in {"-", "::", "LOCAL"}:
        return None
    # Strip IPv6 zone index if present (e.g. fe80::1%eth0)
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def parse_timestamp_utc(
    ts_str: str | None,
    *,
    default_year: int | None = None,
) -> datetime | None:
    """Parse ISO-8601, syslog, or common Windows timestamps into UTC-aware datetime.

    Returns None when the string cannot be parsed cleanly.
    """
    if not ts_str:
        return None
    text = ts_str.strip()
    if not text:
        return None

    # Fast path for ISO-8601 timestamps (handles trailing 'Z' in Python 3.11+)
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    # Syslog RFC 3164 format without year: "Nov 25 11:30:01" or "Nov  5 09:05:01"
    year = default_year if default_year is not None else datetime.now(timezone.utc).year
    collapsed = " ".join(text.split())
    try:
        dt = datetime.strptime(f"{year} {collapsed}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    # Fallback for Windows Event Viewer exports (e.g. "11/25/2026 11:30:01 AM")
    try:
        dt = dateutil_parser.parse(text, fuzzy=False)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (ValueError, OverflowError, TypeError):
        return None
