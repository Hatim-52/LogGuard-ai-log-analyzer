"""Core normalized data models for LogGuard."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

import pandas as pd


class EventType(str, Enum):
    """Normalized authentication outcome."""

    SUCCESS = "success"
    FAILURE = "failure"


@dataclass(frozen=True, slots=True)
class AuthEvent:
    """Normalized authentication log event across Linux and Windows sources."""

    timestamp: datetime
    source_ip: str
    username: str
    event_type: EventType
    service: str
    raw_line: str

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None:
            raise ValueError("AuthEvent.timestamp must be timezone-aware (UTC)")
        if self.timestamp.utcoffset() != timezone.utc.utcoffset(None):
            object.__setattr__(self, "timestamp", self.timestamp.astimezone(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        """Serialize the event into a plain dictionary with ISO-8601 UTC timestamp."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "source_ip": self.source_ip,
            "username": self.username,
            "event_type": self.event_type.value,
            "service": self.service,
            "raw_line": self.raw_line,
        }


EVENT_COLUMNS = [
    "timestamp",
    "source_ip",
    "username",
    "event_type",
    "service",
    "raw_line",
]


@dataclass(slots=True)
class ParseResult:
    """Container for parsed authentication events and skipped-line diagnostics."""

    events: list[AuthEvent] = field(default_factory=list)
    total_lines: int = 0
    skipped_count: int = 0
    skipped_reasons: dict[str, int] = field(default_factory=dict)

    @property
    def parsed_count(self) -> int:
        """Number of successfully normalized authentication events."""
        return len(self.events)

    def record_skip(self, reason: str) -> None:
        """Increment skipped counters for a single malformed or irrelevant line/record."""
        self.skipped_count += 1
        self.skipped_reasons[reason] = self.skipped_reasons.get(reason, 0) + 1

    def merge(self, other: ParseResult) -> ParseResult:
        """Combine two ParseResult objects into a new ParseResult."""
        merged_reasons = Counter(self.skipped_reasons) + Counter(other.skipped_reasons)
        return ParseResult(
            events=[*self.events, *other.events],
            total_lines=self.total_lines + other.total_lines,
            skipped_count=self.skipped_count + other.skipped_count,
            skipped_reasons=dict(merged_reasons),
        )

    def to_dataframe(self) -> pd.DataFrame:
        """Convert normalized events into a pandas DataFrame with fixed columns."""
        if not self.events:
            return pd.DataFrame(columns=EVENT_COLUMNS)
        rows = [
            {
                "timestamp": ev.timestamp,
                "source_ip": ev.source_ip,
                "username": ev.username,
                "event_type": ev.event_type.value,
                "service": ev.service,
                "raw_line": ev.raw_line,
            }
            for ev in self.events
        ]
        df = pd.DataFrame(rows, columns=EVENT_COLUMNS)
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
        return df
