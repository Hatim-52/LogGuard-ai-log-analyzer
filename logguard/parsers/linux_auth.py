"""Parser for Linux auth.log (OpenSSH authentication events)."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Iterable

from logguard.models import AuthEvent, EventType, ParseResult
from logguard.parsers.base import normalize_ip, parse_timestamp_utc

# Matches both traditional syslog timestamps ("Nov 25 11:30:01") and ISO-8601 ("2026-11-25T11:30:01+00:00")
_SYSLOG_LINE_RE = re.compile(
    r"^(?P<timestamp>"
    r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"|(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r")\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[A-Za-z0-9_.\-/]+?)(?:\[\d+\])?:\s*"
    r"(?P<message>.+)$"
)

_SSH_ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?:password|publickey|keyboard-interactive(?:/pam)?)\s+"
    r"for\s+(?P<user>.+?)\s+from\s+(?P<ip>\S+)(?:\s+port\s+\d+)?(?:\s|$)"
)

_SSH_FAILED_PASSWORD_RE = re.compile(
    r"^Failed\s+password\s+for\s+(?:invalid\s+user\s+)?(?P<user>.+?)\s+"
    r"from\s+(?P<ip>\S+)(?:\s+port\s+\d+)?(?:\s|$)"
)

_SSH_INVALID_USER_RE = re.compile(
    r"^Invalid\s+user\s+(?P<user>.+?)\s+from\s+(?P<ip>\S+)(?:\s+port\s+\d+)?(?:\s|$)"
)

_SSH_PROCESSES = {"sshd", "sshd-session"}


class LinuxAuthParser:
    """Parse OpenSSH events from Linux /var/log/auth.log or /var/log/secure."""

    def __init__(self, *, default_year: int | None = None) -> None:
        self.default_year = (
            default_year if default_year is not None else datetime.now(timezone.utc).year
        )

    def parse_text(self, content: str) -> ParseResult:
        """Parse multi-line auth.log text into normalized AuthEvents."""
        return self.parse_lines(content.splitlines())

    def parse_lines(self, lines: Iterable[str]) -> ParseResult:
        """Parse an iterable of auth.log lines without crashing on malformed input."""
        result = ParseResult()

        for raw_line in lines:
            result.total_lines += 1
            line = raw_line.rstrip("\r\n")
            if not line.strip():
                result.record_skip("empty_line")
                continue

            header_match = _SYSLOG_LINE_RE.match(line)
            if not header_match:
                result.record_skip("malformed_syslog_header")
                continue

            ts = parse_timestamp_utc(
                header_match.group("timestamp"),
                default_year=self.default_year,
            )
            if ts is None:
                result.record_skip("invalid_timestamp")
                continue

            process = header_match.group("process").rsplit("/", 1)[-1]
            if process not in _SSH_PROCESSES:
                result.record_skip("non_ssh_process")
                continue

            message = header_match.group("message").strip()
            event = self._parse_ssh_message(
                message=message,
                timestamp=ts,
                raw_line=line,
                result=result,
            )
            if event is not None:
                result.events.append(event)

        return result

    def _parse_ssh_message(
        self,
        *,
        message: str,
        timestamp: datetime,
        raw_line: str,
        result: ParseResult,
    ) -> AuthEvent | None:
        match: re.Match[str] | None = None
        event_type: EventType | None = None

        if match := _SSH_ACCEPTED_RE.match(message):
            event_type = EventType.SUCCESS
        elif match := _SSH_FAILED_PASSWORD_RE.match(message):
            event_type = EventType.FAILURE
        elif match := _SSH_INVALID_USER_RE.match(message):
            event_type = EventType.FAILURE
        else:
            result.record_skip("unmatched_ssh_message")
            return None

        username = match.group("user").strip()
        if not username:
            result.record_skip("missing_username")
            return None

        source_ip = normalize_ip(match.group("ip"))
        if source_ip is None:
            result.record_skip("invalid_ip")
            return None

        return AuthEvent(
            timestamp=timestamp,
            source_ip=source_ip,
            username=username,
            event_type=event_type,
            service="ssh",
            raw_line=raw_line,
        )
