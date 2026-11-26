"""Data models and configuration for Stage 2 deterministic detection."""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Sequence

from logguard.models import AuthEvent, EventType


class Severity(str, Enum):
    """Alert severity levels ordered from lowest to highest impact."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Numeric sort rank (higher means more severe)."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True, slots=True)
class MitreMapping:
    """MITRE ATT&CK technique metadata attached to an alert."""

    technique_id: str
    technique_name: str
    tactic: str

    def to_dict(self) -> dict[str, str]:
        return {
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic": self.tactic,
        }


@dataclass(frozen=True, slots=True)
class AlertEvidence:
    """Structured, non-raw evidence supporting a deterministic alert."""

    event_count: int
    start_time: datetime
    end_time: datetime
    source_ips: list[str]
    usernames: list[str]
    services: list[str]
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_count": self.event_count,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "source_ips": list(self.source_ips),
            "usernames": list(self.usernames),
            "services": list(self.services),
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class Alert:
    """Deterministic security alert ready for triage or reporting."""

    alert_id: str
    rule_name: str
    severity: Severity
    mitre_attack: MitreMapping
    evidence: AlertEvidence
    summary: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize into a structured dict (contains no raw log lines)."""
        return {
            "alert_id": self.alert_id,
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "mitre_attack": self.mitre_attack.to_dict(),
            "evidence": self.evidence.to_dict(),
            "summary": self.summary,
        }


def make_alert_id(
    rule_name: str,
    start_time: datetime,
    source_ips: Sequence[str],
    usernames: Sequence[str],
) -> str:
    """Generate a deterministic short identifier for an alert."""
    payload = "|".join(
        [
            rule_name,
            start_time.isoformat(),
            ",".join(sorted(source_ips)),
            ",".join(sorted(usernames)),
        ]
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:10]
    return f"{rule_name}-{digest}"


@dataclass(slots=True)
class DetectorConfig:
    """Configurable thresholds for all Stage 2 deterministic detection rules."""

    # Brute force: > N failures from a single IP within T minutes
    brute_force_max_failures: int = 5
    brute_force_window_minutes: int = 5

    # Credential stuffing: >= N distinct usernames failed from one IP within T minutes
    stuffing_min_distinct_users: int = 5
    stuffing_window_minutes: int = 15

    # Password spraying:
    # 1) Distributed: >= N distinct IPs failing against one username within T minutes
    spray_min_distinct_ips: int = 4
    spray_window_minutes: int = 60
    # 2) Low-and-slow: >= N distinct usernames from one IP across at least
    #    spray_low_slow_min_span_minutes with low per-user failure counts (<= spray_max_attempts_per_user)
    spray_low_slow_min_users: int = 5
    spray_max_attempts_per_user: int = 2
    spray_low_slow_min_span_minutes: int = 4

    # Compromise indicator: >= N failures from an IP+user followed shortly by a success
    compromise_min_failures: int = 3
    compromise_window_minutes: int = 15
    compromise_max_gap_minutes: int = 2

    # Session gap reset: quiet period longer than this splits separate alerts
    max_alert_gap_minutes: int = 10

    # Off-hours successful login: outside [business_hours_start, business_hours_end)
    business_hours_start: int = 7
    business_hours_end: int = 20
    off_hours_timezone: str = "UTC"
    off_hours_baseline_suppress_ratio: float = 0.30
    off_hours_baseline_min_logins: int = 5

    # Rare source IP successful login per user
    rare_ip_min_user_logins: int = 4
    rare_ip_max_ratio: float = 0.25


@dataclass(slots=True)
class UserBaseline:
    """Per-user historical baseline of successful login IPs and off-hours ratio."""

    user_ip_counts: dict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    user_total_successes: Counter[str] = field(default_factory=Counter)
    user_off_hours_successes: Counter[str] = field(default_factory=Counter)


def build_user_baseline(
    events: Sequence[AuthEvent],
    *,
    config: DetectorConfig | None = None,
) -> UserBaseline:
    """Construct a per-user baseline from successful authentication events."""
    from zoneinfo import ZoneInfo

    cfg = config or DetectorConfig()
    tz = ZoneInfo(cfg.off_hours_timezone)
    baseline = UserBaseline()

    for ev in events:
        if ev.event_type != EventType.SUCCESS:
            continue
        baseline.user_ip_counts[ev.username][ev.source_ip] += 1
        baseline.user_total_successes[ev.username] += 1
        local_hour = ev.timestamp.astimezone(tz).hour
        if local_hour < cfg.business_hours_start or local_hour >= cfg.business_hours_end:
            baseline.user_off_hours_successes[ev.username] += 1

    return baseline
