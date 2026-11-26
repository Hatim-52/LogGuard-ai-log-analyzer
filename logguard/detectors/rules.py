"""Deterministic detection rules for authentication log events."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta
from typing import Sequence
from zoneinfo import ZoneInfo

from logguard.detectors.models import (
    Alert,
    AlertEvidence,
    DetectorConfig,
    MitreMapping,
    Severity,
    UserBaseline,
    build_user_baseline,
    make_alert_id,
)
from logguard.models import AuthEvent, EventType

_MITRE_BRUTE_FORCE = MitreMapping(
    technique_id="T1110.001",
    technique_name="Brute Force: Password Guessing",
    tactic="Credential Access",
)
_MITRE_CREDENTIAL_STUFFING = MitreMapping(
    technique_id="T1110.004",
    technique_name="Brute Force: Credential Stuffing",
    tactic="Credential Access",
)
_MITRE_PASSWORD_SPRAYING = MitreMapping(
    technique_id="T1110.003",
    technique_name="Brute Force: Password Spraying",
    tactic="Credential Access",
)
_MITRE_COMPROMISE = MitreMapping(
    technique_id="T1110",
    technique_name="Brute Force (Followed by Valid Account Access)",
    tactic="Credential Access",
)
_MITRE_VALID_ACCOUNTS = MitreMapping(
    technique_id="T1078",
    technique_name="Valid Accounts",
    tactic="Initial Access",
)


def _merge_bursts(
    trigger_spans: list[tuple[int, int]],
    events: list[AuthEvent],
    window: timedelta,
) -> list[list[AuthEvent]]:
    """Coalesce overlapping or adjacent triggering index ranges into distinct incidents."""
    if not trigger_spans:
        return []
    merged: list[list[int]] = [[trigger_spans[0][0], trigger_spans[0][1]]]
    for start_idx, end_idx in trigger_spans[1:]:
        prev_start, prev_end = merged[-1]
        if (
            start_idx <= prev_end
            or events[start_idx].timestamp - events[prev_end].timestamp <= window
        ):
            merged[-1][1] = max(prev_end, end_idx)
        else:
            merged.append([start_idx, end_idx])
    return [events[s : e + 1] for s, e in merged]


def detect_brute_force(
    events: Sequence[AuthEvent],
    config: DetectorConfig,
) -> list[Alert]:
    """Detect >N failures from a single IP within a T-minute sliding window."""
    failures_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for ev in events:
        if ev.event_type == EventType.FAILURE:
            failures_by_ip[ev.source_ip].append(ev)

    window = timedelta(minutes=config.brute_force_window_minutes)
    max_gap = timedelta(minutes=config.max_alert_gap_minutes)
    merge_gap = min(window, max_gap)
    alerts: list[Alert] = []

    for ip, ip_events in sorted(failures_by_ip.items()):
        ip_events.sort(key=lambda e: e.timestamp)
        spans: list[tuple[int, int]] = []
        left = 0
        for right, ev in enumerate(ip_events):
            if right > 0 and ev.timestamp - ip_events[right - 1].timestamp > max_gap:
                left = right
            while ev.timestamp - ip_events[left].timestamp > window:
                left += 1
            if (right - left + 1) > config.brute_force_max_failures:
                spans.append((left, right))

        for burst in _merge_bursts(spans, ip_events, merge_gap):
            users = sorted({e.username for e in burst})
            services = sorted({e.service for e in burst})
            start_ts = burst[0].timestamp
            end_ts = burst[-1].timestamp
            alerts.append(
                Alert(
                    alert_id=make_alert_id("brute_force", start_ts, [ip], users),
                    rule_name="brute_force",
                    severity=Severity.HIGH,
                    mitre_attack=_MITRE_BRUTE_FORCE,
                    evidence=AlertEvidence(
                        event_count=len(burst),
                        start_time=start_ts,
                        end_time=end_ts,
                        source_ips=[ip],
                        usernames=users,
                        services=services,
                        details={
                            "threshold_gt": config.brute_force_max_failures,
                            "window_minutes": config.brute_force_window_minutes,
                        },
                    ),
                    summary=(
                        f"{len(burst)} failed logins from {ip} within "
                        f"{config.brute_force_window_minutes}m window "
                        f"(threshold > {config.brute_force_max_failures})"
                    ),
                )
            )

    return alerts


def detect_credential_stuffing(
    events: Sequence[AuthEvent],
    config: DetectorConfig,
) -> list[Alert]:
    """Detect one IP failing across many distinct usernames in a short window."""
    failures_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for ev in events:
        if ev.event_type == EventType.FAILURE:
            failures_by_ip[ev.source_ip].append(ev)

    window = timedelta(minutes=config.stuffing_window_minutes)
    max_gap = timedelta(minutes=config.max_alert_gap_minutes)
    merge_gap = min(window, max_gap)
    alerts: list[Alert] = []

    for ip, ip_events in sorted(failures_by_ip.items()):
        ip_events.sort(key=lambda e: e.timestamp)
        spans: list[tuple[int, int]] = []
        user_counts: Counter[str] = Counter()
        left = 0

        for right, ev in enumerate(ip_events):
            if right > 0 and ev.timestamp - ip_events[right - 1].timestamp > max_gap:
                left = right
                user_counts.clear()
            user_counts[ev.username] += 1
            while ev.timestamp - ip_events[left].timestamp > window:
                left_user = ip_events[left].username
                user_counts[left_user] -= 1
                if user_counts[left_user] <= 0:
                    del user_counts[left_user]
                left += 1
            if len(user_counts) >= config.stuffing_min_distinct_users:
                spans.append((left, right))

        for burst in _merge_bursts(spans, ip_events, merge_gap):
            users = sorted({e.username for e in burst})
            services = sorted({e.service for e in burst})
            start_ts = burst[0].timestamp
            end_ts = burst[-1].timestamp
            alerts.append(
                Alert(
                    alert_id=make_alert_id("credential_stuffing", start_ts, [ip], users),
                    rule_name="credential_stuffing",
                    severity=Severity.HIGH,
                    mitre_attack=_MITRE_CREDENTIAL_STUFFING,
                    evidence=AlertEvidence(
                        event_count=len(burst),
                        start_time=start_ts,
                        end_time=end_ts,
                        source_ips=[ip],
                        usernames=users,
                        services=services,
                        details={
                            "distinct_usernames": len(users),
                            "threshold_distinct_users": config.stuffing_min_distinct_users,
                            "window_minutes": config.stuffing_window_minutes,
                        },
                    ),
                    summary=(
                        f"Source IP {ip} failed across {len(users)} distinct usernames "
                        f"({len(burst)} total failures)"
                    ),
                )
            )

    return alerts


def detect_password_spraying(
    events: Sequence[AuthEvent],
    config: DetectorConfig,
) -> list[Alert]:
    """Detect distributed many-IPs-to-one-user spraying and low-and-slow spraying."""
    failures = [ev for ev in events if ev.event_type == EventType.FAILURE]
    window = timedelta(minutes=config.spray_window_minutes)
    max_gap = timedelta(minutes=config.max_alert_gap_minutes)
    merge_gap = min(window, max_gap)
    # Require >= spray_low_slow_min_span_minutes (default 4m) instead of > stuffing_window_minutes (15m)
    # so realistic ~5-minute low-and-slow Hydra/script sprays trigger Pattern B while sub-4m bursts do not.
    min_low_slow_span = timedelta(minutes=config.spray_low_slow_min_span_minutes)
    alerts: list[Alert] = []

    # Pattern A: Distributed spray (many distinct IPs targeting the same username)
    by_user: dict[str, list[AuthEvent]] = defaultdict(list)
    for ev in failures:
        by_user[ev.username].append(ev)

    for username, user_events in sorted(by_user.items()):
        user_events.sort(key=lambda e: e.timestamp)
        spans: list[tuple[int, int]] = []
        ip_counts: Counter[str] = Counter()
        left = 0

        for right, ev in enumerate(user_events):
            if right > 0 and ev.timestamp - user_events[right - 1].timestamp > max_gap:
                left = right
                ip_counts.clear()
            ip_counts[ev.source_ip] += 1
            while ev.timestamp - user_events[left].timestamp > window:
                left_ip = user_events[left].source_ip
                ip_counts[left_ip] -= 1
                if ip_counts[left_ip] <= 0:
                    del ip_counts[left_ip]
                left += 1
            if len(ip_counts) >= config.spray_min_distinct_ips:
                spans.append((left, right))

        for burst in _merge_bursts(spans, user_events, merge_gap):
            ips = sorted({e.source_ip for e in burst})
            services = sorted({e.service for e in burst})
            start_ts = burst[0].timestamp
            end_ts = burst[-1].timestamp
            alerts.append(
                Alert(
                    alert_id=make_alert_id("password_spraying", start_ts, ips, [username]),
                    rule_name="password_spraying",
                    severity=Severity.HIGH,
                    mitre_attack=_MITRE_PASSWORD_SPRAYING,
                    evidence=AlertEvidence(
                        event_count=len(burst),
                        start_time=start_ts,
                        end_time=end_ts,
                        source_ips=ips,
                        usernames=[username],
                        services=services,
                        details={
                            "pattern": "distributed_many_ips_one_user",
                            "distinct_ips": len(ips),
                            "threshold_distinct_ips": config.spray_min_distinct_ips,
                            "window_minutes": config.spray_window_minutes,
                        },
                    ),
                    summary=(
                        f"{len(ips)} distinct IPs failed against user '{username}' "
                        f"within {config.spray_window_minutes}m"
                    ),
                )
            )

    # Pattern B: Low-and-slow horizontal spray (1 IP -> many users at low per-user attempt rate)
    by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for ev in failures:
        by_ip[ev.source_ip].append(ev)

    for ip, ip_events in sorted(by_ip.items()):
        ip_events.sort(key=lambda e: e.timestamp)
        spans = []
        user_counts: Counter[str] = Counter()
        left = 0

        for right, ev in enumerate(ip_events):
            if right > 0 and ev.timestamp - ip_events[right - 1].timestamp > max_gap:
                left = right
                user_counts.clear()
            user_counts[ev.username] += 1
            while (
                ev.timestamp - ip_events[left].timestamp > window
                or user_counts[ev.username] > config.spray_max_attempts_per_user
            ):
                left_user = ip_events[left].username
                user_counts[left_user] -= 1
                if user_counts[left_user] <= 0:
                    del user_counts[left_user]
                left += 1

            span_duration = ev.timestamp - ip_events[left].timestamp
            if (
                len(user_counts) >= config.spray_low_slow_min_users
                and span_duration >= min_low_slow_span
            ):
                spans.append((left, right))

        for burst in _merge_bursts(spans, ip_events, merge_gap):
            users = sorted({e.username for e in burst})
            services = sorted({e.service for e in burst})
            start_ts = burst[0].timestamp
            end_ts = burst[-1].timestamp
            alerts.append(
                Alert(
                    alert_id=make_alert_id("password_spraying", start_ts, [ip], users),
                    rule_name="password_spraying",
                    severity=Severity.HIGH,
                    mitre_attack=_MITRE_PASSWORD_SPRAYING,
                    evidence=AlertEvidence(
                        event_count=len(burst),
                        start_time=start_ts,
                        end_time=end_ts,
                        source_ips=[ip],
                        usernames=users,
                        services=services,
                        details={
                            "pattern": "low_and_slow_horizontal",
                            "distinct_usernames": len(users),
                            "max_attempts_per_user": config.spray_max_attempts_per_user,
                            "window_minutes": config.spray_window_minutes,
                        },
                    ),
                    summary=(
                        f"Low-and-slow spray from {ip} across {len(users)} users "
                        f"over {int((end_ts - start_ts).total_seconds() // 60)}m"
                    ),
                )
            )

    return alerts


def detect_compromise_indicator(
    events: Sequence[AuthEvent],
    config: DetectorConfig,
) -> list[Alert]:
    """Detect a contiguous burst of failures followed shortly by a success for the same IP and user."""
    # Correlate per (source_ip, username) so failures from a multi-user spray/stuffing campaign
    # cannot bleed into an unrelated user's legitimate login from the same NAT/lab IP.
    by_ip_user: dict[tuple[str, str], list[AuthEvent]] = defaultdict(list)
    for ev in events:
        by_ip_user[(ev.source_ip, ev.username)].append(ev)

    window = timedelta(minutes=config.compromise_window_minutes)
    max_gap = timedelta(minutes=config.compromise_max_gap_minutes)
    alerts: list[Alert] = []

    for (ip, username), stream in sorted(by_ip_user.items()):
        stream.sort(key=lambda e: e.timestamp)
        recent_failures: list[AuthEvent] = []

        for ev in stream:
            if ev.event_type == EventType.FAILURE:
                if recent_failures and (ev.timestamp - recent_failures[-1].timestamp) > max_gap:
                    recent_failures = [ev]
                else:
                    recent_failures.append(ev)
                continue

            # Success ends any failure streak; reject stale bursts whose last failure was > max_gap ago.
            if not recent_failures or (ev.timestamp - recent_failures[-1].timestamp) > max_gap:
                recent_failures = []
                continue

            cutoff = ev.timestamp - window
            recent_failures = [f for f in recent_failures if f.timestamp >= cutoff]

            if len(recent_failures) >= config.compromise_min_failures:
                cluster = [*recent_failures, ev]
                services = sorted({e.service for e in cluster})
                start_ts = recent_failures[0].timestamp
                end_ts = ev.timestamp
                alerts.append(
                    Alert(
                        alert_id=make_alert_id("compromise_indicator", start_ts, [ip], [username]),
                        rule_name="compromise_indicator",
                        severity=Severity.CRITICAL,
                        mitre_attack=_MITRE_COMPROMISE,
                        evidence=AlertEvidence(
                            event_count=len(cluster),
                            start_time=start_ts,
                            end_time=end_ts,
                            source_ips=[ip],
                            usernames=[username],
                            services=services,
                            details={
                                "preceding_failures": len(recent_failures),
                                "succeeded_user": username,
                                "success_time": ev.timestamp.isoformat(),
                                "window_minutes": config.compromise_window_minutes,
                                "max_gap_minutes": config.compromise_max_gap_minutes,
                            },
                        ),
                        summary=(
                            f"{len(recent_failures)} failures from {ip} followed by "
                            f"successful login as '{username}'"
                        ),
                    )
                )
            recent_failures = []

    return alerts


def detect_off_hours_logins(
    events: Sequence[AuthEvent],
    config: DetectorConfig,
    *,
    baseline: UserBaseline | None = None,
) -> list[Alert]:
    """Detect successful logins outside configured business hours."""
    tz = ZoneInfo(config.off_hours_timezone)
    effective_baseline = baseline if baseline is not None else build_user_baseline(events, config=config)
    alerts: list[Alert] = []

    for ev in sorted(events, key=lambda e: e.timestamp):
        if ev.event_type != EventType.SUCCESS:
            continue

        local_dt = ev.timestamp.astimezone(tz)
        if config.business_hours_start <= local_dt.hour < config.business_hours_end:
            continue

        # Suppress if the user has an established off-hours login baseline
        total_user = effective_baseline.user_total_successes.get(ev.username, 0)
        off_user = effective_baseline.user_off_hours_successes.get(ev.username, 0)
        if (
            total_user >= config.off_hours_baseline_min_logins
            and (off_user / total_user) > config.off_hours_baseline_suppress_ratio
        ):
            continue

        alerts.append(
            Alert(
                alert_id=make_alert_id(
                    "off_hours_login", ev.timestamp, [ev.source_ip], [ev.username]
                ),
                rule_name="off_hours_login",
                severity=Severity.LOW,
                mitre_attack=_MITRE_VALID_ACCOUNTS,
                evidence=AlertEvidence(
                    event_count=1,
                    start_time=ev.timestamp,
                    end_time=ev.timestamp,
                    source_ips=[ev.source_ip],
                    usernames=[ev.username],
                    services=[ev.service],
                    details={
                        "local_hour": local_dt.hour,
                        "timezone": config.off_hours_timezone,
                        "business_hours": f"{config.business_hours_start:02d}:00-{config.business_hours_end:02d}:00",
                    },
                ),
                summary=(
                    f"Off-hours login for '{ev.username}' from {ev.source_ip} "
                    f"at {local_dt.strftime('%H:%M')} {config.off_hours_timezone}"
                ),
            )
        )

    return alerts


def detect_rare_source_ip(
    events: Sequence[AuthEvent],
    config: DetectorConfig,
    *,
    baseline: UserBaseline | None = None,
) -> list[Alert]:
    """Detect successful logins from an IP rare or unseen in a user's baseline."""
    effective_baseline = baseline if baseline is not None else build_user_baseline(events, config=config)
    alerts: list[Alert] = []

    for ev in sorted(events, key=lambda e: e.timestamp):
        if ev.event_type != EventType.SUCCESS:
            continue

        total_user = effective_baseline.user_total_successes.get(ev.username, 0)
        if total_user < config.rare_ip_min_user_logins:
            continue

        ip_count = effective_baseline.user_ip_counts[ev.username].get(ev.source_ip, 0)
        ratio = ip_count / total_user
        if ratio <= config.rare_ip_max_ratio:
            known_common_ips = sorted(
                ip
                for ip, count in effective_baseline.user_ip_counts[ev.username].items()
                if ip != ev.source_ip and (count / total_user) > config.rare_ip_max_ratio
            )
            alerts.append(
                Alert(
                    alert_id=make_alert_id(
                        "rare_source_ip", ev.timestamp, [ev.source_ip], [ev.username]
                    ),
                    rule_name="rare_source_ip",
                    severity=Severity.MEDIUM,
                    mitre_attack=_MITRE_VALID_ACCOUNTS,
                    evidence=AlertEvidence(
                        event_count=1,
                        start_time=ev.timestamp,
                        end_time=ev.timestamp,
                        source_ips=[ev.source_ip],
                        usernames=[ev.username],
                        services=[ev.service],
                        details={
                            "ip_login_count": ip_count,
                            "user_total_logins": total_user,
                            "ip_ratio": round(ratio, 4),
                            "common_ips": known_common_ips,
                        },
                    ),
                    summary=(
                        f"Rare source IP {ev.source_ip} for '{ev.username}' "
                        f"({ip_count}/{total_user} logins)"
                    ),
                )
            )

    return alerts


class DetectionEngine:
    """Orchestrates all deterministic authentication anomaly rules."""

    def __init__(self, config: DetectorConfig | None = None) -> None:
        self.config = config or DetectorConfig()

    def analyze(
        self,
        events: Sequence[AuthEvent],
        *,
        baseline: UserBaseline | None = None,
    ) -> list[Alert]:
        """Run all rules and return alerts sorted by severity (desc) then timestamp (asc)."""
        if not events:
            return []

        effective_baseline = (
            baseline if baseline is not None else build_user_baseline(events, config=self.config)
        )

        alerts: list[Alert] = []
        alerts.extend(detect_brute_force(events, self.config))
        alerts.extend(detect_credential_stuffing(events, self.config))
        alerts.extend(detect_password_spraying(events, self.config))
        alerts.extend(detect_compromise_indicator(events, self.config))
        alerts.extend(detect_off_hours_logins(events, self.config, baseline=effective_baseline))
        alerts.extend(detect_rare_source_ip(events, self.config, baseline=effective_baseline))

        alerts.sort(key=lambda a: (-a.severity.rank, a.evidence.start_time, a.rule_name))
        return alerts
