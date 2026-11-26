"""Unit tests for Stage 2 deterministic detection rules."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from logguard.detectors import (
    DetectionEngine,
    DetectorConfig,
    Severity,
    build_user_baseline,
    detect_brute_force,
    detect_compromise_indicator,
    detect_credential_stuffing,
    detect_off_hours_logins,
    detect_password_spraying,
    detect_rare_source_ip,
)
from logguard.models import AuthEvent, EventType

BASE_TIME = datetime(2026, 11, 25, 12, 0, 0, tzinfo=timezone.utc)


def _ev(
    offset_minutes: float,
    ip: str,
    user: str,
    outcome: EventType = EventType.FAILURE,
    service: str = "ssh",
) -> AuthEvent:
    return AuthEvent(
        timestamp=BASE_TIME + timedelta(minutes=offset_minutes),
        source_ip=ip,
        username=user,
        event_type=outcome,
        service=service,
        raw_line="synthetic",
    )


def test_brute_force_triggers_above_threshold_and_coalesces_burst() -> None:
    cfg = DetectorConfig(brute_force_max_failures=5, brute_force_window_minutes=5)

    # Exactly 5 failures must NOT trigger (> N rule)
    benign = [_ev(i * 0.5, "198.51.100.1", "root") for i in range(5)]
    assert detect_brute_force(benign, cfg) == []

    # 8 rapid failures must trigger and coalesce into 1 alert
    attack = [_ev(i * 0.4, "203.0.113.10", "root") for i in range(8)]
    alerts = detect_brute_force(attack, cfg)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_name == "brute_force"
    assert alert.severity == Severity.HIGH
    assert alert.mitre_attack.technique_id == "T1110.001"
    assert alert.evidence.event_count == 8
    assert alert.evidence.source_ips == ["203.0.113.10"]
    assert alert.evidence.usernames == ["root"]


def test_brute_force_configurable_threshold() -> None:
    events = [_ev(i * 0.5, "203.0.113.11", "admin") for i in range(4)]
    assert detect_brute_force(events, DetectorConfig(brute_force_max_failures=5)) == []
    assert len(detect_brute_force(events, DetectorConfig(brute_force_max_failures=3))) == 1


def test_credential_stuffing_detects_one_ip_many_users() -> None:
    cfg = DetectorConfig(stuffing_min_distinct_users=5, stuffing_window_minutes=15)
    events = [
        _ev(1, "203.0.113.20", "alice"),
        _ev(2, "203.0.113.20", "bob"),
        _ev(3, "203.0.113.20", "carol"),
        _ev(4, "203.0.113.20", "dave"),
        _ev(5, "203.0.113.20", "eve"),
    ]
    alerts = detect_credential_stuffing(events, cfg)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_name == "credential_stuffing"
    assert alert.severity == Severity.HIGH
    assert alert.mitre_attack.technique_id == "T1110.004"
    assert alert.evidence.details["distinct_usernames"] == 5


def test_password_spraying_distributed_and_low_and_slow() -> None:
    cfg = DetectorConfig(
        spray_min_distinct_ips=4,
        spray_window_minutes=60,
        spray_low_slow_min_users=5,
        stuffing_window_minutes=15,
    )

    # Distributed spray: 4 distinct IPs each failing once on "administrator"
    distributed = [
        _ev(0, "198.51.100.10", "administrator", service="windows_security"),
        _ev(10, "198.51.100.11", "administrator", service="windows_security"),
        _ev(20, "198.51.100.12", "administrator", service="windows_security"),
        _ev(30, "198.51.100.13", "administrator", service="windows_security"),
    ]
    dist_alerts = detect_password_spraying(distributed, cfg)
    assert len(dist_alerts) == 1
    assert dist_alerts[0].mitre_attack.technique_id == "T1110.003"
    assert dist_alerts[0].evidence.details["pattern"] == "distributed_many_ips_one_user"
    assert len(dist_alerts[0].evidence.source_ips) == 4

    # Low-and-slow horizontal spray: 1 IP trying 5 users spaced 10m apart (40m span > 15m stuffing window)
    low_slow = [
        _ev(0, "203.0.113.44", "u1"),
        _ev(10, "203.0.113.44", "u2"),
        _ev(20, "203.0.113.44", "u3"),
        _ev(30, "203.0.113.44", "u4"),
        _ev(40, "203.0.113.44", "u5"),
    ]
    assert detect_credential_stuffing(low_slow, cfg) == []
    slow_alerts = detect_password_spraying(low_slow, cfg)
    assert len(slow_alerts) == 1
    assert slow_alerts[0].evidence.details["pattern"] == "low_and_slow_horizontal"
    assert slow_alerts[0].mitre_attack.technique_id == "T1110.003"


def test_compromise_indicator_burst_then_success() -> None:
    cfg = DetectorConfig(compromise_min_failures=3, compromise_window_minutes=15)
    events = [
        _ev(0, "203.0.113.77", "deploy", EventType.FAILURE),
        _ev(1, "203.0.113.77", "deploy", EventType.FAILURE),
        _ev(2, "203.0.113.77", "deploy", EventType.FAILURE),
        _ev(3, "203.0.113.77", "deploy", EventType.SUCCESS),
        # Later normal success should NOT re-trigger
        _ev(10, "203.0.113.77", "deploy", EventType.SUCCESS),
    ]
    alerts = detect_compromise_indicator(events, cfg)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_name == "compromise_indicator"
    assert alert.severity == Severity.CRITICAL
    assert alert.mitre_attack.technique_id == "T1110"
    assert alert.evidence.event_count == 4
    assert alert.evidence.details["preceding_failures"] == 3
    assert alert.evidence.details["succeeded_user"] == "deploy"


def test_off_hours_login_and_baseline_suppression() -> None:
    cfg = DetectorConfig(business_hours_start=7, business_hours_end=20, off_hours_timezone="UTC")

    # 12:00 UTC is in business hours -> no alert
    daytime = [_ev(0, "192.0.2.10", "alice", EventType.SUCCESS)]
    assert detect_off_hours_logins(daytime, cfg) == []

    # 02:00 UTC (BASE_TIME - 10h) is off-hours -> alert
    night = [_ev(-600, "192.0.2.10", "alice", EventType.SUCCESS)]
    alerts = detect_off_hours_logins(night, cfg)
    assert len(alerts) == 1
    assert alerts[0].rule_name == "off_hours_login"
    assert alerts[0].severity == Severity.LOW
    assert alerts[0].mitre_attack.technique_id == "T1078"

    # Night-shift user with established off-hours baseline (>30% across >=5 logins) is suppressed
    night_shift_history = [_ev(-600 + i, "192.0.2.11", "svc_backup", EventType.SUCCESS) for i in range(6)]
    baseline = build_user_baseline(night_shift_history, config=cfg)
    assert detect_off_hours_logins([_ev(-590, "192.0.2.11", "svc_backup", EventType.SUCCESS)], cfg, baseline=baseline) == []


def test_rare_source_ip_detection() -> None:
    cfg = DetectorConfig(rare_ip_min_user_logins=4, rare_ip_max_ratio=0.25)
    events = [
        _ev(0, "192.0.2.5", "alice", EventType.SUCCESS),
        _ev(10, "192.0.2.5", "alice", EventType.SUCCESS),
        _ev(20, "192.0.2.5", "alice", EventType.SUCCESS),
        _ev(30, "198.51.100.99", "alice", EventType.SUCCESS),
    ]
    alerts = detect_rare_source_ip(events, cfg)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_name == "rare_source_ip"
    assert alert.severity == Severity.MEDIUM
    assert alert.mitre_attack.technique_id == "T1078"
    assert alert.evidence.source_ips == ["198.51.100.99"]
    assert alert.evidence.details["common_ips"] == ["192.0.2.5"]


def test_detection_engine_sorts_by_severity_and_excludes_raw_lines() -> None:
    events = [
        _ev(-600, "192.0.2.10", "alice", EventType.SUCCESS),  # off_hours (LOW)
        _ev(0, "203.0.113.5", "bob", EventType.FAILURE),
        _ev(1, "203.0.113.5", "bob", EventType.FAILURE),
        _ev(2, "203.0.113.5", "bob", EventType.FAILURE),
        _ev(3, "203.0.113.5", "bob", EventType.SUCCESS),  # compromise (CRITICAL)
    ]
    alerts = DetectionEngine().analyze(events)
    assert len(alerts) >= 2
    ranks = [a.severity.rank for a in alerts]
    assert ranks == sorted(ranks, reverse=True)
    assert alerts[0].rule_name == "compromise_indicator"
    for alert in alerts:
        assert "raw_line" not in alert.to_dict()


def test_compromise_indicator_does_not_absorb_unrelated_later_login() -> None:
    cfg = DetectorConfig()

    # Case A: burst of 6 failures on "labtest" at t=0, followed 10m later by an unrelated
    # single-failure-then-success login on "labtest" (no preceding burst of its own).
    delayed_events = [
        *[_ev(i * 0.1, "172.25.208.17", "labtest", EventType.FAILURE) for i in range(6)],
        _ev(10.0, "172.25.208.17", "labtest", EventType.FAILURE),
        _ev(10.1, "172.25.208.17", "labtest", EventType.SUCCESS),
    ]
    assert detect_compromise_indicator(delayed_events, cfg) == []

    # Case B: failures against other usernames (stuffing/spraying), followed 30s later by a
    # benign single-typo-then-success login on "labtest" from the same IP.
    mixed_user_events = [
        _ev(0.0, "172.25.208.17", "mysql", EventType.FAILURE),
        _ev(0.5, "172.25.208.17", "ubuntu", EventType.FAILURE),
        _ev(1.0, "172.25.208.17", "postgres", EventType.FAILURE),
        _ev(1.5, "172.25.208.17", "oracle", EventType.FAILURE),
        _ev(2.0, "172.25.208.17", "labtest", EventType.FAILURE),
        _ev(2.1, "172.25.208.17", "labtest", EventType.SUCCESS),
    ]
    assert detect_compromise_indicator(mixed_user_events, cfg) == []


def test_password_spraying_detects_five_minute_low_and_slow_single_ip() -> None:
    # Modeled on real Hydra run: earlier repeated attempts on "admin" must not blind
    # a subsequent 5-minute low-and-slow spray across 11 users (~30s apart).
    events = [
        _ev(0.0, "172.25.208.17", "admin"),
        _ev(0.1, "172.25.208.17", "admin"),
        _ev(0.2, "172.25.208.17", "admin"),
        *[_ev(3.0 + i * 0.5, "172.25.208.17", f"spray_user_{i}") for i in range(11)],
    ]
    alerts = detect_password_spraying(events, DetectorConfig())
    assert len(alerts) == 1
    assert alerts[0].rule_name == "password_spraying"
    assert alerts[0].evidence.details["pattern"] == "low_and_slow_horizontal"
    assert alerts[0].evidence.details["distinct_usernames"] >= 11
    for i in range(11):
        assert f"spray_user_{i}" in alerts[0].evidence.usernames


def test_credential_stuffing_and_brute_force_split_after_max_alert_gap() -> None:
    # Two stuffing bursts separated by a 12-minute quiet gap (> max_alert_gap_minutes=10,
    # even though 12m < stuffing_window_minutes=15).
    cfg = DetectorConfig(
        stuffing_min_distinct_users=5,
        stuffing_window_minutes=15,
        max_alert_gap_minutes=10,
    )
    stuffing_events = [
        *[_ev(i * 0.2, "172.25.208.17", f"wave1_u{i}") for i in range(5)],
        *[_ev(13.0 + i * 0.2, "172.25.208.17", f"wave2_u{i}") for i in range(5)],
    ]
    stuffing_alerts = detect_credential_stuffing(stuffing_events, cfg)
    assert len(stuffing_alerts) == 2

    # Two brute-force bursts separated by 12m (> max_alert_gap_minutes=10) inside a 15m window
    bf_cfg = DetectorConfig(
        brute_force_max_failures=5,
        brute_force_window_minutes=15,
        max_alert_gap_minutes=10,
    )
    bf_events = [
        *[_ev(i * 0.1, "172.25.208.17", "labtest") for i in range(6)],
        *[_ev(12.6 + i * 0.1, "172.25.208.17", "labtest") for i in range(6)],
    ]
    bf_alerts = detect_brute_force(bf_events, bf_cfg)
    assert len(bf_alerts) == 2


def test_brute_force_isolated_single_burst_no_gaps() -> None:
    # Modeled on lab_auth.log attack A run 1 (10 failures in ~6.2s, no gaps):
    # neither max_alert_gap_minutes nor min(window, max_gap) may split or drop it.
    burst = [_ev(i * 0.01, "172.25.208.17", "labtest") for i in range(10)]

    default_alerts = detect_brute_force(burst, DetectorConfig())
    assert len(default_alerts) == 1
    assert default_alerts[0].evidence.event_count == 10

    tight_gap_alerts = detect_brute_force(
        burst, DetectorConfig(brute_force_window_minutes=5, max_alert_gap_minutes=1)
    )
    assert len(tight_gap_alerts) == 1
    assert tight_gap_alerts[0].evidence.event_count == 10
