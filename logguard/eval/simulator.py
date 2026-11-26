"""Synthetic authentication log generator with ground-truth labels for evaluation."""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from logguard.models import AuthEvent, EventType

ALL_RULE_LABELS = (
    "brute_force",
    "credential_stuffing",
    "password_spraying",
    "compromise_indicator",
    "off_hours_login",
    "rare_source_ip",
)


@dataclass(frozen=True, slots=True)
class LabeledEvent:
    """An AuthEvent paired with its ground-truth detection rule labels."""

    event: AuthEvent
    labels: frozenset[str] = frozenset()


def _format_syslog_line(ts: datetime, host: str, pid: int, message: str) -> str:
    return f"{ts.strftime('%b %d %H:%M:%S')} {host} sshd[{pid}]: {message}"


def _make_event(
    *,
    ts: datetime,
    ip: str,
    user: str,
    outcome: EventType,
    pid: int,
    host: str = "lab-ssh-01",
    invalid_user: bool = False,
) -> AuthEvent:
    if outcome == EventType.SUCCESS:
        msg = f"Accepted publickey for {user} from {ip} port 50000 ssh2"
    elif invalid_user:
        msg = f"Failed password for invalid user {user} from {ip} port 50000 ssh2"
    else:
        msg = f"Failed password for {user} from {ip} port 50000 ssh2"
    return AuthEvent(
        timestamp=ts,
        source_ip=ip,
        username=user,
        event_type=outcome,
        service="ssh",
        raw_line=_format_syslog_line(ts, host, pid, msg),
    )


def generate_synthetic_dataset(seed: int = 42) -> list[LabeledEvent]:
    """Generate a reproducible mixed dataset of benign and malicious auth events.

    Includes borderline benign events (e.g. 2-4 password typos, occasional late-evening
    logins, dual-VPN IPs) alongside varying-intensity attacks so threshold tuning
    produces realistic precision/recall/FPR trade-offs.
    """
    rng = random.Random(seed)
    base_day = datetime(2026, 11, 20, 0, 0, 0, tzinfo=timezone.utc)
    records: list[LabeledEvent] = []
    pid = 1000

    def next_pid() -> int:
        nonlocal pid
        pid += 1
        return pid

    # 1. Benign daytime traffic across 6 corporate users (with primary office IPs)
    corp_users = {
        "alice": "192.0.2.10",
        "bob": "192.0.2.11",
        "carol": "192.0.2.12",
        "dave": "192.0.2.13",
        "erin": "192.0.2.14",
        "frank": "192.0.2.15",
    }
    for day_offset in range(3):
        day_start = base_day + timedelta(days=day_offset)
        for user, primary_ip in corp_users.items():
            # 6 normal daytime logins per user across 3 days
            for _ in range(2):
                hour = rng.randint(8, 17)
                minute = rng.randint(0, 59)
                ts = day_start + timedelta(hours=hour, minutes=minute, seconds=rng.randint(0, 50))
                # Occasional single typo before success (benign)
                if rng.random() < 0.25:
                    records.append(
                        LabeledEvent(
                            event=_make_event(
                                ts=ts - timedelta(seconds=15),
                                ip=primary_ip,
                                user=user,
                                outcome=EventType.FAILURE,
                                pid=next_pid(),
                            ),
                            labels=frozenset(),
                        )
                    )
                records.append(
                    LabeledEvent(
                        event=_make_event(
                            ts=ts,
                            ip=primary_ip,
                            user=user,
                            outcome=EventType.SUCCESS,
                            pid=next_pid(),
                        ),
                        labels=frozenset(),
                    )
                )

    # 2. Benign boundary noise (realistic false-positive traps)
    # 2a. Frustrated user mistypes password 4 times in 2 minutes (no success -> benign typo burst)
    typo_base = base_day + timedelta(hours=10, minutes=15)
    for i in range(4):
        records.append(
            LabeledEvent(
                event=_make_event(
                    ts=typo_base + timedelta(seconds=i * 25),
                    ip="192.0.2.90",
                    user="dave",
                    outcome=EventType.FAILURE,
                    pid=next_pid(),
                ),
                labels=frozenset(),
            )
        )

    # 2b. Another 2-failure + 1-success typo recovery (must NOT trigger compromise_indicator at default >=3)
    recovery_base = base_day + timedelta(hours=11, minutes=5)
    for i in range(2):
        records.append(
            LabeledEvent(
                event=_make_event(
                    ts=recovery_base + timedelta(seconds=i * 15),
                    ip="192.0.2.10",
                    user="alice",
                    outcome=EventType.FAILURE,
                    pid=next_pid(),
                ),
                labels=frozenset(),
            )
        )
    records.append(
        LabeledEvent(
            event=_make_event(
                ts=recovery_base + timedelta(seconds=40),
                ip="192.0.2.10",
                user="alice",
                outcome=EventType.SUCCESS,
                pid=next_pid(),
            ),
            labels=frozenset(),
        )
    )

    # 2c. Night-shift backup service account with consistent off-hours logins (baseline suppresses)
    for day_offset in range(6):
        ts = base_day + timedelta(days=day_offset, hours=2, minutes=15)
        records.append(
            LabeledEvent(
                event=_make_event(
                    ts=ts,
                    ip="192.0.2.200",
                    user="svc_backup",
                    outcome=EventType.SUCCESS,
                    pid=next_pid(),
                ),
                labels=frozenset(),
            )
        )

    # 2d. User working slightly late at 19:10 UTC (still business hours under default 07-20, flagged under strict 07-19)
    records.append(
        LabeledEvent(
            event=_make_event(
                ts=base_day + timedelta(hours=19, minutes=10),
                ip="192.0.2.11",
                user="bob",
                outcome=EventType.SUCCESS,
                pid=next_pid(),
            ),
            labels=frozenset(),
        )
    )

    # 2e. Benign user with secondary home/VPN IP (2 out of 6 logins = 33% -> flagged by strict <=0.35, benign under balanced <=0.25)
    for idx in range(2):
        records.append(
            LabeledEvent(
                event=_make_event(
                    ts=base_day + timedelta(days=idx, hours=13, minutes=30),
                    ip="192.0.2.25",
                    user="carol",
                    outcome=EventType.SUCCESS,
                    pid=next_pid(),
                ),
                labels=frozenset(),
            )
        )

    # 2f. Benign admin script failing once across 3 service accounts during key rotation (triggers strict >=3, benign under balanced >=5)
    rot_ts = base_day + timedelta(days=2, hours=12, minutes=10)
    for idx, svc_acc in enumerate(["svc_ci", "svc_metrics", "svc_logs"]):
        records.append(
            LabeledEvent(
                event=_make_event(
                    ts=rot_ts + timedelta(seconds=idx * 20),
                    ip="192.0.2.30",
                    user=svc_acc,
                    outcome=EventType.FAILURE,
                    pid=next_pid(),
                ),
                labels=frozenset(),
            )
        )

    # 3. Brute force attacks (varying intensities: small 4-attempt, medium 8-attempt, heavy 18-attempt)
    bf_waves = [
        ("203.0.113.10", "root", base_day + timedelta(hours=9), 18, 8),
        ("203.0.113.11", "admin", base_day + timedelta(days=1, hours=14), 8, 12),
        ("203.0.113.12", "ubuntu", base_day + timedelta(days=2, hours=16), 4, 20),  # low-volume BF
    ]
    for ip, user, start_ts, count, step_sec in bf_waves:
        for i in range(count):
            records.append(
                LabeledEvent(
                    event=_make_event(
                        ts=start_ts + timedelta(seconds=i * step_sec),
                        ip=ip,
                        user=user,
                        outcome=EventType.FAILURE,
                        pid=next_pid(),
                        invalid_user=(user == "ubuntu"),
                    ),
                    labels=frozenset({"brute_force"}),
                )
            )

    # 4. Credential stuffing campaigns (1 IP -> many distinct usernames in <15m)
    stuffing_waves = [
        ("203.0.113.50", base_day + timedelta(hours=13), [f"leaked_user_{i}" for i in range(10)], 30),
        ("203.0.113.51", base_day + timedelta(days=1, hours=15), [f"combo_{i}" for i in range(6)], 45),
        ("203.0.113.52", base_day + timedelta(days=2, hours=11), [f"small_list_{i}" for i in range(4)], 40),
    ]
    for ip, start_ts, users, step_sec in stuffing_waves:
        for i, u in enumerate(users):
            records.append(
                LabeledEvent(
                    event=_make_event(
                        ts=start_ts + timedelta(seconds=i * step_sec),
                        ip=ip,
                        user=u,
                        outcome=EventType.FAILURE,
                        pid=next_pid(),
                        invalid_user=True,
                    ),
                    labels=frozenset({"credential_stuffing"}),
                )
            )

    # 5. Password spraying (both distributed many-IPs->1-user and low-and-slow 1-IP->many-users)
    # 5a. Large distributed spray against "alice" (7 IPs in 42m -> caught by all presets)
    dist_start = base_day + timedelta(days=1, hours=10)
    for i in range(7):
        records.append(
            LabeledEvent(
                event=_make_event(
                    ts=dist_start + timedelta(minutes=i * 6),
                    ip=f"198.51.100.{20 + i}",
                    user="alice",
                    outcome=EventType.FAILURE,
                    pid=next_pid(),
                ),
                labels=frozenset({"password_spraying"}),
            )
        )

    # 5b. Smaller distributed spray against "carol" (3 IPs in 20m -> caught by strict, missed by default >=4)
    small_dist_start = base_day + timedelta(days=2, hours=9)
    for i in range(3):
        records.append(
            LabeledEvent(
                event=_make_event(
                    ts=small_dist_start + timedelta(minutes=i * 7),
                    ip=f"198.51.100.{40 + i}",
                    user="carol",
                    outcome=EventType.FAILURE,
                    pid=next_pid(),
                ),
                labels=frozenset({"password_spraying"}),
            )
        )

    # 5c. Low-and-slow horizontal spray (1 IP -> 6 users spaced 8m apart = 40m span)
    slow_start = base_day + timedelta(days=1, hours=17)
    for i in range(6):
        records.append(
            LabeledEvent(
                event=_make_event(
                    ts=slow_start + timedelta(minutes=i * 8),
                    ip="203.0.113.88",
                    user=f"spray_target_{i}",
                    outcome=EventType.FAILURE,
                    pid=next_pid(),
                ),
                labels=frozenset({"password_spraying"}),
            )
        )

    # 6. Compromise indicators (burst of failures followed by success from same IP)
    # 6a. 4 failures + 1 success (daytime, rare IP for erin)
    comp_start = base_day + timedelta(days=1, hours=12, minutes=30)
    for i in range(4):
        records.append(
            LabeledEvent(
                event=_make_event(
                    ts=comp_start + timedelta(seconds=i * 20),
                    ip="203.0.113.99",
                    user="erin",
                    outcome=EventType.FAILURE,
                    pid=next_pid(),
                ),
                labels=frozenset({"compromise_indicator"}),
            )
        )
    records.append(
        LabeledEvent(
            event=_make_event(
                ts=comp_start + timedelta(seconds=90),
                ip="203.0.113.99",
                user="erin",
                outcome=EventType.SUCCESS,
                pid=next_pid(),
            ),
            labels=frozenset({"compromise_indicator", "rare_source_ip"}),
        )
    )

    # 6b. 7 failures + 1 success (also triggers brute_force)
    comp2_start = base_day + timedelta(days=2, hours=13, minutes=0)
    for i in range(7):
        records.append(
            LabeledEvent(
                event=_make_event(
                    ts=comp2_start + timedelta(seconds=i * 15),
                    ip="203.0.113.105",
                    user="frank",
                    outcome=EventType.FAILURE,
                    pid=next_pid(),
                ),
                labels=frozenset({"compromise_indicator", "brute_force"}),
            )
        )
    records.append(
        LabeledEvent(
            event=_make_event(
                ts=comp2_start + timedelta(seconds=120),
                ip="203.0.113.105",
                user="frank",
                outcome=EventType.SUCCESS,
                pid=next_pid(),
            ),
            labels=frozenset({"compromise_indicator", "rare_source_ip"}),
        )
    )

    # 7. Off-hours anomalous logins (daytime users logging in at 03:00 UTC from normal IP)
    for idx, (user, ip) in enumerate([("alice", "192.0.2.10"), ("bob", "192.0.2.11")]):
        records.append(
            LabeledEvent(
                event=_make_event(
                    ts=base_day + timedelta(days=1 + idx, hours=3, minutes=20),
                    ip=ip,
                    user=user,
                    outcome=EventType.SUCCESS,
                    pid=next_pid(),
                ),
                labels=frozenset({"off_hours_login"}),
            )
        )

    # 8. Rare-source-IP daytime login (dave from unfamiliar external IP)
    records.append(
        LabeledEvent(
            event=_make_event(
                ts=base_day + timedelta(days=2, hours=15, minutes=45),
                ip="198.51.100.250",
                user="dave",
                outcome=EventType.SUCCESS,
                pid=next_pid(),
            ),
            labels=frozenset({"rare_source_ip"}),
        )
    )

    records.sort(key=lambda r: r.event.timestamp)
    return records


def write_synthetic_auth_log(path: str | Path, *, seed: int = 42) -> Path:
    """Write the synthetic dataset as a standard Linux auth.log file."""
    target = Path(path)
    dataset = generate_synthetic_dataset(seed=seed)
    target.write_text(
        "\n".join(item.event.raw_line for item in dataset) + "\n",
        encoding="utf-8",
    )
    return target
