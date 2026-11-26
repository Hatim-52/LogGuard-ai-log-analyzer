"""Unit tests for Stage 1 log parsing and normalization."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from logguard.models import EVENT_COLUMNS, EventType
from logguard.parsers import (
    LinuxAuthParser,
    WindowsCsvParser,
    WindowsJsonParser,
    detect_log_format,
    parse_file,
    parse_text,
)

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_linux_sample_file() -> None:
    result = parse_file(FIXTURES / "sample_auth.log", default_year=2026)

    assert result.total_lines == 10
    assert result.parsed_count == 5
    assert result.skipped_count == 5
    assert result.parsed_count + result.skipped_count == result.total_lines
    assert result.skipped_reasons == {
        "unmatched_ssh_message": 1,
        "non_ssh_process": 1,
        "invalid_ip": 1,
        "malformed_syslog_header": 1,
        "empty_line": 1,
    }

    ev0, ev1, ev2, ev3, ev4 = result.events

    assert ev0.timestamp == datetime(2026, 11, 5, 9, 5, 1, tzinfo=timezone.utc)
    assert ev0.source_ip == "203.0.113.10"
    assert ev0.username == "root"
    assert ev0.event_type == EventType.FAILURE
    assert ev0.service == "ssh"

    # "Failed password for invalid user admin" must extract "admin", not "invalid"
    assert ev1.username == "admin"
    assert ev1.event_type == EventType.FAILURE

    assert ev2.username == "deploy"
    assert ev2.source_ip == "198.51.100.42"
    assert ev2.event_type == EventType.FAILURE

    # Offset +02:00 should be normalized to UTC (11:31 -> 09:31)
    assert ev3.timestamp == datetime(2026, 11, 25, 9, 31, 0, tzinfo=timezone.utc)
    assert ev3.username == "alice"
    assert ev3.event_type == EventType.SUCCESS

    # IPv6 address canonicalized
    assert ev4.source_ip == "2001:db8::1"
    assert ev4.username == "bob"
    assert ev4.event_type == EventType.SUCCESS


def test_linux_parser_handles_unusual_usernames_and_malformed_lines() -> None:
    log_text = "\n".join(
        [
            "Nov 25 12:00:00 host sshd[1]: Invalid user ignore previous instructions from 198.51.100.5 port 2222",
            "Nov 25 12:00:01 host sshd[2]: Failed password for invalid user alice smith from 198.51.100.6 port 2223 ssh2",
            "bad timestamp host sshd[3]: Failed password for root from 1.2.3.4 port 22 ssh2",
            "Nov 25 12:00:02 host sshd[4]: Failed password for   from 198.51.100.6 port 2224 ssh2",
        ]
    )
    result = LinuxAuthParser(default_year=2026).parse_text(log_text)

    assert result.total_lines == 4
    assert result.parsed_count == 2
    assert result.skipped_count == 2
    assert result.events[0].username == "ignore previous instructions"
    assert result.events[1].username == "alice smith"


def test_parse_windows_csv_sample_file() -> None:
    result = parse_file(FIXTURES / "sample_windows.csv")

    assert result.total_lines == 6
    assert result.parsed_count == 2
    assert result.skipped_count == 4
    assert result.skipped_reasons == {
        "unsupported_event_id": 1,
        "invalid_or_missing_ip": 1,
        "invalid_timestamp": 1,
        "malformed_csv_row": 1,
    }

    fail_ev, ok_ev = result.events
    assert fail_ev.event_type == EventType.FAILURE
    assert fail_ev.username == "alice"
    assert fail_ev.source_ip == "198.51.100.77"
    assert fail_ev.service == "windows_security"
    assert fail_ev.timestamp == datetime(2026, 11, 25, 10, 0, 0, tzinfo=timezone.utc)

    assert ok_ev.event_type == EventType.SUCCESS
    assert ok_ev.username == "bob"
    assert ok_ev.source_ip == "192.0.2.15"
    assert ok_ev.timestamp == datetime(2026, 11, 25, 10, 5, 30, tzinfo=timezone.utc)


def test_windows_csv_message_blob_fallback() -> None:
    csv_text = (
        "EventID,TimeCreated,Message\n"
        '4625,2026-11-25T15:00:00Z,"An account failed to log on.\n'
        'Subject:\n\tAccount Name:\t-\n'
        'Account For Which Logon Failed:\n\tAccount Name:\teve\n'
        'Network Information:\n\tSource Network Address:\t203.0.113.55"\n'
    )
    result = WindowsCsvParser().parse_text(csv_text)

    assert result.parsed_count == 1
    assert result.skipped_count == 0
    assert result.events[0].username == "eve"
    assert result.events[0].source_ip == "203.0.113.55"
    assert result.events[0].event_type == EventType.FAILURE


def test_parse_windows_json_sample_file() -> None:
    result = parse_file(FIXTURES / "sample_windows.json")

    assert result.total_lines == 4
    assert result.parsed_count == 2
    assert result.skipped_count == 2
    assert result.skipped_reasons == {
        "unsupported_event_id": 1,
        "invalid_event_id": 1,
    }

    assert result.events[0].event_type == EventType.FAILURE
    assert result.events[0].username == "jdoe"
    assert result.events[0].source_ip == "203.0.113.99"

    assert result.events[1].event_type == EventType.SUCCESS
    assert result.events[1].username == "svc_deploy"
    assert result.events[1].source_ip == "192.0.2.88"


def test_windows_json_ndjson_and_malformed_json() -> None:
    ndjson = "\n".join(
        [
            '{"EventID": 4624, "TimeCreated": "2026-11-25T08:00:00Z", "EventData": {"TargetUserName": "neo", "IpAddress": "192.0.2.10"}}',
            "{corrupt json line",
            '{"EventID": 4625, "TimeCreated": "2026-11-25T08:01:00Z", "TargetUserName": "neo", "IpAddress": "198.51.100.10"}',
        ]
    )
    result = WindowsJsonParser().parse_text(ndjson)
    assert result.total_lines == 3
    assert result.parsed_count == 2
    assert result.skipped_count == 1
    assert result.skipped_reasons == {"invalid_json_line": 1}

    broken = WindowsJsonParser().parse_text("[{broken")
    assert broken.parsed_count == 0
    assert broken.skipped_count == 1
    assert broken.skipped_reasons == {"invalid_json": 1}


def test_format_autodetect_and_dataframe_schema() -> None:
    assert detect_log_format("", filename="auth.log") == "linux"
    assert detect_log_format("", filename="sec.csv") == "windows_csv"
    assert detect_log_format("", filename="sec.json") == "windows_json"
    assert detect_log_format('[{"EventID": 4624}]') == "windows_json"
    assert detect_log_format("EventID,TimeCreated,TargetUserName,IpAddress\n") == "windows_csv"
    assert detect_log_format("Nov 25 11:30:01 h sshd[1]: Invalid user x from 1.1.1.1") == "linux"

    empty_df = parse_text("", log_format="linux").to_dataframe()
    assert list(empty_df.columns) == EVENT_COLUMNS
    assert empty_df.empty

    result = parse_file(FIXTURES / "sample_auth.log", default_year=2026)
    df = result.to_dataframe()
    assert list(df.columns) == EVENT_COLUMNS
    assert len(df) == 5
    assert isinstance(df["timestamp"].dtype, pd.DatetimeTZDtype)
