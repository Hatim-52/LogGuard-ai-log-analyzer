"""Parser for Windows Security Event Log exports (4624/4625) in CSV and JSON."""

from __future__ import annotations

import csv
import io
import json
import re
from typing import Any, Mapping

from logguard.models import AuthEvent, EventType, ParseResult
from logguard.parsers.base import normalize_ip, parse_timestamp_utc

_EVENT_OUTCOMES: dict[int, EventType] = {
    4624: EventType.SUCCESS,
    4625: EventType.FAILURE,
}

_EVENT_ID_KEYS = ("EventID", "EventId", "Id", "event_id", "id")
_TIMESTAMP_KEYS = ("TimeCreated", "Timestamp", "TimeGenerated", "UtcTime", "timestamp", "time")
_USERNAME_KEYS = ("TargetUserName", "AccountName", "UserName", "username", "user")
_IP_KEYS = ("IpAddress", "SourceNetworkAddress", "ClientAddress", "source_ip", "ip_address", "ip")

_MSG_USER_RE = re.compile(r"Account Name:\s*(?P<val>[^\r\n]+)")
_MSG_IP_RE = re.compile(r"Source Network Address:\s*(?P<val>[^\r\n]+)")


def _first_present(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key]
    return None


def _flatten_event_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """Extract top-level and nested Windows EventData fields into a flat lookup dict."""
    flat: dict[str, Any] = dict(record)

    # Support {"Event": {"System": ..., "EventData": ...}} wrappers
    event_node = record.get("Event")
    if isinstance(event_node, Mapping):
        system_node = event_node.get("System")
        if isinstance(system_node, Mapping):
            for k, v in system_node.items():
                flat.setdefault(k, v)
        event_data_node = event_node.get("EventData")
        if isinstance(event_data_node, Mapping):
            _merge_event_data(flat, event_data_node)

    event_data = record.get("EventData")
    if isinstance(event_data, Mapping):
        _merge_event_data(flat, event_data)

    return flat


def _merge_event_data(target: dict[str, Any], event_data: Mapping[str, Any]) -> None:
    """Merge dict or XML-style Data list from Windows EventData."""
    data_list = event_data.get("Data")
    if isinstance(data_list, list):
        for item in data_list:
            if isinstance(item, Mapping):
                name = item.get("@Name") or item.get("Name")
                val = item.get("#text") if "#text" in item else item.get("Value")
                if isinstance(name, str) and val not in (None, ""):
                    target.setdefault(name, val)

    for k, v in event_data.items():
        if k != "Data" and v not in (None, ""):
            target.setdefault(k, v)


def _extract_from_message(record: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """Fallback extraction when Event Viewer CSV only includes a rendered Message blob."""
    msg = record.get("Message") or record.get("message")
    if not isinstance(msg, str) or not msg:
        return None, None

    # In 4624/4625 messages, "New Logon:" / "Account For Which Logon Failed:" holds the target user.
    # Take the last "Account Name:" match when both Subject and Target sections are present.
    user_matches = _MSG_USER_RE.findall(msg)
    user = user_matches[-1].strip() if user_matches else None

    ip_match = _MSG_IP_RE.search(msg)
    ip = ip_match.group("val").strip() if ip_match else None
    return user, ip


def _normalize_windows_record(
    record: Mapping[str, Any],
    *,
    raw_line: str,
    result: ParseResult,
) -> AuthEvent | None:
    flat = _flatten_event_record(record)

    raw_event_id = _first_present(flat, _EVENT_ID_KEYS)
    if raw_event_id is None:
        result.record_skip("missing_event_id")
        return None
    try:
        event_id = int(str(raw_event_id).strip())
    except ValueError:
        result.record_skip("invalid_event_id")
        return None

    event_type = _EVENT_OUTCOMES.get(event_id)
    if event_type is None:
        result.record_skip("unsupported_event_id")
        return None

    raw_ts = _first_present(flat, _TIMESTAMP_KEYS)
    timestamp = parse_timestamp_utc(str(raw_ts) if raw_ts is not None else None)
    if timestamp is None:
        result.record_skip("invalid_timestamp")
        return None

    raw_user = _first_present(flat, _USERNAME_KEYS)
    raw_ip = _first_present(flat, _IP_KEYS)

    if raw_user is None or raw_ip is None:
        msg_user, msg_ip = _extract_from_message(flat)
        if raw_user is None:
            raw_user = msg_user
        if raw_ip is None:
            raw_ip = msg_ip

    username = str(raw_user).strip() if raw_user is not None else ""
    if not username or username == "-":
        result.record_skip("missing_username")
        return None

    source_ip = normalize_ip(str(raw_ip) if raw_ip is not None else None)
    if source_ip is None:
        result.record_skip("invalid_or_missing_ip")
        return None

    return AuthEvent(
        timestamp=timestamp,
        source_ip=source_ip,
        username=username,
        event_type=event_type,
        service="windows_security",
        raw_line=raw_line,
    )


class WindowsCsvParser:
    """Parse Windows Security Event 4624/4625 records exported as CSV."""

    def parse_text(self, content: str) -> ParseResult:
        """Parse CSV text with a header row; skip malformed rows cleanly."""
        result = ParseResult()
        stripped = content.lstrip("\ufeff")
        if not stripped.strip():
            return result

        # Track raw lines for faithful raw_line preservation while using csv.reader for robustness
        reader = csv.reader(io.StringIO(stripped))
        try:
            headers = next(reader)
        except StopIteration:
            return result

        headers = [h.strip() for h in headers]
        if not any(headers):
            result.total_lines += 1
            result.record_skip("empty_csv_header")
            return result

        for row in reader:
            result.total_lines += 1
            if not row or all(not cell.strip() for cell in row):
                result.record_skip("empty_line")
                continue

            raw_line = ",".join(row)
            if len(row) != len(headers):
                result.record_skip("malformed_csv_row")
                continue

            record = {headers[i]: row[i].strip() for i in range(len(headers))}
            event = _normalize_windows_record(record, raw_line=raw_line, result=result)
            if event is not None:
                result.events.append(event)

        return result


class WindowsJsonParser:
    """Parse Windows Security Event 4624/4625 records from JSON or NDJSON."""

    def parse_text(self, content: str) -> ParseResult:
        """Parse JSON array/object or newline-delimited JSON without crashing."""
        result = ParseResult()
        stripped = content.lstrip("\ufeff").strip()
        if not stripped:
            return result

        # Try full-document JSON first (list, wrapper dict, or single event dict)
        if stripped[0] in {"[", "{"}:
            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError:
                # Fall through to line-by-line NDJSON parsing if input starts with '{'
                if stripped[0] == "{":
                    return self._parse_ndjson(stripped)
                result.total_lines = 1
                result.record_skip("invalid_json")
                return result

            records = self._extract_record_list(payload)
            if records is None:
                result.total_lines = 1
                result.record_skip("invalid_json_structure")
                return result

            for item in records:
                result.total_lines += 1
                if not isinstance(item, Mapping):
                    result.record_skip("invalid_json_record")
                    continue
                raw_line = json.dumps(item, ensure_ascii=False, separators=(",", ":"))
                event = _normalize_windows_record(item, raw_line=raw_line, result=result)
                if event is not None:
                    result.events.append(event)
            return result

        return self._parse_ndjson(stripped)

    @staticmethod
    def _extract_record_list(payload: Any) -> list[Any] | None:
        if isinstance(payload, list):
            return payload
        if isinstance(payload, Mapping):
            for wrapper_key in ("events", "Events", "records", "Records", "value"):
                if wrapper_key in payload and isinstance(payload[wrapper_key], list):
                    return payload[wrapper_key]
            return [payload]
        return None

    @staticmethod
    def _parse_ndjson(content: str) -> ParseResult:
        result = ParseResult()
        for raw_line in content.splitlines():
            result.total_lines += 1
            line = raw_line.strip()
            if not line:
                result.record_skip("empty_line")
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                result.record_skip("invalid_json_line")
                continue
            if not isinstance(item, Mapping):
                result.record_skip("invalid_json_record")
                continue
            event = _normalize_windows_record(item, raw_line=line, result=result)
            if event is not None:
                result.events.append(event)
        return result
