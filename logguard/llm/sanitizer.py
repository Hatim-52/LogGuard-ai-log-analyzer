"""Sanitization helpers for untrusted log fields before LLM prompt construction."""

from __future__ import annotations

import html
import re
import unicodedata
from typing import Any

from logguard.detectors.models import Alert

DEFAULT_MAX_FIELD_LEN = 64
DEFAULT_MAX_SUMMARY_LEN = 256
DEFAULT_MAX_LIST_ITEMS = 20

# Match ASCII C0/C1 control chars (including \r, \n, \t) and Unicode format chars (e.g. bidi RLO)
_WHITESPACE_COLLAPSE_RE = re.compile(r"\s+")


def strip_control_chars(value: str) -> str:
    """Remove ASCII/Unicode control and format characters; replace newlines/tabs with spaces."""
    cleaned_chars: list[str] = []
    for ch in value:
        if ch in {"\n", "\r", "\t"}:
            cleaned_chars.append(" ")
            continue
        category = unicodedata.category(ch)
        # Cc = Control, Cf = Format (zero-width / bidi overrides), Cs/Co = Surrogate/Private
        if category in {"Cc", "Cf", "Cs"}:
            continue
        cleaned_chars.append(ch)
    return "".join(cleaned_chars)


def sanitize_untrusted_text(
    value: str,
    *,
    max_length: int = DEFAULT_MAX_FIELD_LEN,
) -> str:
    """Sanitize an untrusted log-derived string for safe inclusion in an LLM data payload.

    - Strips control, newline, and Unicode bidi/format characters
    - Collapses repeated whitespace
    - Escapes angle brackets and backticks to prevent tag/fence breakout
    - Enforces a strict maximum character length
    """
    stripped = strip_control_chars(value)
    collapsed = _WHITESPACE_COLLAPSE_RE.sub(" ", stripped).strip()
    # Neutralize HTML/XML tags and Markdown code fences so untrusted text cannot close data tags
    escaped = html.escape(collapsed, quote=True).replace("`", "'")
    if len(escaped) > max_length:
        return escaped[: max_length - 3].rstrip() + "..."
    return escaped


def sanitize_value(
    value: Any,
    *,
    max_length: int = DEFAULT_MAX_FIELD_LEN,
    max_list_items: int = DEFAULT_MAX_LIST_ITEMS,
) -> Any:
    """Recursively sanitize nested metadata values from AlertEvidence.details."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return sanitize_untrusted_text(value, max_length=max_length)
    if isinstance(value, (list, tuple, set)):
        items = list(value)[:max_list_items]
        return [sanitize_value(item, max_length=max_length, max_list_items=max_list_items) for item in items]
    if isinstance(value, dict):
        sanitized_dict: dict[str, Any] = {}
        for k, v in list(value.items())[:max_list_items]:
            safe_key = sanitize_untrusted_text(str(k), max_length=48)
            sanitized_dict[safe_key] = sanitize_value(
                v, max_length=max_length, max_list_items=max_list_items
            )
        return sanitized_dict
    return sanitize_untrusted_text(str(value), max_length=max_length)


def build_sanitized_alert_payload(
    alert: Alert,
    *,
    max_field_length: int = DEFAULT_MAX_FIELD_LEN,
    max_list_items: int = DEFAULT_MAX_LIST_ITEMS,
) -> dict[str, Any]:
    """Build a strictly structured, raw-log-free, sanitized dict for LLM triage."""
    safe_users = [
        sanitize_untrusted_text(u, max_length=max_field_length)
        for u in alert.evidence.usernames[:max_list_items]
    ]
    safe_ips = [
        sanitize_untrusted_text(ip, max_length=max_field_length)
        for ip in alert.evidence.source_ips[:max_list_items]
    ]
    safe_services = [
        sanitize_untrusted_text(svc, max_length=max_field_length)
        for svc in alert.evidence.services[:max_list_items]
    ]
    safe_details = sanitize_value(
        alert.evidence.details,
        max_length=max_field_length,
        max_list_items=max_list_items,
    )

    return {
        "alert_id": alert.alert_id,
        "rule_name": alert.rule_name,
        "severity": alert.severity.value,
        "mitre_attack": alert.mitre_attack.to_dict(),
        "evidence": {
            "event_count": alert.evidence.event_count,
            "start_time": alert.evidence.start_time.isoformat(),
            "end_time": alert.evidence.end_time.isoformat(),
            "source_ips": safe_ips,
            "total_source_ips": len(alert.evidence.source_ips),
            "usernames": safe_users,
            "total_usernames": len(alert.evidence.usernames),
            "services": safe_services,
            "details": safe_details,
        },
        "deterministic_summary": sanitize_untrusted_text(
            alert.summary, max_length=DEFAULT_MAX_SUMMARY_LEN
        ),
    }
