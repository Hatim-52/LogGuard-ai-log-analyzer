"""End-to-end analysis pipeline and suggest-only response recommendations."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from logguard.detectors import Alert, DetectionEngine, DetectorConfig, Severity
from logguard.llm import AlertTriager, LLMClient, TriageResult, build_rule_fallback
from logguard.models import ParseResult
from logguard.parsers import LogFormat, parse_text

_BLOCK_ELIGIBLE_RULES = {
    "brute_force",
    "credential_stuffing",
    "password_spraying",
    "compromise_indicator",
}


@dataclass(frozen=True, slots=True)
class BlockRecommendation:
    """Suggested defensive firewall/fail2ban commands (never auto-executed)."""

    ip_address: str
    iptables_command: str
    fail2ban_command: str | None
    note: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip_address": self.ip_address,
            "iptables_command": self.iptables_command,
            "fail2ban_command": self.fail2ban_command,
            "note": self.note,
            "auto_executed": False,
        }


def suggest_block_commands(alert: Alert) -> list[BlockRecommendation]:
    """Generate suggest-only fail2ban/iptables block commands for an attack alert.

    Commands are strictly advisory and never executed automatically.
    """
    if alert.rule_name not in _BLOCK_ELIGIBLE_RULES:
        return []
    if alert.severity not in {Severity.HIGH, Severity.CRITICAL}:
        return []

    recommendations: list[BlockRecommendation] = []
    is_ssh = "ssh" in alert.evidence.services

    for raw_ip in alert.evidence.source_ips:
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue

        # Skip loopback / unspecified addresses to avoid self-lockout recommendations
        if ip_obj.is_loopback or ip_obj.is_unspecified:
            continue

        canonical_ip = str(ip_obj)
        fw_tool = "iptables" if ip_obj.version == 4 else "ip6tables"
        iptables_cmd = f"sudo {fw_tool} -A INPUT -s {canonical_ip} -j DROP"
        fail2ban_cmd = (
            f"sudo fail2ban-client set sshd banip {canonical_ip}" if is_ssh else None
        )
        recommendations.append(
            BlockRecommendation(
                ip_address=canonical_ip,
                iptables_command=iptables_cmd,
                fail2ban_command=fail2ban_cmd,
                note="Suggestion only — verify ownership/NAT before applying manually.",
            )
        )

    return recommendations


@dataclass(slots=True)
class TriagedAlertItem:
    """Pairs a triaged alert with any suggest-only block recommendations."""

    triage: TriageResult
    block_recommendations: list[BlockRecommendation] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = self.triage.to_dict()
        data["block_recommendations"] = [rec.to_dict() for rec in self.block_recommendations]
        return data


@dataclass(slots=True)
class AnalysisReport:
    """Complete output of parsing, deterministic detection, LLM triage, and block advice."""

    parse_result: ParseResult
    items: list[TriagedAlertItem]

    def to_dict(self) -> dict[str, Any]:
        return {
            "parse_summary": {
                "total_lines": self.parse_result.total_lines,
                "parsed_count": self.parse_result.parsed_count,
                "skipped_count": self.parse_result.skipped_count,
                "skipped_reasons": dict(self.parse_result.skipped_reasons),
            },
            "alert_count": len(self.items),
            "alerts": [item.to_dict() for item in self.items],
        }


def analyze_log_text(
    content: str,
    *,
    log_format: LogFormat = "auto",
    filename: str | None = None,
    default_year: int | None = None,
    detector_config: DetectorConfig | None = None,
    use_llm: bool = True,
    llm_client: LLMClient | None = None,
) -> AnalysisReport:
    """Run the full LogGuard pipeline on raw log text."""
    parse_result = parse_text(
        content,
        log_format=log_format,
        filename=filename,
        default_year=default_year,
    )
    alerts = DetectionEngine(detector_config).analyze(parse_result.events)

    triager = AlertTriager(client=llm_client) if use_llm else None
    items: list[TriagedAlertItem] = []

    for alert in alerts:
        triage = (
            triager.triage_alert(alert)
            if triager is not None
            else build_rule_fallback(alert, reason="llm_disabled")
        )
        recs = suggest_block_commands(alert)
        items.append(TriagedAlertItem(triage=triage, block_recommendations=recs))

    return AnalysisReport(parse_result=parse_result, items=items)


def analyze_log_file(
    path: str | Path,
    *,
    log_format: LogFormat = "auto",
    default_year: int | None = None,
    detector_config: DetectorConfig | None = None,
    use_llm: bool = True,
    llm_client: LLMClient | None = None,
) -> AnalysisReport:
    """Read a log file from disk and run the full LogGuard pipeline."""
    file_path = Path(path)
    content = file_path.read_text(encoding="utf-8", errors="replace")
    return analyze_log_text(
        content,
        log_format=log_format,
        filename=file_path.name,
        default_year=default_year,
        detector_config=detector_config,
        use_llm=use_llm,
        llm_client=llm_client,
    )
