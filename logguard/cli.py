"""Command-line interface for LogGuard."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from logguard.detectors import DetectorConfig
from logguard.response import AnalysisReport, analyze_log_file


def format_cli_report(report: AnalysisReport) -> str:
    """Format an AnalysisReport into readable terminal output."""
    ps = report.parse_result
    lines = [
        "=== LogGuard Analysis ===",
        f"Lines processed: {ps.total_lines} | Parsed events: {ps.parsed_count} | Skipped: {ps.skipped_count}",
    ]
    if ps.skipped_reasons:
        reasons = ", ".join(f"{k}={v}" for k, v in sorted(ps.skipped_reasons.items()))
        lines.append(f"Skipped breakdown: {reasons}")

    lines.append(f"Alerts detected: {len(report.items)} (sorted by severity)")
    lines.append("")

    if not report.items:
        lines.append("No suspicious activity detected.")
        return "\n".join(lines)

    for idx, item in enumerate(report.items, start=1):
        alert = item.triage.alert
        triage = item.triage
        ev = alert.evidence
        lines.append(
            f"[{idx}] [{alert.severity.value.upper()}] {alert.rule_name} "
            f"({alert.mitre_attack.technique_id} - {alert.mitre_attack.technique_name})"
        )
        lines.append(
            f"    Evidence: {ev.event_count} events | {ev.start_time.isoformat()} -> {ev.end_time.isoformat()}"
        )
        lines.append(f"    IPs: {', '.join(ev.source_ips)} | Users: {', '.join(ev.usernames[:10])}")
        lines.append(
            f"    Triage ({triage.triage_source}): verdict={triage.verdict.value} "
            f"(confidence={triage.confidence:.2f})"
        )
        lines.append(f"    Explanation: {triage.explanation}")
        lines.append(f"    Action: {triage.recommended_action}")

        if item.block_recommendations:
            lines.append("    Suggested Block Commands (manual only, NOT executed):")
            for rec in item.block_recommendations[:5]:
                lines.append(f"      - {rec.iptables_command}")
                if rec.fail2ban_command:
                    lines.append(f"      - {rec.fail2ban_command}")
        lines.append("")

    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logguard",
        description="LogGuard: deterministic auth log analyzer with security-hardened Gemini triage",
    )
    parser.add_argument("logfile", type=Path, help="Path to auth.log, Windows CSV, or Windows JSON file")
    parser.add_argument(
        "--format",
        dest="log_format",
        choices=("auto", "linux", "windows_csv", "windows_json"),
        default="auto",
        help="Input log format (default: auto)",
    )
    parser.add_argument("--default-year", type=int, default=None, help="Year for syslog timestamps")
    parser.add_argument("--no-llm", action="store_true", help="Disable Gemini triage and use rule fallback")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Output structured JSON")
    parser.add_argument(
        "--bf-threshold",
        type=int,
        default=5,
        help="Brute-force failure threshold (>N in window, default: 5)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.logfile.is_file():
        parser.error(f"File not found: {args.logfile}")

    cfg = DetectorConfig(brute_force_max_failures=args.bf_threshold)
    report = analyze_log_file(
        args.logfile,
        log_format=args.log_format,
        default_year=args.default_year,
        detector_config=cfg,
        use_llm=not args.no_llm,
    )

    if args.as_json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(format_cli_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
