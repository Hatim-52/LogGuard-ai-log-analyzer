"""Precision, recall, FPR computation and threshold tuning evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from logguard.detectors import Alert, DetectionEngine, DetectorConfig
from logguard.eval.simulator import ALL_RULE_LABELS, LabeledEvent
from logguard.models import AuthEvent, EventType


@dataclass(frozen=True, slots=True)
class RuleMetrics:
    """Classification metrics for a single deterministic rule."""

    rule_name: str
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    recall: float
    fpr: float
    alert_count: int


@dataclass(frozen=True, slots=True)
class EvaluationReport:
    """Complete evaluation summary for a DetectorConfig preset."""

    preset_name: str
    config: DetectorConfig
    total_events: int
    per_rule: list[RuleMetrics]
    macro_precision: float
    macro_recall: float
    macro_fpr: float


def _event_matches_alert(event: AuthEvent, alert: Alert) -> bool:
    """Determine whether an AuthEvent falls inside an emitted Alert's evidence."""
    ev_start = alert.evidence.start_time
    ev_end = alert.evidence.end_time
    if not (ev_start <= event.timestamp <= ev_end):
        return False
    if event.source_ip not in alert.evidence.source_ips:
        return False
    if event.username not in alert.evidence.usernames:
        return False

    if alert.rule_name in {"brute_force", "credential_stuffing", "password_spraying"}:
        return event.event_type == EventType.FAILURE
    if alert.rule_name in {"off_hours_login", "rare_source_ip"}:
        return event.event_type == EventType.SUCCESS
    if alert.rule_name == "compromise_indicator":
        return True
    return False


def evaluate_detector(
    dataset: Sequence[LabeledEvent],
    config: DetectorConfig,
    *,
    preset_name: str = "default",
) -> EvaluationReport:
    """Evaluate DetectionEngine against ground-truth labeled events."""
    events = [item.event for item in dataset]
    alerts = DetectionEngine(config).analyze(events)

    alerts_by_rule: dict[str, list[Alert]] = {rule: [] for rule in ALL_RULE_LABELS}
    for alert in alerts:
        alerts_by_rule.setdefault(alert.rule_name, []).append(alert)

    per_rule: list[RuleMetrics] = []
    for rule in ALL_RULE_LABELS:
        rule_alerts = alerts_by_rule.get(rule, [])
        tp = fp = fn = tn = 0

        for item in dataset:
            actual = rule in item.labels
            predicted = any(_event_matches_alert(item.event, a) for a in rule_alerts)
            if actual and predicted:
                tp += 1
            elif not actual and predicted:
                fp += 1
            elif actual and not predicted:
                fn += 1
            else:
                tn += 1

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

        per_rule.append(
            RuleMetrics(
                rule_name=rule,
                tp=tp,
                fp=fp,
                fn=fn,
                tn=tn,
                precision=precision,
                recall=recall,
                fpr=fpr,
                alert_count=len(rule_alerts),
            )
        )

    n = len(per_rule)
    macro_precision = sum(m.precision for m in per_rule) / n if n else 0.0
    macro_recall = sum(m.recall for m in per_rule) / n if n else 0.0
    macro_fpr = sum(m.fpr for m in per_rule) / n if n else 0.0

    return EvaluationReport(
        preset_name=preset_name,
        config=config,
        total_events=len(dataset),
        per_rule=per_rule,
        macro_precision=macro_precision,
        macro_recall=macro_recall,
        macro_fpr=macro_fpr,
    )


def default_threshold_presets() -> list[tuple[str, DetectorConfig]]:
    """Return Strict, Balanced (Default), and Conservative presets for threshold tuning."""
    strict = DetectorConfig(
        brute_force_max_failures=3,
        brute_force_window_minutes=5,
        stuffing_min_distinct_users=3,
        stuffing_window_minutes=15,
        spray_min_distinct_ips=3,
        spray_low_slow_min_users=3,
        compromise_min_failures=2,
        business_hours_start=7,
        business_hours_end=19,
        rare_ip_min_user_logins=3,
        rare_ip_max_ratio=0.35,
    )
    balanced = DetectorConfig()
    conservative = DetectorConfig(
        brute_force_max_failures=10,
        brute_force_window_minutes=5,
        stuffing_min_distinct_users=8,
        stuffing_window_minutes=15,
        spray_min_distinct_ips=6,
        spray_low_slow_min_users=8,
        compromise_min_failures=5,
        business_hours_start=6,
        business_hours_end=22,
        rare_ip_min_user_logins=5,
        rare_ip_max_ratio=0.15,
    )
    return [
        ("Strict (High Sensitivity)", strict),
        ("Balanced (Default)", balanced),
        ("Conservative (Low Noise)", conservative),
    ]


def run_threshold_sweep(dataset: Sequence[LabeledEvent]) -> list[EvaluationReport]:
    """Run evaluation across all threshold tuning presets."""
    return [
        evaluate_detector(dataset, cfg, preset_name=name)
        for name, cfg in default_threshold_presets()
    ]


def format_markdown_tables(reports: Sequence[EvaluationReport]) -> str:
    """Format per-rule metrics for the Balanced preset and threshold comparison as Markdown."""
    lines: list[str] = []

    balanced = next((r for r in reports if "Balanced" in r.preset_name), reports[0])
    lines.append(f"### Per-Rule Results ({balanced.preset_name}, {balanced.total_events} events)")
    lines.append("")
    lines.append("| Rule | Alerts | TP | FP | FN | Precision | Recall | FPR |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
    for m in balanced.per_rule:
        lines.append(
            f"| `{m.rule_name}` | {m.alert_count} | {m.tp} | {m.fp} | {m.fn} | "
            f"{m.precision:.3f} | {m.recall:.3f} | {m.fpr:.4f} |"
        )
    lines.append(
        f"| **Macro Average** | **{sum(m.alert_count for m in balanced.per_rule)}** | — | — | — | "
        f"**{balanced.macro_precision:.3f}** | **{balanced.macro_recall:.3f}** | **{balanced.macro_fpr:.4f}** |"
    )
    lines.append("")
    lines.append("### Threshold Tuning Comparison")
    lines.append("")
    lines.append("| Preset | Total Alerts | Macro Precision | Macro Recall | Macro FPR |")
    lines.append("|---|---:|---:|---:|---:|")
    for rep in reports:
        total_alerts = sum(m.alert_count for m in rep.per_rule)
        lines.append(
            f"| {rep.preset_name} | {total_alerts} | "
            f"{rep.macro_precision:.3f} | {rep.macro_recall:.3f} | {rep.macro_fpr:.4f} |"
        )

    return "\n".join(lines)
