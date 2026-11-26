"""Evaluation suite for LogGuard deterministic detectors."""

from logguard.eval.metrics import (
    EvaluationReport,
    RuleMetrics,
    default_threshold_presets,
    evaluate_detector,
    format_markdown_tables,
    run_threshold_sweep,
)
from logguard.eval.simulator import (
    ALL_RULE_LABELS,
    LabeledEvent,
    generate_synthetic_dataset,
    write_synthetic_auth_log,
)

__all__ = [
    "ALL_RULE_LABELS",
    "EvaluationReport",
    "LabeledEvent",
    "RuleMetrics",
    "default_threshold_presets",
    "evaluate_detector",
    "format_markdown_tables",
    "generate_synthetic_dataset",
    "run_threshold_sweep",
    "write_synthetic_auth_log",
]
