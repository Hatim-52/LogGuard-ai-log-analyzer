"""Unit tests for Stage 4 synthetic dataset simulation and evaluation metrics."""

from __future__ import annotations

from pathlib import Path

from logguard.eval import (
    ALL_RULE_LABELS,
    format_markdown_tables,
    generate_synthetic_dataset,
    run_threshold_sweep,
    write_synthetic_auth_log,
)
from logguard.parsers import parse_file


def test_synthetic_dataset_is_deterministic_and_covers_all_rules() -> None:
    ds1 = generate_synthetic_dataset(seed=42)
    ds2 = generate_synthetic_dataset(seed=42)
    assert ds1 == ds2

    present_labels = {label for item in ds1 for label in item.labels}
    assert present_labels == set(ALL_RULE_LABELS)
    assert any(not item.labels for item in ds1)


def test_synthetic_auth_log_roundtrips_through_linux_parser(tmp_path: Path) -> None:
    out_path = tmp_path / "synthetic_auth.log"
    write_synthetic_auth_log(out_path, seed=42)
    parsed = parse_file(out_path, default_year=2026)

    dataset = generate_synthetic_dataset(seed=42)
    assert parsed.parsed_count == len(dataset)
    assert parsed.skipped_count == 0


def test_threshold_sweep_shows_precision_recall_fpr_tradeoff() -> None:
    dataset = generate_synthetic_dataset(seed=42)
    reports = run_threshold_sweep(dataset)
    assert len(reports) == 3

    strict, balanced, conservative = reports
    for rep in reports:
        assert 0.0 <= rep.macro_precision <= 1.0
        assert 0.0 <= rep.macro_recall <= 1.0
        assert 0.0 <= rep.macro_fpr <= 1.0
        for m in rep.per_rule:
            assert m.tp + m.fp + m.fn + m.tn == len(dataset)

    # Strict catches at least as many true positives (higher/equal recall) but has higher/equal FPR than Conservative
    assert strict.macro_recall >= conservative.macro_recall
    assert strict.macro_fpr >= conservative.macro_fpr
    assert conservative.macro_precision >= strict.macro_precision

    md = format_markdown_tables(reports)
    assert "| Rule | Alerts |" in md
    assert "Threshold Tuning Comparison" in md
