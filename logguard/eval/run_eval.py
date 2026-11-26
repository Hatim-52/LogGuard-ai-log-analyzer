"""CLI runner for Stage 4 evaluation."""

from __future__ import annotations

import argparse
from pathlib import Path

from logguard.eval.metrics import format_markdown_tables, run_threshold_sweep
from logguard.eval.simulator import generate_synthetic_dataset, write_synthetic_auth_log


def main() -> None:
    parser = argparse.ArgumentParser(description="Run LogGuard deterministic detector evaluation.")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for synthetic dataset")
    parser.add_argument(
        "--export-log",
        type=Path,
        default=None,
        help="Optional path to export the generated synthetic auth.log",
    )
    args = parser.parse_args()

    dataset = generate_synthetic_dataset(seed=args.seed)
    if args.export_log is not None:
        write_synthetic_auth_log(args.export_log, seed=args.seed)

    reports = run_threshold_sweep(dataset)
    print(format_markdown_tables(reports))


if __name__ == "__main__":
    main()
