#!/usr/bin/env python3
"""CLI runner for the Detection Regression Gate and Nightly Freshness Gate.

Exit codes:
  0: Gate passed (no regressions, valid cells, Nightly fresh if supplied).
  1: Gate failed (regression, zero attempts, non-passing status, unregistered
     scanner, empty scorecard, or stale/failed Nightly).
  2: Invalid input, unreadable file, malformed JSON, or schema validation error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from wscan.detection_gate import (  # noqa: E402
    DEFAULT_MAX_NIGHTLY_AGE_HOURS,
    GateValidationError,
    evaluate_detection_gate,
    render_gate_json,
    render_gate_markdown,
)


def _load_json_file(path_str: str, label: str) -> Any:
    path = Path(path_str)
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise GateValidationError(f"Failed to read {label} file '{path_str}': {exc}") from exc
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, ValueError) as exc:
        raise GateValidationError(
            f"Invalid JSON in {label} file '{path_str}': {exc}"
        ) from exc


def _write_text_file(path_str: str, content: str, label: str) -> None:
    path = Path(path_str)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise GateValidationError(f"Failed to write {label} file '{path_str}': {exc}") from exc


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Evaluate detection scorecard diffs and Nightly freshness."
    )
    parser.add_argument(
        "--baseline",
        default=None,
        help="Path to baseline scorecard JSON file.",
    )
    parser.add_argument(
        "--candidate",
        required=True,
        help="Path to candidate scorecard JSON file.",
    )
    parser.add_argument(
        "--nightly",
        default=None,
        help="Optional path to Nightly main scorecard JSON file.",
    )
    parser.add_argument(
        "--max-nightly-age-hours",
        type=float,
        default=DEFAULT_MAX_NIGHTLY_AGE_HOURS,
        help=(
            "Maximum allowed age in hours for Nightly scorecard "
            f"(default: {DEFAULT_MAX_NIGHTLY_AGE_HOURS})."
        ),
    )
    parser.add_argument(
        "--max-recall-drop",
        type=float,
        default=0.0,
        help="Maximum tolerated recall drop vs baseline (default: 0.0).",
    )
    parser.add_argument(
        "--max-fpr-increase",
        type=float,
        default=0.0,
        help="Maximum tolerated FPR increase vs baseline (default: 0.0).",
    )
    parser.add_argument(
        "--require-full-recall",
        action="store_true",
        help="Fail closed if any cell has fn > 0.",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional path to write secret-redacted JSON gate summary.",
    )
    parser.add_argument(
        "--md-out",
        default=None,
        help="Optional path to write secret-redacted Markdown gate summary.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        candidate_payload = _load_json_file(args.candidate, "candidate")
        baseline_payload = (
            _load_json_file(args.baseline, "baseline")
            if args.baseline is not None
            else None
        )
        eval_kwargs: dict[str, Any] = {
            "baseline": baseline_payload,
            "max_recall_drop": args.max_recall_drop,
            "max_fpr_increase": args.max_fpr_increase,
            "require_full_recall": args.require_full_recall,
            "max_nightly_age_hours": args.max_nightly_age_hours,
        }
        if args.nightly is not None:
            eval_kwargs["nightly"] = _load_json_file(args.nightly, "nightly")

        result = evaluate_detection_gate(candidate_payload, **eval_kwargs)

        json_text = render_gate_json(result)
        md_text = render_gate_markdown(result)

        if args.json_out:
            _write_text_file(args.json_out, json_text + "\n", "JSON output")

        if args.md_out:
            _write_text_file(args.md_out, md_text, "Markdown output")

        sys.stdout.write(md_text)
        return 0 if result.passed else 1

    except (GateValidationError, OSError, UnicodeDecodeError, ValueError) as exc:
        sys.stderr.write(f"Gate validation error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
