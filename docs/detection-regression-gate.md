# Detection Regression Gate

`wscan/detection_gate.py` and `scripts/check_detection_gate.py` implement a
fail-closed regression gate for detection scorecards and Nightly release
freshness checks.

## Scorecard Format

A scorecard is a JSON object with top-level traceability fields and a `cells`
array keyed by `(check, carrier, mode)`:

```json
{
  "suite_id": "nightly-recall-v1",
  "commit_sha": "abc1234",
  "baseline_ref": "main",
  "generated_at": "2026-01-15T18:00:00Z",
  "status": "passed",
  "repro_command": "python3 main.py scan http://127.0.0.1:8000 --checks xss sqli --no-monitor --llm none",
  "cells": [
    {
      "check": "xss",
      "carrier": "query",
      "mode": "normal",
      "tp": 4,
      "fn": 0,
      "fp": 0,
      "tn": 4,
      "attempts": 8,
      "expected_positives": 4,
      "expected_negatives": 4,
      "status": "executed"
    }
  ]
}
```

### Field Validation

- `tp`, `fn`, `fp`, `tn` (optional), `attempts`, `expected_positives`, and
  `expected_negatives` must be non-boolean, non-negative bounded integers.
- Count consistency is enforced fail-closed on both parsed JSON and typed
  `Scorecard` instances: `tp + fn == expected_positives`, `fp + tn == expected_negatives`
  (when `tn` is present), and `fp <= expected_negatives` (when `tn` is omitted).
- Floating-point thresholds (`max_recall_drop`, `max_fpr_increase`,
  `max_age_hours`) must be non-boolean finite numbers within safe numeric bounds.
- `generated_at` must be an ISO-8601 timestamp with an explicit UTC (`Z`) or
  timezone offset (normalized to UTC internally).
- Duplicate `(check, carrier, mode)` keys, malformed containers, or circular
  references fail closed with `GateValidationError` (CLI exit code `2`).

## Fail-Closed Gate Rules

Any violation sets `passed=False` and causes the CLI to exit with code `1`:

| Violation Code | Trigger |
| --- | --- |
| `recall_regression` | `candidate.fn > baseline.fn`, `recall < baseline.recall - max_recall_drop`, or `fn > 0` when `--require-full-recall` is enabled |
| `fpr_regression` | `candidate.fp > baseline.fp` or `fpr > baseline.fpr + max_fpr_increase` |
| `denominator_regression` | `candidate.expected_positives < baseline.expected_positives`, `candidate.expected_negatives < baseline.expected_negatives`, or a baseline `(check, carrier, mode)` cell is missing from the candidate |
| `empty_baseline` | Baseline scorecard is supplied with zero cells |
| `zero_attempts` | Any cell has `attempts == 0` |
| `skipped` / `timeout` / `browser_unavailable` / `error` / `unregistered` | Any cell has a non-passing execution status |
| `unregistered_scanner` | Any cell references a `check` ID not registered in `wscan.scanners.SCANNERS` |
| `empty_scorecard` | Candidate or Nightly scorecard contains zero cells |

Improvements (fewer FN or fewer FP with a non-shrinking denominator) pass the
gate and are reported with `verdict="improved"` and exact positive/negative
deltas.

## Nightly Freshness Release Gate

`evaluate_nightly_freshness` verifies that the latest Nightly `main` scorecard:

1. Exists (missing Nightly blocks release with `missing_nightly`).
2. Has `status == "passed"` (otherwise `nightly_not_passed`).
3. Has a valid `generated_at` timestamp not older than `max_age_hours`
   (default `36` hours) and not skewed into the future beyond tolerance
   (otherwise `stale_nightly`).
4. Contains at least one verified cell where every cell is registered,
   `status == "executed"`, and `attempts > 0`.

## Secret Redaction & Markdown/JSON Safety

- `render_gate_json` serializes with `allow_nan=False`.
- `repro_command`, `commit_sha`, `suite_id`, `baseline_ref`, cell notes,
  metadata, violation messages, and rendered JSON/Markdown summaries
  automatically redact secret patterns (full-line `Authorization`,
  `Proxy-Authorization`, `Cookie`, and `Set-Cookie` headers up to newline,
  `Bearer`/`Basic` tokens, `sk-`, `AIza`, `token=`, `api_key=`, `password=`,
  and sensitive dictionary keys).
- `render_gate_markdown` escapes pipes and newlines in table cells and header
  metadata, and wraps `repro_command` in a dynamic backtick fence longer than
  any backtick run inside the command.

## CLI Usage

```sh
python3 scripts/check_detection_gate.py \
  --baseline baseline_scorecard.json \
  --candidate candidate_scorecard.json \
  --nightly nightly_scorecard.json \
  --max-nightly-age-hours 36 \
  --require-full-recall \
  --json-out artifacts/gate_result.json \
  --md-out artifacts/gate_summary.md
```

Exit codes:
- `0`: Gate passed.
- `1`: Gate failed (regression, non-passing cell, zero attempts, unregistered
  scanner, empty scorecard, or stale/failed Nightly).
- `2`: Invalid input, unreadable file, malformed JSON, or schema validation
  error.

## PR vs Nightly Tracking Contract

- **PR gate**: Compares the PR candidate scorecard against the `main` baseline
  scorecard using `commit_sha`, `suite_id`, and `baseline_ref` traceability
  fields.
- **Nightly release gate**: Runs the full real-browser recall suite on a
  schedule and publishes a timestamped scorecard; releases require a passing
  Nightly scorecard within the configured TTL (`--max-nightly-age-hours`).
