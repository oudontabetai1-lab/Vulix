"""Deterministic unit and CLI tests for the Detection Regression Gate."""
from __future__ import annotations

import json
import math
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from wscan.detection_gate import (
    GateValidationError,
    Scorecard,
    ScorecardCell,
    evaluate_detection_gate,
    evaluate_nightly_freshness,
    parse_scorecard,
    render_gate_json,
    render_gate_markdown,
)
from wscan.scanners import SCANNERS

_REPO_ROOT = Path(__file__).resolve().parents[1]
_CLI_SCRIPT = _REPO_ROOT / "scripts" / "check_detection_gate.py"


def _cell(
    check: str = "xss",
    carrier: str = "query",
    mode: str = "normal",
    *,
    tp: int = 4,
    fn: int = 0,
    fp: int = 0,
    tn: int | None = 4,
    attempts: int = 8,
    expected_positives: int | None = None,
    expected_negatives: int | None = None,
    status: str = "executed",
    note: str = "",
) -> dict[str, Any]:
    return {
        "check": check,
        "carrier": carrier,
        "mode": mode,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "attempts": attempts,
        "expected_positives": (tp + fn) if expected_positives is None else expected_positives,
        "expected_negatives": (
            (fp + tn if tn is not None else fp)
            if expected_negatives is None
            else expected_negatives
        ),
        "status": status,
        "note": note,
    }


def _scorecard(
    cells: list[dict[str, Any]],
    *,
    generated_at: str = "2026-06-01T12:00:00Z",
    commit_sha: str = "abc1234",
    suite_id: str = "pr-smoke-v1",
    baseline_ref: str = "main",
    repro_command: str = "python3 main.py scan http://127.0.0.1:8000 --checks xss",
    status: str = "passed",
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "cells": cells,
        "generated_at": generated_at,
        "commit_sha": commit_sha,
        "suite_id": suite_id,
        "baseline_ref": baseline_ref,
        "repro_command": repro_command,
        "status": status,
    }
    if metadata is not None:
        payload["metadata"] = metadata
    return payload


def test_clean_matching_baseline_and_candidate_passes():
    base = _scorecard([
        _cell("xss", "query", "normal", tp=4, fn=0, fp=0, tn=4, attempts=8),
        _cell("sqli", "form", "normal", tp=3, fn=1, fp=1, tn=3, attempts=8),
    ], commit_sha="base111")
    cand = _scorecard([
        _cell("xss", "query", "normal", tp=4, fn=0, fp=0, tn=4, attempts=8),
        _cell("sqli", "form", "normal", tp=3, fn=1, fp=1, tn=3, attempts=8),
    ], commit_sha="cand222", baseline_ref="base111")

    res = evaluate_detection_gate(cand, baseline=base)
    assert res.passed is True
    assert res.violations == ()
    assert res.candidate_metrics.tp == 7
    assert res.candidate_metrics.fn == 1
    assert res.candidate_metrics.fp == 1
    assert res.candidate_metrics.tn == 7
    assert res.candidate_metrics.recall == pytest.approx(7 / 8)
    assert res.candidate_metrics.precision == pytest.approx(7 / 8)
    assert res.candidate_metrics.fpr == pytest.approx(1 / 8)
    assert res.recall_delta == pytest.approx(0.0)
    assert res.fpr_delta == pytest.approx(0.0)
    assert all(d.verdict == "pass" for d in res.cell_diffs)


def test_fn_regression_fails_with_recall_regression():
    base = _scorecard([_cell("xss", "query", "normal", tp=4, fn=0, fp=0, tn=4)])
    cand = _scorecard([_cell("xss", "query", "normal", tp=3, fn=1, fp=0, tn=4)])

    res = evaluate_detection_gate(cand, baseline=base)
    assert res.passed is False
    codes = {v.code for v in res.violations}
    assert "recall_regression" in codes
    assert res.fn_delta == 1
    assert res.recall_delta == pytest.approx(-0.25)


def test_fp_regression_fails_with_fpr_regression():
    base = _scorecard([_cell("sqli", "form", "normal", tp=4, fn=0, fp=0, tn=4)])
    cand = _scorecard([_cell("sqli", "form", "normal", tp=4, fn=0, fp=1, tn=3)])

    res = evaluate_detection_gate(cand, baseline=base)
    assert res.passed is False
    codes = {v.code for v in res.violations}
    assert "fpr_regression" in codes
    assert res.fp_delta == 1
    assert res.fpr_delta == pytest.approx(0.25)


def test_denominator_shrinkage_and_dropped_cell_fail_closed():
    base = _scorecard([
        _cell("xss", "query", "normal", tp=4, fn=0, fp=0, tn=4, expected_positives=4),
        _cell("sqli", "form", "normal", tp=2, fn=0, fp=0, tn=2, expected_positives=2),
    ])
    # xss denominator shrank from 4 to 3, and sqli cell was dropped
    cand = _scorecard([
        _cell("xss", "query", "normal", tp=3, fn=0, fp=0, tn=4, expected_positives=3),
    ])

    res = evaluate_detection_gate(cand, baseline=base)
    assert res.passed is False
    denom_violations = [v for v in res.violations if v.code == "denominator_regression"]
    assert len(denom_violations) == 2
    assert res.denominator_delta == -3


@pytest.mark.parametrize(
    ("status", "attempts", "expected_code"),
    [
        ("executed", 0, "zero_attempts"),
        ("skipped", 1, "skipped"),
        ("timeout", 1, "timeout"),
        ("browser_unavailable", 1, "browser_unavailable"),
        ("error", 1, "error"),
        ("unregistered", 1, "unregistered"),
    ],
)
def test_non_passing_statuses_and_zero_attempts_never_pass(
    status: str, attempts: int, expected_code: str
):
    cand = _scorecard([
        _cell("xss", "query", "normal", tp=4, fn=0, fp=0, tn=4, attempts=attempts, status=status)
    ])
    res = evaluate_detection_gate(cand)
    assert res.passed is False
    assert expected_code in {v.code for v in res.violations}


def test_empty_scorecard_never_passes():
    res = evaluate_detection_gate(_scorecard([]))
    assert res.passed is False
    assert "empty_scorecard" in {v.code for v in res.violations}


def test_unregistered_scanner_fails_closed():
    cand = _scorecard([
        _cell("nonexistent_scanner_xyz", "query", "normal", tp=2, fn=0, fp=0, tn=2)
    ])
    res = evaluate_detection_gate(cand)
    assert res.passed is False
    assert "unregistered_scanner" in {v.code for v in res.violations}


def test_require_full_recall_rejects_any_fn():
    cand = _scorecard([_cell("xss", "query", "normal", tp=3, fn=1, fp=0, tn=4)])
    res_relaxed = evaluate_detection_gate(cand, require_full_recall=False)
    assert res_relaxed.passed is True

    res_strict = evaluate_detection_gate(cand, require_full_recall=True)
    assert res_strict.passed is False
    assert "recall_regression" in {v.code for v in res_strict.violations}


def test_nightly_freshness_gate_fresh_stale_failed_missing_and_future():
    now = datetime(2026, 6, 2, 12, 0, 0, tzinfo=timezone.utc)
    fresh_ts = (now - timedelta(hours=10)).isoformat().replace("+00:00", "Z")
    stale_ts = (now - timedelta(hours=40)).isoformat().replace("+00:00", "Z")
    future_ts = (now + timedelta(hours=2)).isoformat().replace("+00:00", "Z")

    fresh = _scorecard([_cell("xss")], generated_at=fresh_ts, status="passed")
    res_fresh = evaluate_nightly_freshness(fresh, max_age_hours=36, now=now)
    assert res_fresh.release_allowed is True
    assert res_fresh.verified_cells == 1
    assert res_fresh.age_hours == pytest.approx(10.0)

    stale = _scorecard([_cell("xss")], generated_at=stale_ts, status="passed")
    res_stale = evaluate_nightly_freshness(stale, max_age_hours=36, now=now)
    assert res_stale.release_allowed is False
    assert "stale_nightly" in {v.code for v in res_stale.violations}

    failed = _scorecard([_cell("xss")], generated_at=fresh_ts, status="failed")
    res_failed = evaluate_nightly_freshness(failed, max_age_hours=36, now=now)
    assert res_failed.release_allowed is False
    assert "nightly_not_passed" in {v.code for v in res_failed.violations}

    res_missing = evaluate_nightly_freshness(None, max_age_hours=36, now=now)
    assert res_missing.release_allowed is False
    assert "missing_nightly" in {v.code for v in res_missing.violations}

    future = _scorecard([_cell("xss")], generated_at=future_ts, status="passed")
    res_future = evaluate_nightly_freshness(future, max_age_hours=36, now=now)
    assert res_future.release_allowed is False
    assert "stale_nightly" in {v.code for v in res_future.violations}

    with pytest.raises(GateValidationError):
        evaluate_nightly_freshness(
            _scorecard([_cell("xss")], generated_at="not-a-timestamp", status="passed"),
            now=now,
        )


def test_secret_redaction_in_repro_command_and_rendered_artifacts():
    secret_cmd = (
        "python3 main.py scan http://127.0.0.1:8000?token=topsecret123&api_key=mykey999 "
        "-H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret' "
        "-H 'Cookie: sid=cookie_secret_val' "
        "--llm-key sk-liveSecretKey1234567890 AIzaSyDummyKeyValue1234567890"
    )
    cand = _scorecard(
        [_cell("xss", note="Set-Cookie: session=abc123; password=hunter2")],
        repro_command=secret_cmd,
        metadata={"api_key": "raw-secret-dict-value", "safe_key": "ok"},
    )
    res = evaluate_detection_gate(cand)
    json_out = render_gate_json(res)
    md_out = render_gate_markdown(res)

    for forbidden in (
        "topsecret123",
        "mykey999",
        "eyJhbGciOiJIUzI1NiJ9.secret",
        "cookie_secret_val",
        "sk-liveSecretKey1234567890",
        "AIzaSyDummyKeyValue1234567890",
        "hunter2",
        "raw-secret-dict-value",
    ):
        assert forbidden not in json_out
        assert forbidden not in md_out
        assert forbidden not in res.repro_command

    assert "[REDACTED]" in json_out
    assert "[REDACTED]" in md_out


def test_strict_input_validation_rejects_bool_negative_nan_inf_overflow_and_cycles():
    # bool as numeric
    with pytest.raises(GateValidationError):
        parse_scorecard(_scorecard([_cell("xss", tp=True)]))  # type: ignore[arg-type]

    with pytest.raises(GateValidationError):
        evaluate_nightly_freshness(_scorecard([_cell("xss")]), max_age_hours=False)  # type: ignore[arg-type]

    # negative count
    with pytest.raises(GateValidationError):
        parse_scorecard(_scorecard([_cell("xss", fn=-1)]))

    # NaN / Inf thresholds
    with pytest.raises(GateValidationError):
        evaluate_detection_gate(_scorecard([_cell("xss")]), max_recall_drop=math.nan)

    with pytest.raises(GateValidationError):
        evaluate_detection_gate(_scorecard([_cell("xss")]), max_fpr_increase=math.inf)

    # overflowing integer
    with pytest.raises(GateValidationError):
        parse_scorecard(_scorecard([_cell("xss", attempts=10**15)]))

    # circular payload
    cyclic: dict[str, Any] = {"cells": []}
    cyclic["self"] = cyclic
    with pytest.raises(GateValidationError):
        parse_scorecard(cyclic)

    # untyped payload
    with pytest.raises(GateValidationError):
        parse_scorecard(["not", "a", "mapping"])


def test_cli_exit_codes_and_artifact_generation(tmp_path: Path):
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    stale_iso = (datetime.now(timezone.utc) - timedelta(hours=72)).isoformat().replace("+00:00", "Z")

    base_path = tmp_path / "baseline.json"
    cand_pass_path = tmp_path / "cand_pass.json"
    cand_fail_path = tmp_path / "cand_fail.json"
    nightly_fresh_path = tmp_path / "nightly_fresh.json"
    nightly_stale_path = tmp_path / "nightly_stale.json"
    bad_path = tmp_path / "bad.json"
    json_out = tmp_path / "out" / "gate.json"
    md_out = tmp_path / "out" / "gate.md"

    base_path.write_text(json.dumps(_scorecard([_cell("xss", tp=4, fn=0, fp=0, tn=4)])), encoding="utf-8")
    cand_pass_path.write_text(json.dumps(_scorecard([_cell("xss", tp=4, fn=0, fp=0, tn=4)])), encoding="utf-8")
    cand_fail_path.write_text(json.dumps(_scorecard([_cell("xss", tp=3, fn=1, fp=0, tn=4)])), encoding="utf-8")
    nightly_fresh_path.write_text(
        json.dumps(_scorecard([_cell("xss")], generated_at=now_iso, status="passed")),
        encoding="utf-8",
    )
    nightly_stale_path.write_text(
        json.dumps(_scorecard([_cell("xss")], generated_at=stale_iso, status="passed")),
        encoding="utf-8",
    )
    bad_path.write_text("{invalid json", encoding="utf-8")

    # Pass -> exit 0 + artifacts written
    proc_pass = subprocess.run(
        [
            sys.executable,
            str(_CLI_SCRIPT),
            "--baseline", str(base_path),
            "--candidate", str(cand_pass_path),
            "--nightly", str(nightly_fresh_path),
            "--json-out", str(json_out),
            "--md-out", str(md_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_pass.returncode == 0
    assert json_out.is_file()
    assert md_out.is_file()
    parsed_json = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed_json["passed"] is True

    # Regression -> exit 1
    proc_fail = subprocess.run(
        [
            sys.executable,
            str(_CLI_SCRIPT),
            "--baseline", str(base_path),
            "--candidate", str(cand_fail_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_fail.returncode == 1

    # Stale nightly -> exit 1
    proc_stale = subprocess.run(
        [
            sys.executable,
            str(_CLI_SCRIPT),
            "--baseline", str(base_path),
            "--candidate", str(cand_pass_path),
            "--nightly", str(nightly_stale_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_stale.returncode == 1

    # Malformed input -> exit 2
    proc_bad = subprocess.run(
        [
            sys.executable,
            str(_CLI_SCRIPT),
            "--candidate", str(bad_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad.returncode == 2


def test_real_scanner_registry_integration():
    assert "xss" in SCANNERS
    assert "sqli" in SCANNERS
    assert "totally_fake_scanner" not in SCANNERS

    res_ok = evaluate_detection_gate(_scorecard([_cell("xss"), _cell("sqli")]))
    assert res_ok.passed is True

    res_bad = evaluate_detection_gate(_scorecard([_cell("totally_fake_scanner")]))
    assert res_bad.passed is False
    assert "unregistered_scanner" in {v.code for v in res_bad.violations}


def test_pr_to_nightly_traceability_fields_preserved():
    cand = _scorecard(
        [_cell("xss")],
        commit_sha="deadbeef1234",
        suite_id="pr-detection-smoke",
        baseline_ref="origin/main@999999",
    )
    res = evaluate_detection_gate(cand)
    data = json.loads(render_gate_json(res))
    md = render_gate_markdown(res)

    assert data["commit_sha"] == "deadbeef1234"
    assert data["suite_id"] == "pr-detection-smoke"
    assert data["baseline_ref"] == "origin/main@999999"
    assert "deadbeef1234" in md
    assert "pr-detection-smoke" in md
    assert "origin/main@999999" in md


def test_improvement_case_passes_with_positive_deltas():
    base = _scorecard([
        _cell("xss", "query", "normal", tp=2, fn=2, fp=2, tn=2, attempts=8),
    ])
    cand = _scorecard([
        _cell("xss", "query", "normal", tp=4, fn=0, fp=0, tn=4, attempts=8),
    ])
    res = evaluate_detection_gate(cand, baseline=base)
    assert res.passed is True
    assert res.violations == ()
    assert res.recall_delta == pytest.approx(0.5)
    assert res.fpr_delta == pytest.approx(-0.5)
    assert res.fn_delta == -2
    assert res.fp_delta == -2
    assert res.cell_diffs[0].verdict == "improved"


def test_count_consistency_negative_denominator_empty_baseline_and_typed_scorecard():
    # tp + fn != expected_positives must fail closed
    with pytest.raises(GateValidationError):
        parse_scorecard(_scorecard([_cell("xss", tp=1, fn=0, expected_positives=2)]))

    # fp + tn != expected_negatives must fail closed
    with pytest.raises(GateValidationError):
        parse_scorecard(_scorecard([_cell("xss", fp=0, tn=3, expected_negatives=4)]))

    # Negative denominator shrinkage fails closed with denominator_regression
    base = _scorecard([_cell("xss", tp=4, fn=0, fp=0, tn=4, expected_negatives=4)])
    cand = _scorecard([_cell("xss", tp=4, fn=0, fp=0, tn=2, expected_negatives=2)])
    res_neg = evaluate_detection_gate(cand, baseline=base)
    assert res_neg.passed is False
    assert "denominator_regression" in {v.code for v in res_neg.violations}

    # Empty baseline fails closed with empty_baseline
    res_empty_base = evaluate_detection_gate(cand, baseline=_scorecard([]))
    assert res_empty_base.passed is False
    assert "empty_baseline" in {v.code for v in res_empty_base.violations}

    # Typed Scorecard with duplicate cells fails closed
    dup_cell = ScorecardCell(
        check="xss",
        carrier="query",
        mode="normal",
        tp=2,
        fn=0,
        fp=0,
        tn=2,
        attempts=4,
        expected_positives=2,
        expected_negatives=2,
    )
    with pytest.raises(GateValidationError):
        evaluate_detection_gate(Scorecard(cells=(dup_cell, dup_cell)))


def test_full_line_cookie_and_metadata_redaction():
    cand = _scorecard(
        [_cell("xss", note="Cookie: a=FIRST; other=LEAK")],
        commit_sha="sha-Bearer secretTok999",
        suite_id="suite-Cookie: sid=S1; extra=S2",
        baseline_ref="main-Authorization: Basic dXNlcjpwYXNz",
        repro_command="curl -H 'Cookie: a=FIRST; other=LEAK' http://127.0.0.1:8000",
    )
    res = evaluate_detection_gate(cand)
    json_out = render_gate_json(res)
    md_out = render_gate_markdown(res)

    for leaked in ("FIRST", "LEAK", "secretTok999", "S1", "S2", "dXNlcjpwYXNz"):
        assert leaked not in json_out
        assert leaked not in md_out


def test_nightly_null_json_fails_closed_in_api_and_cli(tmp_path: Path):
    cand_path = tmp_path / "cand.json"
    nightly_null_path = tmp_path / "nightly_null.json"
    cand_path.write_text(json.dumps(_scorecard([_cell("xss")])), encoding="utf-8")
    nightly_null_path.write_text("null", encoding="utf-8")

    # API: explicit nightly=None or require_nightly=True fails closed
    res_null = evaluate_detection_gate(_scorecard([_cell("xss")]), nightly=None)
    assert res_null.passed is False
    assert "missing_nightly" in {v.code for v in res_null.violations}

    res_req = evaluate_detection_gate(_scorecard([_cell("xss")]), require_nightly=True)
    assert res_req.passed is False
    assert "missing_nightly" in {v.code for v in res_req.violations}

    # CLI: --nightly pointing to JSON null exits 1
    proc = subprocess.run(
        [
            sys.executable,
            str(_CLI_SCRIPT),
            "--candidate", str(cand_path),
            "--nightly", str(nightly_null_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "missing_nightly" in proc.stdout


def test_huge_int_overflow_raises_gate_validation_error():
    with pytest.raises(GateValidationError):
        evaluate_detection_gate(_scorecard([_cell("xss")]), max_recall_drop=10**400)

    with pytest.raises(GateValidationError):
        evaluate_nightly_freshness(_scorecard([_cell("xss")]), max_age_hours=10**400)


def test_cli_clean_exit_2_on_unwritable_output_and_invalid_utf8(tmp_path: Path):
    cand_path = tmp_path / "cand.json"
    cand_path.write_text(json.dumps(_scorecard([_cell("xss")])), encoding="utf-8")

    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")

    proc_utf8 = subprocess.run(
        [sys.executable, str(_CLI_SCRIPT), "--candidate", str(bad_utf8)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_utf8.returncode == 2
    assert "Traceback" not in proc_utf8.stderr
    assert "Gate validation error:" in proc_utf8.stderr

    proc_out = subprocess.run(
        [
            sys.executable,
            str(_CLI_SCRIPT),
            "--candidate", str(cand_path),
            "--json-out", "/dev/null/out.json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_out.returncode == 2
    assert "Traceback" not in proc_out.stderr
    assert "Gate validation error:" in proc_out.stderr


def test_markdown_escaping_and_dynamic_fence_prevent_injection():
    cand = _scorecard(
        [_cell("xss", carrier="query|injected\n# Heading", mode="normal|x")],
        repro_command="python3 main.py scan\n```\n# Injected Heading",
    )
    res = evaluate_detection_gate(cand)
    md = render_gate_markdown(res)

    # Table row must stay on a single line with escaped pipes
    table_lines = [line for line in md.splitlines() if line.startswith("| xss |")]
    assert len(table_lines) == 1
    assert "query\\|injected # Heading" in table_lines[0]

    # Dynamic fence must be longer than ``` so the inner ``` cannot break out
    assert "````sh\n" in md
    assert "\n````\n" in md
