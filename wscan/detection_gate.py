"""Fail-closed Detection Regression Gate and Recall/FPR Scorecard Diff Evaluator.

Pure-stdlib module that validates per-(check, carrier, mode) detection
scorecards, computes exact recall/precision/FPR diffs against a baseline,
enforces fail-closed regression and Nightly freshness gates, and renders
secret-redacted JSON and Markdown CI summary artifacts.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Optional

# ---------------------------------------------------------------------------
# Exceptions & Constants
# ---------------------------------------------------------------------------


class GateValidationError(ValueError):
    """Raised when scorecard inputs, numeric parameters, or schemas are invalid."""


VALID_CELL_STATUSES: frozenset[str] = frozenset({
    "executed",
    "skipped",
    "timeout",
    "browser_unavailable",
    "error",
    "unregistered",
})

NON_PASSING_CELL_STATUSES: frozenset[str] = frozenset({
    "skipped",
    "timeout",
    "browser_unavailable",
    "error",
    "unregistered",
})

DEFAULT_MAX_NIGHTLY_AGE_HOURS: float = 36.0
DEFAULT_FUTURE_SKEW_TOLERANCE_SECONDS: float = 300.0
_MAX_SAFE_INT: int = 10**12
_FLOAT_EPS: float = 1e-12
_UNSET: Any = object()

REDACTED_PLACEHOLDER: str = "[REDACTED]"

_SENSITIVE_KEY_NAMES: frozenset[str] = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "password",
    "passwd",
    "pwd",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "x-api-key",
    "secret",
    "client_secret",
    "private_key",
    "session_id",
    "sessionid",
    "bearer",
})

_SECRET_TEXT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Authorization / Proxy-Authorization / Cookie / Set-Cookie headers (full line)
    (
        re.compile(
            r"(?i)\b(authorization|proxy-authorization|set-cookie|cookie)\s*:\s*([^\r\n]+)"
        ),
        r"\1: " + REDACTED_PLACEHOLDER,
    ),
    # Bearer / Basic tokens
    (
        re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*"),
        r"\1 " + REDACTED_PLACEHOLDER,
    ),
    # OpenAI / Google API key prefixes
    (
        re.compile(r"\b(sk-[A-Za-z0-9_\-]{8,}|AIza[0-9A-Za-z_\-]{10,})\b"),
        REDACTED_PLACEHOLDER,
    ),
    # Key=value or --flag=value secrets in URLs, env vars, or CLI commands
    (
        re.compile(
            r"(?i)\b(token|access_token|refresh_token|id_token|api_key|apikey|"
            r"password|passwd|pwd|secret|client_secret|session_id|cookie)\s*=\s*([^\s&\"';]+)"
        ),
        r"\1=" + REDACTED_PLACEHOLDER,
    ),
)


# ---------------------------------------------------------------------------
# Secret Redaction Helpers
# ---------------------------------------------------------------------------


def redact_text(text: str) -> str:
    """Redact credentials, tokens, cookies, and API keys from free-form text."""
    if not text:
        return text
    result = text
    for pattern, replacement in _SECRET_TEXT_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact_secrets(value: Any, *, _seen: Optional[set[int]] = None) -> Any:
    """Recursively redact sensitive keys and secret patterns in JSON-like data."""
    if _seen is None:
        _seen = set()
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        obj_id = id(value)
        if obj_id in _seen:
            raise GateValidationError("Circular reference detected in payload")
        _seen.add(obj_id)
        try:
            out: dict[str, Any] = {}
            for k, v in value.items():
                key_str = str(k)
                if key_str.lower() in _SENSITIVE_KEY_NAMES:
                    out[key_str] = REDACTED_PLACEHOLDER
                else:
                    out[key_str] = redact_secrets(v, _seen=_seen)
            return out
        finally:
            _seen.discard(obj_id)
    if isinstance(value, (list, tuple)):
        obj_id = id(value)
        if obj_id in _seen:
            raise GateValidationError("Circular reference detected in payload")
        _seen.add(obj_id)
        try:
            return [redact_secrets(item, _seen=_seen) for item in value]
        finally:
            _seen.discard(obj_id)
    return value


# ---------------------------------------------------------------------------
# Strict Validation Helpers
# ---------------------------------------------------------------------------


def _check_no_cycles(obj: Any, _seen: Optional[set[int]] = None) -> None:
    """Raise GateValidationError if obj contains a circular reference."""
    if _seen is None:
        _seen = set()
    if isinstance(obj, Mapping):
        obj_id = id(obj)
        if obj_id in _seen:
            raise GateValidationError("Circular reference detected in scorecard payload")
        _seen.add(obj_id)
        try:
            for k, v in obj.items():
                _check_no_cycles(k, _seen)
                _check_no_cycles(v, _seen)
        finally:
            _seen.discard(obj_id)
    elif isinstance(obj, (list, tuple)):
        obj_id = id(obj)
        if obj_id in _seen:
            raise GateValidationError("Circular reference detected in scorecard payload")
        _seen.add(obj_id)
        try:
            for item in obj:
                _check_no_cycles(item, _seen)
        finally:
            _seen.discard(obj_id)


def _validate_non_negative_int(value: Any, field_name: str) -> int:
    """Validate that value is a non-bool, non-negative, bounded integer."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise GateValidationError(
            f"Field '{field_name}' must be a non-negative integer, got {type(value).__name__}"
        )
    if value < 0:
        raise GateValidationError(f"Field '{field_name}' must be >= 0, got {value}")
    if value > _MAX_SAFE_INT:
        raise GateValidationError(
            f"Field '{field_name}' exceeds maximum safe integer ({_MAX_SAFE_INT})"
        )
    return value


def _validate_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: Optional[float] = None,
    positive: bool = False,
) -> float:
    """Validate that value is a non-bool finite float/int within bounds."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise GateValidationError(
            f"Field '{field_name}' must be a finite number, got {type(value).__name__}"
        )
    if isinstance(value, int) and abs(value) > _MAX_SAFE_INT:
        raise GateValidationError(
            f"Field '{field_name}' exceeds maximum safe integer ({_MAX_SAFE_INT})"
        )
    try:
        fval = float(value)
    except OverflowError as exc:
        raise GateValidationError(
            f"Field '{field_name}' overflows float range"
        ) from exc
    if not math.isfinite(fval):
        raise GateValidationError(f"Field '{field_name}' must be finite, got {value!r}")
    if positive and fval <= 0.0:
        raise GateValidationError(f"Field '{field_name}' must be > 0, got {fval}")
    if min_value is not None and fval < min_value:
        raise GateValidationError(
            f"Field '{field_name}' must be >= {min_value}, got {fval}"
        )
    return fval


def _validate_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GateValidationError(f"Field '{field_name}' must be a non-empty string")
    return value.strip()


def _validate_optional_str(value: Any, field_name: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise GateValidationError(
            f"Field '{field_name}' must be a string, got {type(value).__name__}"
        )
    return value


def _parse_iso8601_utc(value: Any, field_name: str) -> datetime:
    """Parse an ISO-8601 timestamp with explicit timezone into UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        raise GateValidationError(f"Field '{field_name}' must be an ISO-8601 string")
    raw = value.strip()
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise GateValidationError(
            f"Field '{field_name}' is not a valid ISO-8601 timestamp: {value!r}"
        ) from exc
    if dt.tzinfo is None:
        raise GateValidationError(
            f"Field '{field_name}' must include a UTC or timezone offset: {value!r}"
        )
    return dt.astimezone(timezone.utc)


def get_registered_scanners() -> frozenset[str]:
    """Return the canonical set of registered scanner check IDs."""
    from wscan.scanners import SCANNERS

    return frozenset(SCANNERS.keys())


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScorecardCell:
    """Single (check, carrier, mode) measurement cell in a detection scorecard."""

    check: str
    carrier: str
    mode: str
    tp: int
    fn: int
    fp: int
    tn: Optional[int]
    attempts: int
    expected_positives: int
    expected_negatives: int
    status: str = "executed"
    note: str = ""

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.check, self.carrier, self.mode)

    @property
    def recall(self) -> Optional[float]:
        denom = self.tp + self.fn
        if denom == 0:
            return None
        return self.tp / denom

    @property
    def precision(self) -> Optional[float]:
        denom = self.tp + self.fp
        if denom == 0:
            return None
        return self.tp / denom

    @property
    def fpr(self) -> Optional[float]:
        if self.tn is None:
            return None
        denom = self.fp + self.tn
        if denom == 0:
            return None
        return self.fp / denom

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "carrier": self.carrier,
            "mode": self.mode,
            "tp": self.tp,
            "fn": self.fn,
            "fp": self.fp,
            "tn": self.tn,
            "attempts": self.attempts,
            "expected_positives": self.expected_positives,
            "expected_negatives": self.expected_negatives,
            "status": self.status,
            "recall": self.recall,
            "precision": self.precision,
            "fpr": self.fpr,
            "note": redact_text(self.note),
        }


@dataclass(frozen=True)
class Scorecard:
    """Validated detection scorecard containing per-cell metrics and metadata."""

    cells: tuple[ScorecardCell, ...]
    generated_at: Optional[datetime] = None
    generated_at_raw: Optional[str] = None
    commit_sha: str = ""
    suite_id: str = ""
    baseline_ref: str = ""
    repro_command: str = ""
    status: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def cell_map(self) -> dict[tuple[str, str, str], ScorecardCell]:
        return {cell.key: cell for cell in self.cells}


@dataclass(frozen=True)
class GateViolation:
    """Explicit fail-closed violation produced by the regression or freshness gate."""

    code: str
    message: str
    cell_key: Optional[tuple[str, str, str]] = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": redact_text(self.message),
            "cell_key": list(self.cell_key) if self.cell_key is not None else None,
            "details": redact_secrets(self.details),
        }


@dataclass(frozen=True)
class CellDiff:
    """Comparison between baseline and candidate for a single (check, carrier, mode)."""

    check: str
    carrier: str
    mode: str
    baseline: Optional[ScorecardCell]
    candidate: Optional[ScorecardCell]
    recall_delta: Optional[float]
    fpr_delta: Optional[float]
    fn_delta: Optional[int]
    fp_delta: Optional[int]
    denominator_delta: Optional[int]
    verdict: str
    violation_codes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "carrier": self.carrier,
            "mode": self.mode,
            "baseline": self.baseline.to_dict() if self.baseline is not None else None,
            "candidate": self.candidate.to_dict() if self.candidate is not None else None,
            "recall_delta": self.recall_delta,
            "fpr_delta": self.fpr_delta,
            "fn_delta": self.fn_delta,
            "fp_delta": self.fp_delta,
            "denominator_delta": self.denominator_delta,
            "verdict": self.verdict,
            "violation_codes": list(self.violation_codes),
        }


@dataclass(frozen=True)
class AggregateMetrics:
    """Aggregate counts and rates across all cells in a scorecard."""

    tp: int
    fn: int
    fp: int
    tn: Optional[int]
    attempts: int
    expected_positives: int
    expected_negatives: int
    recall: Optional[float]
    precision: Optional[float]
    fpr: Optional[float]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tp": self.tp,
            "fn": self.fn,
            "fp": self.fp,
            "tn": self.tn,
            "attempts": self.attempts,
            "expected_positives": self.expected_positives,
            "expected_negatives": self.expected_negatives,
            "recall": self.recall,
            "precision": self.precision,
            "fpr": self.fpr,
        }


@dataclass(frozen=True)
class NightlyFreshnessResult:
    """Result of the Nightly main scorecard freshness & release gate."""

    release_allowed: bool
    status: str
    age_hours: Optional[float]
    max_age_hours: float
    verified_cells: int
    violations: tuple[GateViolation, ...] = ()
    commit_sha: str = ""
    suite_id: str = ""
    generated_at: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "release_allowed": self.release_allowed,
            "status": self.status,
            "age_hours": self.age_hours,
            "max_age_hours": self.max_age_hours,
            "verified_cells": self.verified_cells,
            "violations": [v.to_dict() for v in self.violations],
            "commit_sha": self.commit_sha,
            "suite_id": self.suite_id,
            "generated_at": self.generated_at,
        }


@dataclass(frozen=True)
class GateResult:
    """Full result of evaluating a candidate scorecard against baseline and policy."""

    passed: bool
    violations: tuple[GateViolation, ...]
    cell_diffs: tuple[CellDiff, ...]
    baseline_metrics: Optional[AggregateMetrics]
    candidate_metrics: AggregateMetrics
    recall_delta: Optional[float]
    fpr_delta: Optional[float]
    fn_delta: Optional[int]
    fp_delta: Optional[int]
    denominator_delta: Optional[int]
    commit_sha: str = ""
    suite_id: str = ""
    baseline_ref: str = ""
    repro_command: str = ""
    nightly_result: Optional[NightlyFreshnessResult] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "commit_sha": self.commit_sha,
            "suite_id": self.suite_id,
            "baseline_ref": self.baseline_ref,
            "repro_command": redact_text(self.repro_command),
            "violations": [v.to_dict() for v in self.violations],
            "baseline_metrics": (
                self.baseline_metrics.to_dict()
                if self.baseline_metrics is not None
                else None
            ),
            "candidate_metrics": self.candidate_metrics.to_dict(),
            "deltas": {
                "recall_delta": self.recall_delta,
                "fpr_delta": self.fpr_delta,
                "fn_delta": self.fn_delta,
                "fp_delta": self.fp_delta,
                "denominator_delta": self.denominator_delta,
            },
            "cell_diffs": [d.to_dict() for d in self.cell_diffs],
            "nightly": (
                self.nightly_result.to_dict()
                if self.nightly_result is not None
                else None
            ),
        }


# ---------------------------------------------------------------------------
# Parsing & Aggregation
# ---------------------------------------------------------------------------


def _validate_cell_consistency(cell: ScorecardCell, label: str) -> None:
    """Enforce strict count consistency and field bounds on a ScorecardCell."""
    _validate_non_empty_str(cell.check, f"{label}.check")
    _validate_non_empty_str(cell.carrier, f"{label}.carrier")
    _validate_non_empty_str(cell.mode, f"{label}.mode")
    _validate_non_negative_int(cell.tp, f"{label}.tp")
    _validate_non_negative_int(cell.fn, f"{label}.fn")
    _validate_non_negative_int(cell.fp, f"{label}.fp")
    if cell.tn is not None:
        _validate_non_negative_int(cell.tn, f"{label}.tn")
    _validate_non_negative_int(cell.attempts, f"{label}.attempts")
    _validate_non_negative_int(cell.expected_positives, f"{label}.expected_positives")
    _validate_non_negative_int(cell.expected_negatives, f"{label}.expected_negatives")
    if not isinstance(cell.status, str) or cell.status not in VALID_CELL_STATUSES:
        raise GateValidationError(
            f"{label}.status must be one of {sorted(VALID_CELL_STATUSES)}, "
            f"got {cell.status!r}"
        )
    if cell.tp + cell.fn != cell.expected_positives:
        raise GateValidationError(
            f"{label}: tp ({cell.tp}) + fn ({cell.fn}) != "
            f"expected_positives ({cell.expected_positives})"
        )
    if cell.tn is not None and cell.fp + cell.tn != cell.expected_negatives:
        raise GateValidationError(
            f"{label}: fp ({cell.fp}) + tn ({cell.tn}) != "
            f"expected_negatives ({cell.expected_negatives})"
        )
    if cell.tn is None and cell.fp > cell.expected_negatives:
        raise GateValidationError(
            f"{label}: fp ({cell.fp}) > expected_negatives ({cell.expected_negatives})"
        )


def _validate_scorecard_object(scorecard: Scorecard, label: str) -> Scorecard:
    """Validate a typed Scorecard instance for duplicate cells and count invariants."""
    seen_keys: set[tuple[str, str, str]] = set()
    for idx, cell in enumerate(scorecard.cells):
        if not isinstance(cell, ScorecardCell):
            raise GateValidationError(
                f"{label}.cells[{idx}] must be a ScorecardCell, got {type(cell).__name__}"
            )
        _validate_cell_consistency(cell, f"{label}.cells[{idx}]")
        if cell.key in seen_keys:
            raise GateValidationError(
                f"Duplicate scorecard cell key {cell.key!r} at {label}.cells[{idx}]"
            )
        seen_keys.add(cell.key)
    return scorecard


def _parse_cell(raw: Any, index: int) -> ScorecardCell:
    if not isinstance(raw, Mapping):
        raise GateValidationError(
            f"cells[{index}] must be a mapping, got {type(raw).__name__}"
        )
    check = _validate_non_empty_str(raw.get("check"), f"cells[{index}].check")
    carrier = _validate_non_empty_str(raw.get("carrier"), f"cells[{index}].carrier")
    mode = _validate_non_empty_str(raw.get("mode"), f"cells[{index}].mode")

    tp = _validate_non_negative_int(raw.get("tp"), f"cells[{index}].tp")
    fn = _validate_non_negative_int(raw.get("fn"), f"cells[{index}].fn")
    fp = _validate_non_negative_int(raw.get("fp"), f"cells[{index}].fp")

    tn_raw = raw.get("tn")
    tn: Optional[int] = (
        None
        if tn_raw is None
        else _validate_non_negative_int(tn_raw, f"cells[{index}].tn")
    )

    attempts = _validate_non_negative_int(
        raw.get("attempts"), f"cells[{index}].attempts"
    )

    if "expected_positives" in raw and raw["expected_positives"] is not None:
        expected_positives = _validate_non_negative_int(
            raw["expected_positives"], f"cells[{index}].expected_positives"
        )
    else:
        expected_positives = tp + fn

    if "expected_negatives" in raw and raw["expected_negatives"] is not None:
        expected_negatives = _validate_non_negative_int(
            raw["expected_negatives"], f"cells[{index}].expected_negatives"
        )
    else:
        expected_negatives = fp + tn if tn is not None else fp

    status_raw = raw.get("status", "executed")
    if not isinstance(status_raw, str) or status_raw not in VALID_CELL_STATUSES:
        raise GateValidationError(
            f"cells[{index}].status must be one of {sorted(VALID_CELL_STATUSES)}, "
            f"got {status_raw!r}"
        )

    note = redact_text(_validate_optional_str(raw.get("note"), f"cells[{index}].note"))

    cell = ScorecardCell(
        check=check,
        carrier=carrier,
        mode=mode,
        tp=tp,
        fn=fn,
        fp=fp,
        tn=tn,
        attempts=attempts,
        expected_positives=expected_positives,
        expected_negatives=expected_negatives,
        status=status_raw,
        note=note,
    )
    _validate_cell_consistency(cell, f"cells[{index}]")
    return cell


def parse_scorecard(payload: Any) -> Scorecard:
    """Validate and parse a raw scorecard mapping into a typed Scorecard."""
    if not isinstance(payload, Mapping):
        raise GateValidationError(
            f"Scorecard payload must be a mapping, got {type(payload).__name__}"
        )
    _check_no_cycles(payload)

    raw_cells = payload.get("cells")
    if not isinstance(raw_cells, (list, tuple)):
        raise GateValidationError(
            f"Scorecard 'cells' must be a list, got {type(raw_cells).__name__}"
        )

    cells: list[ScorecardCell] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for idx, raw_cell in enumerate(raw_cells):
        cell = _parse_cell(raw_cell, idx)
        if cell.key in seen_keys:
            raise GateValidationError(
                f"Duplicate scorecard cell key {cell.key!r} at cells[{idx}]"
            )
        seen_keys.add(cell.key)
        cells.append(cell)

    generated_at: Optional[datetime] = None
    generated_at_raw: Optional[str] = None
    if "generated_at" in payload and payload["generated_at"] is not None:
        generated_at = _parse_iso8601_utc(payload["generated_at"], "generated_at")
        generated_at_raw = generated_at.isoformat().replace("+00:00", "Z")

    commit_sha = redact_text(_validate_optional_str(payload.get("commit_sha"), "commit_sha"))
    suite_id = redact_text(_validate_optional_str(payload.get("suite_id"), "suite_id"))
    baseline_ref = redact_text(
        _validate_optional_str(payload.get("baseline_ref"), "baseline_ref")
    )
    repro_command = redact_text(
        _validate_optional_str(payload.get("repro_command"), "repro_command")
    )
    status = _validate_optional_str(payload.get("status"), "status")

    raw_meta = payload.get("metadata")
    if raw_meta is None:
        metadata: dict[str, Any] = {}
    elif isinstance(raw_meta, Mapping):
        metadata = redact_secrets(raw_meta)
    else:
        raise GateValidationError(
            f"Field 'metadata' must be a mapping, got {type(raw_meta).__name__}"
        )

    return Scorecard(
        cells=tuple(cells),
        generated_at=generated_at,
        generated_at_raw=generated_at_raw,
        commit_sha=commit_sha,
        suite_id=suite_id,
        baseline_ref=baseline_ref,
        repro_command=repro_command,
        status=status,
        metadata=metadata,
    )


def compute_aggregate_metrics(cells: Iterable[ScorecardCell]) -> AggregateMetrics:
    """Compute exact aggregate TP/FN/FP/TN/recall/precision/FPR across cells."""
    cell_list = list(cells)
    tp = sum(c.tp for c in cell_list)
    fn = sum(c.fn for c in cell_list)
    fp = sum(c.fp for c in cell_list)
    attempts = sum(c.attempts for c in cell_list)
    expected_positives = sum(c.expected_positives for c in cell_list)
    expected_negatives = sum(c.expected_negatives for c in cell_list)

    if cell_list and all(c.tn is not None for c in cell_list):
        tn: Optional[int] = sum(c.tn for c in cell_list if c.tn is not None)
    else:
        tn = None

    recall = (tp / (tp + fn)) if (tp + fn) > 0 else None
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else None
    fpr = (fp / (fp + tn)) if (tn is not None and (fp + tn) > 0) else None

    return AggregateMetrics(
        tp=tp,
        fn=fn,
        fp=fp,
        tn=tn,
        attempts=attempts,
        expected_positives=expected_positives,
        expected_negatives=expected_negatives,
        recall=recall,
        precision=precision,
        fpr=fpr,
    )


# ---------------------------------------------------------------------------
# Nightly Freshness & Release Gate
# ---------------------------------------------------------------------------


def evaluate_nightly_freshness(
    nightly_payload: Any,
    *,
    max_age_hours: float = DEFAULT_MAX_NIGHTLY_AGE_HOURS,
    now: Optional[datetime] = None,
    registered_scanners: Optional[Iterable[str]] = None,
    future_skew_tolerance_seconds: float = DEFAULT_FUTURE_SKEW_TOLERANCE_SECONDS,
) -> NightlyFreshnessResult:
    """Evaluate whether a Nightly main scorecard is fresh, complete, and passing."""
    max_age = _validate_finite_float(max_age_hours, "max_age_hours", positive=True)
    skew_tol = _validate_finite_float(
        future_skew_tolerance_seconds,
        "future_skew_tolerance_seconds",
        min_value=0.0,
    )

    if now is None:
        now_utc = datetime.now(timezone.utc)
    elif isinstance(now, datetime):
        if now.tzinfo is None:
            raise GateValidationError("Parameter 'now' must be timezone-aware")
        now_utc = now.astimezone(timezone.utc)
    else:
        raise GateValidationError(
            f"Parameter 'now' must be a datetime, got {type(now).__name__}"
        )

    if nightly_payload is None:
        return NightlyFreshnessResult(
            release_allowed=False,
            status="missing",
            age_hours=None,
            max_age_hours=max_age,
            verified_cells=0,
            violations=(
                GateViolation(
                    code="missing_nightly",
                    message="Nightly scorecard is missing; release is blocked.",
                ),
            ),
        )

    scorecard = _validate_scorecard_object(
        nightly_payload
        if isinstance(nightly_payload, Scorecard)
        else parse_scorecard(nightly_payload),
        "nightly",
    )
    registered = (
        frozenset(registered_scanners)
        if registered_scanners is not None
        else get_registered_scanners()
    )

    violations: list[GateViolation] = []

    if scorecard.status != "passed":
        violations.append(
            GateViolation(
                code="nightly_not_passed",
                message=(
                    f"Nightly scorecard status is {scorecard.status!r}, "
                    "expected 'passed'."
                ),
            )
        )

    age_hours: Optional[float] = None
    if scorecard.generated_at is None:
        violations.append(
            GateViolation(
                code="stale_nightly",
                message="Nightly scorecard is missing 'generated_at' timestamp.",
            )
        )
    else:
        delta_seconds = (now_utc - scorecard.generated_at).total_seconds()
        if delta_seconds < -skew_tol:
            violations.append(
                GateViolation(
                    code="stale_nightly",
                    message=(
                        f"Nightly scorecard timestamp {scorecard.generated_at_raw} is in the "
                        f"future by {-delta_seconds:.1f}s (tolerance {skew_tol:.1f}s)."
                    ),
                )
            )
        else:
            age_hours = max(0.0, delta_seconds / 3600.0)
            if age_hours > max_age:
                violations.append(
                    GateViolation(
                        code="stale_nightly",
                        message=(
                            f"Nightly scorecard is {age_hours:.2f}h old, "
                            f"exceeding max_age_hours={max_age:.2f}h."
                        ),
                    )
                )

    verified_cells = 0
    if not scorecard.cells:
        violations.append(
            GateViolation(
                code="empty_scorecard",
                message="Nightly scorecard has zero cells.",
            )
        )
    else:
        for cell in scorecard.cells:
            cell_ok = True
            if cell.check not in registered:
                cell_ok = False
                violations.append(
                    GateViolation(
                        code="unregistered_scanner",
                        message=f"Nightly cell uses unregistered scanner '{cell.check}'.",
                        cell_key=cell.key,
                    )
                )
            if cell.status in NON_PASSING_CELL_STATUSES:
                cell_ok = False
                violations.append(
                    GateViolation(
                        code=cell.status,
                        message=(
                            f"Nightly cell {cell.key} has non-passing status '{cell.status}'."
                        ),
                        cell_key=cell.key,
                    )
                )
            if cell.attempts == 0:
                cell_ok = False
                violations.append(
                    GateViolation(
                        code="zero_attempts",
                        message=f"Nightly cell {cell.key} recorded 0 attempts.",
                        cell_key=cell.key,
                    )
                )
            if cell_ok:
                verified_cells += 1

    return NightlyFreshnessResult(
        release_allowed=len(violations) == 0,
        status=scorecard.status or "unknown",
        age_hours=age_hours,
        max_age_hours=max_age,
        verified_cells=verified_cells,
        violations=tuple(violations),
        commit_sha=scorecard.commit_sha,
        suite_id=scorecard.suite_id,
        generated_at=scorecard.generated_at_raw,
    )


# ---------------------------------------------------------------------------
# Baseline vs Candidate Regression Gate
# ---------------------------------------------------------------------------


def evaluate_detection_gate(
    candidate: Scorecard | Mapping[str, Any],
    baseline: Optional[Scorecard | Mapping[str, Any]] = None,
    *,
    registered_scanners: Optional[Iterable[str]] = None,
    max_recall_drop: float = 0.0,
    max_fpr_increase: float = 0.0,
    require_full_recall: bool = False,
    nightly: Any = _UNSET,
    require_nightly: bool = False,
    max_nightly_age_hours: float = DEFAULT_MAX_NIGHTLY_AGE_HOURS,
    now: Optional[datetime] = None,
) -> GateResult:
    """Evaluate a candidate scorecard against baseline and fail-closed gate rules."""
    max_rec_drop = _validate_finite_float(
        max_recall_drop, "max_recall_drop", min_value=0.0
    )
    max_fpr_inc = _validate_finite_float(
        max_fpr_increase, "max_fpr_increase", min_value=0.0
    )
    if not isinstance(require_full_recall, bool):
        raise GateValidationError(
            f"Parameter 'require_full_recall' must be a bool, got {type(require_full_recall).__name__}"
        )
    if not isinstance(require_nightly, bool):
        raise GateValidationError(
            f"Parameter 'require_nightly' must be a bool, got {type(require_nightly).__name__}"
        )

    cand_sc = _validate_scorecard_object(
        candidate if isinstance(candidate, Scorecard) else parse_scorecard(candidate),
        "candidate",
    )
    base_sc = (
        None
        if baseline is None
        else _validate_scorecard_object(
            baseline if isinstance(baseline, Scorecard) else parse_scorecard(baseline),
            "baseline",
        )
    )

    registered = (
        frozenset(registered_scanners)
        if registered_scanners is not None
        else get_registered_scanners()
    )

    violations: list[GateViolation] = []
    if not cand_sc.cells:
        violations.append(
            GateViolation(
                code="empty_scorecard",
                message="Candidate scorecard contains zero cells.",
            )
        )
    if base_sc is not None and not base_sc.cells:
        violations.append(
            GateViolation(
                code="empty_baseline",
                message="Baseline scorecard contains zero cells.",
            )
        )

    base_map = base_sc.cell_map() if base_sc is not None else {}
    cand_map = cand_sc.cell_map()
    all_keys = sorted(set(base_map.keys()) | set(cand_map.keys()))

    cell_diffs: list[CellDiff] = []

    for key in all_keys:
        base_cell = base_map.get(key)
        cand_cell = cand_map.get(key)
        cell_violations: list[GateViolation] = []

        if cand_cell is None:
            # Baseline cell dropped from candidate -> denominator shrinkage
            cell_violations.append(
                GateViolation(
                    code="denominator_regression",
                    message=(
                        f"Baseline cell {key} is missing from candidate scorecard."
                    ),
                    cell_key=key,
                )
            )
            violations.extend(cell_violations)
            cell_diffs.append(
                CellDiff(
                    check=key[0],
                    carrier=key[1],
                    mode=key[2],
                    baseline=base_cell,
                    candidate=None,
                    recall_delta=None,
                    fpr_delta=None,
                    fn_delta=None,
                    fp_delta=None,
                    denominator_delta=(
                        -base_cell.expected_positives if base_cell is not None else None
                    ),
                    verdict="fail",
                    violation_codes=tuple(v.code for v in cell_violations),
                )
            )
            continue

        # 1. Scanner registration check
        if cand_cell.check not in registered:
            cell_violations.append(
                GateViolation(
                    code="unregistered_scanner",
                    message=f"Scanner '{cand_cell.check}' is not in the registered scanner set.",
                    cell_key=key,
                )
            )

        # 2. Non-passing execution status
        if cand_cell.status in NON_PASSING_CELL_STATUSES:
            cell_violations.append(
                GateViolation(
                    code=cand_cell.status,
                    message=(
                        f"Cell {key} has non-passing status '{cand_cell.status}'."
                    ),
                    cell_key=key,
                )
            )

        # 3. Zero attempts guard
        if cand_cell.attempts == 0:
            cell_violations.append(
                GateViolation(
                    code="zero_attempts",
                    message=f"Cell {key} recorded 0 attempts; cannot pass gate.",
                    cell_key=key,
                )
            )

        # 4. Required 100% recall mode
        if require_full_recall and cand_cell.fn > 0:
            cell_violations.append(
                GateViolation(
                    code="recall_regression",
                    message=(
                        f"Cell {key} has {cand_cell.fn} false negative(s) under "
                        "require_full_recall=True."
                    ),
                    cell_key=key,
                )
            )

        # 5. Baseline diff checks
        recall_delta: Optional[float] = None
        fpr_delta: Optional[float] = None
        fn_delta: Optional[int] = None
        fp_delta: Optional[int] = None
        denom_delta: Optional[int] = None

        if base_cell is not None:
            fn_delta = cand_cell.fn - base_cell.fn
            fp_delta = cand_cell.fp - base_cell.fp
            denom_delta = cand_cell.expected_positives - base_cell.expected_positives

            if cand_cell.recall is not None and base_cell.recall is not None:
                recall_delta = cand_cell.recall - base_cell.recall
            if cand_cell.fpr is not None and base_cell.fpr is not None:
                fpr_delta = cand_cell.fpr - base_cell.fpr

            if cand_cell.expected_positives < base_cell.expected_positives:
                cell_violations.append(
                    GateViolation(
                        code="denominator_regression",
                        message=(
                            f"Cell {key} expected_positives shrank from "
                            f"{base_cell.expected_positives} to {cand_cell.expected_positives}."
                        ),
                        cell_key=key,
                    )
                )

            if cand_cell.expected_negatives < base_cell.expected_negatives:
                cell_violations.append(
                    GateViolation(
                        code="denominator_regression",
                        message=(
                            f"Cell {key} expected_negatives shrank from "
                            f"{base_cell.expected_negatives} to {cand_cell.expected_negatives}."
                        ),
                        cell_key=key,
                    )
                )

            recall_regressed = cand_cell.fn > base_cell.fn or (
                recall_delta is not None and recall_delta < -(max_rec_drop + _FLOAT_EPS)
            )
            if recall_regressed:
                cell_violations.append(
                    GateViolation(
                        code="recall_regression",
                        message=(
                            f"Cell {key} recall regressed (FN {base_cell.fn} -> {cand_cell.fn}, "
                            f"recall_delta={recall_delta})."
                        ),
                        cell_key=key,
                    )
                )

            fpr_regressed = cand_cell.fp > base_cell.fp or (
                fpr_delta is not None and fpr_delta > (max_fpr_inc + _FLOAT_EPS)
            )
            if fpr_regressed:
                cell_violations.append(
                    GateViolation(
                        code="fpr_regression",
                        message=(
                            f"Cell {key} FPR regressed (FP {base_cell.fp} -> {cand_cell.fp}, "
                            f"fpr_delta={fpr_delta})."
                        ),
                        cell_key=key,
                    )
                )

        violations.extend(cell_violations)

        if cell_violations:
            verdict = "fail"
        elif base_cell is not None and (
            (fn_delta is not None and fn_delta < 0)
            or (fp_delta is not None and fp_delta < 0)
            or (recall_delta is not None and recall_delta > _FLOAT_EPS)
            or (fpr_delta is not None and fpr_delta < -_FLOAT_EPS)
        ):
            verdict = "improved"
        else:
            verdict = "pass"

        cell_diffs.append(
            CellDiff(
                check=key[0],
                carrier=key[1],
                mode=key[2],
                baseline=base_cell,
                candidate=cand_cell,
                recall_delta=recall_delta,
                fpr_delta=fpr_delta,
                fn_delta=fn_delta,
                fp_delta=fp_delta,
                denominator_delta=denom_delta,
                verdict=verdict,
                violation_codes=tuple(v.code for v in cell_violations),
            )
        )

    nightly_res: Optional[NightlyFreshnessResult] = None
    if nightly is not _UNSET or require_nightly:
        nightly_input = None if nightly is _UNSET else nightly
        nightly_res = evaluate_nightly_freshness(
            nightly_input,
            max_age_hours=max_nightly_age_hours,
            now=now,
            registered_scanners=registered,
        )
        if not nightly_res.release_allowed:
            violations.extend(nightly_res.violations)

    cand_metrics = compute_aggregate_metrics(cand_sc.cells)
    base_metrics = (
        compute_aggregate_metrics(base_sc.cells) if base_sc is not None else None
    )

    agg_recall_delta = (
        cand_metrics.recall - base_metrics.recall
        if (
            base_metrics is not None
            and cand_metrics.recall is not None
            and base_metrics.recall is not None
        )
        else None
    )
    agg_fpr_delta = (
        cand_metrics.fpr - base_metrics.fpr
        if (
            base_metrics is not None
            and cand_metrics.fpr is not None
            and base_metrics.fpr is not None
        )
        else None
    )
    agg_fn_delta = (
        cand_metrics.fn - base_metrics.fn if base_metrics is not None else None
    )
    agg_fp_delta = (
        cand_metrics.fp - base_metrics.fp if base_metrics is not None else None
    )
    agg_denom_delta = (
        cand_metrics.expected_positives - base_metrics.expected_positives
        if base_metrics is not None
        else None
    )

    return GateResult(
        passed=len(violations) == 0,
        violations=tuple(violations),
        cell_diffs=tuple(cell_diffs),
        baseline_metrics=base_metrics,
        candidate_metrics=cand_metrics,
        recall_delta=agg_recall_delta,
        fpr_delta=agg_fpr_delta,
        fn_delta=agg_fn_delta,
        fp_delta=agg_fp_delta,
        denominator_delta=agg_denom_delta,
        commit_sha=redact_text(cand_sc.commit_sha),
        suite_id=redact_text(cand_sc.suite_id),
        baseline_ref=redact_text(
            cand_sc.baseline_ref or (base_sc.commit_sha if base_sc else "")
        ),
        repro_command=redact_text(cand_sc.repro_command),
        nightly_result=nightly_res,
    )


# ---------------------------------------------------------------------------
# Rendering (JSON & Markdown)
# ---------------------------------------------------------------------------


def render_gate_json(result: GateResult) -> str:
    """Serialize GateResult as strict, secret-redacted JSON (allow_nan=False)."""
    payload = redact_secrets(result.to_dict())
    try:
        return json.dumps(payload, indent=2, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise GateValidationError(f"Failed to serialize gate result to JSON: {exc}") from exc


def _fmt_rate(rate: Optional[float]) -> str:
    if rate is None:
        return "n/a"
    return f"{rate * 100.0:.1f}%"


def _escape_md_inline(text: str) -> str:
    """Redact secrets and escape pipes/newlines for safe Markdown table & header text."""
    sanitized = redact_text(text)
    sanitized = sanitized.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    sanitized = sanitized.replace("|", "\\|").replace("`", "'")
    return sanitized


def _markdown_code_fence(text: str) -> str:
    """Return a backtick fence strictly longer than any backtick run in text."""
    runs = re.findall(r"`+", text)
    max_run = max((len(r) for r in runs), default=0)
    return "`" * max(3, max_run + 1)


def render_gate_markdown(result: GateResult) -> str:
    """Render a concise, secret-redacted Markdown CI summary for GateResult."""
    status_label = "PASSED" if result.passed else "FAILED"
    lines: list[str] = [
        f"## Detection Regression Gate: {status_label}",
        "",
    ]

    meta_parts: list[str] = []
    if result.suite_id:
        meta_parts.append(f"Suite: `{_escape_md_inline(result.suite_id)}`")
    if result.commit_sha:
        meta_parts.append(f"Commit: `{_escape_md_inline(result.commit_sha)}`")
    if result.baseline_ref:
        meta_parts.append(f"Baseline: `{_escape_md_inline(result.baseline_ref)}`")
    if meta_parts:
        lines.append(" | ".join(meta_parts))
        lines.append("")

    cm = result.candidate_metrics
    lines.append(
        f"**Aggregate**: TP={cm.tp}, FN={cm.fn}, FP={cm.fp}, "
        f"Recall={_fmt_rate(cm.recall)}, FPR={_fmt_rate(cm.fpr)}, "
        f"Attempts={cm.attempts}"
    )
    lines.append("")

    lines.append(
        "| check | carrier | mode | TP/FN/FP | Recall | FPR | Attempts | Verdict |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for diff in result.cell_diffs:
        c = diff.candidate
        if c is None:
            tpf = "missing"
            rec = "n/a"
            fpr = "n/a"
            att = "0"
        else:
            tpf = f"{c.tp}/{c.fn}/{c.fp}"
            rec = _fmt_rate(c.recall)
            fpr = _fmt_rate(c.fpr)
            att = str(c.attempts)
        lines.append(
            f"| {_escape_md_inline(diff.check)} | {_escape_md_inline(diff.carrier)} | "
            f"{_escape_md_inline(diff.mode)} | {tpf} | {rec} | {fpr} | {att} | "
            f"{_escape_md_inline(diff.verdict)} |"
        )

    if result.nightly_result is not None:
        nr = result.nightly_result
        age_str = f"{nr.age_hours:.2f}h" if nr.age_hours is not None else "n/a"
        lines.append("")
        lines.append(
            f"**Nightly Release Gate**: "
            f"{'ALLOWED' if nr.release_allowed else 'BLOCKED'} "
            f"(status=`{_escape_md_inline(nr.status)}`, age={age_str}, max={nr.max_age_hours:.1f}h, "
            f"verified_cells={nr.verified_cells})"
        )

    if result.violations:
        lines.append("")
        lines.append("### Failure Reasons")
        for v in result.violations:
            lines.append(
                f"- `{_escape_md_inline(v.code)}`: {_escape_md_inline(v.message)}"
            )

    if result.repro_command:
        sanitized_cmd = redact_text(result.repro_command)
        fence = _markdown_code_fence(sanitized_cmd)
        lines.append("")
        lines.append("### Reproduction")
        lines.append(f"{fence}sh\n{sanitized_cmd}\n{fence}")

    return "\n".join(lines) + "\n"
