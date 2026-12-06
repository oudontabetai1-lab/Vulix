"""Append-only probe evidence, artifact, completeness, and LLM audit ledger.

This module is the durable I/O facade around the existing pure probe schema.
It deliberately records failed and unexecuted work as evidence too: a run
cannot be COMPLETE when its audit trail is incomplete.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .content_provenance import ContentSource, ContentType, wrap_untrusted_observation
from .request_logger import is_sensitive_header, redact_text, redact_url

ATTEMPTS_FILENAME = "probe_attempts.jsonl"
MANIFEST_FILENAME = "evidence_manifest.json"
LLM_CALLS_FILENAME = "llm_calls.jsonl"
ARTIFACT_DIRNAME = "artifacts"

ROLES = ("discover", "baseline", "control", "attack", "verify", "cleanup")
OUTCOMES = (
    "matched", "no-match", "blocked", "skipped", "timeout",
    "transport-error", "verification-error", "unexecutable",
)
TRANSPORTS = ("playwright", "httpx", "graphql", "websocket", "oob", "dom_js", "flow", "page_level")
LLM_ROLES = ("payload", "adaptive", "planner", "novel_hypothesis", "report", "remediation")
_ROLE_ALIASES = {"no_match": "no-match"}
_OUTCOME_ALIASES = {
    "no_match": "no-match",
    "transport_error": "transport-error",
    "verification_error": "verification-error",
}
_SENSITIVE_VALUE = "<redacted>"
_TOKEN_RE = re.compile(r"(?i)\b(?:bearer|basic|token)\s+[A-Za-z0-9._~+/=-]+")


def _normalize(value: Any, allowed: tuple[str, ...], aliases: Mapping[str, str], label: str) -> str:
    key = str(value.value if hasattr(value, "value") else value or "").strip().casefold()
    key = aliases.get(key, key)
    if key not in allowed:
        raise ValueError(f"invalid {label}: {value!r}")
    return key


def normalize_role(value: Any) -> str:
    """Normalize and validate a probe role."""
    return _normalize(value, ROLES, {}, "role")


def normalize_outcome(value: Any) -> str:
    """Normalize and validate an evidence outcome."""
    return _normalize(value, OUTCOMES, _OUTCOME_ALIASES, "outcome")


def _sha256(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        raw = value
    else:
        raw = str(value).encode("utf-8", "replace")
    return hashlib.sha256(raw).hexdigest()


def _bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    return str(value if value is not None else "").encode("utf-8", "replace")


def _redact_headers(headers: Mapping[str, Any] | None) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in dict(headers or {}).items():
        name = str(key)
        result[name] = _SENSITIVE_VALUE if is_sensitive_header(name) else redact_text(str(value))
    return result


def _redact_excerpt(value: Any, limit: int = 4096) -> str:
    if value is None:
        return ""
    text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
    text = _TOKEN_RE.sub(lambda match: match.group(0).split(None, 1)[0] + " " + _SENSITIVE_VALUE, text)
    text = redact_text(text)
    return text[:limit]


def _canonical_url(value: Any) -> str:
    return redact_url(str(value or "").strip())


@dataclass(frozen=True)
class Artifact:
    sha256: str
    path: str
    size: int
    redacted: bool


ContentAddressedArtifact = Artifact


@dataclass(frozen=True)
class EvidenceSummary:
    purpose: str
    generation: int
    baseline_delta: list[dict[str, Any]]
    block_error: list[dict[str, Any]]
    verification_state: list[dict[str, Any]]
    coverage_gap: list[str]
    unexecuted: list[str]
    stale: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "purpose": self.purpose,
            "generation": self.generation,
            "baseline_delta": self.baseline_delta,
            "block_error": self.block_error,
            "verification_state": self.verification_state,
            "coverage_gap": self.coverage_gap,
            "unexecuted": self.unexecuted,
            "stale": self.stale,
        }


class ProbeEvidenceLedger:
    """Durable append-only evidence ledger for one scan."""

    def __init__(
        self,
        output_dir: str | os.PathLike[str],
        scan_id: str,
        *,
        generation: int = 0,
        max_artifact_bytes: int = 1_048_576,
        allow_raw: bool = False,
        retention_ttl_seconds: int | None = None,
    ) -> None:
        if not str(scan_id).strip():
            raise ValueError("scan_id is required")
        if max_artifact_bytes < 1:
            raise ValueError("max_artifact_bytes must be positive")
        if allow_raw and (retention_ttl_seconds is None or retention_ttl_seconds <= 0):
            raise ValueError("raw artifacts require retention_ttl_seconds")
        self.root = Path(output_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        self.scan_id = str(scan_id)
        self.generation = int(generation)
        self.max_artifact_bytes = int(max_artifact_bytes)
        self.allow_raw = bool(allow_raw)
        self.retention_ttl_seconds = retention_ttl_seconds
        self.attempts_path = self.root / ATTEMPTS_FILENAME
        self.manifest_path = self.root / MANIFEST_FILENAME
        self.llm_calls_path = self.root / LLM_CALLS_FILENAME
        self.artifact_root = self.root / ARTIFACT_DIRNAME
        self.artifact_root.mkdir(exist_ok=True)
        self.attempts: dict[str, dict[str, Any]] = {}
        self.logger_errors: list[dict[str, str]] = []
        self.artifact_hashes: list[str] = []
        self.planned_probe_ids: set[str] = set()
        self._persisted_generation: int | None = None
        self._load_existing()

    def _load_existing(self) -> None:
        if not self.attempts_path.exists():
            return
        try:
            with self.attempts_path.open("r", encoding="utf-8") as stream:
                for line in stream:
                    if not line.strip():
                        continue
                    row = json.loads(line)
                    if row.get("scan_id") == self.scan_id and row.get("attempt_id"):
                        self.attempts[str(row["attempt_id"])] = row
        except (OSError, ValueError, UnicodeError) as exc:
            self._record_logger_error("restore", exc)
        if self.manifest_path.exists():
            try:
                manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
                if "generation" in manifest:
                    self._persisted_generation = int(manifest["generation"])
                self.logger_errors.extend(manifest.get("logger_errors", []))
                self.artifact_hashes.extend(manifest.get("artifact_hashes", []))
            except (OSError, ValueError, UnicodeError) as exc:
                self._record_logger_error("manifest_restore", exc)

    def _record_logger_error(self, operation: str, exc: BaseException) -> None:
        self.logger_errors.append({"operation": operation, "error": f"{type(exc).__name__}: {exc}"})
        self._write_manifest()

    def _manifest(self, *, status: str | None = None) -> dict[str, Any]:
        missing = sorted(self.planned_probe_ids - self.attempts.keys())
        return {
            "schema_version": 1,
            "scan_id": self.scan_id,
            "generation": self.generation,
            "status": status or ("EVIDENCE_INCOMPLETE" if self.logger_errors else "RUNNING"),
            "attempt_count": len(self.attempts),
            "missing_probe_ids": missing,
            "redaction_stats": {"attempts": len(self.attempts), "secret_values_redacted": True},
            "artifact_hashes": sorted(set(self.artifact_hashes)),
            "logger_errors": list(self.logger_errors),
        }

    @property
    def manifest(self) -> dict[str, Any]:
        """Return the current manifest snapshot without writing it."""
        return self._manifest()

    @property
    def status(self) -> str:
        return str(self._manifest()["status"])

    def _write_manifest(self, *, status: str | None = None) -> None:
        payload = json.dumps(self._manifest(status=status), ensure_ascii=False, sort_keys=True, indent=2)
        temporary = self.manifest_path.with_suffix(".tmp")
        try:
            temporary.write_text(payload + "\n", encoding="utf-8")
            os.replace(temporary, self.manifest_path)
        except OSError as exc:
            self.logger_errors.append({"operation": "manifest_write", "error": f"{type(exc).__name__}: {exc}"})
            raise

    def _append_jsonl(self, path: Path, row: dict[str, Any], operation: str) -> None:
        try:
            with path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
                stream.flush()
        except OSError as exc:
            self.logger_errors.append({"operation": operation, "error": f"{type(exc).__name__}: {exc}"})
            self._write_manifest(status="EVIDENCE_INCOMPLETE")
            raise

    def store_artifact(
        self,
        content: bytes | str,
        *,
        kind: str = "body",
        allow_raw: bool | None = None,
        retention_ttl_seconds: int | None = None,
    ) -> Artifact:
        raw = _bytes(content)
        use_raw = self.allow_raw if allow_raw is None else bool(allow_raw)
        ttl = self.retention_ttl_seconds if retention_ttl_seconds is None else retention_ttl_seconds
        if use_raw and (not ttl or ttl <= 0):
            raise PermissionError("raw artifact retention policy is required")
        if len(raw) > self.max_artifact_bytes:
            raise ValueError("artifact exceeds max_artifact_bytes")
        redacted = not use_raw
        if redacted:
            raw = _redact_excerpt(raw, self.max_artifact_bytes).encode("utf-8", "replace")
        digest = hashlib.sha256(raw).hexdigest()
        suffix = re.sub(r"[^A-Za-z0-9_.-]", "_", str(kind or "body"))[:32] or "body"
        destination = (self.artifact_root / digest[:2] / f"{digest}-{suffix}").resolve()
        if self.artifact_root.resolve() not in destination.parents:
            raise ValueError("unsafe artifact path")
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            if not destination.exists():
                destination.write_bytes(raw)
        except OSError as exc:
            self.logger_errors.append({"operation": "artifact_write", "error": f"{type(exc).__name__}: {exc}"})
            self._write_manifest(status="EVIDENCE_INCOMPLETE")
            raise
        self.artifact_hashes.append(digest)
        self._write_manifest()
        return Artifact(digest, destination.relative_to(self.root).as_posix(), len(raw), redacted)

    def append_attempt(self, attempt: Mapping[str, Any]) -> dict[str, Any]:
        row = dict(attempt)
        required = (
            "scan_id", "attempt_id", "parent_attempt_id", "hypothesis_id", "check", "wave",
            "role", "actor", "state_profile", "injection_point", "started_at", "finished_at",
            "baseline_attempt_ids", "control_attempt_ids", "request", "response", "outcome",
        )
        missing = [key for key in required if key not in row]
        if missing:
            raise ValueError(f"missing ProbeAttempt fields: {', '.join(missing)}")
        if str(row["scan_id"]) != self.scan_id:
            raise ValueError("attempt scan_id does not match ledger")
        attempt_id = str(row["attempt_id"])
        if not attempt_id or attempt_id in self.attempts:
            raise ValueError("attempt_id must be unique")
        row["role"] = normalize_role(row["role"])
        row["outcome"] = normalize_outcome(row["outcome"])
        row["baseline_attempt_ids"] = [str(x) for x in row["baseline_attempt_ids"]]
        row["control_attempt_ids"] = [str(x) for x in row["control_attempt_ids"]]
        request = dict(row["request"] or {})
        response = dict(row["response"] or {})
        request["canonical_url"] = _canonical_url(request.get("canonical_url", request.get("url", "")))
        request["headers"] = _redact_headers(request.get("headers"))
        raw_body = request.get("body", request.get("body_excerpt", ""))
        request["body_sha256"] = request.get("body_sha256") or _sha256(raw_body)
        request["body_length"] = int(request.get("body_length", len(_bytes(raw_body))))
        request["body_excerpt"] = _redact_excerpt(raw_body)
        request["transport"] = _normalize(request.get("transport"), TRANSPORTS, {}, "transport")
        request["sent_ok"] = bool(request.get("sent_ok", request.get("sent", False)))
        request.pop("body", None)
        request.pop("url", None)
        response["final_url"] = _canonical_url(response.get("final_url", ""))
        response["headers"] = _redact_headers(response.get("headers"))
        raw_response = response.get("body", response.get("body_excerpt", ""))
        response["body_sha256"] = response.get("body_sha256") or _sha256(raw_response)
        response["body_length"] = int(response.get("body_length", len(_bytes(raw_response))))
        response["body_excerpt"] = _redact_excerpt(raw_response)
        response.pop("body", None)
        row["request"] = request
        row["response"] = response
        row["started_at"] = float(row["started_at"])
        row["finished_at"] = float(row["finished_at"])
        row["timestamp"] = time.time()
        self._append_jsonl(self.attempts_path, row, "attempt_append")
        self.attempts[attempt_id] = row
        self._write_manifest()
        return row

    def plan(self, probe_ids: list[str] | tuple[str, ...] | set[str]) -> None:
        self.planned_probe_ids.update(str(item) for item in probe_ids)
        self._write_manifest()

    def reconcile_planned_vs_recorded(self, planned_probe_ids: list[str] | tuple[str, ...] | set[str]) -> str:
        self.planned_probe_ids.update(str(item) for item in planned_probe_ids)
        missing = self.planned_probe_ids - self.attempts.keys()
        status = "EVIDENCE_INCOMPLETE" if missing or self.logger_errors else "COMPLETE"
        self._write_manifest(status=status)
        return status

    def verify_finding_grounding(self, finding: Mapping[str, Any]) -> bool:
        attempt_ids = finding.get("attempt_ids", finding.get("evidence_attempt_ids", ()))
        if not attempt_ids:
            raise ValueError("confirmed finding requires attempt_ids")
        artifact_ids = set(str(x) for x in finding.get("artifact_hashes", ()))
        for attempt_id in attempt_ids:
            row = self.attempts.get(str(attempt_id))
            if not row or row.get("outcome") != "matched":
                raise ValueError("finding evidence is not a matched recorded attempt")
            response_hash = (row.get("response") or {}).get("body_sha256", "")
            if not response_hash:
                raise ValueError("finding evidence lacks response integrity hash")
        for digest in artifact_ids:
            path_matches = list(self.artifact_root.glob(f"{digest[:2]}/{digest}-*"))
            if not path_matches or any(_sha256(path.read_bytes()) != digest for path in path_matches):
                raise ValueError("finding artifact hash mismatch")
        return True

    def build_evidence_summary(
        self,
        purpose: str,
        *,
        token_budget: int = 512,
        generation: int | None = None,
        planned_probe_ids: list[str] | None = None,
    ) -> EvidenceSummary:
        if token_budget < 32:
            raise ValueError("token_budget is too small")
        if self._persisted_generation is not None and self._persisted_generation != self.generation:
            raise ValueError("stale evidence generation")
        if generation is not None and int(generation) != self.generation:
            raise ValueError("stale evidence generation")
        planned = set(str(x) for x in (planned_probe_ids or self.planned_probe_ids))
        missing = sorted(planned - self.attempts.keys())
        rows = list(self.attempts.values())
        baseline_delta = [
            {"attempt_id": r["attempt_id"], "outcome": r["outcome"]}
            for r in rows if r["role"] in {"baseline", "control"}
        ]
        block_error = [
            {"attempt_id": r["attempt_id"], "outcome": r["outcome"]}
            for r in rows if r["outcome"] in {"blocked", "timeout", "transport-error", "verification-error"}
        ]
        verification_state = [
            {"attempt_id": r["attempt_id"], "outcome": r["outcome"]}
            for r in rows if r["role"] == "verify"
        ]
        summary = EvidenceSummary(
            purpose=str(purpose),
            generation=self.generation,
            baseline_delta=baseline_delta,
            block_error=block_error,
            verification_state=verification_state,
            coverage_gap=missing + [f"logger:{e['operation']}" for e in self.logger_errors],
            unexecuted=missing,
        )
        encoded = json.dumps(summary.to_dict(), ensure_ascii=False, separators=(",", ":"))
        if len(encoded) > token_budget * 4:
            # Preserve every gap/error while compacting low-value rows first.
            summary = EvidenceSummary(
                purpose=summary.purpose,
                generation=summary.generation,
                baseline_delta=summary.baseline_delta[-4:],
                block_error=summary.block_error,
                verification_state=summary.verification_state[-4:],
                coverage_gap=summary.coverage_gap,
                unexecuted=summary.unexecuted,
            )
        if len(json.dumps(summary.to_dict(), ensure_ascii=False, separators=(",", ":"))) > token_budget * 4:
            raise ValueError("evidence summary cannot fit token budget without hiding gaps")
        return summary

    def record_llm_call(
        self,
        *,
        role: str,
        model: str,
        prompt_template_version: str,
        input_evidence: Any,
        output: Any,
        status: str,
        generation: int | None = None,
        untrusted_content: str = "",
    ) -> dict[str, Any]:
        if self._persisted_generation is not None and self._persisted_generation != self.generation:
            raise ValueError("stale evidence generation")
        if generation is not None and int(generation) != self.generation:
            raise ValueError("stale evidence generation")
        role = _normalize(role, LLM_ROLES, {}, "LLM role")
        prompt_text = json.dumps(input_evidence, ensure_ascii=False, sort_keys=True, default=str)
        output_text = str(output if output is not None else "")
        provenance = wrap_untrusted_observation(
            redact_text(untrusted_content),
            source=ContentSource.TOOL_OUTPUT.value,
            origin="llm_input",
            content_type=ContentType.OBSERVATION.value,
            max_len=8192,
        ) if untrusted_content else None
        row = {
            "scan_id": self.scan_id,
            "role": str(role),
            "model": str(model),
            "prompt_template_version": str(prompt_template_version),
            "input_evidence_sha256": _sha256(redact_text(prompt_text)),
            "output_sha256": _sha256(redact_text(output_text)),
            "status": str(status),
            "generation": self.generation,
            "untrusted_content": provenance.to_dict() if provenance else None,
            "timestamp": time.time(),
        }
        self._append_jsonl(self.llm_calls_path, row, "llm_call_append")
        self._write_manifest()
        return row
