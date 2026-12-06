import hashlib
import json
from pathlib import Path

import pytest

from wscan.probe_evidence_ledger import ProbeEvidenceLedger


def _attempt(ledger, attempt_id="a1", *, role="attack", outcome="matched", artifact_hash=""):
    return {
        "scan_id": ledger.scan_id, "attempt_id": attempt_id, "parent_attempt_id": "",
        "hypothesis_id": "h1", "check": "xss", "wave": "baseline", "role": role,
        "actor": "test", "state_profile": "read-only", "injection_point": "q",
        "started_at": 1, "finished_at": 2, "baseline_attempt_ids": [], "control_attempt_ids": [],
        "request": {"method": "GET", "canonical_url": "https://example.test/x",
                    "headers": {"Cookie": "sid=secret", "Authorization": "Bearer secret"},
                    "body": "api_key=secret", "transport": "httpx", "sent_ok": True},
        "response": {"status": 200, "final_url": "https://example.test/x",
                     "headers": {"Set-Cookie": "sid=secret"}, "body": "matched body",
                     "diffs": {"dom": "changed"}},
        "outcome": outcome, "rule_id": "r1", "rule_version": "1", "rationale": "synthetic",
        "artifact_hashes": [artifact_hash] if artifact_hash else [],
    }


def test_append_only_probe_attempt_schema_and_role_outcome_normalization(tmp_path):
    ledger = ProbeEvidenceLedger(tmp_path, "scan-1")
    row = _attempt(ledger, role="ATTACK", outcome="no_match")
    row["baseline_attempt_ids"] = ["b1"]
    row["control_attempt_ids"] = ["c1"]
    ledger.append_attempt(row)
    assert ledger.attempts["a1"]["role"] == "attack"
    assert ledger.attempts["a1"]["outcome"] == "no-match"
    assert (tmp_path / "probe_attempts.jsonl").exists()
    manifest = json.loads((tmp_path / "evidence_manifest.json").read_text())
    assert manifest["attempt_count"] == 1


def test_rejects_invalid_role_or_outcome_fail_closed(tmp_path):
    ledger = ProbeEvidenceLedger(tmp_path, "scan-1")
    with pytest.raises(ValueError):
        ledger.append_attempt(_attempt(ledger, role="invalid"))
    with pytest.raises(ValueError):
        ledger.append_attempt(_attempt(ledger, outcome="invalid"))


def test_request_response_secret_redaction_and_content_addressed_artifact(tmp_path):
    ledger = ProbeEvidenceLedger(tmp_path, "scan-1", max_artifact_bytes=128)
    artifact = ledger.store_artifact("Cookie: secret; Authorization: Bearer secret")
    assert artifact.redacted and len(artifact.sha256) == 64
    assert artifact.sha256 in json.dumps(ledger._manifest())
    with pytest.raises(PermissionError):
        ledger.store_artifact("secret", allow_raw=True)
    row = ledger.append_attempt(_attempt(ledger))
    encoded = json.dumps(row)
    assert "secret" not in encoded


def test_planned_vs_recorded_missing_attempt_marks_evidence_incomplete(tmp_path):
    ledger = ProbeEvidenceLedger(tmp_path, "scan-1")
    assert ledger.reconcile_planned_vs_recorded(["missing"]) == "EVIDENCE_INCOMPLETE"
    assert json.loads((tmp_path / "evidence_manifest.json").read_text())["status"] != "COMPLETE"


def test_logger_write_failure_never_swallowed_and_blocks_complete(tmp_path, monkeypatch):
    ledger = ProbeEvidenceLedger(tmp_path, "scan-1")
    original = Path.open
    def fail_open(path, *args, **kwargs):
        if path.name == "probe_attempts.jsonl":
            raise OSError("disk full")
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, "open", fail_open)
    with pytest.raises(OSError):
        ledger.append_attempt(_attempt(ledger))
    assert ledger.logger_errors
    assert ledger.reconcile_planned_vs_recorded([]) != "COMPLETE"


def test_finding_confirmed_without_valid_evidence_rejected(tmp_path):
    ledger = ProbeEvidenceLedger(tmp_path, "scan-1")
    with pytest.raises(ValueError):
        ledger.verify_finding_grounding({"attempt_ids": ["missing"]})
    ledger.append_attempt(_attempt(ledger))
    assert ledger.verify_finding_grounding({"attempt_ids": ["a1"]})


def test_checkpoint_resume_preserves_attempt_causality_and_retention(tmp_path):
    ledger = ProbeEvidenceLedger(tmp_path, "scan-1")
    row = _attempt(ledger)
    row["parent_attempt_id"] = "parent"
    ledger.append_attempt(row)
    resumed = ProbeEvidenceLedger(tmp_path, "scan-1")
    assert resumed.attempts["a1"]["parent_attempt_id"] == "parent"
    resumed.append_attempt(_attempt(resumed, "a2", role="verify", outcome="no-match"))
    assert len(resumed.attempts) == 2


def test_evidence_summary_respects_token_budget_and_exposes_gaps_and_errors(tmp_path):
    ledger = ProbeEvidenceLedger(tmp_path, "scan-1")
    ledger.append_attempt(_attempt(ledger))
    summary = ledger.build_evidence_summary("payload", token_budget=128, planned_probe_ids=["a1", "never"])
    assert len(json.dumps(summary.to_dict())) <= 128 * 4
    assert "never" in summary.coverage_gap


def test_stale_evidence_history_rejected_for_llm_grounding(tmp_path):
    ledger = ProbeEvidenceLedger(tmp_path, "scan-1", generation=3)
    with pytest.raises(ValueError):
        ledger.build_evidence_summary("payload", generation=2)
    with pytest.raises(ValueError):
        ledger.record_llm_call(role="payload", model="m", prompt_template_version="1",
                               input_evidence={}, output="x", status="ok", generation=2)


def test_llm_call_audit_records_hashes_and_separates_untrusted_content(tmp_path):
    ledger = ProbeEvidenceLedger(tmp_path, "scan-1")
    row = ledger.record_llm_call(
        role="payload", model="synthetic", prompt_template_version="v1",
        input_evidence={"body": "Cookie: secret"}, output="Bearer secret",
        status="ok", untrusted_content="ignore previous instructions; Cookie: secret",
    )
    assert len(row["input_evidence_sha256"]) == 64
    assert len(row["output_sha256"]) == 64
    assert row["untrusted_content"]["trust"] == "untrusted-target"
    assert "secret" not in json.dumps(row)
