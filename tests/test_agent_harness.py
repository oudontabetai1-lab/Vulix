"""Agent supervisor harness の状態・証跡・resume契約。"""
from __future__ import annotations

import json

import pytest

from wscan.agent_harness import (
    AgentHarness,
    AgentPhase,
    AgentRole,
    AgentRunSpec,
    AgentRunStatus,
    WorkStatus,
    step_signature,
)


def spec(*, model="exact-model", max_steps=5, auth_context_hash=""):
    return AgentRunSpec(
        mode="agent",
        target_url="http://fixture.test",
        target_urls=("http://fixture.test",),
        access_urls=(),
        exclude_urls=("/logout",),
        exclude_fields=("csrf_token",),
        checks=("xss", "sqli"),
        provider="ollama",
        model=model,
        max_steps=max_steps,
        auth_context_hash=auth_context_hash,
    )


def test_spec_hash_is_stable_and_model_sensitive():
    assert spec().spec_hash == spec().spec_hash
    assert spec().spec_hash != spec(model="other").spec_hash


def test_step_trace_redacts_secrets_and_checkpoints_budget(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    harness.set_phase(AgentPhase.EXECUTING)

    harness.record_step(
        episode_id="episode-1",
        local_step=2,
        url="http://fixture.test/a?access_token=secret-token",
        proposed_actions=[{"input_text": {"text": "password=secret-value"}}],
        executed_actions=[{"click": {"index": 2}}],
    )

    state = json.loads((tmp_path / "agent_state.json").read_text())
    trace = (tmp_path / "agent_steps.jsonl").read_text()
    assert state["consumed_steps"] == 2
    assert harness.remaining_steps == 3
    assert "secret-token" not in trace
    assert "secret-value" not in trace
    assert "<redacted>" in trace


def test_loop_breaker_marks_partial_without_losing_coverage(tmp_path):
    harness = AgentHarness(tmp_path, spec(max_steps=10), repeat_threshold=3)
    for step in range(1, 4):
        harness.record_step(
            episode_id="episode-1",
            local_step=step,
            url="http://fixture.test/search",
            proposed_actions=[{"click": {"index": 1}}],
            executed_actions=[{"click": {"index": 1}}],
        )
    harness.note_coverage(
        visited_urls=["http://fixture.test/search"],
        coverage_gaps=["q:sqli"],
    )

    status = harness.finalize(success=False, coverage_complete=False)

    assert status == AgentRunStatus.PARTIAL
    assert harness.state.stop_reason == "loop_detected"
    assert harness.state.coverage_gaps == ["q:sqli"]
    assert json.loads((tmp_path / "agent_manifest.json").read_text())["status"] == "partial"


def test_resume_preserves_global_budget_and_rejects_spec_drift(tmp_path):
    first = AgentHarness(tmp_path, spec(max_steps=5))
    first.record_step(
        episode_id="episode-1", local_step=3, url="http://fixture.test/a",
        proposed_actions=[], executed_actions=[],
    )

    resumed = AgentHarness(tmp_path, spec(max_steps=5), resume=True)
    assert resumed.remaining_steps == 2
    assert "2 global steps remain" in resumed.resume_context()
    resumed.record_step(
        episode_id="episode-2", local_step=2, url="http://fixture.test/b",
        proposed_actions=[], executed_actions=[],
    )
    assert resumed.remaining_steps == 0

    with pytest.raises(ValueError, match="spec mismatch"):
        AgentHarness(tmp_path, spec(model="different", max_steps=5), resume=True)


def test_exploration_plan_checkpoint_resume_deduplicates_and_keeps_completed_work(tmp_path):
    first = AgentHarness(tmp_path, spec(max_steps=5))
    first.record_step(episode_id="e", local_step=2, url="http://fixture.test/", proposed_actions=[], executed_actions=[])
    plan = {"items": [
        {"item_id": "done", "status": "complete", "target": "http://fixture.test/a"},
        {"item_id": "todo", "status": "planned", "target": "http://fixture.test/b"},
        {"item_id": "todo", "status": "planned", "target": "http://fixture.test/b"},
    ]}
    first.save_exploration_plan(plan)
    first.set_exploration_status("paused", reason="human pause")
    resumed = AgentHarness(tmp_path, spec(max_steps=5), resume=True)
    saved = resumed.state.exploration_plan
    assert saved["status"] == "running"
    assert saved["remaining_budget"] == 3
    assert len({item["item_id"] for item in saved["items"]}) == 2
    assert saved["items"][0]["status"] == "complete"
    persisted = json.loads((tmp_path / "agent_state.json").read_text())
    assert "fixture.test" in persisted["exploration_plan"]["items"][0]["target"]
    assert "secret" not in json.dumps(persisted["exploration_plan"])


def test_resume_rejects_changed_authentication_context(tmp_path):
    original = spec(max_steps=5, auth_context_hash="account-a")
    AgentHarness(tmp_path, original)
    with pytest.raises(ValueError, match="spec mismatch"):
        AgentHarness(
            tmp_path,
            spec(max_steps=5, auth_context_hash="account-b"),
            resume=True,
        )


def test_complete_requires_explicit_coverage_contract(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    assert harness.finalize(success=True, coverage_complete=False) == AgentRunStatus.PARTIAL

    other = AgentHarness(tmp_path / "complete", spec())
    other.note_coverage(visited_urls=["http://fixture.test"])
    assert other.finalize(success=True, coverage_complete=True) == AgentRunStatus.COMPLETE


def test_step_signature_is_deterministic():
    assert step_signature("http://a/", ["click"]) == step_signature("http://a", ["click"])


def test_work_queue_is_persistent_and_requires_every_role_to_complete(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    explore = harness.enqueue(AgentRole.EXPLORER, "http://fixture.test/")
    probe = harness.enqueue(
        AgentRole.PROBE_SPECIALIST,
        "http://fixture.test/search?q=",
        check_type="xss",
    )
    assert harness.enqueue(AgentRole.EXPLORER, "http://fixture.test/").work_id == explore.work_id
    assert harness.next_work().work_id == explore.work_id
    harness.finish_work(explore.work_id, WorkStatus.COMPLETE)
    assert harness.coverage_complete is False

    resumed = AgentHarness(tmp_path, spec(), resume=True)
    assert resumed.next_work().work_id == probe.work_id
    resumed.finish_work(probe.work_id, WorkStatus.COMPLETE)
    assert resumed.coverage_complete is True


def test_inconclusive_verification_prevents_complete(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    verifier = harness.enqueue(AgentRole.VERIFIER, "hypothesis:1", check_type="sqli")
    harness.next_work()
    harness.finish_work(verifier.work_id, WorkStatus.INCONCLUSIVE)
    assert harness.coverage_complete is False


def test_resume_requeues_interrupted_running_work(tmp_path):
    harness = AgentHarness(tmp_path, spec(max_steps=8))
    item = harness.enqueue(AgentRole.EXPLORER, "http://fixture.test")
    assert harness.next_work().status == WorkStatus.RUNNING
    resumed = AgentHarness(tmp_path, spec(max_steps=8), resume=True)
    assert resumed.next_work().work_id == item.work_id


def test_runtime_secret_values_are_removed_from_trace_and_checkpoint(tmp_path):
    harness = AgentHarness(tmp_path, spec(), secret_values=["unlabeled-secret"])
    item = harness.enqueue(AgentRole.AUTHENTICATOR, "http://fixture.test/login")
    harness.next_work()
    harness.record_step(
        episode_id=item.work_id, local_step=1, url="http://fixture.test/login",
        proposed_actions=[{"input_text": {"text": "unlabeled-secret"}}],
        executed_actions=[],
    )
    harness.finish_work(item.work_id, WorkStatus.COMPLETE, summary="echo unlabeled-secret")
    artifacts = (tmp_path / "agent_steps.jsonl").read_text() + (tmp_path / "agent_state.json").read_text()
    assert "unlabeled-secret" not in artifacts
    assert "<redacted>" in artifacts


def test_requeue_role_resets_completed_authentication(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    auth = harness.enqueue(AgentRole.AUTHENTICATOR, "http://fixture.test/login")
    harness.next_work()
    harness.finish_work(auth.work_id, WorkStatus.COMPLETE, summary="AUTH COMPLETE")
    assert harness.requeue_role(AgentRole.AUTHENTICATOR) == 1
    assert harness.next_work().work_id == auth.work_id


def test_requeue_role_resets_completed_verifier_for_resume(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    verifier = harness.enqueue(AgentRole.VERIFIER, "candidate-1", check_type="xss")
    harness.next_work()
    harness.finish_work(verifier.work_id, WorkStatus.COMPLETE)
    assert harness.requeue_role(AgentRole.VERIFIER) == 1
    assert harness.next_work().work_id == verifier.work_id


def test_structured_hypotheses_survive_resume_without_session_nonce(tmp_path):
    harness = AgentHarness(tmp_path, spec(max_steps=8))
    hypothesis = {
        "candidate_id": "candidate-1",
        "check_type": "xss",
        "severity": "high",
        "url": "http://fixture.test/search",
        "field_name": "q",
        "payload": "<svg/onload=alert(1)>",
        "evidence": "dialog observed",
        "dynamic_verified": False,
    }
    harness.note_hypotheses([hypothesis])
    resumed = AgentHarness(tmp_path, spec(max_steps=8), resume=True)
    assert resumed.state.hypotheses == [hypothesis]
    resumed.mark_dynamic_verification("candidate-1", True)
    assert resumed.state.hypotheses[0]["dynamic_verified"] is True


def test_finalize_redacts_runtime_secret_from_persisted_error(tmp_path):
    harness = AgentHarness(tmp_path, spec(), secret_values=["error-secret"])
    harness.finalize(
        success=False, coverage_complete=False,
        error="dependency rejected error-secret",
    )
    state = (tmp_path / "agent_state.json").read_text()
    assert "error-secret" not in state
    assert "<redacted>" in state


def test_note_coverage_redacts_configured_secrets_everywhere(tmp_path):
    harness = AgentHarness(tmp_path, spec(), secret_values=["coverage-secret"])
    harness.note_coverage(
        visited_urls=["http://fixture.test/private/coverage-secret"],
        tested_targets=["field=coverage-secret"],
        coverage_gaps=["retry coverage-secret"],
    )
    artifacts = (tmp_path / "agent_state.json").read_text()
    assert "coverage-secret" not in artifacts
    assert artifacts.count("<redacted>") == 3


@pytest.mark.parametrize("failed_name", ["agent_state.json", "agent_manifest.json"])
def test_finalize_reports_incomplete_when_final_artifact_write_fails(
    tmp_path, monkeypatch, failed_name
):
    harness = AgentHarness(tmp_path, spec())
    original_write = harness._atomic_write_json

    def fail_selected(path, data, force=False):
        if path.name == failed_name:
            return False
        return original_write(path, data, force=force)

    monkeypatch.setattr(harness, "_atomic_write_json", fail_selected)
    status = harness.finalize(success=True, coverage_complete=True)
    assert status == AgentRunStatus.EVIDENCE_INCOMPLETE


def test_real_manifest_failure_downgrades_durable_checkpoint(tmp_path):
    # 実際の manifest 書き込み失敗（_evidence_failed が立つ）後も downgrade checkpoint を永続化し、
    # agent_state.json が complete のまま残らない。
    harness = AgentHarness(tmp_path, spec())
    harness.manifest_path.mkdir()  # os.replace が失敗する（ディレクトリ）
    status = harness.finalize(success=True, coverage_complete=True)
    assert status == AgentRunStatus.EVIDENCE_INCOMPLETE
    assert json.loads(harness.state_path.read_text())["status"] == "evidence_incomplete"


def test_loop_detection_is_scoped_to_each_episode(tmp_path):
    harness = AgentHarness(tmp_path, spec(max_steps=20), repeat_threshold=3)
    for episode in ("A", "B", "C"):
        for step in (1, 2):
            record = harness.record_step(
                episode_id=episode, local_step=step, url="http://fixture.test",
                proposed_actions=[{"done": {}}], executed_actions=[],
            )
            assert not record.repeated
            assert harness.state.stop_reason != "loop_detected"
    record = harness.record_step(
        episode_id="C", local_step=3, url="http://fixture.test",
        proposed_actions=[{"done": {}}], executed_actions=[],
    )
    assert record.repeated
    assert harness.state.stop_reason == "loop_detected"


def test_reviewer_gap_survives_retry_and_checkpoint_until_explicit_resolution(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    work = harness.enqueue(AgentRole.ADVERSARIAL_REVIEWER, "http://fixture.test")
    harness.record_reviewer_gaps(["missing /admin xss", "missing /admin xss"])
    harness.finish_work(work.work_id, WorkStatus.INCONCLUSIVE)
    harness.note_coverage(coverage_gaps=["reviewer:inconclusive"])
    harness.finish_work(work.work_id, WorkStatus.COMPLETE)
    harness.note_coverage(coverage_gaps=[])
    assert harness.state.reviewer_gaps == ["missing /admin xss"]
    assert not harness.coverage_complete

    resumed = AgentHarness(tmp_path, spec(), resume=True)
    assert resumed.state.reviewer_gaps == ["missing /admin xss"]
    assert not resumed.coverage_complete
    resumed.resolve_reviewer_gaps(["", "unrelated gap", "/admin"])
    assert not resumed.coverage_complete
    resumed.resolve_reviewer_gaps([" MISSING  /admin XSS "])
    assert resumed.coverage_complete
    assert AgentHarness(tmp_path, spec(), resume=True).state.reviewer_gaps == []


def test_reviewer_gaps_redacted_capped_and_accumulated(tmp_path):
    harness = AgentHarness(tmp_path, spec(), secret_values=["private-secret"])
    harness.record_reviewer_gaps(["private-secret", "x" * 1500, " "])
    harness.record_reviewer_gaps(["other gap", "private-secret"])
    assert harness.state.reviewer_gaps == ["<redacted>", "x" * 1000, "other gap"]
    assert "private-secret" not in harness.state_path.read_text()
    assert harness.finalize(success=True, coverage_complete=True) == AgentRunStatus.PARTIAL
    assert not json.loads(harness.manifest_path.read_text())["coverage_complete"]


def test_legacy_checkpoint_without_reviewer_gaps(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    data = json.loads(harness.state_path.read_text())
    data.pop("reviewer_gaps")
    harness.state_path.write_text(json.dumps(data))
    assert AgentHarness(tmp_path, spec(), resume=True).state.reviewer_gaps == []


def test_short_secret_preserves_candidate_id_through_resume_and_verification(tmp_path):
    candidate_id = "329fc1e63355d6014a43"
    harness = AgentHarness(tmp_path, spec(), secret_values=["a"])
    hypothesis = {
        "candidate_id": candidate_id,
        "evidence": "a",
        "nested": [{"candidate_id": candidate_id, "evidence": "a"}],
        "dynamic_verified": False,
    }
    safe = harness._sanitize_value(hypothesis)
    assert safe["candidate_id"] == candidate_id
    assert safe["evidence"] == "<redacted>"
    assert safe["nested"] == [{"candidate_id": candidate_id, "evidence": "<redacted>"}]
    harness.note_hypotheses([hypothesis])
    resumed = AgentHarness(tmp_path, spec(), resume=True, secret_values=["a"])
    assert resumed.state.hypotheses[0]["candidate_id"] == candidate_id
    assert resumed.state.hypotheses[0]["evidence"] == "<redacted>"
    resumed.mark_dynamic_verification(candidate_id, True)
    state = json.loads((tmp_path / "agent_state.json").read_text())
    assert state["hypotheses"][0]["dynamic_verified"] is True


def test_redaction_happens_before_truncation(tmp_path):
    # 境界を跨ぐ JSON 秘密の先頭を永続化しない。
    harness = AgentHarness(tmp_path, spec())
    item = harness.enqueue(AgentRole.EXPLORER, "http://fixture.test")
    harness.next_work()
    summary = "x" * 985 + '{"password": "SUPERSECRETVALUE"}'
    harness.finish_work(item.work_id, WorkStatus.COMPLETE, summary=summary)
    assert "SUPERS" not in (tmp_path / "agent_state.json").read_text()


def test_trace_failure_persists_evidence_incomplete_state(tmp_path):
    # trace 等で _evidence_failed が立ち manifest は書ける場合も、最終 state を durable に揃える。
    harness = AgentHarness(tmp_path, spec())
    harness._evidence_failed = True
    harness.state.evidence_errors.append("trace_write:OSError")
    status = harness.finalize(success=True, coverage_complete=True)
    assert status == AgentRunStatus.EVIDENCE_INCOMPLETE
    assert json.loads(harness.state_path.read_text())["status"] == "evidence_incomplete"


def test_loop_detection_considers_page_state(tmp_path):
    # URL 固定でも DOM が進んでいれば loop としない。
    harness = AgentHarness(tmp_path, spec(max_steps=20), repeat_threshold=3)
    for step, state in enumerate(("s1", "s2", "s3", "s4"), start=1):
        record = harness.record_step(
            episode_id="A", local_step=step, url="http://fixture.test/wizard",
            proposed_actions=[{"click": {"index": 3}}], executed_actions=[], page_state=state,
        )
        assert not record.repeated
    assert harness.state.stop_reason != "loop_detected"


def test_phase_transitions_valid_and_invalid(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    assert harness.state.phase == AgentPhase.INITIALIZING

    # 正例シーケンス
    harness.set_phase(AgentPhase.AUTHENTICATING)
    assert harness.state.phase == AgentPhase.AUTHENTICATING
    harness.set_phase(AgentPhase.RECONNING)
    assert harness.state.phase == AgentPhase.RECONNING
    harness.set_phase(AgentPhase.SCHEDULING)
    assert harness.state.phase == AgentPhase.SCHEDULING
    harness.set_phase(AgentPhase.EXECUTING)
    assert harness.state.phase == AgentPhase.EXECUTING
    harness.set_phase(AgentPhase.VERIFYING)
    assert harness.state.phase == AgentPhase.VERIFYING
    harness.set_phase(AgentPhase.CHECKPOINTING)
    assert harness.state.phase == AgentPhase.CHECKPOINTING
    harness.set_phase(AgentPhase.SCHEDULING)
    assert harness.state.phase == AgentPhase.SCHEDULING
    harness.set_phase(AgentPhase.FINALIZING)
    assert harness.state.phase == AgentPhase.FINALIZING

    # 同一フェーズへの再遷移は許容（no-op）
    harness.set_phase(AgentPhase.FINALIZING)
    assert harness.state.phase == AgentPhase.FINALIZING

    # 負例: FINALIZING からの再遷移は不正
    with pytest.raises(ValueError, match="Invalid phase transition"):
        harness.set_phase(AgentPhase.EXECUTING)

    with pytest.raises(ValueError, match="Invalid phase transition"):
        harness.set_phase(AgentPhase.INITIALIZING)


def test_work_status_transitions_valid_and_invalid(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    item = harness.enqueue(AgentRole.PROBE_SPECIALIST, "http://fixture.test/search", check_type="xss")
    assert item.status == WorkStatus.PLANNED

    # 正常な遷移ステップ
    item.transition_to(WorkStatus.RUNNING)
    assert item.status == WorkStatus.RUNNING
    item.transition_to(WorkStatus.CANDIDATE)
    assert item.status == WorkStatus.CANDIDATE
    item.transition_to(WorkStatus.VERIFY_PENDING)
    assert item.status == WorkStatus.VERIFY_PENDING
    item.transition_to(WorkStatus.REPRODUCED)
    assert item.status == WorkStatus.REPRODUCED

    # 不正遷移: 終端状態からの通常遷移は拒否
    with pytest.raises(ValueError, match="Invalid work status transition"):
        item.transition_to(WorkStatus.RUNNING)

    # 不正遷移: PLANNED から直接 REPRODUCED
    item2 = harness.enqueue(AgentRole.PROBE_SPECIALIST, "http://fixture.test/login", check_type="sqli")
    with pytest.raises(ValueError, match="Invalid work status transition"):
        item2.transition_to(WorkStatus.REPRODUCED)

    # 不正遷移: finish_work で非終端ステータスを指定
    with pytest.raises(ValueError, match="requires a terminal work status"):
        harness.finish_work(item2.work_id, WorkStatus.RUNNING)


def test_candidate_ledger_retains_rejected_inconclusive_agent_only_with_evidence(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    harness.note_hypotheses([
        {
            "candidate_id": "cand-xss-1",
            "check_type": "xss",
            "url": "http://fixture.test/reflect",
            "status": "proposed",
        },
        {
            "candidate_id": "cand-sqli-2",
            "check_type": "sqli",
            "url": "http://fixture.test/items",
            "status": "proposed",
        },
    ])

    # 1. 候補を rejected に更新（理由と証拠参照つき、削除しない）
    harness.update_hypothesis(
        "cand-xss-1",
        status="rejected",
        rejection_reason="WAF filter sanitized payload",
        evidence_ids=["evidence-waf-drop"],
    )

    # 2. 候補を inconclusive / agent-only に更新（独自性の保持、削除しない）
    harness.update_hypothesis(
        "cand-sqli-2",
        status="agent_only",
        source_label="agent_unverified",
        evidence_ids=["evidence-timing-heuristic"],
    )

    # 3. mark_dynamic_verification で未再現でも候補は削除されず保持
    harness.mark_dynamic_verification("cand-sqli-2", reproduced=False, rejection_reason="timeout on replay")

    state = json.loads(harness.state_path.read_text())
    hypotheses = {h["candidate_id"]: h for h in state["hypotheses"]}
    assert len(hypotheses) == 2

    xss = hypotheses["cand-xss-1"]
    assert xss["status"] == "rejected"
    assert xss["rejection_reason"] == "WAF filter sanitized payload"
    assert xss["evidence_ids"] == ["evidence-waf-drop"]

    sqli = hypotheses["cand-sqli-2"]
    assert sqli["dynamic_verified"] is False
    assert sqli["rejection_reason"] == "timeout on replay"
    assert sqli["source_label"] == "agent_unverified"
    assert "evidence-timing-heuristic" in sqli["evidence_ids"]

    # manifest にも全件残っていること
    harness.finalize(success=False, coverage_complete=False)
    manifest = json.loads(harness.manifest_path.read_text())
    assert manifest["hypotheses_count"] == 2


def test_correlation_ids_trace_through_step_llm_probe_and_verification(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    item = harness.enqueue(
        AgentRole.PROBE_SPECIALIST,
        "http://fixture.test/comments",
        check_type="xss",
        correlation_id="corr-flow-1",
    )

    # Step 記録
    step = harness.record_step(
        episode_id="ep-1",
        local_step=1,
        url="http://fixture.test/comments",
        proposed_actions=[{"type": "input"}],
        executed_actions=[{"type": "input"}],
        work_id=item.work_id,
        correlation_id="corr-flow-1",
        llm_call_ids=["llm-test-1"],
        probe_attempt_ids=["probe-test-1"],
        hypothesis_ids=["cand-1"],
    )
    assert step.correlation_id == "corr-flow-1"
    assert step.work_id == item.work_id
    assert step.llm_call_ids == ("llm-test-1",)

    # LLM 呼び出し記録
    llm_call = harness.record_llm_call(
        episode_id="ep-1",
        step_id=step.step_id,
        work_id=item.work_id,
        correlation_id="corr-flow-1",
        role="probe_specialist",
        prompt_tokens=120,
        completion_tokens=40,
        status="ok",
    )
    assert llm_call.correlation_id == "corr-flow-1"
    assert llm_call.step_id == step.step_id
    assert (tmp_path / "llm_calls.jsonl").exists()

    # Probe 試行記録
    probe = harness.record_probe_attempt(
        target_url="http://fixture.test/comments",
        check_type="xss",
        payload="<script>alert(1)</script>",
        episode_id="ep-1",
        step_id=step.step_id,
        work_id=item.work_id,
        correlation_id="corr-flow-1",
        status="reflected",
        response_status=200,
        evidence_id="ev-dom-1",
    )
    assert probe.correlation_id == "corr-flow-1"
    assert probe.step_id == step.step_id
    assert (tmp_path / "probe_attempts.jsonl").exists()

    # 仮説台帳登録と検証結果記録
    harness.note_hypotheses([{
        "candidate_id": "cand-1",
        "check_type": "xss",
        "url": "http://fixture.test/comments",
    }])
    verification = harness.record_verification(
        "cand-1",
        reproduced=True,
        method="deterministic",
        deterministic_confirmed=True,
        episode_id="ep-1",
        step_id=step.step_id,
        work_id=item.work_id,
        correlation_id="corr-flow-1",
        evidence_ids=["ev-dom-1"],
    )
    assert verification.correlation_id == "corr-flow-1"
    assert verification.reproduced is True
    assert (tmp_path / "verification_results.jsonl").exists()

    # 候補台帳が同期更新され、決定論確証ラベルが付与されていること
    cand = [h for h in harness.state.hypotheses if h["candidate_id"] == "cand-1"][0]
    assert cand["deterministic_confirmed"] is True
    assert cand["source_label"] == "agent_deterministic_confirmed"


def test_resume_backward_compatibility_with_legacy_and_unknown_keys(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    item = harness.enqueue(AgentRole.EXPLORER, "http://fixture.test/home")
    harness.next_work()
    harness.finish_work(item.work_id, WorkStatus.COMPLETE)

    # 古い形式（新キーがなく、未知のキーが含まれる）の JSON を作成
    data = json.loads(harness.state_path.read_text())
    # 未知キーの挿入
    data["unknown_future_field"] = "unexpected_value"
    data["work_queue"][0]["unknown_worker_flag"] = True
    # 新キーを除去（古い checkpoint を模倣）
    data["work_queue"][0].pop("rejection_reason", None)
    data["work_queue"][0].pop("evidence_ids", None)
    data["work_queue"][0].pop("parent_hypothesis_id", None)
    data["work_queue"][0].pop("correlation_id", None)
    harness.state_path.write_text(json.dumps(data))

    # resume で例外なくロードでき、未知キーを無視して正常起動すること
    resumed = AgentHarness(tmp_path, spec(), resume=True)
    assert not hasattr(resumed.state, "unknown_future_field")
    resumed_item = resumed.state.work_queue[0]
    assert resumed_item.work_id == item.work_id
    assert resumed_item.rejection_reason == ""
    assert resumed_item.evidence_ids == ()


def test_new_contract_fields_redact_secrets_everywhere(tmp_path):
    secret = "secret-token-xyz"
    password = "super-password-123"
    harness = AgentHarness(tmp_path, spec(), secret_values=[secret, password])

    # 1. finish_work の rejection_reason
    item = harness.enqueue(AgentRole.PROBE_SPECIALIST, "http://fixture.test/auth", check_type="sqli")
    harness.next_work()
    harness.finish_work(
        item.work_id,
        WorkStatus.REJECTED,
        summary=f"failed with {password}",
        rejection_reason=f"blocked auth {secret}",
        evidence_ids=[f"ev-{secret}"],
    )

    # 2. record_llm_call の error
    harness.record_llm_call(
        episode_id="ep-1",
        error=f"call failed token={secret}",
    )

    # 3. record_probe_attempt の target_url と payload
    harness.record_probe_attempt(
        target_url=f"http://fixture.test/api?token={secret}",
        payload=f"admin' AND password='{password}'",
    )

    # 4. record_verification の rejection_reason
    harness.note_hypotheses([{"candidate_id": "cand-sec", "url": "http://fixture.test"}])
    harness.record_verification(
        "cand-sec",
        reproduced=False,
        rejection_reason=f"auth leak check {secret}",
    )

    # すべてのアーティファクトで秘密値が平文で保存されていないことを検証
    all_content = (
        (tmp_path / "agent_state.json").read_text()
        + (tmp_path / "llm_calls.jsonl").read_text()
        + (tmp_path / "probe_attempts.jsonl").read_text()
        + (tmp_path / "verification_results.jsonl").read_text()
    )
    assert secret not in all_content
    assert password not in all_content
    assert "<redacted>" in all_content


def test_resume_from_finalized_checkpoint_resets_phase_and_allows_continuation(tmp_path):
    # 終了処理済み (finalize 済み) の checkpoint から resume しても phase がリセットされ再開できる
    harness = AgentHarness(tmp_path, spec(max_steps=10))
    w = harness.enqueue(AgentRole.EXPLORER, "http://fixture.test")
    harness.next_work()
    harness.set_phase(AgentPhase.EXECUTING)
    harness.finish_work(w.work_id, WorkStatus.COMPLETE)
    harness.enqueue(AgentRole.PROBE_SPECIALIST, "http://fixture.test/search", check_type="xss")
    harness.finalize(success=False, coverage_complete=False)

    state_before = json.loads(harness.state_path.read_text())
    assert state_before["phase"] == "finalizing"

    resumed = AgentHarness(tmp_path, spec(max_steps=10), resume=True)
    assert resumed.state.phase == AgentPhase.INITIALIZING
    assert resumed.state.status == AgentRunStatus.RUNNING

    # 再開後の set_phase が正常に成功すること
    resumed.set_phase(AgentPhase.EXECUTING)
    assert resumed.state.phase == AgentPhase.EXECUTING


def test_resume_from_interrupted_executing_checkpoint_resets_phase(tmp_path):
    # 実行中 (EXECUTING) で中断された checkpoint から再開した場合に初期化状態へ戻る
    harness = AgentHarness(tmp_path, spec(max_steps=10))
    w = harness.enqueue(AgentRole.PROBE_SPECIALIST, "http://fixture.test/items", check_type="sqli")
    harness.next_work()
    harness.set_phase(AgentPhase.EXECUTING)
    # 中断保存 (RUNNING のまま checkpoint)
    harness.checkpoint()

    state_before = json.loads(harness.state_path.read_text())
    assert state_before["phase"] == "executing"

    resumed = AgentHarness(tmp_path, spec(max_steps=10), resume=True)
    assert resumed.state.phase == AgentPhase.INITIALIZING
    # 中断されていた work item が PLANNED に戻ること
    assert resumed.state.work_queue[0].status == WorkStatus.PLANNED

    # 再認証への遷移や直接実行への遷移が正常に成功すること
    resumed.set_phase(AgentPhase.AUTHENTICATING)
    assert resumed.state.phase == AgentPhase.AUTHENTICATING


def test_resume_from_budget_exhausted_checkpoint(tmp_path):
    # 1. 予算残ゼロの checkpoint からの resume は拒否される
    harness = AgentHarness(tmp_path, spec(max_steps=2))
    harness.record_step(
        episode_id="ep-1", local_step=2, url="http://fixture.test",
        proposed_actions=[], executed_actions=[],
    )
    harness.finalize(success=False, coverage_complete=False)
    with pytest.raises(ValueError, match="no remaining step budget"):
        AgentHarness(tmp_path, spec(max_steps=2), resume=True)

    # 2. 予算残があり stop_reason で finalize された checkpoint からは stop_reason と phase がクリアされて再開できる
    harness2 = AgentHarness(tmp_path / "sub", spec(max_steps=10))
    harness2.record_step(
        episode_id="ep-1", local_step=2, url="http://fixture.test",
        proposed_actions=[], executed_actions=[],
    )
    harness2.finalize(success=False, coverage_complete=False)
    assert harness2.state.stop_reason == "agent_incomplete"
    assert harness2.state.phase == AgentPhase.FINALIZING

    resumed = AgentHarness(tmp_path / "sub", spec(max_steps=10), resume=True)
    assert resumed.state.stop_reason == ""
    assert resumed.state.phase == AgentPhase.INITIALIZING
    assert resumed.remaining_steps == 8


def test_resume_from_legacy_checkpoint_without_phase_field(tmp_path):
    # phase キーが存在しない古い checkpoint を模倣
    harness = AgentHarness(tmp_path, spec(max_steps=5))
    data = json.loads(harness.state_path.read_text())
    data.pop("phase", None)
    harness.state_path.write_text(json.dumps(data))

    resumed = AgentHarness(tmp_path, spec(max_steps=5), resume=True)
    assert resumed.state.phase == AgentPhase.INITIALIZING
    resumed.set_phase(AgentPhase.RECONNING)
    assert resumed.state.phase == AgentPhase.RECONNING


def test_phase_transitions_allow_dynamic_replan_and_reject_invalid(tmp_path):
    harness = AgentHarness(tmp_path, spec())

    # EXECUTING から再認証 (AUTHENTICATING) や再探索 (RECONNING) へのリプラン遷移が可能
    harness.set_phase(AgentPhase.EXECUTING)
    harness.set_phase(AgentPhase.AUTHENTICATING)
    assert harness.state.phase == AgentPhase.AUTHENTICATING
    harness.set_phase(AgentPhase.RECONNING)
    assert harness.state.phase == AgentPhase.RECONNING
    harness.set_phase(AgentPhase.EXECUTING)
    assert harness.state.phase == AgentPhase.EXECUTING
    harness.set_phase(AgentPhase.RECONNING)
    assert harness.state.phase == AgentPhase.RECONNING

    # 通常実行中の INITIALIZING への逆行は拒否
    with pytest.raises(ValueError, match="Invalid phase transition"):
        harness.set_phase(AgentPhase.INITIALIZING)


def test_step_budget_is_global_across_episode_counters(tmp_path):
    harness = AgentHarness(tmp_path, spec(max_steps=3))
    harness.record_step(
        episode_id="episode-a", local_step=1, url="http://fixture.test/a",
        proposed_actions=[], executed_actions=[],
    )
    harness.record_step(
        episode_id="episode-b", local_step=1, url="http://fixture.test/b",
        proposed_actions=[], executed_actions=[],
    )
    harness.record_step(
        episode_id="episode-a", local_step=2, url="http://fixture.test/a",
        proposed_actions=[], executed_actions=[],
    )
    assert harness.state.consumed_steps == 3
    with pytest.raises(ValueError, match="step budget exhausted"):
        harness.record_step(
            episode_id="episode-b", local_step=2, url="http://fixture.test/b",
            proposed_actions=[], executed_actions=[],
        )
    assert harness.state.stop_reason == "budget_exhausted"


def test_checkpoint_rejects_unknown_work_status(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    item = harness.enqueue(AgentRole.EXPLORER, "http://fixture.test")
    data = json.loads(harness.state_path.read_text())
    data["work_queue"][0]["status"] = "not-a-status"
    harness.state_path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="invalid work item status"):
        AgentHarness(tmp_path, spec(), resume=True)


def test_llm_call_rejects_provider_or_model_drift(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    with pytest.raises(ValueError, match="provider mismatch"):
        harness.record_llm_call(provider="different-provider")
    with pytest.raises(ValueError, match="model mismatch"):
        harness.record_llm_call(model="different-model")


def test_dynamic_verification_cannot_promote_deterministic_confirmation(tmp_path):
    harness = AgentHarness(tmp_path, spec())
    harness.note_hypotheses([{"candidate_id": "candidate-1", "status": "proposed"}])
    record = harness.record_verification(
        "candidate-1",
        reproduced=True,
        method="dynamic_replay",
        deterministic_confirmed=True,
    )
    assert record.deterministic_confirmed is False
    candidate = harness.state.hypotheses[0]
    assert candidate["deterministic_confirmed"] is False
    assert candidate["source_label"] == "agent_dynamic_verified"


def _spec_with_url_credentials(
    *,
    target_url="https://u1:p1@fixture.test/app?k=v1",
    target_urls=("https://u2:p2@fixture.test/t?t=v2",),
    access_urls=("https://u3:p3@fixture.test/a?a=v3",),
    exclude_urls=("https://u4:p4@fixture.test/logout?x=v4",),
    model="exact-model",
    checks=("xss", "sqli"),
):
    return AgentRunSpec(
        mode="agent",
        target_url=target_url,
        target_urls=target_urls,
        access_urls=access_urls,
        exclude_urls=exclude_urls,
        exclude_fields=("csrf_token",),
        checks=checks,
        provider="ollama",
        model=model,
        max_steps=5,
    )


def test_persisted_spec_hash_uses_per_run_salt_and_hides_url_credentials(tmp_path):
    from wscan.agent_harness import SPEC_HASH_FORMAT_SALTED

    original = _spec_with_url_credentials()
    changed_cred = _spec_with_url_credentials(
        target_url="https://u1:other@fixture.test/app?k=v1",
    )
    # 無塩の spec_hash プロパティも URL 資格情報を含めない
    assert original.spec_hash == changed_cred.spec_hash
    legacy_unsalted = original.legacy_spec_hash()
    assert original.spec_hash != legacy_unsalted

    run_a = tmp_path / "run_a"
    run_b = tmp_path / "run_b"
    harness_a = AgentHarness(run_a, original)
    harness_a.finalize(success=False, coverage_complete=False)
    harness_b = AgentHarness(run_b, original)
    harness_b.finalize(success=False, coverage_complete=False)

    state_a = json.loads((run_a / "agent_state.json").read_text(encoding="utf-8"))
    manifest_a = json.loads((run_a / "agent_manifest.json").read_text(encoding="utf-8"))
    state_b = json.loads((run_b / "agent_state.json").read_text(encoding="utf-8"))

    assert state_a["spec_hash_format"] == SPEC_HASH_FORMAT_SALTED
    assert manifest_a["spec_hash_format"] == SPEC_HASH_FORMAT_SALTED
    assert state_a["spec_hash"] == manifest_a["spec_hash"]
    # 無塩 SHA-256 を保存せず、run ごとに別 salt で異なる値になる
    assert state_a["spec_hash"] != legacy_unsalted
    assert manifest_a["spec_hash"] != legacy_unsalted
    assert state_a["spec_hash"] != original.spec_hash
    assert state_a["spec_hash"] != state_b["spec_hash"]

    # 同一条件なら resume 成功
    AgentHarness(run_a, original, resume=True)

    # URL 資格情報や query のみ異なる resume はすべて拒否
    variants = (
        _spec_with_url_credentials(target_url="https://u1:other@fixture.test/app?k=v1"),
        _spec_with_url_credentials(target_url="https://u1:p1@fixture.test/app?k=other"),
        _spec_with_url_credentials(target_urls=("https://u2:other@fixture.test/t?t=v2",)),
        _spec_with_url_credentials(access_urls=("https://u3:p3@fixture.test/a?a=other",)),
        _spec_with_url_credentials(exclude_urls=("https://u4:other@fixture.test/logout?x=v4",)),
        _spec_with_url_credentials(model="other-model"),
        _spec_with_url_credentials(checks=("xss",)),
    )
    for variant in variants:
        with pytest.raises(ValueError, match="spec mismatch"):
            AgentHarness(run_a, variant, resume=True)


def test_legacy_checkpoint_resumes_migrates_and_blocks_downgrade(tmp_path):
    from wscan.agent_harness import (
        SCHEMA_VERSION,
        SPEC_HASH_FORMAT_SALTED,
        _auth_fingerprint,
    )

    original = _spec_with_url_credentials()
    legacy_hash = original.legacy_spec_hash()
    old_salt = "0123456789abcdef0123456789abcdef"
    material = '{"auth_pass":"pw","auth_user":"u","headers":[],"totp_secret":""}'
    legacy_state = {
        "schema_version": SCHEMA_VERSION,
        "run_id": "agent-legacy-run",
        "spec_hash": legacy_hash,
        "status": "partial",
        "phase": "executing",
        "consumed_steps": 1,
        "auth_salt": old_salt,
        "auth_fingerprint": _auth_fingerprint(material, old_salt),
    }
    state_path = tmp_path / "agent_state.json"
    state_path.write_text(json.dumps(legacy_state), encoding="utf-8")

    # 旧形式でも資格情報だけ違う resume は拒否され、checkpoint は書き換わらない
    wrong_cred = _spec_with_url_credentials(
        target_url="https://u1:wrong@fixture.test/app?k=v1",
    )
    with pytest.raises(ValueError, match="spec mismatch"):
        AgentHarness(tmp_path, wrong_cred, resume=True, auth_secret_material=material)
    assert "spec_hash_format" not in json.loads(state_path.read_text(encoding="utf-8"))

    # 一致すれば resume でき、直後の保存で新形式へ移行して旧ハッシュを残さない
    resumed = AgentHarness(tmp_path, original, resume=True, auth_secret_material=material)
    resumed.finalize(success=False, coverage_complete=False)
    migrated_raw = state_path.read_text(encoding="utf-8")
    migrated = json.loads(migrated_raw)
    manifest_raw = (tmp_path / "agent_manifest.json").read_text(encoding="utf-8")
    manifest = json.loads(manifest_raw)

    assert migrated["spec_hash_format"] == SPEC_HASH_FORMAT_SALTED
    assert migrated["spec_hash"] != legacy_hash
    assert legacy_hash not in migrated_raw
    assert legacy_hash not in manifest_raw
    assert manifest["spec_hash"] == migrated["spec_hash"]

    # 移行後の再 resume も同一条件なら成功・資格情報変更は拒否
    AgentHarness(tmp_path, original, resume=True, auth_secret_material=material)
    with pytest.raises(ValueError, match="spec mismatch"):
        AgentHarness(tmp_path, wrong_cred, resume=True, auth_secret_material=material)

    # 格下げ防止: 新形式フラグのまま旧無塩ハッシュを差し込んでも旧方式では通さない
    downgraded = dict(migrated)
    downgraded["spec_hash"] = legacy_hash
    state_path.write_text(json.dumps(downgraded), encoding="utf-8")
    with pytest.raises(ValueError, match="spec mismatch"):
        AgentHarness(tmp_path, original, resume=True, auth_secret_material=material)

    # 明示された未知・旧形式ラベルは拒否する
    for bad_format in ("legacy-sha256", "sha256", "", "v99"):
        bad = dict(migrated)
        bad["spec_hash_format"] = bad_format
        state_path.write_text(json.dumps(bad), encoding="utf-8")
        with pytest.raises(ValueError, match="spec_hash_format"):
            AgentHarness(tmp_path, original, resume=True, auth_secret_material=material)


def test_legacy_resume_migrates_manifest_before_finalize_and_handles_edge_cases(
    tmp_path, monkeypatch
):
    from wscan.agent_harness import (
        SCHEMA_VERSION,
        SPEC_HASH_FORMAT_SALTED,
        _auth_fingerprint,
    )

    original = _spec_with_url_credentials()
    legacy_hash = original.legacy_spec_hash()
    old_salt = "0123456789abcdef0123456789abcdef"
    material = '{"auth_pass":"pw","auth_user":"u","headers":[],"totp_secret":""}'

    def _seed(directory, *, manifest_data="default"):
        directory.mkdir(parents=True, exist_ok=True)
        state = {
            "schema_version": SCHEMA_VERSION,
            "run_id": "agent-legacy-run",
            "spec_hash": legacy_hash,
            "status": "partial",
            "phase": "executing",
            "consumed_steps": 1,
            "auth_salt": old_salt,
            "auth_fingerprint": _auth_fingerprint(material, old_salt),
        }
        (directory / "agent_state.json").write_text(json.dumps(state), encoding="utf-8")
        if manifest_data == "default":
            manifest = {
                "schema_version": SCHEMA_VERSION,
                "run_id": "agent-legacy-run",
                "spec_hash": legacy_hash,
                "status": "partial",
                "visited_url_count": 3,
                "custom_keep": "preserved",
            }
            (directory / "agent_manifest.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )
        elif manifest_data is not None:
            (directory / "agent_manifest.json").write_text(manifest_data, encoding="utf-8")

    # 1. 拒否時（資格情報不一致）は state も manifest も書き換えない
    d_reject = tmp_path / "reject"
    _seed(d_reject)
    before_state = (d_reject / "agent_state.json").read_text(encoding="utf-8")
    before_manifest = (d_reject / "agent_manifest.json").read_text(encoding="utf-8")
    wrong_cred = _spec_with_url_credentials(
        target_url="https://u1:wrong@fixture.test/app?k=v1"
    )
    with pytest.raises(ValueError, match="spec mismatch"):
        AgentHarness(d_reject, wrong_cred, resume=True, auth_secret_material=material)
    assert (d_reject / "agent_state.json").read_text(encoding="utf-8") == before_state
    assert (d_reject / "agent_manifest.json").read_text(encoding="utf-8") == before_manifest

    # 2. finalize() を呼ばずに終了しても、移行時点で manifest の旧無塩ハッシュが消え他項目は残る
    d_ok = tmp_path / "ok_no_finalize"
    _seed(d_ok)
    AgentHarness(d_ok, original, resume=True, auth_secret_material=material)
    st_raw = (d_ok / "agent_state.json").read_text(encoding="utf-8")
    mf_raw = (d_ok / "agent_manifest.json").read_text(encoding="utf-8")
    st, mf = json.loads(st_raw), json.loads(mf_raw)
    assert st["spec_hash_format"] == SPEC_HASH_FORMAT_SALTED
    assert mf["spec_hash_format"] == SPEC_HASH_FORMAT_SALTED
    assert mf["spec_hash"] == st["spec_hash"]
    assert legacy_hash not in st_raw
    assert legacy_hash not in mf_raw
    assert mf["visited_url_count"] == 3
    assert mf["custom_keep"] == "preserved"

    # 3. manifest が無い旧 checkpoint はそのまま移行でき、不要な manifest を作らない
    d_missing = tmp_path / "missing_manifest"
    _seed(d_missing, manifest_data=None)
    AgentHarness(d_missing, original, resume=True, auth_secret_material=material)
    assert not (d_missing / "agent_manifest.json").exists()
    assert json.loads((d_missing / "agent_state.json").read_text(encoding="utf-8"))[
        "spec_hash_format"
    ] == SPEC_HASH_FORMAT_SALTED

    # 4. manifest が壊れている場合は無塩ハッシュ残存を防いで再開を断り、どちらも変えない
    d_corrupt = tmp_path / "corrupt_manifest"
    _seed(d_corrupt, manifest_data="{broken-json")
    before_state = (d_corrupt / "agent_state.json").read_text(encoding="utf-8")
    with pytest.raises(ValueError, match="agent_manifest.json"):
        AgentHarness(d_corrupt, original, resume=True, auth_secret_material=material)
    assert (d_corrupt / "agent_state.json").read_text(encoding="utf-8") == before_state
    assert (d_corrupt / "agent_manifest.json").read_text(encoding="utf-8") == "{broken-json"

    # 5. manifest の run_id が異なる場合は再開を断り、どちらも変えない
    d_other = tmp_path / "other_run_id"
    other_manifest = json.dumps(
        {
            "schema_version": SCHEMA_VERSION,
            "run_id": "agent-different-run",
            "spec_hash": legacy_hash,
        }
    )
    _seed(d_other, manifest_data=other_manifest)
    before_state = (d_other / "agent_state.json").read_text(encoding="utf-8")
    with pytest.raises(ValueError, match="run_id"):
        AgentHarness(d_other, original, resume=True, auth_secret_material=material)
    assert (d_other / "agent_state.json").read_text(encoding="utf-8") == before_state
    assert (d_other / "agent_manifest.json").read_text(encoding="utf-8") == other_manifest

    # 6. manifest の書き込みに失敗したときは state を変えずに再開を断る
    d_unwritable = tmp_path / "unwritable_manifest"
    _seed(d_unwritable)
    before_state = (d_unwritable / "agent_state.json").read_text(encoding="utf-8")
    real_write = AgentHarness._atomic_write_json

    def _fail_manifest_write(self, path, data, force=False):
        if path == self.manifest_path:
            return False
        return real_write(self, path, data, force=force)

    monkeypatch.setattr(AgentHarness, "_atomic_write_json", _fail_manifest_write)
    with pytest.raises(ValueError, match="agent_manifest.json"):
        AgentHarness(d_unwritable, original, resume=True, auth_secret_material=material)
    assert (d_unwritable / "agent_state.json").read_text(encoding="utf-8") == before_state
    monkeypatch.setattr(AgentHarness, "_atomic_write_json", real_write)

    # 7. manifest 書き換え後・checkpoint 保存前に落ちた状態でも、次の再開で両方一致して直る
    d_partial = tmp_path / "partial_crash"
    already_migrated_manifest = json.dumps(
        {
            "schema_version": SCHEMA_VERSION,
            "run_id": "agent-legacy-run",
            "spec_hash": "a" * 64,
            "spec_hash_format": SPEC_HASH_FORMAT_SALTED,
            "status": "partial",
        }
    )
    _seed(d_partial, manifest_data=already_migrated_manifest)
    AgentHarness(d_partial, original, resume=True, auth_secret_material=material)
    st_p = json.loads((d_partial / "agent_state.json").read_text(encoding="utf-8"))
    mf_p = json.loads((d_partial / "agent_manifest.json").read_text(encoding="utf-8"))
    assert st_p["spec_hash_format"] == SPEC_HASH_FORMAT_SALTED
    assert mf_p["spec_hash_format"] == SPEC_HASH_FORMAT_SALTED
    assert st_p["spec_hash"] == mf_p["spec_hash"]
    assert st_p["spec_hash"] != "a" * 64


@pytest.mark.parametrize(
    "patch",
    [
        {"spec_hash": 1},
        {"spec_hash": "é" * 64},
        {"auth_fingerprint": 5},
        {"auth_fingerprint": "é"},
        {"auth_salt": 5},
        {"auth_salt": "zz"},
        {"auth_salt": ""},
        {"spec_hash_format": 2},
        {"spec_hash_format": "legacy-sha256"},
    ],
)
@pytest.mark.parametrize("source_format", ["scrypt-v2", "legacy"])
def test_corrupt_checkpoint_fields_raise_value_error_not_type_error(
    tmp_path, source_format, patch
):
    from wscan.agent_harness import (
        SCHEMA_VERSION,
        SPEC_HASH_FORMAT_SALTED,
        _auth_fingerprint,
    )

    original = _spec_with_url_credentials()
    material = '{"auth_pass":"pw","auth_user":"u","headers":[],"totp_secret":""}'
    salt = "0123456789abcdef0123456789abcdef"
    if source_format == "scrypt-v2":
        state = {
            "schema_version": SCHEMA_VERSION,
            "run_id": "agent-tamper-run",
            "spec_hash": original.salted_spec_hash(salt),
            "spec_hash_format": SPEC_HASH_FORMAT_SALTED,
            "status": "partial",
            "phase": "executing",
            "consumed_steps": 1,
            "auth_salt": salt,
            "auth_fingerprint": _auth_fingerprint(material, salt),
        }
    else:
        state = {
            "schema_version": SCHEMA_VERSION,
            "run_id": "agent-tamper-run",
            "spec_hash": original.legacy_spec_hash(),
            "status": "partial",
            "phase": "executing",
            "consumed_steps": 1,
            "auth_salt": salt,
            "auth_fingerprint": _auth_fingerprint(material, salt),
        }
    state.update(patch)
    state_path = tmp_path / "agent_state.json"
    raw = json.dumps(state)
    state_path.write_text(raw, encoding="utf-8")

    with pytest.raises(ValueError):
        AgentHarness(tmp_path, original, resume=True, auth_secret_material=material)
    assert state_path.read_text(encoding="utf-8") == raw


def test_legacy_manifest_migration_rejects_symlinks_and_cleans_leftover_tmp(tmp_path):
    """N1/N2: symlink manifest の拒否、残存 .tmp の削除と失敗時拒否、拒否時のディレクトリ不変性。"""
    import os
    from wscan.agent_harness import (
        SCHEMA_VERSION,
        SPEC_HASH_FORMAT_SALTED,
        _auth_fingerprint,
    )

    original = _spec_with_url_credentials()
    legacy_hash = original.legacy_spec_hash()
    old_salt = "0123456789abcdef0123456789abcdef"
    material = '{"auth_pass":"pw","auth_user":"u","headers":[],"totp_secret":""}'

    def _make_state():
        return json.dumps(
            {
                "schema_version": SCHEMA_VERSION,
                "run_id": "agent-legacy-run",
                "spec_hash": legacy_hash,
                "status": "partial",
                "phase": "executing",
                "consumed_steps": 1,
                "auth_salt": old_salt,
                "auth_fingerprint": _auth_fingerprint(material, old_salt),
            }
        )

    def _make_manifest():
        return json.dumps(
            {
                "schema_version": SCHEMA_VERSION,
                "run_id": "agent-legacy-run",
                "spec_hash": legacy_hash,
                "status": "partial",
                "keep_field": "ok",
            }
        )

    def _snapshot(directory):
        snap = {}
        for entry in sorted(directory.iterdir(), key=lambda p: p.name):
            if entry.is_symlink():
                snap[entry.name] = ("symlink", os.readlink(entry))
            elif entry.is_dir():
                snap[entry.name] = ("dir", sorted(p.name for p in entry.iterdir()))
            else:
                snap[entry.name] = ("file", entry.read_bytes())
        return snap

    # 1. 有効な内容を指す symlink manifest (+ .tmp あり) -> 拒否しリンク・リンク先・.tmp・state すべて不変
    ext_valid = tmp_path / "external_valid_manifest.json"
    ext_valid.write_text(_make_manifest(), encoding="utf-8")
    ext_valid_before = ext_valid.read_bytes()
    d_sym_valid = tmp_path / "sym_valid"
    d_sym_valid.mkdir()
    (d_sym_valid / "agent_state.json").write_text(_make_state(), encoding="utf-8")
    (d_sym_valid / "agent_manifest.json").symlink_to(ext_valid)
    (d_sym_valid / "agent_manifest.json.tmp").write_text(_make_manifest(), encoding="utf-8")
    snap_before = _snapshot(d_sym_valid)
    with pytest.raises(ValueError, match="symlink"):
        AgentHarness(d_sym_valid, original, resume=True, auth_secret_material=material)
    assert _snapshot(d_sym_valid) == snap_before
    assert ext_valid.read_bytes() == ext_valid_before

    # 2. 行き先の無い symlink manifest (+ .tmp あり) -> 拒否しディレクトリ全体が不変
    d_sym_broken = tmp_path / "sym_broken"
    d_sym_broken.mkdir()
    (d_sym_broken / "agent_state.json").write_text(_make_state(), encoding="utf-8")
    (d_sym_broken / "agent_manifest.json").symlink_to(tmp_path / "does_not_exist.json")
    (d_sym_broken / "agent_manifest.json.tmp").write_text(_make_manifest(), encoding="utf-8")
    snap_before = _snapshot(d_sym_broken)
    with pytest.raises(ValueError, match="symlink"):
        AgentHarness(d_sym_broken, original, resume=True, auth_secret_material=material)
    assert _snapshot(d_sym_broken) == snap_before

    # 3. 壊れた manifest + .tmp あり -> 検証失敗で拒否し .tmp を含めディレクトリ全体が不変
    d_corrupt_tmp = tmp_path / "corrupt_with_tmp"
    d_corrupt_tmp.mkdir()
    (d_corrupt_tmp / "agent_state.json").write_text(_make_state(), encoding="utf-8")
    (d_corrupt_tmp / "agent_manifest.json").write_text("{corrupt", encoding="utf-8")
    (d_corrupt_tmp / "agent_manifest.json.tmp").write_text(_make_manifest(), encoding="utf-8")
    snap_before = _snapshot(d_corrupt_tmp)
    with pytest.raises(ValueError, match="agent_manifest.json"):
        AgentHarness(d_corrupt_tmp, original, resume=True, auth_secret_material=material)
    assert _snapshot(d_corrupt_tmp) == snap_before

    # 4. manifest 無し・.tmp だけ -> .tmp が削除され、旧ハッシュが一切残らない
    d_tmp_only = tmp_path / "tmp_only"
    d_tmp_only.mkdir()
    (d_tmp_only / "agent_state.json").write_text(_make_state(), encoding="utf-8")
    (d_tmp_only / "agent_manifest.json.tmp").write_text(_make_manifest(), encoding="utf-8")
    AgentHarness(d_tmp_only, original, resume=True, auth_secret_material=material)
    assert not (d_tmp_only / "agent_manifest.json.tmp").exists()
    assert not (d_tmp_only / "agent_manifest.json").exists()
    st = json.loads((d_tmp_only / "agent_state.json").read_text(encoding="utf-8"))
    assert st["spec_hash_format"] == SPEC_HASH_FORMAT_SALTED
    assert legacy_hash not in (d_tmp_only / "agent_state.json").read_text(encoding="utf-8")

    # 5. manifest と .tmp の両方（.tmp が外部ファイルへの symlink）-> リンクのみ消しリンク先は不変、manifest と state は移行
    ext_tmp_target = tmp_path / "external_tmp_target.txt"
    ext_tmp_target.write_text("do-not-touch", encoding="utf-8")
    d_both = tmp_path / "manifest_and_sym_tmp"
    d_both.mkdir()
    (d_both / "agent_state.json").write_text(_make_state(), encoding="utf-8")
    (d_both / "agent_manifest.json").write_text(_make_manifest(), encoding="utf-8")
    (d_both / "agent_manifest.json.tmp").symlink_to(ext_tmp_target)
    AgentHarness(d_both, original, resume=True, auth_secret_material=material)
    assert not (d_both / "agent_manifest.json.tmp").exists()
    assert not (d_both / "agent_manifest.json.tmp").is_symlink()
    assert ext_tmp_target.read_text(encoding="utf-8") == "do-not-touch"
    st_both = json.loads((d_both / "agent_state.json").read_text(encoding="utf-8"))
    mf_both = json.loads((d_both / "agent_manifest.json").read_text(encoding="utf-8"))
    assert st_both["spec_hash_format"] == mf_both["spec_hash_format"] == SPEC_HASH_FORMAT_SALTED
    assert st_both["spec_hash"] == mf_both["spec_hash"]
    assert mf_both["keep_field"] == "ok"
    assert legacy_hash not in (d_both / "agent_manifest.json").read_text(encoding="utf-8")

    # 6. .tmp を消せない場合（.tmp がディレクトリ）-> 拒否しディレクトリ全体が不変
    d_cant_unlink = tmp_path / "cant_unlink_tmp"
    d_cant_unlink.mkdir()
    (d_cant_unlink / "agent_state.json").write_text(_make_state(), encoding="utf-8")
    (d_cant_unlink / "agent_manifest.json").write_text(_make_manifest(), encoding="utf-8")
    (d_cant_unlink / "agent_manifest.json.tmp").mkdir()
    snap_before = _snapshot(d_cant_unlink)
    with pytest.raises(ValueError, match=r"agent_manifest\.json\.tmp"):
        AgentHarness(d_cant_unlink, original, resume=True, auth_secret_material=material)
    assert _snapshot(d_cant_unlink) == snap_before

    # 7. 移行時の checkpoint() が書けない場合（agent_state.json.tmp がディレクトリ）-> 拒否し state は不変
    d_state_blocked = tmp_path / "state_write_blocked"
    d_state_blocked.mkdir()
    (d_state_blocked / "agent_state.json").write_text(_make_state(), encoding="utf-8")
    (d_state_blocked / "agent_state.json.tmp").mkdir()
    snap_before = _snapshot(d_state_blocked)
    with pytest.raises(ValueError, match="migrated checkpoint state"):
        AgentHarness(d_state_blocked, original, resume=True, auth_secret_material=material)
    assert _snapshot(d_state_blocked) == snap_before
