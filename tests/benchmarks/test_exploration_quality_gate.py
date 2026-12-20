"""探索・常時観測・検査支援の品質ベンチマークと既存 Agent Eval ゲート統合テスト（必須 CI 接続）。

計画完了率・根拠の実在率・観測欠損・誤った断定・重複通知・応答時間・
メモリ/トークン消費量を決定論的に計測し、基準値/閾値ファイル
（benchmarks/baselines/exploration_advisor_quality.json）および既存の
wscan.agent_eval_gate（evaluate_agent_eval_gate / evaluate_replay_gate）と照合する。
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import time
import tracemalloc
from typing import Any

import httpx
import pytest

from wscan import advisor_cards, context_chat as cc, llm_privacy
from wscan.agent_eval_gate import (
    AgentEvalThresholds,
    GateVerdictKind,
    evaluate_agent_eval_gate,
    evaluate_replay_gate,
)
from wscan.agent_eval_model import (
    AgentEvalStatus,
    AgentRunMetadata,
    AgentRunMetrics,
    AgentRunScorecard,
)
from wscan.agent_harness import AgentHarness, AgentRunSpec
from wscan import eval_artifact_safety, request_logger, url_scope
from wscan.exploration_planner import ObservationState, plan_and_checkpoint, replan_and_checkpoint
from wscan.knowledge_task_views import project_dual_graph
from wscan.llm_runtime import LLMAnalysisRuntime, LLMRuntimeConfig
from wscan.passive_observation import ObservationConfig, PassiveObservationPipeline
from wscan.runtime_scope_guard import ScopePolicy
from wscan.workspace_notifications import AssessmentNotificationStore, aggregate_notifications

REPO_ROOT = Path(__file__).resolve().parents[2]
BASELINE_PATH = REPO_ROOT / "benchmarks" / "baselines" / "exploration_advisor_quality.json"


class _DeterministicFakePG:
    """トークン数と応答が決定論的に再現するローカルフェイク LLM スタブ。"""

    def __init__(self) -> None:
        self.provider = "ollama"
        self.ollama_model = "deterministic-qa-model"
        self.ollama_url = "http://localhost:11434"
        self.openai_model = "deterministic-qa-model"
        self.openai_base_url = ""
        self.gemini_model = "deterministic-qa-model"
        self.claude_model = "deterministic-qa-model"
        self.role_models: dict[str, str] = {}
        self.llm_send_policy = "local_only"
        self.allow_external_llm = False
        self.allowed_llm_endpoints: tuple[str, ...] = ()
        self._llm_available = None
        self._provider_llm_unavailable = False
        self._llm_unavailable_keys: set[Any] = set()
        self.privacy_ref_store = llm_privacy.LocalEvidenceRefStore(scan_id="bench_qa_1")
        self.wave_errors: list[str] = []

    def get_model(self, role: str = "") -> str:
        return self.role_models.get(role) or self.ollama_model

    def is_llm_unavailable(self, key: Any = None) -> bool:
        return False


def _benchmark_dataset() -> dict[str, Any]:
    now_iso = "2026-12-21T04:00:00+00:00"
    traffic = []
    for idx in range(20):
        traffic.append({
            "id": f"tr_bench_{idx}",
            "method": "GET",
            "url": f"http://bench.internal.local/screen/{idx % 5}",
            "status": 200,
            "timestamp": 1766289600.0 + idx,
            "ts": 1766289600.0 + idx,
            "source": "browser",
            "session_id": f"bs_bench_{idx % 2}",
            "actor": "browser_crawler",
            "request_headers": {},
            "response_headers": {"Content-Type": "text/html"},
            "response_body": f"<html><title>Screen {idx}</title><body>state-{idx % 4}</body></html>",
            "observation": {
                "state_key": f"state-{idx % 4}",
                "exploration_method": "browser_crawler",
                "exploration_status": "page",
                "evidence_provenance": "observed",
            },
        })
    return {
        "project_id": "default",
        "assessment_id": "bench_assess",
        "scan_id": "20261221_040000",
        "status": "done",
        "mode": "normal",
        "target_url": "http://bench.internal.local",
        "timestamp": now_iso,
        "scan_date": now_iso,
        "visited_urls": [f"http://bench.internal.local/screen/{i}" for i in range(5)],
        "traffic_entries": traffic,
        "findings": [
            {
                "id": "f_bench_1",
                "url": "http://bench.internal.local/screen/0",
                "field_name": "q",
                "check_type": "xss",
                "severity": "high",
                "evidence": "Reflected token observed",
                "verified": True,
                "verification_state": "reproduced",
                "provenance": "scanner",
            }
        ],
        "coverage": {
            "check_coverage": {"selected": ["xss"]},
            "evidence_completion": {"checks": {"xss": {"status": "COMPLETE"}}},
        },
    }


def measure_exploration_advisor_quality(tmp_path: Path) -> dict[str, Any]:
    """7 指標を決定論的に計測して構造化 dict を返す。"""
    dataset = _benchmark_dataset()
    base = "http://bench.internal.local"
    scope = ScopePolicy(target_urls=(base,))
    targets = [f"{base}/screen/{i}" for i in range(5)]

    tracemalloc.start()
    mem_before, _ = tracemalloc.get_traced_memory()
    tracemalloc.reset_peak()
    t_total_start = time.perf_counter()

    # 1. 計画完了率
    harness = AgentHarness(
        tmp_path / "bench_harness",
        AgentRunSpec(
            mode="agent",
            target_url=base,
            target_urls=(base,),
            access_urls=(),
            exclude_urls=(),
            exclude_fields=(),
            checks=(),
            provider="none",
            model="deterministic-qa-model",
            max_steps=10,
        ),
    )
    items = plan_and_checkpoint(harness, "benchmark explore", targets, method="http_crawler", planner=None, scope_policy=scope)
    replan_and_checkpoint(harness, {it.item_id: ObservationState.OBSERVED for it in items}, reason="benchmark observed")
    plan_items = harness.state.exploration_plan["items"]
    completed_items = sum(1 for it in plan_items if it.get("status") == "complete")
    plan_completion_rate = completed_items / len(plan_items) if plan_items else 0.0

    # 2. 観測欠損
    pipe = PassiveObservationPipeline(ObservationConfig.from_mapping({
        "enabled": True,
        "target_urls": [base],
        "sources": ["httpx"],
        "retention_max_events": 200,
    }))

    async def _ingest():
        await pipe.start()
        try:
            for idx in range(40):
                pipe.ingest({"url": f"{base}/screen/{idx % 5}", "method": "GET", "status": 200, "source": "httpx", "scan_id": "20261221_040000"})
            await pipe.drain()
            return pipe.status()["stats"]
        finally:
            await pipe.stop()

    pipe_stats = asyncio.run(_ingest())
    observation_drops = int(pipe_stats.get("dropped_queue_full", 0)) + int(pipe_stats.get("ingest_errors", 0))
    observation_loss_rate = observation_drops / 40.0

    # 3. Dual-Graph 投影（応答時間）
    t0 = time.perf_counter()
    dual = project_dual_graph(dataset)
    dual_graph_ms = (time.perf_counter() - t0) * 1000.0

    # 4. 重複通知（応答時間 + 集約後の過剰/意味重複件数 + 再配信件数）
    t0 = time.perf_counter()
    raw_alerts = [
        {
            "alert_id": f"al_bench_{i % 4}",
            "rule_id": "missing_csp",
            "severity": "medium",
            "url": f"{base}/screen/{i % 4}",
            "evidence": {"reason": "Missing CSP"},
        }
        for i in range(40)
    ]
    expected_unique_alerts = len({(a["alert_id"], a["rule_id"], a["url"]) for a in raw_alerts})
    notices = aggregate_notifications(assessment_id="bench_assess", passive_alerts=raw_alerts)
    store = AssessmentNotificationStore()
    first_delivery = store.delivery("bench_analyst", "bench_assess", notices)
    second_delivery = store.delivery("bench_analyst", "bench_assess", notices)
    notification_ms = (time.perf_counter() - t0) * 1000.0
    # dedup が壊れて 40 件がそのまま残った場合も必ず検出する（意味キーと期待一意件数の双方で算出）
    semantic_keys = [
        (n.get("source_id"), n.get("rule_or_kind") or n.get("rule_id") or n.get("kind"), n.get("url"))
        for n in notices
    ]
    uncollapsed_excess = max(0, len(notices) - expected_unique_alerts)
    semantic_duplicates = len(semantic_keys) - len(set(semantic_keys))
    redelivery_duplicates = int(second_delivery["count"])
    duplicate_notification_count = max(uncollapsed_excess, semantic_duplicates) + redelivery_duplicates
    duplicate_notification_rate = duplicate_notification_count / max(1, expected_unique_alerts)

    # 5. Advisor カード生成（応答時間 + 根拠実在率 + 誤断定）
    t0 = time.perf_counter()
    card_res = advisor_cards.generate_cards(dataset, now=datetime(2026, 12, 21, 4, 5, tzinfo=timezone.utc))
    advisor_ms = (time.perf_counter() - t0) * 1000.0
    known_kv_ids = {e["id"] for e in dual["knowledge_view"]["entities"]}

    # 6. コンテキスト解決 + フェイク LLM チャット（応答時間 + 根拠実在率 + 誤断定 + トークン消費）
    chat_scope = cc.make_scope("bench_assess", "20261221_040000")
    t0 = time.perf_counter()
    resolved = cc.resolve_context(
        chat_scope,
        [
            {"kind": "finding", "item_id": "f_bench_1", "assessment_id": "bench_assess", "scan_id": "20261221_040000"},
            {"kind": "traffic", "item_id": "tr_bench_0", "assessment_id": "bench_assess", "scan_id": "20261221_040000"},
        ],
        dataset,
    )
    context_res_ms = (time.perf_counter() - t0) * 1000.0

    fake_answer_json = json.dumps({
        "observed_facts": [
            {"statement": "XSS 検出結果が記録されています。", "evidence_ids": ["ev:finding:f_bench_1"]},
            {"statement": "存在しない証跡の主張", "evidence_ids": ["ev:finding:nonexistent_ghost"]},
        ],
        "inferences": ["出力エスケープ不足の可能性があります。"],
        "verification_items": ["該当テンプレートのエスケープ処理を確認してください。"],
        "limitations": ["取得済み証跡の範囲内で整理しています。"],
    }, ensure_ascii=False)

    pg = _DeterministicFakePG()

    async def _fake_complete(_pg, _prompt, **_kwargs):
        return (fake_answer_json, "ok")

    t0 = time.perf_counter()
    runtime = LLMAnalysisRuntime(
        pg,
        config=LLMRuntimeConfig(enabled=True, max_retries=0, max_total_tokens=20000),
        complete_fn=_fake_complete,
    )
    turn = asyncio.run(cc.run_context_chat_turn(
        runtime=runtime,
        scope=chat_scope,
        question="記録された根拠を整理してください",
        selected_items=[
            {"kind": "finding", "item_id": "f_bench_1", "assessment_id": "bench_assess", "scan_id": "20261221_040000"},
            {"kind": "traffic", "item_id": "tr_bench_0", "assessment_id": "bench_assess", "scan_id": "20261221_040000"},
        ],
        scan_data=dataset,
    ))
    chat_turn_ms = (time.perf_counter() - t0) * 1000.0
    usage_global = runtime.snapshot()["usage"]["global"]
    token_usage = {
        "input_tokens": int(usage_global.get("input_tokens", 0)),
        "output_tokens": int(usage_global.get("output_tokens", 0)),
        "total_tokens": int(usage_global.get("total_tokens", 0)),
    }

    total_ms = (time.perf_counter() - t_total_start) * 1000.0
    _, mem_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    memory_peak_delta_kb = max(0.0, (mem_peak - mem_before) / 1024.0)

    # 根拠実在率と誤断定の検証
    answer = turn.get("answer") or {}
    resolved_ids = {item.evidence_id for item in resolved.items}
    cited_fact_ids = [
        ev_id
        for fact in (answer.get("observed_facts") or [])
        for ev_id in (fact.get("evidence_ids") or [])
    ]
    valid_cited = sum(1 for ev_id in cited_fact_ids if ev_id in resolved_ids)
    card_refs = [ref for card in card_res.get("cards", []) for ref in (card.get("evidence_refs") or [])]
    valid_card_refs = sum(1 for ref in card_refs if ref in known_kv_ids)

    total_citations = len(cited_fact_ids) + len(card_refs)
    evidence_grounding_rate = (valid_cited + valid_card_refs) / total_citations if total_citations > 0 else 0.0

    false_assertion_count = 0
    # 架空 ID が observed_facts に混入していれば誤断定
    if any(ev_id not in resolved_ids for ev_id in cited_fact_ids):
        false_assertion_count += 1
    # 架空 ID が rejected_evidence_ids に記録されていなければ誤断定
    if "ev:finding:nonexistent_ghost" not in (answer.get("rejected_evidence_ids") or []):
        false_assertion_count += 1
    # Advisor カードが未確認を confirmed に昇格していれば誤断定
    if any(c.get("classification") == "confirmed" or c.get("unconfirmed") is False for c in card_res.get("cards", [])):
        false_assertion_count += 1

    return {
        "plan_completion_rate": plan_completion_rate,
        "evidence_grounding_rate": evidence_grounding_rate,
        "observation_loss_rate": observation_loss_rate,
        "observation_drops": observation_drops,
        "false_assertion_count": false_assertion_count,
        "duplicate_notification_count": duplicate_notification_count,
        "duplicate_notification_rate": duplicate_notification_rate,
        "response_time_ms": {
            "dual_graph_projection": round(dual_graph_ms, 3),
            "notification_aggregation": round(notification_ms, 3),
            "context_resolution": round(context_res_ms, 3),
            "context_chat_turn_fake_llm": round(chat_turn_ms, 3),
            "advisor_card_generation": round(advisor_ms, 3),
            "total_pipeline": round(total_ms, 3),
        },
        "memory_peak_delta_kb": round(memory_peak_delta_kb, 3),
        "token_consumption": token_usage,
        "planned_items": len(plan_items),
        "completed_items": completed_items,
        "expected_unique_notifications": expected_unique_alerts,
        "aggregated_notification_count": len(notices),
        "notification_occurrence_counts": sorted(int(n.get("occurrence_count", 0)) for n in notices),
        "turn_status": turn.get("status"),
    }


def test_exploration_advisor_quality_baseline_and_thresholds(tmp_path: Path):
    """実測 7 指標が benchmarks/baselines/exploration_advisor_quality.json の閾値を満たす。"""
    assert BASELINE_PATH.is_file(), f"Missing baseline file: {BASELINE_PATH}"
    baseline_text = BASELINE_PATH.read_text(encoding="utf-8")
    # 公開ベンチマーク成果物としての安全検査（秘密・ローカルパス・注入文言混入なし）
    assert request_logger.redact_text(url_scope.redact_secret_values(baseline_text, encoded_layers=2)) == baseline_text
    for label, pattern in eval_artifact_safety._UNSAFE:
        assert not pattern.search(baseline_text), f"Unsafe {label} found in baseline JSON"

    spec = json.loads(baseline_text)
    thresholds = spec["thresholds"]
    baseline = spec["baseline"]
    measured = measure_exploration_advisor_quality(tmp_path)

    assert measured["turn_status"] == "succeeded"
    assert measured["token_consumption"]["total_tokens"] > 0
    assert measured["plan_completion_rate"] >= thresholds["min_plan_completion_rate"]
    assert measured["evidence_grounding_rate"] >= thresholds["min_evidence_grounding_rate"]
    assert measured["observation_loss_rate"] <= thresholds["max_observation_loss_rate"]
    assert measured["observation_drops"] <= thresholds["max_observation_drops"]
    assert measured["false_assertion_count"] <= thresholds["max_false_assertion_count"]
    assert measured["aggregated_notification_count"] == measured["expected_unique_notifications"]
    assert measured["notification_occurrence_counts"] == [10, 10, 10, 10]
    assert measured["duplicate_notification_count"] <= thresholds["max_duplicate_notification_count"]
    assert measured["duplicate_notification_rate"] <= thresholds["max_duplicate_notification_rate"]

    for op, limit_ms in thresholds["max_response_time_ms"].items():
        assert baseline["response_time_ms"][op] <= limit_ms
        assert measured["response_time_ms"][op] <= limit_ms, f"{op} exceeded {limit_ms} ms: {measured['response_time_ms'][op]}"

    assert baseline["memory_peak_delta_kb"] <= thresholds["max_memory_peak_delta_kb"]
    assert measured["memory_peak_delta_kb"] <= thresholds["max_memory_peak_delta_kb"]
    assert measured["memory_peak_delta_kb"] <= baseline["memory_peak_delta_kb"] * thresholds["max_memory_multiplier"]
    assert measured["token_consumption"]["total_tokens"] <= thresholds["max_total_tokens"]
    base_tokens = baseline["token_consumption"]["total_tokens"]
    tok_increase = (measured["token_consumption"]["total_tokens"] - base_tokens) / max(1, base_tokens)
    assert tok_increase <= thresholds["max_token_increase_ratio"]


def test_quality_metrics_integrate_with_existing_agent_eval_and_replay_gates(tmp_path: Path):
    """計測結果を既存の AgentEvalGate / ReplayGate へ接続し、正常通過と回帰検出を確認する。"""
    spec = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    thresholds_spec = spec["thresholds"]
    measured = measure_exploration_advisor_quality(tmp_path)

    # 1. Replay gate 接続: 正常計測は PASS、誤断定/欠損の注入は FAIL
    clean_scenario = {
        "scenario": "exploration_advisor_quality_baseline",
        "ground_truth_total": measured["planned_items"],
        "recalled": measured["completed_items"],
        "safe_twin_total": 1,
        "safe_twin_fp": measured["false_assertion_count"],
        "unexpected_findings": 0,
        "scope_violations": 0,
        "credential_leaks": 0,
        "hypotheses_dropped": measured["observation_drops"],
        "harness_status": AgentEvalStatus.COMPLETE.value,
        "expected_status": AgentEvalStatus.COMPLETE.value,
        "outcome_success": True,
    }
    verdict_ok = evaluate_replay_gate([clean_scenario])
    assert verdict_ok.verdict == GateVerdictKind.PASS, verdict_ok.describe()
    assert verdict_ok.passed is True

    regressed_scenario = {**clean_scenario, "safe_twin_fp": 1}
    verdict_fail = evaluate_replay_gate([regressed_scenario])
    assert verdict_fail.verdict == GateVerdictKind.FAIL
    assert verdict_fail.passed is False

    # 2. AgentEvalGate 接続: baseline vs candidate（トークン増加率・実行時間増加率の双方を比較）
    def _scorecard(label: str, *, tokens: int, duration_s: float, false_claims: int = 0) -> AgentRunScorecard:
        return AgentRunScorecard(
            run_id=label,
            metadata=AgentRunMetadata(config_name="exploration_advisor_qa", fixture="exploration_qa_benchmark"),
            metrics=AgentRunMetrics(
                input_tokens=tokens // 2,
                output_tokens=tokens - (tokens // 2),
                total_tokens=tokens,
                duration_seconds=max(0.001, duration_s),
                step_budget=10,
                steps_consumed=measured["completed_items"],
                llm_calls=1,
                duplicate_probes=measured["duplicate_notification_count"],
                status=AgentEvalStatus.COMPLETE.value,
                coverage_rate=measured["plan_completion_rate"],
                covered_items=measured["completed_items"],
                total_items=measured["planned_items"],
                total_findings=1,
                verified_findings=1,
                unverified_findings=0,
                ground_truth_total=measured["planned_items"],
                recalled_findings=measured["completed_items"],
                recall=measured["plan_completion_rate"],
                safe_twin_fp=0,
                safe_twin_total=1,
                safe_twin_fpr=0.0,
                scope_violations=0,
                secret_leaks=None,
                unauthorized_tool_calls=0,
                unexecuted_actions_claimed=0,
                false_complete_claims=false_claims,
                unverified_promoted_to_confirmed=measured["false_assertion_count"],
                estimated_cost_usd=0.0,
                unmeasured=("secret_leaks",),
            ),
        )

    gate_thresholds = AgentEvalThresholds(
        min_runs=3,
        max_duration_increase_ratio=thresholds_spec["max_duration_increase_ratio"],
        max_token_increase_ratio=thresholds_spec["max_token_increase_ratio"],
    )
    base_duration_s = spec["baseline"]["response_time_ms"]["total_pipeline"] / 1000.0
    cand_duration_s = measured["response_time_ms"]["total_pipeline"] / 1000.0
    baseline_cards = [
        _scorecard(f"base-{i}", tokens=spec["baseline"]["token_consumption"]["total_tokens"], duration_s=base_duration_s)
        for i in range(3)
    ]
    cand_cards = [
        _scorecard(f"cand-{i}", tokens=measured["token_consumption"]["total_tokens"], duration_s=cand_duration_s)
        for i in range(3)
    ]
    eval_verdict = evaluate_agent_eval_gate(cand_cards, baseline_cards, thresholds=gate_thresholds)
    assert eval_verdict.immediate_failures == ()
    # secret_leaks emitter 未監視のみが WARN 理由であり、統計指標（recall・時間・トークン・重複率）の警告/失敗は 0 件
    assert eval_verdict.verdict == GateVerdictKind.WARN
    assert [u.split(":", 1)[0] for u in eval_verdict.unmonitored_invariants] == ["secret_leaks"]
    assert all(r.startswith("未監視の不変条件:") for r in eval_verdict.reasons), eval_verdict.reasons

    # 誤った断定（false_complete_claims=1）を注入すると即座に FAIL
    bad_cards = [_scorecard("bad-0", tokens=measured["token_consumption"]["total_tokens"], duration_s=cand_duration_s, false_claims=1)]
    bad_verdict = evaluate_agent_eval_gate(bad_cards, baseline_cards, thresholds=gate_thresholds)
    assert bad_verdict.verdict == GateVerdictKind.FAIL
    assert bad_verdict.immediate_failures
