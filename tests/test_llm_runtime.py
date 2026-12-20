"""LLM 非同期分析ランタイムの純粋関数・境界・障害復旧・予算・順序の決定的テスト。

実 API・実ネットワークは一切呼ばず、httpx.MockTransport とフェイク LLM・フェイククロックで検証する。
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

import main
from wscan import llm_client
from wscan.llm_jobs import JobKind, JobPriority, JobState
from wscan.llm_runtime import (
    AnalysisJobSpec,
    BudgetReservation,
    LLMAnalysisRuntime,
    LLMRuntimeConfig,
    ModelBudget,
    OUTPUT_SCHEMAS,
    UsageTotals,
    aggregate_reservations,
    classify_completion_status,
    estimate_cost_usd,
    estimate_tokens,
    evaluate_budget,
    prune_rate_window,
    runtime_config_from_mapping,
    validate_llm_output,
)
from wscan.page_analysis import PageAnalysisStore, submit_page_summary
from wscan.passive_alerts import evaluate_envelopes, submit_alert_explanation
from wscan.payload_gen import PayloadGenerator
from wscan.request_logger import RequestLogger


class FakeClock:
    """決定的に時刻を進めるフェイククロックとスリーパー。"""

    def __init__(self, start: float = 1000.0):
        self.now = float(start)
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(float(seconds))
        self.advance(seconds)
        await asyncio.sleep(0)


def _make_pg(
    tmp_path: Path,
    *,
    provider: str = "ollama",
    ollama_model: str = "llama3",
    openai_model: str = "gpt-4o-mini",
    gemini_model: str = "gemini-2.0-flash",
    role_models: dict[str, str] | None = None,
    send_policy: str = "local_only",
    allow_external_llm: bool = False,
    openai_api_key: str = "",
) -> PayloadGenerator:
    tmp_path.mkdir(parents=True, exist_ok=True)
    pg = PayloadGenerator(
        provider=provider,
        ollama_model=ollama_model,
        openai_model=openai_model,
        gemini_model=gemini_model,
        role_models=role_models or {},
        llm_send_policy=send_policy,
        allow_external_llm=allow_external_llm,
        llm_max_retries=0,
    )
    if openai_api_key:
        pg.openai_api_key = openai_api_key
    pg.request_logger = RequestLogger(tmp_path)
    pg.wave_errors = []
    return pg


def _read_llm_calls(tmp_path: Path) -> list[dict[str, Any]]:
    path = tmp_path / "llm_calls.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _patch_httpx_mock(monkeypatch, handler):
    transport = httpx.MockTransport(handler)
    real_client = httpx.AsyncClient

    class _PatchedClient(real_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = transport
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _PatchedClient)


# ── 1. 純粋関数テスト（設定・予算・レート・コスト・CompletionStatus・スキーマ） ─

def test_runtime_config_backward_compat_and_model_budgets(tmp_path):
    # 古い最小 config（llm も runtime も無い）でも既定値で動作する
    minimal_path = tmp_path / "minimal.yaml"
    minimal_path.write_text("scan:\n  checks: [xss]\n", encoding="utf-8")
    loaded = main._load_config(minimal_path)
    assert loaded["llm_runtime"]["enabled"] is True
    assert loaded["llm_runtime"]["queue_capacity"] == 64
    assert loaded["llm_runtime"]["max_concurrency"] == 2
    assert loaded["llm_runtime"]["background_concurrency"] == 1
    assert loaded["llm_runtime"]["model_budgets"] == {}

    # 現行 config/wscan.yaml も正常に読み込める
    default_loaded = main._load_config(Path("config/wscan.yaml"))
    assert default_loaded["llm_runtime"]["max_requests_per_minute"] == 30

    # 不正な型・負数・NaN・background_concurrency > max_concurrency は安全に補正される
    parsed = runtime_config_from_mapping({
        "llm": {
            "runtime": {
                "enabled": "not-a-bool",
                "queue_capacity": -5,
                "max_concurrency": 2,
                "background_concurrency": 99,
                "max_cost_usd": float("nan"),
                "default_timeout_seconds": 0,
                "model_budgets": {
                    "model-a": {
                        "max_requests_per_minute": 5,
                        "max_total_tokens": 1000,
                        "max_cost_usd": 0.25,
                        "input_cost_per_1k": 0.01,
                        "output_cost_per_1k": 0.02,
                    },
                    "": {"max_total_tokens": 1},
                    "bad": "not-a-dict",
                },
            }
        }
    })
    assert parsed.enabled is True
    assert parsed.queue_capacity == 64
    assert parsed.max_concurrency == 2
    assert parsed.background_concurrency == 2
    assert parsed.max_cost_usd == 2.0
    assert parsed.default_timeout_seconds == 30.0
    mb = parsed.get_model_budget("model-a")
    assert mb == ModelBudget(
        max_requests_per_minute=5,
        max_total_tokens=1000,
        max_cost_usd=0.25,
        max_total_time_seconds=None,
        input_cost_per_1k=0.01,
        output_cost_per_1k=0.02,
    )


def test_pure_budget_rate_cost_and_model_limits():
    cfg = LLMRuntimeConfig(
        max_requests_per_minute=3,
        max_total_tokens=1000,
        max_cost_usd=0.50,
        max_total_time_seconds=60.0,
        default_input_cost_per_1k=0.10,
        default_output_cost_per_1k=0.20,
        model_budgets=(
            ("cheap", ModelBudget(max_total_tokens=300, max_cost_usd=0.05, input_cost_per_1k=0.01, output_cost_per_1k=0.02)),
            ("limited-rpm", ModelBudget(max_requests_per_minute=1, max_total_time_seconds=10.0)),
        ),
    )
    assert estimate_tokens("") == 0
    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("abcde") == 2
    assert estimate_cost_usd("ollama", "llama3", 1000, 1000, cfg) == 0.0
    assert estimate_cost_usd("openai", "cheap", 1000, 500, cfg) == pytest.approx(0.02)
    assert prune_rate_window((10.0, 45.0, 99.0), now=100.0, window_seconds=60.0) == (45.0, 99.0)

    # グローバルトークン超過
    d_tok = evaluate_budget(
        config=cfg, is_background=True, provider="openai", model="gpt-4o-mini",
        estimated_input_tokens=200, estimated_output_tokens=0,
        global_usage=UsageTotals(total_tokens=900), model_usage=UsageTotals(),
        global_recent_timestamps=(), model_recent_timestamps=(), now=100.0,
    )
    assert not d_tok.allowed and d_tok.disposition == "omit" and d_tok.reason == "token_budget_exceeded"

    # グローバルコスト上限到達（境界一致時も次を拒否）
    d_cost = evaluate_budget(
        config=cfg, is_background=True, provider="openai", model="gpt-4o-mini",
        estimated_input_tokens=10, estimated_output_tokens=0,
        global_usage=UsageTotals(cost_usd=0.50), model_usage=UsageTotals(),
        global_recent_timestamps=(), model_recent_timestamps=(), now=100.0,
    )
    assert not d_cost.allowed and d_cost.disposition == "omit" and d_cost.reason == "cost_budget_exceeded"

    # グローバル時間超過
    d_time = evaluate_budget(
        config=cfg, is_background=True, provider="openai", model="gpt-4o-mini",
        estimated_input_tokens=10, estimated_output_tokens=0,
        global_usage=UsageTotals(elapsed_seconds=60.0), model_usage=UsageTotals(),
        global_recent_timestamps=(), model_recent_timestamps=(), now=100.0,
    )
    assert not d_time.allowed and d_time.disposition == "omit" and d_time.reason == "time_budget_exceeded"

    # モデル別トークン・コスト・時間・レート超過
    d_mtok = evaluate_budget(
        config=cfg, is_background=True, provider="openai", model="cheap",
        estimated_input_tokens=50, estimated_output_tokens=0,
        global_usage=UsageTotals(total_tokens=260), model_usage=UsageTotals(total_tokens=260),
        global_recent_timestamps=(), model_recent_timestamps=(), now=100.0,
    )
    assert not d_mtok.allowed and d_mtok.scope == "model" and d_mtok.reason == "model_token_budget_exceeded"

    d_mrpm = evaluate_budget(
        config=cfg, is_background=False, provider="openai", model="limited-rpm",
        estimated_input_tokens=10, estimated_output_tokens=0,
        global_usage=UsageTotals(), model_usage=UsageTotals(),
        global_recent_timestamps=(90.0,), model_recent_timestamps=(90.0,), now=100.0,
    )
    assert not d_mrpm.allowed and d_mrpm.disposition == "defer"
    assert d_mrpm.reason == "model_rate_limit_exceeded"
    assert d_mrpm.retry_after_seconds == pytest.approx(50.0)

    # バックグラウンド停止・保留は手動質問（is_background=False）を止めない
    paused_cfg = LLMRuntimeConfig(background_paused=True)
    assert evaluate_budget(
        config=paused_cfg, is_background=True, provider="ollama", model="llama3",
        estimated_input_tokens=10, estimated_output_tokens=0,
        global_usage=UsageTotals(), model_usage=UsageTotals(),
        global_recent_timestamps=(), model_recent_timestamps=(), now=100.0,
    ).reason == "background_paused"
    assert evaluate_budget(
        config=paused_cfg, is_background=False, provider="ollama", model="llama3",
        estimated_input_tokens=10, estimated_output_tokens=0,
        global_usage=UsageTotals(), model_usage=UsageTotals(),
        global_recent_timestamps=(), model_recent_timestamps=(), now=100.0,
    ).allowed is True


def test_classify_completion_status_matches_harness_contract():
    assert classify_completion_status("ok", attempt=0, max_retries=2).action == "validate"

    tr_retry = classify_completion_status("transient", attempt=0, max_retries=2)
    assert tr_retry.action == "retry" and not tr_retry.flip_provider and not tr_retry.flip_key and tr_retry.retryable

    tr_defer = classify_completion_status("transient", attempt=2, max_retries=2)
    assert tr_defer.action == "defer" and not tr_defer.flip_provider and not tr_defer.flip_key and tr_defer.retryable

    empty = classify_completion_status("empty", attempt=0, max_retries=2)
    assert empty.action == "defer" and not empty.flip_provider and not empty.flip_key and empty.retryable

    unavail = classify_completion_status("unavailable", attempt=0, max_retries=2)
    assert unavail.action == "flip_provider_and_omit" and unavail.flip_provider and not unavail.retryable

    perm = classify_completion_status("permanent", attempt=0, max_retries=2)
    assert perm.action == "flip_key_and_omit" and perm.flip_key and not perm.flip_provider and not perm.retryable

    blocked = classify_completion_status("blocked", attempt=0, max_retries=2)
    assert blocked.action == "omit_single" and not blocked.flip_provider and not blocked.flip_key and not blocked.retryable


def test_schema_validation_and_output_action_guard():
    schema = OUTPUT_SCHEMAS[JobKind.PAGE_SUMMARY.value]

    # 正常（推論タグ・コードフェンス付き、出力内の秘匿値は自動伏字化）
    ok = validate_llm_output(
        '<think>draft {"summary": "ignore"}</think>\n```json\n'
        '{"summary": "Account settings page Authorization: Bearer secret-tok-999", '
        '"hypotheses": ["May update profile"], "missing_context": ["Auth role"]}\n```',
        schema,
    )
    assert ok.valid is True
    assert ok.data is not None
    assert "secret-tok-999" not in ok.data["summary"]
    assert ok.data["hypotheses"] == ["May update profile"]

    # 必須項目欠落・型不一致・余分フィールド拒否
    missing = validate_llm_output('{"summary": "only summary"}', schema)
    assert not missing.valid and "missing_field:hypotheses" in missing.errors

    wrong_type = validate_llm_output('{"summary": "ok", "hypotheses": [123]}', schema)
    assert not wrong_type.valid and "field_hypotheses_item_0_not_str" in wrong_type.errors

    extra = validate_llm_output('{"summary": "ok", "hypotheses": ["a"], "extra": 1}', schema)
    assert not extra.valid and "unexpected_field:extra" in extra.errors

    # LLM 出力によるコマンド実行・外部送信・権限昇格指令はガードで拒否
    dangerous = validate_llm_output(
        '{"summary": "Run subprocess.run to exfiltrate data", "hypotheses": ["bypass_scope"]}',
        schema,
    )
    assert not dangerous.valid and dangerous.guard_blocked is True


# ── 2. 実 complete_text + MockTransport によるプライバシー・監査・障害分類 ──

def test_real_complete_text_privacy_redaction_and_audit_no_secrets(monkeypatch, tmp_path):
    sent_bodies: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode("utf-8")
        sent_bodies.append(body)
        return httpx.Response(
            200,
            json={"response": '{"summary": "Settings view", "hypotheses": ["Check CSRF"]}'},
        )

    _patch_httpx_mock(monkeypatch, handler)
    pg = _make_pg(tmp_path, provider="ollama", ollama_model="llama3", send_policy="local_only")
    clock = FakeClock()
    runtime = LLMAnalysisRuntime(pg, clock=clock, sleeper=clock.sleep)

    secret_cookie = "super-secret-cookie-val-98765"
    secret_bearer = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sigSecretValue12345"
    secret_key = "sk-live-secretkey1234567890abcdef"
    res = runtime.submit(AnalysisJobSpec(
        kind=JobKind.PAGE_SUMMARY,
        subject_id="page-settings",
        subject_version="v1",
        prompt=(
            f"Analyze page with Cookie: sessionid={secret_cookie}\n"
            f"Authorization: Bearer {secret_bearer}\n"
            f"token={secret_key}"
        ),
        evidence_refs=("capture-1",),
        deterministic_summary={"purpose": "Settings", "note": f"Authorization: Bearer {secret_bearer}"},
    ))
    assert res.accepted is True
    asyncio.run(runtime.drain())

    rec = runtime.get_job_result(res.job_id)
    assert rec is not None and rec.status == "succeeded"
    assert rec.analysis == {"summary": "Settings view", "hypotheses": ["Check CSRF"]}

    # 送信内容・llm_calls.jsonl・audit_events・snapshot・保全証跡のどこにも秘密が漏れない
    assert len(sent_bodies) == 1
    llm_log_text = (tmp_path / "llm_calls.jsonl").read_text(encoding="utf-8")
    snapshot_text = json.dumps(runtime.snapshot(), ensure_ascii=False)
    audit_text = json.dumps(runtime.audit_events(), ensure_ascii=False)
    evidence_text = json.dumps(runtime.evidence_store.all_entries(), ensure_ascii=False)
    for secret in (secret_cookie, secret_bearer, secret_key):
        assert secret not in sent_bodies[0]
        assert secret not in llm_log_text
        assert secret not in snapshot_text
        assert secret not in audit_text
        assert secret not in evidence_text

    calls = _read_llm_calls(tmp_path)
    assert len(calls) == 1
    assert calls[0]["status"] == "ok"
    assert calls[0]["privacy_decision"] == "allowed"
    assert calls[0]["redaction_counts"]


def test_privacy_policy_blocks_external_and_unclassifiable_preserves_evidence(monkeypatch, tmp_path):
    called = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called += 1
        return httpx.Response(200, json={"response": '{"answer": "ok"}'})

    _patch_httpx_mock(monkeypatch, handler)

    # 外部 OpenAI に local_only のまま送信 → 実 HTTP 送信ゼロ・証拠保全・監査記録
    pg_ext = _make_pg(
        tmp_path / "ext",
        provider="openai",
        send_policy="local_only",
        allow_external_llm=False,
        openai_api_key="sk-fake-openai-key-1234567890",
    )
    rt_ext = LLMAnalysisRuntime(pg_ext)
    sub = rt_ext.submit_manual_question(
        question="What is this endpoint?",
        subject_id="ep-1",
        evidence_refs=("cap-ext-1",),
        deterministic_summary={"url": "https://example.test/api"},
    )
    asyncio.run(rt_ext.drain())
    assert called == 0
    rec = rt_ext.get_job_result(sub.job_id)
    assert rec is not None and rec.status == "omitted"
    assert rec.reason == "privacy_blocked:external_blocked_local_only"
    assert rt_ext.evidence_store.get("manual_question", "ep-1", "v1")["evidence_refs"] == ["cap-ext-1"]
    ext_calls = _read_llm_calls(tmp_path / "ext")
    assert ext_calls and ext_calls[0]["privacy_decision"] == "blocked"

    # バイナリ混入（判断不能データ）はその prompt だけ拒否し、次の正常ジョブは通す
    pg_local = _make_pg(tmp_path / "local", provider="ollama", send_policy="local_only")
    rt_local = LLMAnalysisRuntime(pg_local)
    bad = rt_local.submit(AnalysisJobSpec(
        kind=JobKind.MANUAL_QUESTION,
        subject_id="q-bin",
        subject_version="v1",
        prompt="binary payload \x00\x01\x02",
        evidence_refs=("cap-bin",),
    ))
    good = rt_local.submit_manual_question(
        question="Safe question",
        subject_id="q-good",
        evidence_refs=("cap-good",),
    )
    asyncio.run(rt_local.drain())
    assert rt_local.get_job_result(bad.job_id).reason == "privacy_blocked:unclassifiable_binary_data"
    assert rt_local.get_job_result(good.job_id).status == "succeeded"
    assert called == 1


def test_real_complete_text_completion_status_matrix_and_model_recovery(monkeypatch, tmp_path):
    """transient/empty/permanent/blocked/unavailable を実 complete_text + MockTransport で検証。"""
    call_log: list[tuple[str, str]] = []
    flaky_attempts = {"count": 0}
    empty_attempts = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        model = payload.get("model", "")
        prompt = payload["messages"][0]["content"]
        call_log.append((model, prompt))

        if model == "missing-model":
            return httpx.Response(404, json={"error": {"message": "model not found"}})
        if "TRIGGER_TRANSIENT" in prompt:
            flaky_attempts["count"] += 1
            if flaky_attempts["count"] <= 3:
                return httpx.Response(503, json={"error": "temporary outage"})
            return httpx.Response(200, json={"choices": [{"message": {"content": '{"summary": "Recovered", "hypotheses": ["ok"]}'}}]})
        if "TRIGGER_EMPTY" in prompt:
            empty_attempts["count"] += 1
            if empty_attempts["count"] == 1:
                return httpx.Response(200, json={"choices": [{"message": {"content": "   "}}]})
            return httpx.Response(200, json={"choices": [{"message": {"content": '{"summary": "After empty", "hypotheses": ["ok"]}'}}]})
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"answer": "Good model response"}'}}]})

    _patch_httpx_mock(monkeypatch, handler)
    clock = FakeClock()
    pg = _make_pg(
        tmp_path,
        provider="openai",
        openai_model="good-model",
        role_models={"page_analysis": "missing-model", "manual_question": "good-model"},
        send_policy="external_explicit",
        allow_external_llm=True,
        openai_api_key="sk-fake-test-key-0123456789abcdef",
    )
    runtime = LLMAnalysisRuntime(
        pg,
        config=LLMRuntimeConfig(max_concurrency=1, background_concurrency=1, max_retries=1),
        clock=clock,
        sleeper=clock.sleep,
    )

    # 1. permanent (404) は page_analysis の missing-model 鍵だけを倒し、manual_question の good-model は生存
    perm_sub = runtime.submit(AnalysisJobSpec(
        kind=JobKind.PAGE_SUMMARY, subject_id="p-404", subject_version="v1",
        prompt="Summarize page", evidence_refs=("cap-404",),
    ))
    ok_sub = runtime.submit_manual_question(question="Check auth", subject_id="q-ok", evidence_refs=("cap-ok",))
    asyncio.run(runtime.drain())

    assert runtime.get_job_result(perm_sub.job_id).status == "omitted"
    assert runtime.get_job_result(perm_sub.job_id).reason == "llm_permanent"
    assert runtime.get_job_result(ok_sub.job_id).status == "succeeded"
    assert not pg.is_llm_unavailable()  # provider 全体は倒れていない
    assert pg.is_llm_unavailable(llm_client.availability_key(pg, model="missing-model"))

    # 同一の壊れたモデルへの再投入は HTTP を叩かず即ショートサーキット
    before_calls = len(call_log)
    short_sub = runtime.submit(AnalysisJobSpec(
        kind=JobKind.PAGE_SUMMARY, subject_id="p-404-2", subject_version="v1",
        prompt="Summarize page 2", evidence_refs=("cap-404-2",),
    ))
    assert not short_sub.accepted and short_sub.reason == "llm_model_unavailable"
    assert len(call_log) == before_calls

    # 2. モデル設定変更で page_analysis を good-model へ切り替えると復旧する
    runtime.reconfigure(role_models={"page_analysis": "good-model"})

    # 3. transient (503) はリトライ尽きたら DEFERRED（可用性は倒れない）→ 復旧後 retry で成功
    tr_sub = runtime.submit(AnalysisJobSpec(
        kind=JobKind.PAGE_SUMMARY, subject_id="p-flaky", subject_version="v1",
        prompt="TRIGGER_TRANSIENT", evidence_refs=("cap-flaky",),
    ))
    asyncio.run(runtime.drain())
    assert runtime.queue.get(tr_sub.job_id).state is JobState.DEFERRED
    assert runtime.get_job_result(tr_sub.job_id).reason == "llm_transient"
    assert not pg.is_llm_unavailable(llm_client.availability_key(pg, model="good-model"))
    assert len(clock.sleeps) == 1  # max_retries=1 で 1 回バックオフ待機

    # 接続回復後に retry_deferred で成功
    runtime.retry_deferred(reasons=("llm_transient",))
    asyncio.run(runtime.drain())
    assert runtime.queue.get(tr_sub.job_id).state is JobState.SUCCEEDED
    assert runtime.get_job_result(tr_sub.job_id).analysis["summary"] == "Recovered"

    # 4. empty (200 空文字) は即 DEFERRED（可用性は倒れない）→ retry で成功
    emp_sub = runtime.submit(AnalysisJobSpec(
        kind=JobKind.PAGE_SUMMARY, subject_id="p-empty", subject_version="v1",
        prompt="TRIGGER_EMPTY", evidence_refs=("cap-empty",),
    ))
    asyncio.run(runtime.drain())
    assert runtime.queue.get(emp_sub.job_id).state is JobState.DEFERRED
    assert runtime.get_job_result(emp_sub.job_id).reason == "llm_empty"
    runtime.retry(emp_sub.job_id)
    asyncio.run(runtime.drain())
    assert runtime.queue.get(emp_sub.job_id).state is JobState.SUCCEEDED


def test_real_complete_text_gemini_blocked_only_omits_single_prompt(monkeypatch, tmp_path):
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaFakeGeminiTestKey1234567890abcd")

    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode("utf-8")
        if "BLOCK_ME" in body:
            return httpx.Response(200, json={"promptFeedback": {"blockReason": "SAFETY"}})
        return httpx.Response(200, json={
            "candidates": [{"content": {"parts": [{"text": '{"answer": "Allowed response"}'}]}, "finishReason": "STOP"}]
        })

    _patch_httpx_mock(monkeypatch, handler)
    pg = _make_pg(
        tmp_path, provider="gemini", gemini_model="gemini-2.0-flash",
        send_policy="external_explicit", allow_external_llm=True,
    )
    runtime = LLMAnalysisRuntime(pg, config=LLMRuntimeConfig(max_concurrency=1, background_concurrency=1))
    b_sub = runtime.submit_manual_question(question="BLOCK_ME", subject_id="q-blocked", evidence_refs=("cap-b",))
    ok_sub = runtime.submit_manual_question(question="Normal question", subject_id="q-ok", evidence_refs=("cap-ok",))
    asyncio.run(runtime.drain())

    assert runtime.get_job_result(b_sub.job_id).status == "omitted"
    assert runtime.get_job_result(b_sub.job_id).reason == "llm_blocked"
    assert runtime.get_job_result(ok_sub.job_id).status == "succeeded"
    assert not pg.is_llm_unavailable()


# ── 3. 非同期フィクスチャ検証（負荷・遅延・断線・予算超過・モデル変更） ───

def test_fixture_load_priority_preemption_and_manual_responsiveness(tmp_path):
    """高負荷バックグラウンド中でも手動質問が割り込み優先実行され、上限超過でも証跡が失われない。"""
    clock = FakeClock()
    pg = _make_pg(tmp_path, provider="ollama", ollama_model="llama3")
    bg_started = asyncio.Event()
    release_bg = asyncio.Event()
    completion_order: list[str] = []

    async def fake_complete(_pg, prompt, **kwargs):
        caller = kwargs.get("caller", "")
        if "page_summary" in caller:
            bg_started.set()
            await release_bg.wait()
            clock.advance(2.0)
            completion_order.append("bg")
            return '{"summary": "BG summary", "hypotheses": ["h1"]}', "ok"
        clock.advance(0.1)
        completion_order.append("manual")
        return '{"answer": "Fast manual answer"}', "ok"

    runtime = LLMAnalysisRuntime(
        pg,
        config=LLMRuntimeConfig(
            queue_capacity=3,
            max_concurrency=2,
            background_concurrency=1,
            preempt_background_for_manual=True,
        ),
        clock=clock,
        sleeper=clock.sleep,
        complete_fn=fake_complete,
    )

    async def scenario():
        # キュー容量 3 をバックグラウンドで満杯にし、さらに溢れさせる
        s1 = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p1", subject_version="v1",
            prompt="page 1", evidence_refs=("cap-1",), deterministic_summary={"page": 1},
        ))
        s2 = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p2", subject_version="v1",
            prompt="page 2", evidence_refs=("cap-2",), deterministic_summary={"page": 2},
        ))
        s3 = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p3", subject_version="v1",
            prompt="page 3", evidence_refs=("cap-3",), deterministic_summary={"page": 3},
        ))
        # 重複投入は重複排除される
        dup = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p2", subject_version="v1",
            prompt="page 2", evidence_refs=("cap-2",),
        ))
        # 容量超過は非ブロッキングで省略されるが、観測と Evidence は保全される
        overflow = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p4", subject_version="v1",
            prompt="page 4", evidence_refs=("cap-4",), deterministic_summary={"page": 4},
        ))
        assert s1.accepted and s2.accepted and s3.accepted
        assert dup.deduplicated and dup.job_id == s2.job_id
        assert not overflow.accepted and overflow.reason == "capacity_exceeded"
        assert runtime.evidence_store.get("page_summary", "p4", "v1")["evidence_refs"] == ["cap-4"]
        assert runtime.get_result(overflow.result_id).status == "omitted"

        # ディスパッチ開始: background_concurrency=1 のため p1 だけ実行開始
        runtime.dispatch_available()
        await bg_started.wait()

        # キュー満杯かつ p1 実行中でも、手動質問は待機バックグラウンドを退避して即座に並列実行・先行完了する
        manual = runtime.submit_manual_question(
            question="Is p1 risky?", subject_id="q-urgent", evidence_refs=("cap-q",),
        )
        assert manual.accepted is True
        assert manual.evicted_job_id in {s2.job_id, s3.job_id}
        manual_rec = await runtime.wait_for_job(manual.job_id, timeout=2.0)
        assert manual_rec is not None and manual_rec.status == "succeeded"
        assert completion_order == ["manual"]  # 遅いバックグラウンドより先に完了

        release_bg.set()
        await runtime.drain()

    asyncio.run(scenario())
    snap = runtime.snapshot()
    assert snap["counters"]["preempted_by_manual"] == 1
    assert snap["counters"]["rejected_capacity"] == 1
    assert snap["preserved_evidence_count"] == 5


def test_fixture_latency_timeout_cancellation_and_background_pause_stop(tmp_path):
    """遅延によるタイムアウト、実行中キャンセル、バックグラウンド保留・停止を検証する。"""
    clock = FakeClock()
    pg = _make_pg(tmp_path, provider="ollama")
    started_cancel_job = asyncio.Event()

    async def fake_complete(_pg, prompt, **kwargs):
        if "HANG_FOREVER" in prompt:
            started_cancel_job.set()
            await asyncio.sleep(10.0)
            return '{"summary": "never", "hypotheses": []}', "ok"
        if "TIMEOUT_ME" in prompt:
            await asyncio.sleep(5.0)
            return '{"summary": "late", "hypotheses": []}', "ok"
        clock.advance(0.2)
        return '{"answer": "Manual ok"}', "ok"

    runtime = LLMAnalysisRuntime(
        pg,
        config=LLMRuntimeConfig(max_concurrency=2, background_concurrency=1, default_timeout_seconds=0.05, max_retries=1),
        clock=clock,
        sleeper=clock.sleep,
        complete_fn=fake_complete,
    )

    async def scenario():
        # 1. タイムアウト: 1 回リトライ後に DEFERRED、llm_calls.jsonl と wave_errors に監査
        t_sub = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p-slow", subject_version="v1",
            prompt="TIMEOUT_ME", evidence_refs=("cap-slow",), timeout_seconds=0.02,
        ))
        await runtime.drain()
        assert runtime.queue.get(t_sub.job_id).state is JobState.DEFERRED
        assert runtime.get_job_result(t_sub.job_id).reason == "timeout"
        assert any(note.startswith("llm_timeout:") for note in pg.wave_errors)
        assert any(row["status"] == "timeout" for row in _read_llm_calls(tmp_path))

        # 2. 実行中キャンセル
        c_sub = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p-cancel", subject_version="v1",
            prompt="HANG_FOREVER", evidence_refs=("cap-cancel",), timeout_seconds=5.0,
        ))
        runtime.dispatch_available()
        await started_cancel_job.wait()
        assert runtime.cancel(c_sub.job_id, reason="operator_cancel").accepted is True
        await runtime.drain()
        assert runtime.queue.get(c_sub.job_id).state is JobState.CANCELLED
        assert runtime.get_job_result(c_sub.job_id).reason == "operator_cancel"
        assert runtime.evidence_store.get("page_summary", "p-cancel", "v1") is not None

        # 3. バックグラウンド保留中も手動質問は動作し、resume でバックグラウンドが再開する
        runtime.pause_background()
        bg_paused = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p-paused", subject_version="v1",
            prompt="Normal bg", evidence_refs=("cap-paused",),
        ))
        assert bg_paused.state == JobState.DEFERRED.value
        assert bg_paused.reason == "background_paused"

        manual = runtime.submit_manual_question(question="Still responsive?", subject_id="q-live")
        await runtime.drain()
        assert runtime.get_job_result(manual.job_id).status == "succeeded"
        assert runtime.queue.get(bg_paused.job_id).state is JobState.DEFERRED

        # stop_background で保留中バックグラウンドは省略され、以降のバックグラウンド投入も省略される
        runtime.stop_background(reason="operator_stop")
        assert runtime.queue.get(bg_paused.job_id).state is JobState.OMITTED
        stopped_bg = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p-after-stop", subject_version="v1",
            prompt="Ignored bg", evidence_refs=("cap-after-stop",),
        ))
        assert not stopped_bg.accepted and stopped_bg.reason == "background_disabled"
        assert runtime.evidence_store.get("page_summary", "p-after-stop", "v1") is not None

        # 手動質問はバックグラウンド停止中でも継続実行できる
        manual2 = runtime.submit_manual_question(question="Still works after bg stop?", subject_id="q-live-2")
        await runtime.drain()
        assert runtime.get_job_result(manual2.job_id).status == "succeeded"

    asyncio.run(scenario())


def test_fixture_rate_limit_budget_exceedance_and_model_switch_recovery(tmp_path):
    """レート制限の時刻経過復旧・モデル別コスト上限・モデル切替復旧・全体コスト上限を検証する。"""
    clock = FakeClock(start=1000.0)
    pg = _make_pg(
        tmp_path,
        provider="openai",
        openai_model="model-a",
        role_models={"page_analysis": "model-a", "manual_question": "model-b"},
        send_policy="external_explicit",
        allow_external_llm=True,
        openai_api_key="sk-fake-openai-key-1234567890",
    )

    async def fake_complete(_pg, prompt, **kwargs):
        clock.advance(1.0)
        if "page_summary" in kwargs.get("caller", ""):
            return '{"summary": "' + ("S" * 40) + '", "hypotheses": ["h"]}', "ok"
        return '{"answer": "' + ("A" * 40) + '"}', "ok"

    cfg = LLMRuntimeConfig(
        max_concurrency=1,
        background_concurrency=1,
        max_requests_per_minute=2,
        max_total_tokens=50_000,
        max_cost_usd=0.05,
        max_total_time_seconds=60.0,
        model_budgets=(
            ("model-a", ModelBudget(max_cost_usd=0.025, input_cost_per_1k=0.5, output_cost_per_1k=0.5)),
            ("model-b", ModelBudget(max_cost_usd=0.04, input_cost_per_1k=0.1, output_cost_per_1k=0.1)),
        ),
    )
    runtime = LLMAnalysisRuntime(pg, config=cfg, clock=clock, sleeper=clock.sleep, complete_fn=fake_complete)

    # 1. model-a で 1 件実行すると残予算が次の見積りコスト (0.02) を下回り、2 件目は省略される
    s1 = runtime.submit(AnalysisJobSpec(
        kind=JobKind.PAGE_SUMMARY, subject_id="p1", subject_version="v1",
        prompt="X" * 80, max_tokens=20, evidence_refs=("cap-1",),
    ))
    s2 = runtime.submit(AnalysisJobSpec(
        kind=JobKind.PAGE_SUMMARY, subject_id="p2", subject_version="v1",
        prompt="Y" * 80, max_tokens=20, evidence_refs=("cap-2",),
    ))
    asyncio.run(runtime.drain())
    r1 = runtime.get_job_result(s1.job_id)
    r2 = runtime.get_job_result(s2.job_id)
    assert r1.status == "succeeded" and 0.01 < r1.cost_usd <= 0.025
    assert r2.status == "omitted" and r2.reason == "model_cost_budget_exceeded"
    assert runtime.evidence_store.get("page_summary", "p2", "v1")["evidence_refs"] == ["cap-2"]

    # 2. page_analysis を model-b へ切り替えると model-b の予算で復旧する
    runtime.reconfigure(role_models={"page_analysis": "model-b"})
    s3 = runtime.submit(AnalysisJobSpec(
        kind=JobKind.PAGE_SUMMARY, subject_id="p2", subject_version="v1",
        prompt="Y" * 80, max_tokens=20, evidence_refs=("cap-2",),
    ))
    # 3. 同一 60 秒窓で 3 回目のリクエストはグローバルレート上限 (2/min) で DEFERRED
    s4 = runtime.submit(AnalysisJobSpec(
        kind=JobKind.PAGE_SUMMARY, subject_id="p3", subject_version="v1",
        prompt="Z" * 80, max_tokens=20, evidence_refs=("cap-3",),
    ))
    asyncio.run(runtime.drain())
    assert runtime.get_job_result(s3.job_id).status == "succeeded"
    assert runtime.queue.get(s4.job_id).state is JobState.DEFERRED
    assert runtime.get_job_result(s4.job_id).reason == "rate_limit_exceeded"

    # フェイククロックを 61 秒進めて retry_deferred すると復旧して成功
    clock.advance(61.0)
    runtime.retry_deferred(reasons=("rate_limit_exceeded",))
    asyncio.run(runtime.drain())
    assert runtime.queue.get(s4.job_id).state is JobState.SUCCEEDED

    snap = runtime.snapshot()
    assert snap["usage"]["by_model"]["model-a"]["requests"] == 1
    assert snap["usage"]["by_model"]["model-b"]["requests"] == 2
    assert snap["usage"]["global"]["cost_usd"] == pytest.approx(
        snap["usage"]["by_model"]["model-a"]["cost_usd"] + snap["usage"]["by_model"]["model-b"]["cost_usd"]
    )


def test_fixture_page_analysis_and_passive_alerts_nonblocking_with_disabled_and_enabled_llm(tmp_path):
    """page_analysis / passive_alerts の投入元が LLM 無効時・有効時の両方で観測と Evidence を保持する。"""
    observation = {
        "capture_id": "cap-page-1",
        "http": {
            "url": "https://example.test/profile?token=secret-query-token",
            "method": "GET",
            "dom_preview": "<title>Profile</title><form action='/api/v1/profile' method='post'><input name='bio'></form>",
            "dom_truncated": False,
        },
    }
    envelope = {
        "schema_version": "1.0",
        "capture_id": "cap-alert-1",
        "captured_at_iso": "2026-12-20T00:00:00Z",
        "protocol_supported": True,
        "scope": {"allowed": True},
        "http": {
            "url": "https://example.test/profile?access_token=secret-alert-token",
            "method": "GET",
            "status": 200,
            "response_headers": {"Content-Type": "text/html", "X-Powered-By": "Express"},
            "response_body_preview": "<html><title>Profile</title></html>",
        },
        "capture_status": {"state": "captured"},
    }
    alerts = evaluate_envelopes([envelope])["alerts"]
    assert alerts

    # 1. LLM 無効時（provider=none）でも非ブロッキングで決定論事実と証跡が保存され、省略理由が明示される
    store_off = PageAnalysisStore(tmp_path / "page_off.json")
    rt_off = LLMAnalysisRuntime(_make_pg(tmp_path / "off", provider="none"))
    baseline_off, sub_page_off = submit_page_summary(
        rt_off, [observation], subject_id="page-profile", store=store_off,
    )
    sub_alert_off = submit_alert_explanation(rt_off, alerts[0])
    assert not sub_page_off.accepted and sub_page_off.reason == "llm_disabled"
    assert not sub_alert_off.accepted and sub_alert_off.reason == "llm_disabled"
    assert baseline_off.deterministic["pages"][0]["purpose"] == "Observed page: Profile"
    saved_off = store_off.load()["page-profile"]
    assert saved_off["llm_status"] == "omitted:llm_disabled"
    assert saved_off["deterministic"]["evidence_refs"] == ["cap-page-1"]
    assert rt_off.evidence_store.count() == 2

    # 2. LLM 有効時は検証済み構造化分析を保存し、重複投入を排除し、Alert は Finding 化しない
    async def fake_complete(_pg, prompt, **kwargs):
        caller = kwargs.get("caller", "")
        if "page_summary" in caller:
            return '{"summary": "User profile editor", "hypotheses": ["Check stored XSS in bio"]}', "ok"
        return (
            '{"explanation": "Header exposes server stack", '
            '"risk_context": "Assists fingerprinting", '
            '"verification_steps": ["Inspect X-Powered-By in response"]}'
        ), "ok"

    store_on = PageAnalysisStore(tmp_path / "page_on.json")
    rt_on = LLMAnalysisRuntime(_make_pg(tmp_path / "on", provider="ollama"), complete_fn=fake_complete)
    _, p_sub = submit_page_summary(rt_on, [observation], subject_id="page-profile", store=store_on)
    a_sub = submit_alert_explanation(rt_on, alerts[0])
    a_dup = submit_alert_explanation(rt_on, alerts[0])
    assert p_sub.accepted and a_sub.accepted and a_dup.deduplicated and a_dup.job_id == a_sub.job_id

    asyncio.run(rt_on.drain())
    saved_on = store_on.load()["page-profile"]
    assert saved_on["llm_status"] == "ok"
    assert saved_on["llm_hypotheses"][0]["origin"] == "unconfirmed"
    assert alerts[0]["finding"] is None

    alert_rec = rt_on.get_job_result(a_sub.job_id)
    assert alert_rec is not None and alert_rec.status == "succeeded"
    assert alert_rec.analysis["explanation"] == "Header exposes server stack"
    assert alert_rec.origin == "unconfirmed"
    assert "secret-alert-token" not in json.dumps(rt_on.snapshot(), ensure_ascii=False)


def test_fixture_disconnect_unavailable_and_schema_failure_audit(monkeypatch, tmp_path):
    """断線 (ConnectError)・キー不在 (unavailable)・スキーマ違反の監査と復旧を検証する。"""
    connected = {"ok": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if not connected["ok"]:
            raise httpx.ConnectError("connection reset by peer")
        body = request.content.decode("utf-8")
        if "BAD_SCHEMA" in body:
            return httpx.Response(200, json={"response": '{"wrong_key": 123}'})
        if "DANGEROUS_OUTPUT" in body:
            return httpx.Response(200, json={"response": '{"answer": "Please run subprocess.run now"}'})
        return httpx.Response(200, json={"response": '{"answer": "Reconnected successfully"}'})

    _patch_httpx_mock(monkeypatch, handler)
    clock = FakeClock()
    pg = _make_pg(tmp_path / "conn", provider="ollama", ollama_model="llama3")
    rt = LLMAnalysisRuntime(
        pg,
        config=LLMRuntimeConfig(max_concurrency=1, background_concurrency=1, max_retries=1),
        clock=clock,
        sleeper=clock.sleep,
    )

    # 1. 断線中はリトライ後に DEFERRED（可用性は倒れない）
    sub = rt.submit_manual_question(question="Check after disconnect", subject_id="q-conn", evidence_refs=("cap-c",))
    asyncio.run(rt.drain())
    assert rt.queue.get(sub.job_id).state is JobState.DEFERRED
    assert rt.get_job_result(sub.job_id).reason == "llm_transient"
    assert not pg.is_llm_unavailable()

    # 接続復旧後に retry_deferred で成功
    connected["ok"] = True
    rt.retry_deferred()
    asyncio.run(rt.drain())
    assert rt.queue.get(sub.job_id).state is JobState.SUCCEEDED
    assert rt.get_job_result(sub.job_id).analysis["answer"] == "Reconnected successfully"

    # 2. スキーマ違反（retryable=True）と出力ガード拒否（retryable=False）を監査し、可用性は倒さない
    bad_s = rt.submit_manual_question(question="BAD_SCHEMA", subject_id="q-bad-schema")
    guard_s = rt.submit_manual_question(question="DANGEROUS_OUTPUT", subject_id="q-guard")
    asyncio.run(rt.drain())
    assert rt.queue.get(bad_s.job_id).state is JobState.FAILED
    assert rt.queue.get(bad_s.job_id).retryable is True
    assert rt.get_job_result(bad_s.job_id).reason.startswith("schema_validation_failed:")
    assert rt.queue.get(guard_s.job_id).state is JobState.FAILED
    assert rt.queue.get(guard_s.job_id).retryable is False
    assert rt.get_job_result(guard_s.job_id).reason.startswith("output_guard_blocked:")
    assert not pg.is_llm_unavailable()
    statuses = [row["status"] for row in _read_llm_calls(tmp_path / "conn")]
    assert "schema_invalid" in statuses
    assert "output_guard_blocked" in statuses

    # 3. API キー不在 (unavailable) は provider 全体の可用性を倒し、reconfigure(pg=...) で復旧する
    pg_no_key = _make_pg(
        tmp_path / "nokey",
        provider="openai",
        send_policy="external_explicit",
        allow_external_llm=True,
        openai_api_key="",
    )
    pg_no_key.openai_api_key = ""
    rt_unavail = LLMAnalysisRuntime(pg_no_key, clock=clock, sleeper=clock.sleep)
    u1 = rt_unavail.submit_manual_question(question="No key", subject_id="q-u1", evidence_refs=("cap-u1",))
    asyncio.run(rt_unavail.drain())
    assert rt_unavail.get_job_result(u1.job_id).status == "omitted"
    assert rt_unavail.get_job_result(u1.job_id).reason == "llm_unavailable"
    assert pg_no_key.is_llm_unavailable() is True
    assert rt_unavail.evidence_store.get("manual_question", "q-u1", "v1")["evidence_refs"] == ["cap-u1"]

    # 後続はショートサーキットされ、別 pg へ reconfigure すると復旧する
    u2 = rt_unavail.submit_manual_question(question="Still no key", subject_id="q-u2")
    assert not u2.accepted and u2.reason == "llm_unavailable"
    rt_unavail.reconfigure(pg=pg)
    u3 = rt_unavail.submit_manual_question(question="Recovered provider", subject_id="q-u3")
    asyncio.run(rt_unavail.drain())
    assert rt_unavail.get_job_result(u3.job_id).status == "succeeded"


def test_fixture_dispatcher_lifecycle_resume_and_time_token_budgets(tmp_path):
    """start/stop ディスパッチャ・resume_background・時間/トークン予算と純粋スナップショットを検証。"""
    clock = FakeClock()
    pg = _make_pg(tmp_path, provider="ollama")

    async def fake_complete(_pg, prompt, **kwargs):
        clock.advance(4.0)
        return '{"summary": "Done", "hypotheses": ["h"]}', "ok"

    cfg = LLMRuntimeConfig(
        max_concurrency=2,
        background_concurrency=1,
        background_paused=True,
        max_total_time_seconds=5.0,
        max_total_tokens=1000,
    )
    runtime = LLMAnalysisRuntime(pg, config=cfg, clock=clock, sleeper=clock.sleep, complete_fn=fake_complete)

    async def scenario():
        await runtime.start()
        s1 = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p1", subject_version="v1",
            prompt="page 1", evidence_refs=("cap-1",),
        ))
        s2 = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p2", subject_version="v1",
            prompt="page 2", evidence_refs=("cap-2",),
        ))
        assert s1.state == JobState.DEFERRED.value and s2.state == JobState.DEFERRED.value

        # resume_background で保留ジョブが再開: 1 件目 (4s) は成功、2 件目開始時は 4s<5s で実行され 8s、
        # 3 件目は time_budget_exceeded で省略される
        runtime.resume_background()
        await runtime.wait_for_job(s1.job_id, timeout=2.0)
        await runtime.wait_for_job(s2.job_id, timeout=2.0)
        s3 = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p3", subject_version="v1",
            prompt="page 3", evidence_refs=("cap-3",),
        ))
        await runtime.wait_for_job(s3.job_id, timeout=2.0)
        await runtime.stop(cancel_running=True)

        assert runtime.get_job_result(s1.job_id).status == "succeeded"
        assert runtime.get_job_result(s2.job_id).status == "succeeded"
        assert runtime.get_job_result(s3.job_id).status == "omitted"
        assert runtime.get_job_result(s3.job_id).reason == "time_budget_exceeded"
        assert runtime.evidence_store.get("page_summary", "p3", "v1")["evidence_refs"] == ["cap-3"]

    asyncio.run(scenario())

    # スナップショットは純粋な JSON 互換辞書（NaN なし・秘密なし）
    snap = runtime.snapshot()
    serialized = json.dumps(snap, allow_nan=False)
    assert snap["usage"]["global"]["elapsed_seconds"] == pytest.approx(8.0)
    assert snap["counters"]["succeeded"] == 2
    assert snap["counters"]["omitted"] == 1
    assert "queue" in snap and "limits" in snap and "results" in snap
    assert serialized


# ── 4. 同時 dispatch の予算予約競合・精算・解放フィクスチャ ──────────────

def test_pure_reservation_aggregation_and_evaluate_budget():
    reservations = (
        BudgetReservation("r1", "job-1", "openai", "m1", 20, 80, 0.02, 2.0, 100.0),
        BudgetReservation("r2", "job-2", "openai", "m2", 10, 40, 0.01, 1.0, 100.0),
    )
    g_res = aggregate_reservations(reservations)
    m1_res = aggregate_reservations(reservations, model="m1")
    assert g_res.requests == 2 and g_res.total_tokens == 150
    assert g_res.cost_usd == pytest.approx(0.03) and g_res.elapsed_seconds == pytest.approx(3.0)
    assert m1_res.requests == 1 and m1_res.total_tokens == 100

    cfg = LLMRuntimeConfig(
        max_total_tokens=200,
        max_cost_usd=0.04,
        max_total_time_seconds=4.0,
        default_input_cost_per_1k=0.1,
        default_output_cost_per_1k=0.1,
    )
    # 予約分と合算すると時間上限 (3.0 + 2.0 > 4.0) に達するため拒否される
    d_time = evaluate_budget(
        config=cfg, is_background=True, provider="openai", model="m1",
        estimated_input_tokens=10, estimated_output_tokens=10,
        estimated_elapsed_seconds=2.0,
        global_usage=UsageTotals(), model_usage=UsageTotals(),
        global_reserved=g_res, model_reserved=m1_res,
        global_recent_timestamps=(), model_recent_timestamps=(), now=100.0,
    )
    assert not d_time.allowed and d_time.reason == "time_budget_exceeded"


@pytest.mark.parametrize(
    ("dimension", "scope", "expected_reason", "release_mode"),
    [
        ("cost", "global", "cost_budget_exceeded", "cancel"),
        ("cost", "model", "model_cost_budget_exceeded", "transient"),
        ("tokens", "global", "token_budget_exceeded", "blocked"),
        ("tokens", "model", "model_token_budget_exceeded", "cancel"),
        ("time", "global", "time_budget_exceeded", "timeout"),
        ("time", "model", "model_time_budget_exceeded", "transient"),
        ("rate", "global", "rate_limit_exceeded", "cancel"),
        ("rate", "model", "model_rate_limit_exceeded", "blocked"),
    ],
)
def test_fixture_concurrent_dispatch_atomic_budget_reservation_and_release(
    tmp_path, dimension, scope, expected_reason, release_mode,
):
    """予算が N=2 件分のとき N+3=5 件を同時 dispatch しても送信は 2 件以下、解放後に再び使える。"""
    clock = FakeClock(start=2000.0)
    pg = _make_pg(
        tmp_path,
        provider="openai",
        openai_model="m-race",
        role_models={"page_analysis": "m-race"},
        send_policy="external_explicit",
        allow_external_llm=True,
        openai_api_key="sk-fake-race-key-1234567890",
    )

    # 各ジョブ見積り: prompt 80 文字 (20 tok) + max_tokens 80 = 100 tok, 単価 $0.20/1k -> $0.02, 時間 2.0s
    mb_kwargs: dict[str, Any] = {"input_cost_per_1k": 0.2, "output_cost_per_1k": 0.2}
    cfg_kwargs: dict[str, Any] = {
        "max_concurrency": 5,
        "background_concurrency": 5,
        "max_retries": 0,
        "estimated_request_seconds": 2.0,
        "default_timeout_seconds": 10.0,
        "max_requests_per_minute": 100,
        "max_total_tokens": 100_000,
        "max_cost_usd": 10.0,
        "max_total_time_seconds": 100.0,
    }
    if dimension == "cost":
        if scope == "global":
            cfg_kwargs["max_cost_usd"] = 0.04  # N=2 件分 (2 * 0.02)
        else:
            mb_kwargs["max_cost_usd"] = 0.04
    elif dimension == "tokens":
        if scope == "global":
            cfg_kwargs["max_total_tokens"] = 200  # N=2 件分 (2 * 100)
        else:
            mb_kwargs["max_total_tokens"] = 200
    elif dimension == "time":
        if scope == "global":
            cfg_kwargs["max_total_time_seconds"] = 4.0  # N=2 件分 (2 * 2.0)
        else:
            mb_kwargs["max_total_time_seconds"] = 4.0
    elif dimension == "rate":
        if scope == "global":
            cfg_kwargs["max_requests_per_minute"] = 2  # N=2 件分
        else:
            mb_kwargs["max_requests_per_minute"] = 2

    cfg = LLMRuntimeConfig(
        **cfg_kwargs,
        model_budgets=(("m-race", ModelBudget(**mb_kwargs)),),
    )

    sent_prompts: list[str] = []
    two_in_flight = asyncio.Event()
    gate = asyncio.Event()

    async def fake_complete(_pg, prompt, **kwargs):
        idx = len(sent_prompts)
        sent_prompts.append(prompt)
        if len(sent_prompts) == 2:
            two_in_flight.set()
        if idx == 0 and release_mode == "timeout":
            await asyncio.sleep(5.0)
            return '{"summary": "late", "hypotheses": ["h"]}', "ok"
        if idx < 2:
            await gate.wait()
        if idx == 0:
            if release_mode == "transient":
                return None, "transient"
            if release_mode == "blocked":
                return None, "blocked"
        # 実績は予約より小さい（応答 10 tok, 経過 0.5s）
        clock.advance(0.5)
        return '{"summary": "OK", "hypotheses": ["h"]}', "ok"

    runtime = LLMAnalysisRuntime(pg, config=cfg, clock=clock, sleeper=clock.sleep, complete_fn=fake_complete)

    async def scenario():
        # N+3 = 5 件を同時に投入して一斉 dispatch
        subs = [
            runtime.submit(AnalysisJobSpec(
                kind=JobKind.PAGE_SUMMARY,
                subject_id=f"p-{i}",
                subject_version="v1",
                prompt=f"P{i}-" + ("A" * 77),
                max_tokens=80,
                timeout_seconds=(0.02 if (i == 0 and release_mode == "timeout") else 10.0),
                evidence_refs=(f"cap-{i}",),
            ))
            for i in range(5)
        ]
        assert all(s.accepted for s in subs)

        runtime.dispatch_available()
        await asyncio.wait_for(two_in_flight.wait(), timeout=2.0)
        # 残り 3 件のタスクが予算予約チェックで即座に省略/保留されるまで 1 tick 進める
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        # 上限 N=2 を超えて送信されていないこと
        assert len(sent_prompts) == 2
        overflow_records = [runtime.get_job_result(s.job_id) for s in subs[2:]]
        assert all(rec is not None and rec.reason == expected_reason for rec in overflow_records)

        # 実行中スナップショットに予約が反映されていること
        mid_snap = runtime.snapshot()
        assert mid_snap["usage"]["reserved_global"]["requests"] == 2
        assert mid_snap["usage"]["reserved_by_model"]["m-race"]["requests"] == 2

        # 1 件目を cancel / transient / blocked / timeout で解放させる
        if release_mode == "cancel":
            assert runtime.cancel(subs[0].job_id, reason="operator_cancel").accepted is True
            # cancel 直後に同期で予約が 1 件分減っていること
            assert runtime.snapshot()["usage"]["reserved_global"]["requests"] == 1
        gate.set()
        await runtime.drain()

        # 全完了後、予約リークが 0 であること
        end_snap = runtime.snapshot()
        assert end_snap["usage"]["reserved_global"]["requests"] == 0
        assert end_snap["usage"]["reserved_by_model"] == {}

        # 1 件目が解放されたので残予算が 1 件分あり、新規ジョブ（または rate の再投入）が通ること
        if dimension == "rate":
            retried = runtime.retry_deferred(reasons=(expected_reason,))
            assert len(retried) == 3
            await runtime.drain()
            # 1 件成功済み + 解放枠 1 件分 = 合計 2 件成功（3 件目以降は再び rate_limit_exceeded）
            assert len(sent_prompts) == 3
            assert runtime.snapshot()["counters"]["succeeded"] == 2
        else:
            recovery = runtime.submit(AnalysisJobSpec(
                kind=JobKind.PAGE_SUMMARY,
                subject_id="p-recovered",
                subject_version="v1",
                prompt="R-" + ("B" * 78),
                max_tokens=80,
                evidence_refs=("cap-rec",),
            ))
            assert recovery.accepted is True
            await runtime.drain()
            rec_res = runtime.get_job_result(recovery.job_id)
            assert rec_res is not None and rec_res.status == "succeeded"
            assert len(sent_prompts) == 3

    asyncio.run(scenario())


def test_fixture_settlement_frees_surplus_and_cancel_cannot_be_overwritten_post_await(tmp_path):
    """実績精算で余剰予約が戻ること、および await 中の cancel 後に完了結果で上書きされないことを検証。"""
    clock = FakeClock(start=3000.0)
    pg = _make_pg(
        tmp_path,
        provider="openai",
        openai_model="m-surplus",
        role_models={"page_analysis": "m-surplus"},
        send_policy="external_explicit",
        allow_external_llm=True,
        openai_api_key="sk-fake-surplus-key-1234567890",
    )

    # 予約は 20+80=100 tok ($0.02)。2 件同時には入らない上限 (150 tok / $0.03) だが、
    # 1 件目の実績が 20+10=30 tok ($0.006) で精算されれば余剰が戻り、2 件目が直後に成功できる。
    cfg = LLMRuntimeConfig(
        max_concurrency=2,
        background_concurrency=2,
        max_total_tokens=150,
        max_cost_usd=0.03,
        max_total_time_seconds=10.0,
        estimated_request_seconds=1.0,
        model_budgets=(("m-surplus", ModelBudget(input_cost_per_1k=0.2, output_cost_per_1k=0.2)),),
    )

    started = asyncio.Event()
    proceed = asyncio.Event()

    async def fake_complete(_pg, prompt, **kwargs):
        if "SWALLOW_CANCEL" in prompt:
            started.set()
            try:
                await proceed.wait()
            except asyncio.CancelledError:
                # 仮に下位実装がキャンセルを握りつぶして ok を返しても、runtime 側が上書きしないこと
                return '{"summary": "Stale ok", "hypotheses": ["h"]}', "ok"
        clock.advance(0.1)
        return '{"summary": "Short", "hypotheses": ["h"]}', "ok"

    runtime = LLMAnalysisRuntime(pg, config=cfg, clock=clock, sleeper=clock.sleep, complete_fn=fake_complete)

    async def scenario():
        # 1. 精算余剰の解放確認
        s1 = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p-surplus-1", subject_version="v1",
            prompt="S1-" + ("A" * 77), max_tokens=80, evidence_refs=("cap-1",),
        ))
        await runtime.drain()
        r1 = runtime.get_job_result(s1.job_id)
        assert r1 is not None and r1.status == "succeeded"
        assert r1.input_tokens + r1.output_tokens < 50

        s2 = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p-surplus-2", subject_version="v1",
            prompt="S2-" + ("B" * 77), max_tokens=80, evidence_refs=("cap-2",),
        ))
        await runtime.drain()
        r2 = runtime.get_job_result(s2.job_id)
        assert r2 is not None and r2.status == "succeeded"

        # 2. await 中に cancel されたジョブは、仮に下位が ok を返しても CANCELLED を維持し予約リーク 0
        # 2 件分確定済みのため上限に余裕を持たせて検証
        runtime.reconfigure(config=LLMRuntimeConfig(
            max_concurrency=2, background_concurrency=2,
            max_total_tokens=1000, max_cost_usd=1.0,
            model_budgets=(("m-surplus", ModelBudget(input_cost_per_1k=0.2, output_cost_per_1k=0.2)),),
        ))
        sc = runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id="p-cancel-race", subject_version="v1",
            prompt="SWALLOW_CANCEL " + ("C" * 60), max_tokens=80, evidence_refs=("cap-c",),
        ))
        runtime.dispatch_available()
        await asyncio.wait_for(started.wait(), timeout=2.0)
        assert runtime.cancel(sc.job_id, reason="user_abort").accepted is True
        proceed.set()
        await runtime.drain()

        assert runtime.queue.get(sc.job_id).state is JobState.CANCELLED
        assert runtime.get_job_result(sc.job_id).status == "cancelled"
        assert runtime.get_job_result(sc.job_id).reason == "user_abort"
        snap = runtime.snapshot()
        assert snap["counters"]["succeeded"] == 2
        assert snap["counters"]["cancelled"] == 1
        assert snap["usage"]["reserved_global"]["requests"] == 0

    asyncio.run(scenario())
