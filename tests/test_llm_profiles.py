"""LLM 接続プロファイル（wscan/llm_profiles.py）と実行時配線のテスト。"""
from __future__ import annotations

from dataclasses import FrozenInstanceError
import json
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from wscan import llm_client
from wscan.adaptive_payload import AdaptivePayloadEngine
from wscan.attack_planner import AttackPlanner
from wscan.llm_profiles import (
    ConfigSnapshot,
    EffectiveLLM,
    STANDARD_ROLES,
    build_config_snapshot,
    resolve_role,
)
from wscan.monitor import MonitorServer
from wscan.payload_gen import PayloadGenerator


# ---------------------------------------------------------------------------
# 1. 純粋モジュール wscan/llm_profiles.py の単体テスト
# ---------------------------------------------------------------------------

def test_backward_compat_no_connections_minimal_and_empty(monkeypatch):
    monkeypatch.delenv("WSCAN_LLM_BASE_URL", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)

    # 空 / None の config でも安全に既定の legacy default プロファイルを作る
    for raw in (None, {}):
        snap = build_config_snapshot(raw)
        assert isinstance(snap, ConfigSnapshot)
        assert snap.warnings == ()
        eff = snap.resolve_role("planner")
        assert eff.provider == "ollama"
        assert eff.connection_id == "default"
        assert eff.model == "llama3"
        assert eff.base_url == "http://localhost:11434"
        assert eff.source == "legacy"

    # 最小 config（connections 無し）
    snap_min = build_config_snapshot({
        "provider": "openai_compatible",
        "openai_base_url": "http://127.0.0.1:8080/v1",
        "openai_model": "local-coder",
    })
    eff = snap_min.resolve_role("payload")
    assert eff.provider == "openai"  # canonical_provider で正規化
    assert eff.base_url == "http://127.0.0.1:8080/v1"
    assert eff.model == "local-coder"
    assert eff.connection_id == "default"
    assert eff.source == "legacy"


def test_invalid_entries_and_duplicate_ids_produce_warnings():
    snap = build_config_snapshot({
        "provider": "ollama",
        "connections": [
            "not-a-dict",
            {"provider": "ollama"},  # id 欠落
            {"id": "bad_prov", "provider": "unknown_llm"},
            {"id": "dup", "provider": "openai_compatible", "base_url": "http://127.0.0.1:8001/v1", "model": "first-model"},
            {"id": "dup", "provider": "openai_compatible", "base_url": "http://127.0.0.1:8002/v1", "model": "second-model"},
            {"id": "cl_warn", "provider": "claude", "api_key_env": "CUSTOM_KEY", "model": "claude-sonnet"},
            {"id": "disabled_conn", "provider": "ollama", "enabled": False, "model": "off-model"},
        ],
        "role_connections": {
            "planner": "dup",
            "triage": "disabled_conn",
            "report": "missing_id",
        },
    })
    # 重複 id は先頭のみ採用
    eff_planner = snap.resolve_role("planner")
    assert eff_planner.connection_id == "dup"
    assert eff_planner.model == "first-model"
    assert eff_planner.base_url == "http://127.0.0.1:8001/v1"
    assert eff_planner.source == "role"

    # claude の api_key_env は無視され ANTHROPIC_API_KEY が使われる
    cl_conn = snap.get_connection("cl_warn")
    assert cl_conn is not None
    assert cl_conn.api_key_env == "ANTHROPIC_API_KEY"

    # 無効・未定義の接続を参照した役割は default へフォールバック
    assert snap.resolve_role("triage").connection_id == "default"
    assert snap.resolve_role("report").connection_id == "default"

    # 警告が理由付きで返る
    joined = "\n".join(snap.warnings)
    assert "重複" in joined
    assert "不正な provider" in joined
    assert "api_key_env" in joined
    assert "disabled_conn" in joined
    assert "missing_id" in joined


def test_role_resolution_priority_and_sources(monkeypatch):
    monkeypatch.setenv("WSCAN_LLM_BASE_URL", "http://127.0.0.1:9999/v1")

    # 1) env 由来の default (openai_compatible で base_url 未指定)
    snap_env = build_config_snapshot({"provider": "openai_compatible", "openai_model": "env-model"})
    eff_env = snap_env.resolve_role("report")
    assert eff_env.source == "env"
    assert eff_env.base_url == "http://127.0.0.1:9999/v1"

    # 2) 明示 default 接続 + role_models + role_connections の優先順
    snap = build_config_snapshot({
        "connections": [
            {"id": "default", "provider": "ollama", "base_url": "http://127.0.0.1:11434", "model": "llama3"},
            {"id": "fast", "provider": "openai_compatible", "base_url": "http://127.0.0.1:8001/v1", "model": "fast-1"},
        ],
        "models": {
            "planner": "override-ignored-by-conn-model",
            "payload": "role-model-only",
        },
        "role_connections": {
            "planner": "fast",
        },
    })
    # role_connections が最優先
    p = resolve_role(snap, "planner")
    assert p == EffectiveLLM(
        provider="openai",
        base_url="http://127.0.0.1:8001/v1",
        model="fast-1",
        api_key_env="WSCAN_LLM_API_KEY",
        connection_id="fast",
        source="role",
    )
    # 次点: 既存 role_models（モデルのみ上書き、接続は default）
    pl = snap.resolve_role("payload")
    assert pl.connection_id == "default"
    assert pl.provider == "ollama"
    assert pl.model == "role-model-only"
    assert pl.source == "role"
    # それ以外: 明示 default 接続
    rp = snap.resolve_role("report")
    assert rp.connection_id == "default"
    assert rp.model == "llama3"
    assert rp.source == "default"


def test_config_snapshot_is_frozen_and_contains_no_api_key_values(monkeypatch):
    secret_a = "sk-secret-value-alpha-9999"
    secret_b = "sk-ant-secret-beta-8888"
    monkeypatch.setenv("CUSTOM_OPENAI_KEY", secret_a)
    monkeypatch.setenv("ANTHROPIC_API_KEY", secret_b)

    snap = build_config_snapshot({
        "connections": [
            {
                "id": "conn_a",
                "provider": "openai_compatible",
                "base_url": "http://127.0.0.1:8001/v1",
                "model": "m-a",
                "api_key_env": "CUSTOM_OPENAI_KEY",
            },
            {
                "id": "conn_b",
                "provider": "claude",
                "model": "claude-haiku-4-5-20251001",
            },
        ],
        "role_connections": {"planner": "conn_a", "report": "conn_b"},
    })

    with pytest.raises(FrozenInstanceError):
        snap.default_connection_id = "other"  # type: ignore[misc]

    # repr / public dict のどこにも API キー値が含まれない
    serialized = repr(snap) + json.dumps(snap.to_public_dict(), ensure_ascii=False)
    assert secret_a not in serialized
    assert secret_b not in serialized
    assert snap.resolve_role("planner").api_key_env == "CUSTOM_OPENAI_KEY"
    assert snap.resolve_role("report").api_key_env == "ANTHROPIC_API_KEY"


# ---------------------------------------------------------------------------
# 2. 実行時配線のテスト (httpx モック)
# ---------------------------------------------------------------------------

def _make_multi_conn_pg(
    monkeypatch,
    *,
    connections: list[dict],
    role_connections: dict[str, str],
    send_policy: str = "local_only",
    allow_external_llm: bool = False,
    allowed_llm_endpoints: list[str] | None = None,
) -> PayloadGenerator:
    monkeypatch.setenv("KEY_CONN_X", "sk-key-x-1234")
    monkeypatch.setenv("KEY_CONN_Y", "sk-key-y-5678")
    return PayloadGenerator(
        provider="ollama",
        ollama_url="http://127.0.0.1:11434",
        llm_connections=connections,
        role_connections=role_connections,
        llm_send_policy=send_policy,
        allow_external_llm=allow_external_llm,
        allowed_llm_endpoints=allowed_llm_endpoints or [],
        llm_max_retries=0,
    )


@pytest.mark.asyncio
async def test_wiring_routes_roles_to_respective_connections_and_isolates_permanent_failure(monkeypatch):
    """役割 A→接続 X、役割 B→接続 Y が正しい URL/モデル/キーへ飛び、X の 404 が Y を倒さない。"""
    pg = _make_multi_conn_pg(
        monkeypatch,
        connections=[
            {
                "id": "conn_x",
                "provider": "openai_compatible",
                "base_url": "http://127.0.0.1:8101/v1",
                "model": "model-x",
                "api_key_env": "KEY_CONN_X",
            },
            {
                "id": "conn_y",
                "provider": "openai_compatible",
                "base_url": "http://127.0.0.1:8102/v1",
                "model": "model-y",
                "api_key_env": "KEY_CONN_Y",
            },
        ],
        role_connections={"planner": "conn_x", "payload": "conn_y"},
    )

    recorded: list[tuple[str, str, str]] = []
    fail_x = False

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        recorded.append((str(request.url), body.get("model", ""), request.headers.get("authorization", "")))
        if "8101" in str(request.url) and fail_x:
            return httpx.Response(404, json={"error": "model not found"})
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok-reply"}}]})

    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda *a, **kw: orig_async_client(transport=transport, timeout=kw.get("timeout", 5.0)),
    )

    # 1) 両役割とも正しい接続・モデル・キーへ到達
    with pg.use_role("planner"):
        txt_a, st_a = await llm_client.complete_text(pg, "hello planner", return_status=True)
    with pg.use_role("payload"):
        txt_b, st_b = await llm_client.complete_text(pg, "hello payload", return_status=True)

    assert (txt_a, st_a) == ("ok-reply", "ok")
    assert (txt_b, st_b) == ("ok-reply", "ok")
    assert recorded[0] == ("http://127.0.0.1:8101/v1/chat/completions", "model-x", "Bearer sk-key-x-1234")
    assert recorded[1] == ("http://127.0.0.1:8102/v1/chat/completions", "model-y", "Bearer sk-key-y-5678")

    # 2) planner (conn_x) が 404 permanent を返しても、payload (conn_y) の可用性は倒れない
    fail_x = True
    with pg.use_role("planner"):
        _, st_fail = await llm_client.complete_text(pg, "planner again", return_status=True)
        # 2 回目は鍵単位 short-circuit で実送信されない
        _, st_short = await llm_client.complete_text(pg, "planner third", return_status=True)
    assert st_fail == "permanent"
    assert st_short == "unavailable"
    assert len(recorded) == 3  # 3 回目は未送信

    # payload (conn_y) は引き続き成功する
    with pg.use_role("payload"):
        txt_b2, st_b2 = await llm_client.complete_text(pg, "payload still works", return_status=True)
    assert (txt_b2, st_b2) == ("ok-reply", "ok")
    assert len(recorded) == 4


@pytest.mark.asyncio
async def test_wiring_egress_policy_blocks_disallowed_role_connection_before_send(monkeypatch):
    """default 接続が許可されていても、許可外エンドポイントの役割接続は送信前に fail-closed で拒否される。"""
    pg = _make_multi_conn_pg(
        monkeypatch,
        connections=[
            {
                "id": "default",
                "provider": "openai_compatible",
                "base_url": "http://127.0.0.1:8201/v1",
                "model": "local-ok",
                "api_key_env": "KEY_CONN_X",
            },
            {
                "id": "ext_blocked",
                "provider": "openai_compatible",
                "base_url": "https://disallowed.example.com/v1",
                "model": "ext-model",
                "api_key_env": "KEY_CONN_Y",
            },
        ],
        role_connections={"planner": "ext_blocked", "payload": "default"},
        send_policy="local_only",
        allow_external_llm=False,
    )

    sent_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_urls.append(str(request.url))
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda *a, **kw: orig_async_client(transport=transport, timeout=kw.get("timeout", 5.0)),
    )

    # default (local) は許可
    with pg.use_role("payload"):
        txt, st = await llm_client.complete_text(pg, "local prompt", return_status=True)
    assert (txt, st) == ("ok", "ok")
    assert len(sent_urls) == 1

    # planner (external) は local_only により送信前に拒否（httpx は呼ばれない）
    with pg.use_role("planner"):
        txt2, st2 = await llm_client.complete_text(pg, "external prompt", return_status=True)
    assert txt2 is None
    assert st2 == "unavailable"
    assert len(sent_urls) == 1  # 一切送信されていない


@pytest.mark.asyncio
async def test_streaming_paths_planner_and_mutate_use_resolved_role_connection(monkeypatch):
    """自前 streaming 経路（AttackPlanner._llm_plan / AdaptivePayloadEngine.mutate_payload）も同じ接続解決と送信境界を使う。"""
    pg = _make_multi_conn_pg(
        monkeypatch,
        connections=[
            {
                "id": "planner_conn",
                "provider": "openai_compatible",
                "base_url": "http://127.0.0.1:8301/v1",
                "model": "planner-stream-model",
                "api_key_env": "KEY_CONN_X",
            },
            {
                "id": "adaptive_conn",
                "provider": "openai_compatible",
                "base_url": "http://127.0.0.1:8302/v1",
                "model": "adaptive-stream-model",
                "api_key_env": "KEY_CONN_Y",
            },
        ],
        role_connections={"planner": "planner_conn", "adaptive": "adaptive_conn"},
        send_policy="local_only",
    )

    seen: list[tuple[str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen.append((str(request.url), body.get("model", ""), request.headers.get("authorization", "")))
        if "8301" in str(request.url):
            plan_json = json.dumps({
                "page_purpose": "search",
                "fields": [{
                    "name": "q",
                    "form_index": 0,
                    "is_url_param": True,
                    "risk_score": 8,
                    "priority_checks": ["xss"],
                    "rationale": "reflected",
                }],
            })
            sse = f"data: {json.dumps({'choices': [{'delta': {'content': plan_json}}]})}\n\ndata: [DONE]\n\n"
            return httpx.Response(200, content=sse.encode("utf-8"))
        mutate_body = json.dumps({'choices': [{'delta': {'content': '<payloads>\n<svg/onload=1>\n</payloads>'}}]})
        sse = f"data: {mutate_body}\n\ndata: [DONE]\n\n"
        return httpx.Response(200, content=sse.encode("utf-8"))

    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda *a, **kw: orig_async_client(transport=transport, timeout=kw.get("timeout", 5.0)),
    )

    planner = AttackPlanner(pg, enabled_checks=["xss"])
    plan = await planner.analyze_page("http://target.test/search", "<html></html>", [], ["q"])
    assert plan.planned_by == "llm"

    adaptive = AdaptivePayloadEngine(pg)
    mutated = await adaptive.mutate_payload("xss", ["<script>alert(1)</script>"], field_name="q", url="http://target.test/search")
    assert "<svg/onload=1>" in mutated

    assert seen[0] == ("http://127.0.0.1:8301/v1/chat/completions", "planner-stream-model", "Bearer sk-key-x-1234")
    assert seen[1] == ("http://127.0.0.1:8302/v1/chat/completions", "adaptive-stream-model", "Bearer sk-key-y-5678")


def test_monitor_defaults_api_exposes_effective_roles_without_secrets(monkeypatch):
    """/api/config/defaults が役割別実効値を返し、API キー値や env 値を一切含めない。"""
    secret = "sk-top-secret-api-key-0001"
    monkeypatch.setenv("CUSTOM_PROFILE_KEY", secret)
    mon = MonitorServer()
    mon.llm_cfg = {
        "provider": "ollama",
        "ollama_model": "llama3",
        "connections": [
            {
                "id": "fast",
                "provider": "openai_compatible",
                "base_url": "http://127.0.0.1:8001/v1",
                "model": "fast-model",
                "api_key_env": "CUSTOM_PROFILE_KEY",
            }
        ],
        "role_connections": {"planner": "fast"},
    }
    client = TestClient(mon.app)
    resp = client.get("/api/config/defaults")
    assert resp.status_code == 200
    body = resp.json()
    roles = body.get("llm_effective_roles")
    assert isinstance(roles, list)
    assert [r["role"] for r in roles] == list(STANDARD_ROLES)
    planner_row = next(r for r in roles if r["role"] == "planner")
    assert planner_row == {
        "role": "planner",
        "connection_id": "fast",
        "provider": "openai",
        "model": "fast-model",
        "source": "role",
    }
    raw_text = resp.text
    assert secret not in raw_text
    assert "api_key_env" not in raw_text

    # /api/config/defaults の応答に url を足してそのまま /api/v1/scan へ渡しても、
    # 派生表示用キーはスキャン設定として取り込まれない。
    scan_payload = dict(body)
    scan_payload["url"] = "http://127.0.0.1:8000"
    scan_payload["llm_profile_warnings"] = ["dummy-warning"]
    scan_resp = client.post("/api/v1/scan", json={"config": scan_payload})
    assert scan_resp.status_code == 200
    assert "llm_effective_roles" not in mon.scan_request_data
    assert "llm_profile_warnings" not in mon.scan_request_data


# ---------------------------------------------------------------------------
# 3. レビュー指摘（M1〜M4・L4）の回帰テスト
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_m1_adaptive_and_report_availability_gate_uses_role_connection(monkeypatch):
    """M1: default が許可リスト外でも、許可済み接続に割り当てた adaptive / report のゲートは True。"""
    pg = _make_multi_conn_pg(
        monkeypatch,
        connections=[
            {
                "id": "allowed_ext",
                "provider": "openai_compatible",
                "base_url": "https://allowed-ext.example.com/v1",
                "model": "cloud-model",
                "api_key_env": "KEY_CONN_X",
            }
        ],
        role_connections={"adaptive": "allowed_ext", "report": "allowed_ext"},
        send_policy="external_explicit",
        allow_external_llm=True,
        allowed_llm_endpoints=["https://allowed-ext.example.com/v1"],
    )
    # role 外（default = http://127.0.0.1:11434）は allowlist 外のため False
    assert await pg._check_llm_available() is False
    # use_role 内では adaptive / report の接続を評価し、キャッシュ汚染されず True
    with pg.use_role("adaptive"):
        assert await pg._check_llm_available() is True
    with pg.use_role("report"):
        assert await pg._check_llm_available() is True
    # 再度 default を確認しても False のまま（接続単位キャッシュ分離）
    assert await pg._check_llm_available() is False


@pytest.mark.asyncio
async def test_m2_triage_and_shared_builder_wire_role_connections(monkeypatch):
    """M2: 共通ビルダーと TriageEngine で triage 役割の接続割当が実際に効く。"""
    from wscan.payload_gen import build_payload_generator_from_cfg
    from wscan.triage import FieldRisk, TriageEngine

    monkeypatch.setenv("KEY_TRIAGE", "sk-triage-key-9999")
    conns = [
        {
            "id": "triage_conn",
            "provider": "openai_compatible",
            "base_url": "http://127.0.0.1:8601/v1",
            "model": "triage-model-1",
            "api_key_env": "KEY_TRIAGE",
        }
    ]
    role_conns = {"triage": "triage_conn"}

    # 共通ビルダーが provider="none" でも role_connections ありなら None にせず構築する
    built = build_payload_generator_from_cfg(
        {"provider": "none", "connections": conns, "role_connections": role_conns},
        allow_none_provider=False,
    )
    assert built is not None
    with built.use_role("triage"):
        assert built.provider == "openai"
        assert built.openai_base_url == "http://127.0.0.1:8601/v1"
        assert built.openai_model == "triage-model-1"

    # TriageEngine._llm_analyse が triage_conn の URL/モデル/キーへ送信する
    recorded: list[tuple[str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        recorded.append((str(request.url), body.get("model", ""), request.headers.get("authorization", "")))
        return httpx.Response(200, json={"choices": [{"message": {"content": "triage-ok"}}]})

    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda *a, **kw: orig_async_client(transport=transport, timeout=kw.get("timeout", 5.0)),
    )

    eng = TriageEngine(
        url="http://target.test",
        llm_provider="none",
        llm_connections=conns,
        role_connections=role_conns,
        llm_send_policy="local_only",
    )
    eng.report.field_risks.append(
        FieldRisk(
            url="http://target.test/search",
            field_name="q",
            field_type="text",
            form_action="http://target.test/search",
            likely_vulns=["xss"],
            risk_level="high",
            payloads={},
        )
    )
    insights = await eng._llm_analyse()
    assert insights == "triage-ok"
    assert recorded == [("http://127.0.0.1:8601/v1/chat/completions", "triage-model-1", "Bearer sk-triage-key-9999")]


@pytest.mark.asyncio
async def test_m3_llm_runtime_resolves_provider_inside_role_context(monkeypatch):
    """M3: default が none でも役割接続が有効なら llm_runtime が llm_disabled で省略せず実行する。"""
    from wscan.llm_runtime import AnalysisJobSpec, LLMAnalysisRuntime

    monkeypatch.setenv("KEY_REPORT", "sk-report-key-7777")
    pg = PayloadGenerator(
        provider="none",
        llm_connections=[
            {
                "id": "rep_conn",
                "provider": "openai_compatible",
                "base_url": "http://127.0.0.1:8701/v1",
                "model": "report-model-1",
                "api_key_env": "KEY_REPORT",
            }
        ],
        role_connections={"report": "rep_conn"},
        llm_send_policy="local_only",
        llm_max_retries=0,
    )

    recorded: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        recorded.append((str(request.url), body.get("model", "")))
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"answer": "runtime-ok"}'}}]})

    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda *a, **kw: orig_async_client(transport=transport, timeout=kw.get("timeout", 5.0)),
    )

    rt = LLMAnalysisRuntime(pg=pg)
    await rt.start()
    try:
        sub = rt.submit(
            AnalysisJobSpec(
                kind="report_summary",
                subject_id="sub-1",
                subject_version="v1",
                prompt="summarize findings",
                role="report",
            )
        )
        assert sub.accepted and sub.job_id
        rec = await rt.wait_for_job(sub.job_id, timeout=5.0)
        assert rec is not None
        assert rec.status == "succeeded"
        assert rec.provider == "openai"
        assert rec.model == "report-model-1"
        assert recorded == [("http://127.0.0.1:8701/v1/chat/completions", "report-model-1")]
    finally:
        await rt.stop(cancel_running=True)


@pytest.mark.asyncio
async def test_m4_streaming_egress_policy_blocks_external_role_under_local_only(monkeypatch):
    """M4: streaming 経路（planner / mutate）でも local_only により役割の外部接続は送信前に拒否される。"""
    pg = _make_multi_conn_pg(
        monkeypatch,
        connections=[
            {
                "id": "default",
                "provider": "openai_compatible",
                "base_url": "http://127.0.0.1:8310/v1",
                "model": "local-ok",
                "api_key_env": "KEY_CONN_X",
            },
            {
                "id": "ext_denied",
                "provider": "openai_compatible",
                "base_url": "https://disallowed-stream.example.com/v1",
                "model": "ext-model",
                "api_key_env": "KEY_CONN_Y",
            },
        ],
        role_connections={"planner": "ext_denied", "adaptive": "ext_denied"},
        send_policy="local_only",
        allow_external_llm=False,
    )

    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(200, json={"choices": [{"message": {"content": "should-not-send"}}]})

    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda *a, **kw: orig_async_client(transport=transport, timeout=kw.get("timeout", 5.0)),
    )

    planner = AttackPlanner(pg, enabled_checks=["xss"])
    plan = await planner.analyze_page("http://target.test/search", "<html></html>", [], ["q"])
    assert plan.planned_by == "heuristic"

    adaptive = AdaptivePayloadEngine(pg)
    mutated = await adaptive.mutate_payload("xss", ["<script>alert(1)</script>"], field_name="q", url="http://target.test/search")
    assert mutated == []
    assert sent == []  # 送信前に fail-closed で遮断されている


@pytest.mark.asyncio
async def test_m4_same_model_different_base_url_isolates_availability(monkeypatch):
    """M4: 同一モデル名でも base URL が別なら、一方の permanent(404) が他方を倒さない。"""
    pg = _make_multi_conn_pg(
        monkeypatch,
        connections=[
            {
                "id": "proxy_a",
                "provider": "openai_compatible",
                "base_url": "http://127.0.0.1:8401/v1",
                "model": "gpt-4o-mini",
                "api_key_env": "KEY_CONN_X",
            },
            {
                "id": "proxy_b",
                "provider": "openai_compatible",
                "base_url": "http://127.0.0.1:8402/v1",
                "model": "gpt-4o-mini",
                "api_key_env": "KEY_CONN_Y",
            },
        ],
        role_connections={"planner": "proxy_a", "payload": "proxy_b"},
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if "8401" in str(request.url):
            return httpx.Response(404, json={"error": "not found"})
        return httpx.Response(200, json={"choices": [{"message": {"content": "proxy-b-ok"}}]})

    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda *a, **kw: orig_async_client(transport=transport, timeout=kw.get("timeout", 5.0)),
    )

    with pg.use_role("planner"):
        _, st_a = await llm_client.complete_text(pg, "p1", return_status=True)
    assert st_a == "permanent"

    with pg.use_role("payload"):
        txt_b, st_b = await llm_client.complete_text(pg, "p2", return_status=True)
    assert (txt_b, st_b) == ("proxy-b-ok", "ok")


@pytest.mark.asyncio
async def test_m4_allowed_endpoints_allowlist_and_generate_role_routing(monkeypatch):
    """M4: allowed_llm_endpoints に default のみある場合、別接続は拒否され、generate() は payload 役割接続を使う。"""
    pg = _make_multi_conn_pg(
        monkeypatch,
        connections=[
            {
                "id": "default",
                "provider": "openai_compatible",
                "base_url": "http://127.0.0.1:8501/v1",
                "model": "allowed-model",
                "api_key_env": "KEY_CONN_X",
            },
            {
                "id": "other_ext",
                "provider": "openai_compatible",
                "base_url": "https://not-in-allowlist.example.com/v1",
                "model": "blocked-model",
                "api_key_env": "KEY_CONN_Y",
            },
        ],
        role_connections={"payload": "default", "planner": "other_ext"},
        send_policy="external_explicit",
        allow_external_llm=True,
        allowed_llm_endpoints=["http://127.0.0.1:8501/v1"],
    )
    pg.prompt_templates = {"xss": "Generate XSS payloads for {field_name} at {url}"}
    pg.default_payloads = {"xss": ["<script>alert(1)</script>"]}

    sent_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_urls.append(str(request.url))
        return httpx.Response(200, json={"choices": [{"message": {"content": '["<img src=x onerror=1>"]'}}]})

    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda *a, **kw: orig_async_client(transport=transport, timeout=kw.get("timeout", 5.0)),
    )

    payloads, status = await pg.generate("xss", "q", "http://target.test/search", return_status=True)
    assert status == "ok"
    assert any("onerror=1" in p for p in payloads)
    assert sent_urls == ["http://127.0.0.1:8501/v1/chat/completions"]

    # allowlist 外の planner 接続は送信前に拒否
    with pg.use_role("planner"):
        txt, st = await llm_client.complete_text(pg, "plan", return_status=True)
    assert txt is None
    assert st == "unavailable"
    assert len(sent_urls) == 1


def test_l4_public_warnings_are_redacted_and_length_capped():
    """L4: 公開警告に貼り間違えた API キー等が混じってもマスク・長さ制限される。"""
    leaked = "sk-accidental-paste-secret-1234567890abcdef"
    long_id = "x" * 240
    snap = build_config_snapshot({
        "connections": [
            {"id": leaked, "provider": "unknown_provider"},
            {"id": long_id, "provider": "unknown_provider"},
        ]
    })
    pub_warnings = snap.to_public_dict()["warnings"]
    assert len(pub_warnings) >= 2
    for w in pub_warnings:
        assert leaked not in w
        assert len(w) <= 160


@pytest.mark.asyncio
async def test_h2_triage_preserves_explicit_openai_base_url(monkeypatch):
    """H-2: triage + provider='openai' + 明示 openai_base_url が公式 API へ化けず維持される。"""
    from wscan.triage import FieldRisk, TriageEngine

    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-proxy-key")
    recorded: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded.append(str(request.url))
        return httpx.Response(200, json={"choices": [{"message": {"content": "proxy-ok"}}]})

    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda *a, **kw: orig_async_client(transport=transport, timeout=kw.get("timeout", 5.0)),
    )

    eng = TriageEngine(
        url="http://target.test",
        llm_provider="openai",
        openai_base_url="http://127.0.0.1:8609/v1",
        llm_send_policy="local_only",
    )
    eng.report.field_risks.append(
        FieldRisk(
            url="http://target.test/search",
            field_name="q",
            field_type="text",
            form_action="http://target.test/search",
            likely_vulns=["xss"],
            risk_level="high",
            payloads={},
        )
    )
    insights = await eng._llm_analyse()
    assert insights == "proxy-ok"
    assert recorded == ["http://127.0.0.1:8609/v1/chat/completions"]


@pytest.mark.asyncio
async def test_m1_engine_adaptive_and_report_gates_evaluate_role_connection(monkeypatch, tmp_path):
    """M-1: ScanEngine の adaptive / report ゲート自体が use_role 内で役割接続を評価する。"""
    import asyncio
    import types
    from unittest.mock import AsyncMock, MagicMock
    from wscan.checkpoint import CheckpointState
    from wscan.engine import ScanEngine

    pg = _make_multi_conn_pg(
        monkeypatch,
        connections=[
            {
                "id": "allowed_ext",
                "provider": "openai_compatible",
                "base_url": "https://allowed-ext.example.com/v1",
                "model": "cloud-model",
                "api_key_env": "KEY_CONN_X",
            }
        ],
        role_connections={"adaptive": "allowed_ext", "report": "allowed_ext"},
        send_policy="external_explicit",
        allow_external_llm=True,
        allowed_llm_endpoints=["https://allowed-ext.example.com/v1"],
    )

    # 1) ScanEngine._adaptive_attack_field のゲートが role='adaptive' の接続を評価し True になる
    scanner = types.SimpleNamespace(
        scan_field=AsyncMock(return_value=[]),
        scan_injection_point=AsyncMock(return_value=[]),
    )
    adaptive_gen_mock = AsyncMock(return_value=(["<svg/onload=1>"], "ok"))
    engine = types.SimpleNamespace(
        scanners={"xss": scanner},
        payload_gen=pg,
        all_findings=[],
        wave_errors=[],
        flag_finder=None,
        adaptive_enabled=True,
        _adaptive_llm_available=None,
        _adaptive_llm_availability_lock=asyncio.Lock(),
        adaptive_engine=types.SimpleNamespace(generate=adaptive_gen_mock),
        browser=types.SimpleNamespace(
            page=types.SimpleNamespace(content=AsyncMock(return_value="<html></html>")),
            get_page_source=AsyncMock(return_value="<html></html>"),
        ),
        waf_detector=types.SimpleNamespace(_detected=None),
        completed_fields=0,
        total_fields=1,
        monitor=None,
        _checkpoint_is_done=MagicMock(return_value=False),
        _checkpoint_mark_done=MagicMock(),
        _checkpoint_is_done_ip=MagicMock(return_value=False),
        _checkpoint_mark_done_ip=MagicMock(),
        _record_scan_matrix=MagicMock(),
        _record_finding=MagicMock(),
        _save_checkpoint=MagicMock(return_value=True),
        enable_checkpoint=True,
        checkpoint=CheckpointState(),
        _dialog_wedged_since=lambda since: False,
    )
    engine._adaptive_attack_field = types.MethodType(ScanEngine._adaptive_attack_field, engine)
    engine._injection_point_for = types.MethodType(ScanEngine._injection_point_for, engine)

    await engine._adaptive_attack_field("https://target.test", 0, {"name": "q"}, False, ["xss"], None)
    assert engine._adaptive_llm_available is True
    assert adaptive_gen_mock.await_count == 1

    # 2) ScanEngine._ai_analysis_report のゲートが role='report' の接続を評価し送信まで到達する
    sent_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_urls.append(str(request.url))
        return httpx.Response(200, json={"choices": [{"message": {"content": "report-analysis-ok"}}]})

    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda *a, **kw: orig_async_client(transport=transport, timeout=kw.get("timeout", 5.0)),
    )

    finding = types.SimpleNamespace(
        severity="high",
        check_type="xss",
        url="https://target.test/search",
        field_name="q",
        evidence="reflected <script>",
        payload="<script>alert(1)</script>",
    )
    rep_engine = types.SimpleNamespace(
        payload_gen=pg,
        all_findings=[finding],
        target_url="https://target.test",
        output_dir=tmp_path,
        monitor=None,
        report_lang="ja",
    )
    rep_engine._call_llm_text = types.MethodType(ScanEngine._call_llm_text, rep_engine)
    rep_engine._ai_analysis_report = types.MethodType(ScanEngine._ai_analysis_report, rep_engine)

    analysis = await rep_engine._ai_analysis_report()
    assert "report-analysis-ok" in analysis
    assert sent_urls and set(sent_urls) == {"https://allowed-ext.example.com/v1/chat/completions"}


