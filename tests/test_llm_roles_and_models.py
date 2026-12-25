"""10 役割解決・disabled_roles・役割保存 API・モデル一覧/能力キャッシュ・パラメータ/再試行修正の必須 CI テスト。

純粋関数・MockTransport・TestClient のみ使用（外部ソケット・openai/browser_use 依存なし）。
"""
from __future__ import annotations

import asyncio
import json
import os
import stat
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

import wscan.monitor as monitor_mod
from wscan import llm_cache, llm_client, llm_profiles, llm_settings
from wscan.adaptive_payload import AdaptivePayloadEngine
from wscan.attack_planner import AttackPlanner
from wscan.engine import _adaptive_llm_fixable
from wscan.llm_agent_browser import AgentBrowserScanner
from wscan.llm_jobs import JobKind
from wscan.llm_runtime import AnalysisJobSpec, LLMAnalysisRuntime
from wscan.monitor import MonitorServer
from wscan.payload_gen import PayloadGenerator, baseline_status_requires_resume

pytestmark = pytest.mark.usefixtures("loopback_only")

LOCAL_OAI = "http://127.0.0.1:18080/v1"
LOCAL_OLL = "http://127.0.0.1:18081"
EXT_OAI = "https://api.example.invalid/v1"
DUMMY_KEY = "sk-dummy-roles-secret-998877"
DUMMY_HDR = "hdr-dummy-roles-secret-665544"


def _serve_server(tmp_path: Path, *, yaml_cfg=None, scan_cfg=None) -> MonitorServer:
    srv = MonitorServer(port=0)
    srv.server_configured = {}
    srv.llm_yaml_cfg, srv.llm_cfg = dict(yaml_cfg or {}), dict(yaml_cfg or {})
    srv.default_scan_cfg = {"llm_send_policy": "local_only", "allow_external_llm": False,
                            "allowed_llm_endpoints": [], **(scan_cfg or {})}
    return srv


def _saved_conn(cid="sub", provider="openai_compatible", base_url=LOCAL_OAI, model="m-sub",
                enabled=True, revision=1, allow=None, api_key=DUMMY_KEY, auth=None, headers=None, max_output=None):
    return {
        "id": cid, "name": cid, "provider": provider, "base_url": base_url, "model": model, "enabled": enabled,
        "auth": auth or {"type": "bearer", "header": ""}, "headers": headers or {}, "api_key": api_key,
        "api_key_destination": llm_settings.canonical_origin(base_url) if (api_key or headers) else "",
        "allow": allow if allow is not None else ["GET /models", "POST /chat/completions"],
        "allow_private": True, "tls_verify": True, "timeout": 10.0, "max_retries": 2,
        "max_output": max_output, "concurrency": None, "revision": revision,
    }


def _patch_transport(monkeypatch, handler):
    async def handle_async(_self, request):
        await request.aread(); return handler(request)

    def handle_sync(_self, request):
        request.read(); return handler(request)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", handle_async)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle_sync)
    if (h2 := getattr(llm_client.llm_gate, "httpx2", None)) is not None:
        _to_h2 = lambda r: h2.Response(r.status_code, headers=list(r.headers.multi_items()), content=r.content)
        async def handle_async2(_self, request):
            await request.aread(); return _to_h2(handler(request))
        def handle_sync2(_self, request):
            request.read(); return _to_h2(handler(request))
        monkeypatch.setattr(h2.AsyncHTTPTransport, "handle_async_request", handle_async2)
        monkeypatch.setattr(h2.HTTPTransport, "handle_request", handle_sync2)


# ── 1. 10 役割 × 5 層（要求 / env / YAML / 保存 / 内蔵）と継承・agent/recon ──

@pytest.mark.parametrize("role", llm_profiles.ALL_ROLES)
def test_ten_roles_precedence_sources_and_inheritance(role):
    assert len(llm_profiles.ALL_ROLES) == 10
    # 内蔵既定
    s_builtin = llm_profiles.resolve_llm_config({}, environ={}, saved=None)
    eff_b = s_builtin.resolve_role(role)
    assert (eff_b.provider, eff_b.model) == ("ollama", "llama3")
    assert eff_b.source_of("provider") == "default"

    # 保存 < YAML < 要求/CLI（env は base_url で上書き）
    saved = {
        "connections": [_saved_conn("s_conn", model="saved-m")], "revisions": {"s_conn": 1},
        "role_connections": {role: "s_conn"}, "models": {role: "saved-override"},
        "params": {role: {"temperature": 0.2, "max_output": 300}},
        "fallback_connections": ["s_conn"], "role_fallbacks": {role: []}, "roles_revision": 1,
    }
    s_saved = llm_profiles.resolve_llm_config({}, environ={}, saved=saved)
    eff_s = s_saved.resolve_role(role)
    assert eff_s.connection_id == "s_conn" and eff_s.model == "saved-m" and eff_s.source_of("connection") == "saved"
    assert s_saved.params_for_role(role).temperature == 0.2 and s_saved.param_sources_for_role(role)["temperature"] == "saved"
    assert s_saved.fallback_ids(role) == ()  # 空リストは継承を止める

    # YAML が保存を上書き
    yaml_cfg = {
        "provider": "openai_compatible",
        "connections": [{"id": "y_conn", "provider": "ollama", "base_url": LOCAL_OLL, "model": "yaml-m"}],
        "role_connections": {role: "y_conn"}, "params": {role: {"temperature": 0.4}},
    }
    s_yaml = llm_profiles.resolve_llm_config(yaml_cfg, environ={"WSCAN_LLM_BASE_URL": LOCAL_OAI}, saved=saved)
    eff_y = s_yaml.resolve_role(role)
    assert eff_y.connection_id == "y_conn" and eff_y.model == "yaml-m" and eff_y.source_of("connection") == "yaml"
    assert s_yaml.source_of("base_url") == "env"
    assert s_yaml.params_for_role(role).temperature == 0.4 and s_yaml.param_sources_for_role(role)["temperature"] == "yaml"
    # env / YAML の全体の既定は、保存した役割の指定を消さない。
    assert s_yaml.params_for_role(role).max_output == 300 and s_yaml.param_sources_for_role(role)["max_output"] == "saved"

    # 要求 / CLI が YAML を上書き
    s_req = llm_profiles.resolve_llm_config(
        yaml_cfg, environ={}, saved=saved,
        request={"role_connections": {role: "s_conn"}, "params": {role: {"temperature": 0.9}}}, request_source="request",
    )
    assert s_req.resolve_role(role).connection_id == "s_conn" and s_req.resolve_role(role).source_of("connection") == "request"
    assert s_req.param_sources_for_role(role)["temperature"] == "request"


def test_agent_and_recon_legacy_defaults_overridden_by_role_settings():
    req = {
        "agent_model": "legacy-agent", "agent_ollama_url": "http://127.0.0.1:11439",
        "hybrid_llm": "ollama", "hybrid_model": "legacy-recon", "hybrid_ollama_url": "http://127.0.0.1:11438",
    }
    snap_leg = llm_profiles.resolve_llm_config({}, environ={}, saved=None, request=req)
    assert snap_leg.resolve_role("agent").model == "legacy-agent"
    assert snap_leg.resolve_role("agent").base_url == "http://127.0.0.1:11439"
    assert snap_leg.resolve_role("recon").model == "legacy-recon"
    assert snap_leg.resolve_role("recon").base_url == "http://127.0.0.1:11438"

    saved = {
        "connections": [_saved_conn("rc_conn", model="role-recon-m")],
        "revisions": {"rc_conn": 1},
        "role_connections": {"recon": "rc_conn"},
        "models": {"agent": "role-agent-m"},
        "roles_revision": 1,
    }
    snap_ov = llm_profiles.resolve_llm_config({}, environ={}, saved=saved, request=req)
    # 要求の指定は、下の層（保存）の役割指定に負けない。
    assert snap_ov.resolve_role("agent").model == "legacy-agent"
    assert snap_ov.resolve_role("recon").model == "legacy-recon"
    # 同じ層（YAML）の中では、役割の指定が全体の指定より優先。
    same = llm_profiles.resolve_llm_config({"agent_model": "legacy-agent", "models": {"agent": "role-agent-m"}}, environ={})
    assert same.resolve_role("agent").model == "role-agent-m"


# ── 2. disabled_roles と全 10 役割の無効/読めない接続 fail-closed ──

@pytest.mark.parametrize("role", llm_profiles.ALL_ROLES)
def test_unusable_or_disabled_saved_connection_never_falls_back_to_default_for_all_10_roles(role):
    saved_disabled = {
        "connections": [_saved_conn("off_c", enabled=False)],
        "revisions": {"off_c": 1},
        "role_connections": {role: "off_c"},
        "roles_revision": 1,
    }
    snap = llm_profiles.resolve_llm_config({}, environ={}, saved=saved_disabled)
    assert snap.role_error(role) == "llm_connection_unusable:off_c:disabled"
    eff = snap.resolve_role(role)
    assert eff.provider == "none" and eff.source == "unusable" and eff.connection_id == "off_c"

    # 読めない接続行も同様に default へ落とさない
    saved_bad = {
        "connections": [{"id": "bad_c", "provider": "invalid_prov", "revision": 1}],
        "role_connections": {role: "bad_c"},
    }
    snap_bad = llm_profiles.resolve_llm_config({}, environ={}, saved=saved_bad)
    assert snap_bad.role_error(role) == "llm_connection_unusable:bad_c:unreadable"
    assert snap_bad.resolve_role(role).provider == "none"


def test_disabled_roles_isolation_agent_refuse_hybrid_skip_resume_and_runtime(monkeypatch, tmp_path):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    sent: list[str] = []
    _patch_transport(monkeypatch, lambda req: (
        sent.append(str(req.url)),
        httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]}),
    )[1])

    saved = {
        "connections": [_saved_conn("default", model="m-def")], "revisions": {"default": 1},
        "disabled_roles": ["payload", "adaptive", "agent", "recon", "page_analysis"], "roles_revision": 1,
    }
    pg = PayloadGenerator(provider="none", saved_llm=llm_profiles.SavedLLM(saved, False, {}, explicit_default=False), llm_send_policy="local_only")
    pg.wave_errors = []

    with pg.use_role("payload"):
        txt_p, st_p = asyncio.run(llm_client.complete_text(pg, "hi", return_status=True))
    assert (txt_p, st_p) == (None, "unavailable") and "llm_role_disabled:payload" in pg.wave_errors
    assert not baseline_status_requires_resume(st_p) and not _adaptive_llm_fixable(pg)

    with pg.use_role("report"):
        txt_r, st_r = asyncio.run(llm_client.complete_text(pg, "hi", return_status=True))
    assert (txt_r, st_r) == ("ok", "ok") and len(sent) == 1

    res_agent = llm_profiles.resolve_request_connection({}, saved_raw=saved, mode="agent")
    assert res_agent.role_disabled is True
    agent_out = asyncio.run(AgentBrowserScanner("http://127.0.0.1/", config_snapshot=res_agent.snapshot).run())
    assert agent_out.error == "llm_role_disabled:agent" and agent_out.success is False
    assert llm_profiles.resolve_request_connection({}, saved_raw=saved, mode="hybrid").role_disabled is True

    # llm_runtime: page_analysis だけ omit、manual_question は実行できる
    rt = LLMAnalysisRuntime(pg)
    async def _run_rt():
        await rt.start()
        try:
            sub1 = rt.submit(AnalysisJobSpec(kind=JobKind.PAGE_ANALYSIS, subject_id="p1", subject_version="1", prompt="p"))
            sub2 = rt.submit(AnalysisJobSpec(kind=JobKind.MANUAL_QUESTION, subject_id="q1", subject_version="1", prompt="q"))
            r2 = await rt.wait_for_job(sub2.job_id, timeout=5.0)
            return sub1, r2
        finally:
            await rt.stop(cancel_running=True)
    sub1, rec2 = asyncio.run(_run_rt())
    assert sub1.state == "omitted" and sub1.reason == "llm_role_disabled:page_analysis"
    assert rec2 is not None and rec2.reason != "llm_role_disabled:manual_question"


# ── 3. POST /api/v1/settings/llm/roles の検証・409・他設定保全・外部警告・CSRF ──

def test_roles_api_validation_409_preserve_other_sections_external_warning_and_csrf(monkeypatch, tmp_path):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    srv = _serve_server(tmp_path)
    srv._save_settings({
        "retention": {"retention_days": 14},
        "notifications": {"min_severity": "high"},
        "llm": {
            "connections": [
                _saved_conn("local1", base_url=LOCAL_OAI),
                _saved_conn("ext1", base_url=EXT_OAI),
                _saved_conn("off1", base_url=LOCAL_OAI, enabled=False),
            ],
            "revisions": {"local1": 1, "ext1": 1, "off1": 1},
        },
    })
    with TestClient(srv.app) as client:
        # rpm / tpm / price / budget は受け付けない（400）
        for bad_key in ("rpm", "tpm", "price", "budget"):
            r = client.post("/api/v1/settings/llm/roles", json={bad_key: 10})
            assert r.status_code == 400
        # 無効な接続や未知役割は 400
        assert client.post("/api/v1/settings/llm/roles", json={"fallback_connections": ["off1"]}).status_code == 400
        assert client.post("/api/v1/settings/llm/roles", json={"disabled_roles": ["unknown_role"]}).status_code == 400
        # クロスサイト Origin は拒否（403）
        assert client.post(
            "/api/v1/settings/llm/roles",
            json={"disabled_roles": ["triage"]},
            headers={"Origin": "https://evil.example"},
        ).status_code == 403

        # 外部の切り替え先追加: 400 にせず受け付けて warnings を返す
        r_ok = client.post("/api/v1/settings/llm/roles", json={
            "role_connections": {"planner": "local1"},
            "models": {"planner": "manual-m"},
            "disabled_roles": ["triage"],
            "params": {"planner": {"temperature": 0.25, "max_output": 512, "reasoning_effort": "low"}},
            "fallback_connections": ["ext1"],
            "on_llm_exhausted": "pause",
            "revision": 0,
        })
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert any(w["key"] == "llm_external_fallback" for w in body.get("warnings", []))
        assert body["roles_config"]["revision"] == 1
        assert len(body["roles"]) == 10
        # 秘密が応答に出ない
        raw_resp = json.dumps(body, ensure_ascii=False)
        assert DUMMY_KEY not in raw_resp and DUMMY_HDR not in raw_resp

        # 古い revision は 409
        r_conflict = client.post("/api/v1/settings/llm/roles", json={"disabled_roles": [], "revision": 0})
        assert r_conflict.status_code == 409

        # 他の設定区画が消えていない
        saved_all = srv._load_settings()
        assert saved_all["retention"] == {"retention_days": 14}
        assert saved_all["notifications"] == {"min_severity": "high"}
        assert len(saved_all["llm"]["connections"]) == 3


# ── 4. キャッシュ・0600・revision 失効・破損耐性・/test /models /infer・秘密非漏洩 ──

def test_cache_and_connection_test_models_infer_endpoints(monkeypatch, tmp_path):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    srv = _serve_server(tmp_path)
    srv._save_settings({
        "llm": {
            "connections": [
                _saved_conn("c1", model="missing-model", headers={"X-Custom": DUMMY_HDR}),
                _saved_conn("cl1", provider="claude", base_url="https://127.0.0.1:18443",
                            allow=["POST /v1/messages", "GET /v1/models"]),
            ],
            "revisions": {"c1": 1, "cl1": 1},
        },
    })
    mode = {"code": 200, "models": ["m-a", f"echo-{DUMMY_KEY}"]}
    infer_bodies: list[dict] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/models"):
            if mode["code"] == "timeout":
                raise httpx.ReadTimeout("t")
            if mode["code"] != 200:
                return httpx.Response(mode["code"], text=f"err {DUMMY_KEY} {DUMMY_HDR}")
            return httpx.Response(200, json={"data": [{"id": m} for m in mode["models"]]})
        body = json.loads(req.content.decode("utf-8"))
        infer_bodies.append(body)
        if mode["code"] != 200:
            return httpx.Response(mode["code"], text="fail")
        if body.get("reasoning_effort"):
            return httpx.Response(400, json={"error": {"message": "Unsupported parameter: reasoning_effort"}})
        if body.get("stream"):
            return httpx.Response(200, text='data: {"choices":[{"delta":{"content":"OK"}}]}\n\ndata: [DONE]\n\n')
        return httpx.Response(200, json={"choices": [{"message": {"content": f"OK {DUMMY_KEY}"}}]})

    _patch_transport(monkeypatch, handler)
    cpath = tmp_path / llm_cache.CACHE_FILENAME

    with TestClient(srv.app) as client:
        # /models 200: 一覧から消えた選択モデルには警告のみ（設定は変えない）、秘密は伏せる
        r_m = client.post("/api/v1/settings/llm/connections/c1/models")
        assert r_m.status_code == 200
        jm = r_m.json()
        assert jm["status"] == "ok" and jm["manual_input_allowed"] is True
        assert any(w["key"] == "model_not_in_list" for w in jm.get("warnings", []))
        assert DUMMY_KEY not in r_m.text and DUMMY_HDR not in r_m.text
        assert cpath.is_file()
        if os.name == "posix":
            assert stat.S_IMODE(cpath.stat().st_mode) == 0o600
        assert DUMMY_KEY not in cpath.read_text(encoding="utf-8")
        assert DUMMY_HDR not in cpath.read_text(encoding="utf-8")

        # 401 / 403 / 404 / timeout の記録と、失敗後も手入力モデルが使えること
        for code, expect_status in ((401, "auth_error"), (403, "forbidden"), (404, "unknown"), ("timeout", "timeout")):
            mode["code"] = code
            r_err = client.post("/api/v1/settings/llm/connections/c1/models")
            assert r_err.status_code == 502 and r_err.json()["status"] == expect_status and r_err.json()["manual_input_allowed"] is True
            assert DUMMY_KEY not in r_err.text and DUMMY_HDR not in r_err.text

        # claude の /models は discovery_not_supported + 手入力可
        mode["code"] = 200
        r_cl = client.post("/api/v1/settings/llm/connections/cl1/models")
        assert r_cl.status_code == 200 and r_cl.json()["reason"] == "discovery_not_supported" and r_cl.json()["manual_input_allowed"] is True

        # /infer: 明示実行のみ・固定文・max_output<=8・能力を根拠と日時付きで記録
        r_inf = client.post("/api/v1/settings/llm/connections/c1/infer", json={"model": "manual-m", "capabilities": ["streaming", "reasoning_effort"]})
        assert r_inf.status_code == 200
        j_inf = r_inf.json()
        assert j_inf["max_output_used"] <= 8 and infer_bodies[0]["max_tokens"] <= 8
        assert infer_bodies[0]["messages"] == [{"role": "user", "content": "Reply with OK."}]
        assert j_inf["capabilities"]["streaming"]["state"] == "supported" and j_inf["capabilities"]["streaming"]["source"] == "infer_test" and j_inf["capabilities"]["streaming"]["updated_at"]
        assert j_inf["capabilities"]["reasoning_effort"]["state"] == "unsupported" and DUMMY_KEY not in r_inf.text

        # revision が変わると古い一覧・能力を使わない（stale）
        stale = llm_cache.get_connection_state("c1", 2, path=cpath)
        assert stale["status"] == "stale" and stale["models"] == [] and stale["capabilities"] == {}
        assert llm_cache.get_model_capabilities("c1", 2, "manual-m", path=cpath)["streaming"]["state"] == "unknown"

        # 壊れたキャッシュは捨てて空から始め、API も検査も止めない
        cpath.write_text("{corrupt-json", encoding="utf-8")
        assert llm_cache.load_cache(cpath) == {"version": 1, "connections": {}}
        assert client.get("/api/v1/settings/llm").status_code == 200


# ── 5. 何も保存していない利用者はファイルを作らず既存互換を保つ ──

def test_no_settings_or_cache_files_created_without_saved_config(monkeypatch, tmp_path):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    srv = _serve_server(tmp_path)
    with TestClient(srv.app) as client:
        assert client.get("/api/v1/settings/llm").status_code == 200
    _patch_transport(monkeypatch, lambda _req: httpx.Response(401, text="unauth"))
    pg = PayloadGenerator(provider="openai_compatible", openai_base_url=LOCAL_OAI, llm_max_retries=0)
    pg.openai_api_key = "sk-dummy"
    with pg.use_role("payload"):
        asyncio.run(llm_client.complete_text(pg, "hello", return_status=True))
    assert not (tmp_path / "wscan_settings.json").exists()
    assert not (tmp_path / llm_cache.CACHE_FILENAME).exists()


# ── 6. 非対応を送らない規則（context_window・max_output・401 状態更新） ──

def test_context_window_exceeded_switches_or_notes_without_truncating_and_runtime_401_updates_cache(monkeypatch, tmp_path):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    cpath = tmp_path / llm_cache.CACHE_FILENAME
    llm_cache.update_model_capabilities("primary", 1, "small-ctx", {
        "context_window": {"state": "supported", "source": "user", "value": 20},
        "max_output_tokens": {"state": "supported", "source": "user", "value": 10},
    }, path=cpath)
    seen: list[str] = []
    _patch_transport(monkeypatch, lambda req: (
        seen.append(str(req.url)),
        httpx.Response(200, json={"choices": [{"message": {"content": "from-backup"}}]}),
    )[1])

    saved = {
        "connections": [
            _saved_conn("primary", base_url=LOCAL_OAI, model="small-ctx"),
            _saved_conn("backup", base_url="http://127.0.0.1:18089/v1", model="big-ctx"),
        ],
        "revisions": {"primary": 1, "backup": 1},
        "role_connections": {"payload": "primary"},
        "role_fallbacks": {"payload": ["backup"]},
        "roles_revision": 1,
    }
    pg = PayloadGenerator(
        provider="none",
        saved_llm=llm_profiles.SavedLLM(saved, False, {}, explicit_default=False),
        llm_send_policy="local_only",
        default_payloads={"xss": ["<def>"]},
    )
    pg.wave_errors = []
    long_prompt = "A" * 200
    with pg.use_role("payload"):
        txt, st = asyncio.run(llm_client.complete_text(pg, long_prompt, max_tokens=50, return_status=True))
    assert (txt, st) == ("from-backup", "ok")
    assert all("18080" not in u for u in seen)  # primary へは 0 件（切り詰めずに切替）
    assert any("18089" in u for u in seen)

    # 切替先なし: 0 件送信・wave_errors に理由を残し既定ペイロードで続ける
    saved_no_fb = {**saved, "role_fallbacks": {"payload": []}}
    pg2 = PayloadGenerator(
        provider="none",
        saved_llm=llm_profiles.SavedLLM(saved_no_fb, False, {}, explicit_default=False),
        llm_send_policy="local_only",
        default_payloads={"xss": ["<def>"]},
        prompt_templates={"xss": "P {field_name} {url} " + long_prompt},
    )
    pg2.wave_errors = []
    seen.clear()
    payloads, b_st = asyncio.run(pg2.generate("xss", "q", "http://127.0.0.1/", return_status=True))
    assert seen == [] and "<def>" in payloads and b_st == "context_exceeded"
    assert "llm_denied:context_window_exceeded:payload" in pg2.wave_errors

    # 実推論で 401 を観測したら保存接続のキャッシュ状態を auth_error へ更新
    _patch_transport(monkeypatch, lambda _req: httpx.Response(401, text="bad key"))
    pg3 = PayloadGenerator(
        provider="none",
        saved_llm=llm_profiles.SavedLLM(
            {"connections": [_saved_conn("backup", base_url="http://127.0.0.1:18089/v1", model="big-ctx")],
             "revisions": {"backup": 1}, "role_connections": {"report": "backup"}, "roles_revision": 1},
            False, {}, explicit_default=False,
        ),
        llm_send_policy="local_only", llm_max_retries=0,
    )
    with pg3.use_role("report"):
        asyncio.run(llm_client.complete_text(pg3, "short", return_status=True))
    assert llm_cache.get_connection_state("backup", 1, path=cpath)["status"] == "auth_error"


# ── 7. 申し送り 3 件（Claude Retry-After / 逐次 429・529 再試行 / 400 外して 1 回だけ） ──

def test_handoff_claude_retry_after_streaming_429_529_and_400_drop_once(monkeypatch, tmp_path):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    sleeps: list[float] = []

    async def fake_sleep(sec):
        sleeps.append(float(sec))

    monkeypatch.setattr(llm_client.asyncio, "sleep", fake_sleep)

    # 7a. Claude complete_text が Retry-After を読む
    class _RateErr(Exception):
        status_code = 429
        response = type("R", (), {"headers": {"Retry-After": "3"}})()

    calls = {"n": 0}

    class _FakeClaude:
        def with_options(self, **_kw):
            return self

        class messages:
            @staticmethod
            def create(**_kw):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise _RateErr("rate limited")
                return type("Resp", (), {"stop_reason": "end_turn", "content": [type("C", (), {"text": "ok"})()]})()

    pg_c = PayloadGenerator(provider="claude", llm_send_policy="external_explicit", allow_external_llm=True, llm_max_retries=2)
    monkeypatch.setattr(pg_c, "_get_anthropic_client", lambda: _FakeClaude())
    assert asyncio.run(llm_client.complete_text(pg_c, "hi")) == "ok"
    assert sleeps == [3.0]

    # 7b. planner / mutate が 429 / 529 を再試行する（本文受信開始後は再試行しない）
    for code in (429, 529):
        sleeps.clear()
        n_req = {"n": 0}

        def h_retry(req: httpx.Request, c=code) -> httpx.Response:
            n_req["n"] += 1
            if n_req["n"] == 1:
                return httpx.Response(c, headers={"Retry-After": "2"}, text="busy")
            ev = {"choices": [{"delta": {"content": '{"page_purpose":"s","fields":[{"name":"q","priority_checks":["xss"]}]}'}}]}
            return httpx.Response(200, text=f"data: {json.dumps(ev)}\n\ndata: [DONE]\n\n")

        _patch_transport(monkeypatch, h_retry)
        pg_s = PayloadGenerator(provider="openai_compatible", openai_base_url=LOCAL_OAI, llm_max_retries=2)
        pg_s.openai_api_key = "sk-dummy"
        plan = asyncio.run(AttackPlanner(pg_s, ["xss"]).analyze_page("http://127.0.0.1/", "<title>t</title>", [], ["q"]))
        assert plan.planned_by == "llm" and n_req["n"] == 2 and sleeps == [2.0]

    # 本文受信後に途中エラーになった場合は再試行しない（1 回だけ）
    n_partial = {"n": 0}

    def h_partial(_req: httpx.Request) -> httpx.Response:
        n_partial["n"] += 1
        return httpx.Response(200, text='data: {"choices":[{"delta":{"content":"PARTIAL"}}]}\n\n')

    _patch_transport(monkeypatch, h_partial)
    pg_p = PayloadGenerator(provider="openai_compatible", openai_base_url=LOCAL_OAI, llm_max_retries=2)
    pg_p.openai_api_key = "sk-dummy"
    muts = asyncio.run(AdaptivePayloadEngine(pg_p).mutate_payload("xss", ["<seed>"], field_name="q", url="http://127.0.0.1/"))
    assert n_partial["n"] == 1 and muts == ["PARTIAL"]

    # 7c. 400 temperature 非対応 → 外して 1 回だけ送り直す / 2 回目の 400 では送らない / 無関係 400 は送らない
    bodies: list[dict] = []

    def h_400_temp(req: httpx.Request) -> httpx.Response:
        b = json.loads(req.content.decode())
        bodies.append(b)
        if "temperature" in b:
            return httpx.Response(400, json={"error": {"message": "Unsupported parameter: 'temperature' is not supported", "param": "temperature"}})
        return httpx.Response(200, json={"choices": [{"message": {"content": "recovered"}}]})

    _patch_transport(monkeypatch, h_400_temp)
    pg_t = PayloadGenerator(provider="openai_compatible", openai_base_url=LOCAL_OAI, llm_max_retries=0)
    pg_t.openai_api_key = "sk-dummy"
    pg_t.wave_errors = []
    assert asyncio.run(llm_client.complete_text(pg_t, "hi")) == "recovered"
    assert len(bodies) == 2 and "temperature" in bodies[0] and "temperature" not in bodies[1]
    assert "llm_param_dropped:temperature:openai" in pg_t.wave_errors

    # 2 回目も 400 なら 2 回で止まる（3 回目は送らない）
    bodies.clear()
    _patch_transport(monkeypatch, lambda req: (
        bodies.append(json.loads(req.content.decode())),
        httpx.Response(400, json={"error": {"message": "Unsupported parameter: 'temperature' is not supported", "param": "temperature"}}),
    )[1])
    pg_t2 = PayloadGenerator(provider="openai_compatible", openai_base_url=LOCAL_OAI, llm_max_retries=0)
    pg_t2.openai_api_key = "sk-dummy"
    assert asyncio.run(llm_client.complete_text(pg_t2, "hi", return_status=True)) == (None, "permanent")
    assert len(bodies) == 2

    # パラメータ以外の 400 は送り直さない（1 回だけ）
    bodies.clear()
    _patch_transport(monkeypatch, lambda req: (
        bodies.append(json.loads(req.content.decode())),
        httpx.Response(400, json={"error": {"message": "Invalid model name"}}),
    )[1])
    pg_t3 = PayloadGenerator(provider="openai_compatible", openai_base_url=LOCAL_OAI, llm_max_retries=0)
    pg_t3.openai_api_key = "sk-dummy"
    assert asyncio.run(llm_client.complete_text(pg_t3, "hi", return_status=True)) == (None, "permanent")
    assert len(bodies) == 1
