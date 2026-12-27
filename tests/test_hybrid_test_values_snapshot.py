"""Decision H 結合テスト: Hybrid 実行開始時スナップショット固定・Phase 間共有・保存失敗停止・再開整合。"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

import main
from tests.test_scan_engine_arguments import _isolate, _serve
from tests.test_totp_login_e2e import serving
from wscan.agent_engine import AgentEngine, AgentHandoffData
import wscan.agent_test_values as agent_tv
from wscan.engine import ScanEngine
from wscan.test_values import ValueContext
from wscan.test_values_runtime import ValueRuntime


def test_hybrid_shared_immutable_start_snapshot_survives_inter_phase_mutations(tmp_path, monkeypatch, loopback_only):
    _isolate(monkeypatch, tmp_path)
    import wscan.engine
    monkeypatch.setattr(wscan.engine, "ScanEngine", ScanEngine)
    monkeypatch.setenv("WSCAN_TV_HYBRID_KEY", "HYBRID_SECRET_ORIG_1234")

    received = []
    phase_observations = {}
    app = FastAPI()

    @app.get("/form")
    async def form():
        return HTMLResponse(
            '<form action="/capture" method="POST">'
            '<input name="needle">'
            '<input name="q">'
            '<input name="seq_field">'
            '<button type="submit">Send</button>'
            '</form>'
        )

    @app.post("/capture")
    async def capture(request: Request):
        received.append(dict(await request.form()))
        return HTMLResponse("<h1>Safe</h1>")

    with serving(app) as target:
        async def run():
            async with _serve(monkeypatch) as client:
                # 1. Save initial test_values with active profile + UUID rule + sequence rule + env rule.
                initial_cfg = {
                    "revision": 0,
                    "active_profile": "hyb",
                    "defaults": {},
                    "rules": [],
                    "profiles": [{
                        "id": "hyb",
                        "name": "Hybrid Profile",
                        "defaults": {},
                        "rules": [
                            {
                                "id": "uuid-q",
                                "name": "UUID q",
                                "enabled": True,
                                "purpose": "baseline",
                                "match": {"field": {"mode": "exact", "value": "q"}},
                                "value": {"generator": "uuid"},
                                "overwrite": False,
                            },
                            {
                                "id": "seq-f",
                                "name": "Seq field",
                                "enabled": True,
                                "purpose": "baseline",
                                "match": {"field": {"mode": "exact", "value": "seq_field"}},
                                "value": {"generator": "sequence", "start": 100, "step": 1},
                                "overwrite": False,
                            },
                            {
                                "id": "env-f",
                                "name": "Env field",
                                "enabled": True,
                                "purpose": "baseline",
                                "match": {"field": {"mode": "exact", "value": "env_only"}},
                                "value": {"generator": "env", "name": "WSCAN_TV_HYBRID_KEY"},
                                "overwrite": False,
                            },
                        ],
                    }],
                }
                saved = await client.put("/api/v1/settings/test-values", json=initial_cfg)
                assert saved.status_code == 200, saved.text

                # Negative control: two separate ValueRuntimes with same config produce DIFFERENT UUIDs.
                rt_a = ValueRuntime(initial_cfg, profile="hyb")
                rt_b = ValueRuntime(initial_cfg, profile="hyb")
                ctx_check = ValueContext(url=target + "/form", field="q", method="POST", carrier="form", type="text")
                assert rt_a.resolver.resolve(ctx_check, "test")["value"] != rt_b.resolver.resolve(ctx_check, "test")["value"]

                # Fake AgentEngine.run_recon: verify snapshot was persisted BEFORE Phase 1 sends,
                # inspect runtime seed/config, then mutate saved settings/profile/env BETWEEN Phase 1 and Phase 2!
                async def fake_run_recon(self_agent):
                    snap_file = Path(self_agent.output_dir) / agent_tv.SNAPSHOT_FILENAME
                    assert snap_file.is_file(), "snapshot must be persisted before Phase 1 sends"
                    snap_text = snap_file.read_text(encoding="utf-8")
                    assert "HYBRID_SECRET_ORIG_1234" not in snap_text
                    assert self_agent.test_value_runtime is not None
                    phase_observations["phase1_runtime_id"] = id(self_agent.test_value_runtime)
                    phase_observations["phase1_seed"] = self_agent.test_value_runtime.state["seed"]

                    # Simulate Phase 1 resolving the UUID for the exact same form field.
                    meta = {
                        "index": 0,
                        "action": target + "/capture",
                        "method": "POST",
                        "tokens": [],
                        "controls": [
                            {"index": 0, "tag": "INPUT", "type": "text", "name": "needle", "id": "", "placeholder": "", "value": "", "valid": True, "constraints": {}},
                            {"index": 1, "tag": "INPUT", "type": "text", "name": "q", "id": "", "placeholder": "", "value": "", "valid": True, "constraints": {}},
                            {"index": 2, "tag": "INPUT", "type": "text", "name": "seq_field", "id": "", "placeholder": "", "value": "", "valid": True, "constraints": {}},
                        ],
                    }
                    plans = self_agent.test_value_runtime.form_values(target + "/form", meta)
                    phase_observations["phase1_q"] = plans[1]["value"]
                    phase_observations["phase1_seq"] = plans[2]["value"]

                    # Inter-phase mutation: delete profile, rewrite saved settings, AND change env var!
                    mutated = {
                        "revision": 1,
                        "active_profile": "",
                        "defaults": {"fallback": "LATE_SAVED_MUTATION"},
                        "rules": [{
                            "id": "late-rule",
                            "name": "Late",
                            "enabled": True,
                            "purpose": "baseline",
                            "match": {"field": {"mode": "exact", "value": "q"}},
                            "value": {"generator": "fixed", "value": "LATE_SAVED_Q"},
                            "overwrite": True,
                        }],
                        "profiles": [],
                    }
                    put_res = await client.put("/api/v1/settings/test-values", json=mutated)
                    assert put_res.status_code == 200
                    monkeypatch.setenv("WSCAN_TV_HYBRID_KEY", "HYBRID_SECRET_MUTATED_9999")
                    return AgentHandoffData(discovered_urls=[target + "/form"], findings=[])

                orig_init = ScanEngine.__init__
                def spy_init(self_eng, *a, **kw):
                    phase_observations["phase2_runtime_id"] = id(kw.get("test_value_runtime"))
                    orig_init(self_eng, *a, **kw)
                    phase_observations["phase2_seed"] = self_eng.test_value_runtime.state["seed"]

                monkeypatch.setattr(AgentEngine, "run_recon", fake_run_recon)
                monkeypatch.setattr(ScanEngine, "__init__", spy_init)
                # Stub LLM availability for recon so Hybrid runs fake_run_recon cleanly without real LLM.
                monkeypatch.setattr(
                    main, "_resolve_agent_mode_llm",
                    lambda *a, **kw: (None, "ollama", "stub", "http://127.0.0.1:11434", "", None, None, None),
                )

                scan = {
                    "url": target + "/form",
                    "hybrid_mode": True,
                    "hybrid_llm": "ollama",
                    "hybrid_model": "stub",
                    "checks": ["path_traversal"],
                    "llm": "none",
                    "headless": True,
                    "depth": 0,
                    "max_forms": 1,
                    "max_payloads": 1,
                    "exclude_fields": ["q", "seq_field"],
                    "use_planner": False,
                    "interactive_plan": False,
                    "enable_ai_analysis": False,
                    "adaptive_payloads": False,
                    "payload_evolution": False,
                    "payload_mutation": False,
                    "enable_waf_detection": False,
                    "enable_sitemap_crawl": False,
                    "request_delay": 0,
                    "component_intel": False,
                    "open_report": False,
                }
                reply = await client.post("/api/v1/scan", json={"config": scan})
                assert reply.status_code in (200, 202), reply.text
                async with asyncio.timeout(90):
                    while True:
                        status = (await client.get("/api/v1/scan/status")).json()
                        if status["status"] in {"done", "completed", "failed", "aborted", "partial"}:
                            break
                        await asyncio.sleep(0.1)

                assert status["status"] in {"done", "completed", "partial"}, status
                # Exact same runtime instance and seed across Phase 1 and Phase 2!
                assert phase_observations["phase1_runtime_id"] == phase_observations["phase2_runtime_id"]
                assert phase_observations["phase1_seed"] == phase_observations["phase2_seed"]
                # Phase 2 sent the EXACT SAME UUID and sequence number as Phase 1, NOT the late-saved mutation!
                assert received
                assert all(r["q"] == phase_observations["phase1_q"] for r in received), received
                assert all(str(r["seq_field"]) == str(phase_observations["phase1_seq"]) for r in received), received
                assert all(r["q"] != "LATE_SAVED_Q" for r in received)

        asyncio.run(run())


def test_hybrid_snapshot_persistence_failure_stops_before_any_send(tmp_path, monkeypatch, loopback_only):
    _isolate(monkeypatch, tmp_path)
    import wscan.engine
    monkeypatch.setattr(wscan.engine, "ScanEngine", ScanEngine)

    phase1_called = []
    phase2_called = []

    async def fail_if_called(self_agent):
        phase1_called.append(True)
        return AgentHandoffData(discovered_urls=[], findings=[])

    orig_run = ScanEngine.run
    async def fail_if_phase2(self_eng):
        phase2_called.append(True)
        return await orig_run(self_eng)

    monkeypatch.setattr(AgentEngine, "run_recon", fail_if_called)
    monkeypatch.setattr(ScanEngine, "run", fail_if_phase2)
    monkeypatch.setattr(agent_tv, "save_test_values_snapshot", lambda *a, **kw: False)

    async def run():
        async with _serve(monkeypatch) as client:
            scan = {
                "url": "http://127.0.0.1:9999/form",
                "hybrid_mode": True,
                "hybrid_llm": "ollama",
                "checks": ["path_traversal"],
                "llm": "none",
                "headless": True,
                "open_report": False,
            }
            reply = await client.post("/api/v1/scan", json={"config": scan})
            assert reply.status_code in (200, 202), reply.text
            async with asyncio.timeout(30):
                while True:
                    status = (await client.get("/api/v1/scan/status")).json()
                    if status["status"] in {"done", "completed", "failed", "aborted", "partial"}:
                        break
                    await asyncio.sleep(0.1)
            assert status["status"] == "failed"
            assert phase1_called == []
            assert phase2_called == []

    asyncio.run(run())
