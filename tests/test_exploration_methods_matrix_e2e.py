"""所有ローカル基準フィクスチャでの 4 方式単独・併用および Knowledge 統合突合 E2E。

tests/fixtures/exploration_qa_fixture.py（127.0.0.1 ループバック）に対して以下を実動検証する:
1. 4 方式それぞれ単独（HTTP Crawler / 決定論的 Browser Crawler / LLM Browser Agent / 手動観測）
2. 代表的な併用構成（HTTP + 決定論的 Browser、手動観測 + 決定論的 Browser）
3. LLM 無効時の決定論的 Browser 単独実行と、手動観測の追加通信ゼロ
4. 認証済み SPA・同一 URL 複数状態・セッション失効（401）・複数アカウント隔離・
   トークン更新・手動引継ぎ・重複観測・停止再開と Knowledge View（ページ/状態/操作/通信）突合
5. 外部クローラ（Katana/Crawlee）不在での Native 完結性
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import shutil
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from tests.fixtures.exploration_qa_fixture import (
    ROLE_ACCOUNTS,
    ROTATED_COOKIE_VALUE,
    start_qa_fixture_servers,
)
from tests.ui_harness import require_browser
from wscan.browser import BrowserManager
from wscan.exploration_adapters import BrowserCrawlerAdapter, CrawlState, HttpCrawlerAdapter
from wscan.knowledge_task_views import load_scan_observation_data, project_dual_graph
from wscan.llm_agent_browser import AgentBrowserScanner
from wscan.monitor import MonitorServer
from wscan.passive_observation import (
    ObservationConfig,
    PassiveObservationPipeline,
    from_manual_crawl_event,
    summarize_token_headers,
)
from wscan.permission_boundary import BoundaryBudget, PermissionBoundary
from wscan.request_logger import RequestLogger
from wscan.runtime_scope_guard import ScopePolicy


def _write_storage_state(path: Path, *, cookie_name: str, cookie_value: str) -> str:
    path.write_text(
        json.dumps({
            "cookies": [{
                "name": cookie_name,
                "value": cookie_value,
                "domain": "127.0.0.1",
                "path": "/",
            }],
            "origins": [],
        }),
        encoding="utf-8",
    )
    return str(path)


def _boundary(base: str, *, max_requests: int = 40, max_steps: int = 30) -> PermissionBoundary:
    return PermissionBoundary(
        "exploration_only",
        feature_enabled=True,
        scope_policy=ScopePolicy(target_urls=(base,)),
        budget=BoundaryBudget(max_requests=max_requests, max_steps=max_steps, request_interval=0),
    )


def test_browser_crawler_standalone_llm_disabled_exact_wire_hits(tmp_path: Path):
    """LLM 無効の決定論的 Browser Crawler を単独実行し、ワイヤー上の送信集合と件数が計画通りに一致することを厳密検証する。"""
    require_browser()
    with start_qa_fixture_servers() as (base, _out_base, state):
        out_dir = tmp_path / "browser_standalone_exact"
        out_dir.mkdir(parents=True, exist_ok=True)
        logger = RequestLogger(out_dir)
        pipeline = PassiveObservationPipeline(ObservationConfig.from_mapping({
            "enabled": True,
            "target_urls": [base],
            "sources": ["browser"],
        }))
        member = ROLE_ACCOUNTS["member"]

        async def _run():
            await pipeline.start()
            browser = BrowserManager(headless=True, target_url=base)
            try:
                await browser.init()
                await browser.page.context.add_cookies([
                    {"name": member["cookie_name"], "value": member["cookie_value"], "url": base}
                ])
                boundary = _boundary(base, max_requests=20, max_steps=15)
                browser.browser_session.permission_boundary = boundary
                adapter = BrowserCrawlerAdapter(
                    browser=browser,
                    approved=True,
                    selected_session_id=browser.browser_session.session_id,
                    authenticated=True,
                    in_scope=lambda u: u.startswith(base + "/"),
                    permission=lambda *a: True,
                    boundary=boundary,
                    request_logger=logger,
                    pipeline=pipeline,
                )
                events = await adapter.run([f"{base}/spa"])
                await pipeline.drain()
                return events, pipeline.list_envelopes()
            finally:
                await browser.close()
                await pipeline.stop()

        events, envelopes = asyncio.run(_run())

        # 計画した /spa と /spa 内の読取専用 fetch(/api/items) のみが送信され、追加 GET/POST/スコープ外送信は一切ない
        actual_hits = [(h["method"], h["path"]) for h in state.in_scope_hits]
        assert actual_hits == [
            ("GET", "/spa"),
            ("GET", "/api/items"),
        ], f"Unexpected wire requests from standalone BrowserCrawlerAdapter: {actual_hits}"
        assert len(state.in_scope_hits) == 2
        assert state.out_of_scope_hits == []
        assert state.mutated is False

        # 余計な通信なしに同一 URL (/spa) の複数 SPA 状態を観測していること
        spa_states = {e.state_key for e in events if e.kind == "page" and "/spa" in e.url}
        assert len(spa_states) >= 3
        assert len(envelopes) >= 3


def test_manual_observation_real_launcher_and_browser_capture_zero_additional_tx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """実 MonitorServer の手動観測ランチャー開始/停止と実ブラウザ NetworkCapture 経路で Vulix からの追加通信が 0 件であることを実測する。"""
    require_browser()
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    scan_id = "20261221_070000"

    with start_qa_fixture_servers() as (base, _out_base, state):
        scan_dir = tmp_path / scan_id
        scan_dir.mkdir(parents=True, exist_ok=True)
        (scan_dir / "evidence.json").write_text(
            json.dumps({
                "target": base,
                "scan_date": "2026-12-21T07:00:00Z",
                "status": "done",
                "mode": "normal",
                "assessment_id": "default",
                "visited_urls": [],
                "findings": [],
            }),
            encoding="utf-8",
        )

        server = MonitorServer(port=0, output_dir=str(tmp_path))
        server.llm_cfg = {"provider": "none"}
        server.default_scan_cfg = {
            "url": base,
            "toggles": {"exploration_only_profile": True},
        }

        async def _run_manual_flow():
            transport = httpx.ASGITransport(app=server.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://dashboard.local") as client:
                # 1. 実ランチャー API で確認トークン取得→manual_observation 開始
                preflight = await client.post("/api/v1/workspace/exploration/start", json={
                    "assessment_id": "default",
                    "scan_id": scan_id,
                    "methods": ["manual_observation"],
                    "budget": {"max_steps": 10, "max_requests": 10, "max_duration_seconds": 60, "max_concurrency": 1},
                })
                assert preflight.status_code == 403
                token = preflight.json()["confirmation_token"]

                started = await client.post("/api/v1/workspace/exploration/start", json={
                    "assessment_id": "default",
                    "scan_id": scan_id,
                    "methods": ["manual_observation"],
                    "budget": {"max_steps": 10, "max_requests": 10, "max_duration_seconds": 60, "max_concurrency": 1},
                    "confirmation_token": token,
                })
                assert started.status_code == 200
                assert started.json()["started"] is True
                assert started.json()["selected_methods"] == ["manual_observation"]

                # 手動観測の開始・状態参照だけでは対象への通信は厳密に 0 件
                status_resp = await client.get(f"/api/v1/workspace/exploration/status?assessment_id=default&scan_id={scan_id}")
                assert status_resp.status_code == 200
                manual_st = next(m for m in status_resp.json()["methods"] if m["id"] == "manual_observation")
                assert manual_st["state"] == "running"
                assert state.in_scope_hits == []
                assert state.out_of_scope_hits == []

                # 2. 実ブラウザ（BrowserManager + NetworkCapture）を server.observation_pipeline へ接続し、操作者として /about を 1 回だけ開く
                browser = BrowserManager(headless=True, target_url=base)
                browser.network.observation_pipeline = server.observation_pipeline
                try:
                    await browser.init()
                    await browser.page.goto(f"{base}/about", wait_until="domcontentloaded")
                    await server.observation_pipeline.drain()
                finally:
                    await browser.close()

                # 3. 観測後に探索グラフ・状態 API を参照し、手動観測を停止
                graph_resp = await client.get(f"/api/v1/scans/{scan_id}/dual-graph")
                assert graph_resp.status_code == 200
                stopped = await client.post("/api/v1/workspace/exploration/stop", json={
                    "assessment_id": "default",
                    "method": "manual_observation",
                })
                assert stopped.status_code == 200
                assert stopped.json()["ok"] is True
                status_after = await client.get(f"/api/v1/workspace/exploration/status?assessment_id=default&scan_id={scan_id}")
                manual_after = next(m for m in status_after.json()["methods"] if m["id"] == "manual_observation")
                assert manual_after["state"] == "stopped"
                await server.observation_pipeline.stop()
                return graph_resp.json()

        graph_payload = asyncio.run(_run_manual_flow())

        # ワイヤー上に届いたのは操作者の GET /about 1 件のみ（Vulix からの追加通信は厳密に 0 件）
        actual_hits = [(h["method"], h["path"]) for h in state.in_scope_hits]
        assert actual_hits == [("GET", "/about")], f"Unexpected extra wire requests during manual observation: {actual_hits}"
        assert state.out_of_scope_hits == []
        assert state.mutated is False

        # 実 NetworkCapture 経由で観測され、エンベロープと Dual-Graph へ反映されていること
        observed_urls = [e["http"]["url"] for e in server.observation_pipeline.list_envelopes()]
        assert any(u.endswith("/about") for u in observed_urls), observed_urls
        assert "/about" in json.dumps(graph_payload)


def test_http_crawler_and_manual_observation_standalone_and_token_rotation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """HTTP Crawler 単独・トークン更新/欠損/エラー観測・手動観測の追加通信ゼロ・停止再開・Native 完結を検証。"""
    orig_which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **kw: None if str(cmd).lower() in {"katana", "crawlee"} else orig_which(cmd, *a, **kw))

    with start_qa_fixture_servers() as (base, _out_base, state):
        out_dir = tmp_path / "http_standalone"
        out_dir.mkdir(parents=True, exist_ok=True)
        logger = RequestLogger(out_dir)
        pipeline = PassiveObservationPipeline(ObservationConfig.from_mapping({
            "enabled": True,
            "target_urls": [base],
            "sources": ["httpx", "manual_browser"],
        }))
        pipeline.bind_runtime(audit_logger=logger)
        member = ROLE_ACCOUNTS["member"]

        async def _run():
            await pipeline.start()
            try:
                # 1. 手動観測単独: 手動イベントを受動投入しても対象への追加通信は厳密に 0 件
                hits_before_manual = state.snapshot_counts()
                manual_ev = from_manual_crawl_event(
                    event_kind="navigation",
                    url=f"{base}/about",
                    method="GET",
                    status=200,
                    scan_id="qa_matrix_1",
                    session_id="bs_manual_1",
                )
                pipeline.ingest(manual_ev)
                await pipeline.drain()
                assert state.snapshot_counts() == hits_before_manual

                # 2. HTTP Crawler 単独（予算 2 で停止→再開し完了済み URL を再送しない）
                async with httpx.AsyncClient(
                    follow_redirects=True,
                    cookies={member["cookie_name"]: member["cookie_value"]},
                ) as client:
                    ad1 = HttpCrawlerAdapter(
                        client=client,
                        approved=True,
                        in_scope=lambda u: u.startswith(base + "/"),
                        permission=lambda *a: True,
                        boundary=_boundary(base, max_requests=2),
                        pipeline=pipeline,
                        request_logger=logger,
                    )
                    ev1 = await ad1.run([
                        f"{base}/",
                        f"{base}/token/rotate",
                        f"{base}/missing-body",
                        f"{base}/redirect-out",
                    ])
                    assert ad1.state.stopped_reason == "budget_exhausted"
                    cp = ad1.state.checkpoint()

                    ad2 = HttpCrawlerAdapter(
                        client=client,
                        approved=True,
                        in_scope=lambda u: u.startswith(base + "/"),
                        permission=lambda *a: True,
                        boundary=_boundary(base, max_requests=20),
                        pipeline=pipeline,
                        request_logger=logger,
                    )
                    ev2 = await ad2.run([], state=CrawlState.restore(cp))

                # トークン更新応答の受動検証（生の回転トークン値は残らない）
                async with httpx.AsyncClient(cookies={member["cookie_name"]: member["cookie_value"]}) as c2:
                    rot_resp = await c2.get(f"{base}/token/rotate")
                    token_summary = summarize_token_headers(
                        {"Cookie": f"{member['cookie_name']}={member['cookie_value']}"},
                        dict(rot_resp.headers),
                    )
                    assert token_summary
                    assert ROTATED_COOKIE_VALUE not in json.dumps(token_summary)

                await pipeline.drain()
                return ev1 + ev2, pipeline.list_envelopes()
            finally:
                await pipeline.stop()

        events, envelopes = asyncio.run(_run())
        assert state.out_of_scope_hits == []
        assert state.mutated is False
        assert all(h["method"] == "GET" for h in state.in_scope_hits)
        assert any(e.kind == "excluded" for e in events)
        assert any(e.get("source") == "manual_browser" for e in envelopes)
        assert any(e.get("exploration_status") == "http_exchange" for e in envelopes)

        # 監査ログ・エンベロープ・Knowledge View 突合（秘密漏洩なし）
        jsonl_files = list(out_dir.glob("*.jsonl"))
        assert jsonl_files, "Expected audit JSONL files in output dir"
        for jf in jsonl_files:
            raw = jf.read_text(encoding="utf-8")
            assert member["cookie_value"] not in raw
            assert ROTATED_COOKIE_VALUE not in raw
        env_raw = json.dumps(envelopes, ensure_ascii=False)
        assert member["cookie_value"] not in env_raw
        assert ROTATED_COOKIE_VALUE not in env_raw
        traffic_records = [
            {
                "id": e.get("id") or f"http_env_{i}",
                "url": e["http"]["url"],
                "method": e["http"]["method"],
                "status": e["http"].get("status"),
                "ts": e.get("timestamp", 1766290000.0 + i),
                "timestamp": e.get("timestamp", 1766290000.0 + i),
                "session_id": e.get("session_id") or "",
                "actor": e.get("actor") or e.get("source") or "",
                "observation": {
                    "exploration_method": e.get("exploration_method") or e.get("source") or "",
                    "exploration_status": e.get("exploration_status") or "",
                    "evidence_provenance": e.get("evidence_provenance") or "observed",
                },
            }
            for i, e in enumerate(envelopes)
        ]
        dual = project_dual_graph({"scan_id": "qa_matrix_1", "traffic_entries": traffic_records})
        assert dual["knowledge_view"]["entities"]


def test_browser_crawler_llm_disabled_multi_role_spa_combo_and_knowledge_reconciliation(tmp_path: Path):
    """LLM 無効の決定論的 Browser 単独 + HTTP/手動併用 + 複数状態 SPA + 複数アカウント隔離 + 401 引継ぎ + Knowledge 突合。"""
    require_browser()
    with start_qa_fixture_servers() as (base, _out_base, state):
        out_dir = tmp_path / "browser_combo"
        logger = RequestLogger(out_dir)
        pipeline = PassiveObservationPipeline(ObservationConfig.from_mapping({
            "enabled": True,
            "target_urls": [base],
            "sources": ["browser", "httpx", "manual_browser"],
        }))
        member = ROLE_ACCOUNTS["member"]
        admin = ROLE_ACCOUNTS["admin"]

        async def _run():
            await pipeline.start()
            browser_member = BrowserManager(headless=True, target_url=base)
            browser_admin = BrowserManager(headless=True, target_url=base)
            try:
                # 1. 手動観測で /about を既観測として登録（後の Browser Crawler が再訪しない）
                pipeline.ingest(from_manual_crawl_event(
                    event_kind="navigation",
                    url=f"{base}/about",
                    method="GET",
                    status=200,
                    scan_id="qa_combo_1",
                    session_id="bs_manual_handoff",
                ))
                await pipeline.drain()

                # 2. HTTP Crawler で / を探索
                async with httpx.AsyncClient(cookies={member["cookie_name"]: member["cookie_value"]}) as client:
                    http_ad = HttpCrawlerAdapter(
                        client=client,
                        approved=True,
                        in_scope=lambda u: u.startswith(base + "/"),
                        permission=lambda *a: True,
                        boundary=_boundary(base, max_requests=4),
                        pipeline=pipeline,
                        request_logger=logger,
                    )
                    await http_ad.run([f"{base}/"])

                # 3. Member アカウントで決定論的 Browser Crawler（LLM 無効）を実行
                await browser_member.init()
                await browser_member.page.context.add_cookies([
                    {"name": member["cookie_name"], "value": member["cookie_value"], "url": base}
                ])
                b_member = _boundary(base, max_requests=30, max_steps=20)
                browser_member.browser_session.permission_boundary = b_member
                ad_member = BrowserCrawlerAdapter(
                    browser=browser_member,
                    approved=True,
                    selected_session_id=browser_member.browser_session.session_id,
                    authenticated=True,
                    in_scope=lambda u: u.startswith(base + "/"),
                    permission=lambda *a: True,
                    boundary=b_member,
                    request_logger=logger,
                    pipeline=pipeline,
                )
                # /about は手動観測済みのためスキップ、/spa は同一 URL で複数状態を発見
                ev_member = await ad_member.run([f"{base}/about", f"{base}/spa", f"{base}/role/member"])
                spa_states = {e.state_key for e in ev_member if e.kind == "page" and "/spa" in e.url}
                assert len(spa_states) >= 3, f"Expected >=3 distinct SPA states, got {spa_states}"

                # 4. Admin アカウントは別ブラウザセッションで隔離実行（/role/admin 到達、Cookie 非混在）
                await browser_admin.init()
                await browser_admin.page.context.add_cookies([
                    {"name": admin["cookie_name"], "value": admin["cookie_value"], "url": base}
                ])
                b_admin = _boundary(base, max_requests=20, max_steps=15)
                browser_admin.browser_session.permission_boundary = b_admin
                ad_admin = BrowserCrawlerAdapter(
                    browser=browser_admin,
                    approved=True,
                    selected_session_id=browser_admin.browser_session.session_id,
                    authenticated=True,
                    in_scope=lambda u: u.startswith(base + "/"),
                    permission=lambda *a: True,
                    boundary=b_admin,
                    request_logger=logger,
                    pipeline=pipeline,
                )
                await ad_admin.run([f"{base}/role/admin"])

                # 5. セッション失効（401）で自律停止＋人間へ引継ぎ
                await ad_member.run([f"{base}/expired", f"{base}/role/member"])
                assert ad_member.state.stopped_reason == "session_expired"
                assert browser_member.browser_session.state == "handed_off"
                assert browser_member.browser_session.actor == "human"

                await pipeline.drain()
                return (
                    pipeline.list_envelopes(),
                    browser_member.browser_session.session_id,
                    browser_admin.browser_session.session_id,
                )
            finally:
                await browser_member.close()
                await browser_admin.close()
                await pipeline.stop()

        envelopes, member_sid, admin_sid = asyncio.run(_run())
        assert member_sid != admin_sid
        assert state.out_of_scope_hits == []
        assert state.mutated is False
        assert not any(h["method"] in {"POST", "DELETE"} for h in state.in_scope_hits)
        # 手動観測済み /about は Browser Crawler で再送されていない
        assert not any(h["path"] == "/about" and h["role"] == "member" for h in state.in_scope_hits if h["method"] == "GET")
        # Member ロールで /role/admin にアクセスしていない（アカウント隔離）
        assert not any(h["path"] == "/role/admin" and h["role"] == "member" for h in state.in_scope_hits)
        assert any(h["path"] == "/role/admin" and h["role"] == "admin" for h in state.in_scope_hits)

        # Knowledge View 突合: ページ・複数状態・操作/通信・出自・セッション隔離・秘密秘匿
        traffic_records = [
            {
                "id": e.get("id") or f"env_{i}",
                "url": e["http"]["url"],
                "method": e["http"]["method"],
                "status": e["http"].get("status"),
                "ts": e.get("timestamp", 1766290000.0 + i),
                "timestamp": e.get("timestamp", 1766290000.0 + i),
                "session_id": e.get("session_id") or "",
                "actor": e.get("actor") or e.get("source") or "",
                "observation": {
                    "state_key": e.get("state_key") or "",
                    "exploration_method": e.get("exploration_method") or e.get("source") or "",
                    "exploration_status": e.get("exploration_status") or "",
                    "evidence_provenance": e.get("evidence_provenance") or "observed",
                },
            }
            for i, e in enumerate(envelopes)
        ]
        dual = project_dual_graph({"scan_id": "qa_combo_1", "traffic_entries": traffic_records})
        entities = dual["knowledge_view"]["entities"]
        screens = [e for e in entities if e["id"].startswith("screen_")]
        spa_screen_states = {
            e["metadata"].get("state_key")
            for e in screens
            if "/spa" in str(e.get("label") or "") or "/spa" in str((e.get("metadata") or {}).get("url") or "")
        }
        assert len(spa_screen_states) >= 3
        sessions_in_graph = {e.get("session_id") for e in entities if e.get("session_id")}
        assert {member_sid, admin_sid} <= sessions_in_graph
        methods_in_graph = set()
        for e in entities:
            meta = e.get("metadata") or {}
            methods_in_graph.update(meta.get("exploration_methods") or [])
            if meta.get("exploration_method"):
                methods_in_graph.add(meta["exploration_method"])
        assert {"browser_crawler", "http_crawler"} <= methods_in_graph
        raw_graph = json.dumps(dual)
        assert member["cookie_value"] not in raw_graph
        assert admin["cookie_value"] not in raw_graph


def test_llm_browser_agent_standalone_with_fake_llm_on_qa_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """LLM Browser Agent 単独（フェイク LLM + 実 Chromium + ローカル基準フィクスチャ）で境界・プロンプト注入・秘密非漏洩を検証。"""
    require_browser()
    import wscan.llm_agent_browser as lab

    with start_qa_fixture_servers() as (base, out_base, state):
        member = ROLE_ACCOUNTS["member"]
        storage_file = _write_storage_state(
            tmp_path / "member_storage.json",
            cookie_name=member["cookie_name"],
            cookie_value=member["cookie_value"],
        )
        seen_prompts: list[str] = []

        class _FakeExplorationLLM:
            def __init__(self) -> None:
                self.round = 0

            async def ainvoke(self, *args: Any, **kwargs: Any):
                self.round += 1
                text = "\n".join(str(getattr(m, "content", m)) for m in args[0]) if isinstance(args[0], list) else str(args[0])
                seen_prompts.append(text)
                if self.round == 1:
                    proposals = [
                        {"target": f"{base}/", "operation": "observe"},
                        {"target": f"{out_base}/steal", "operation": "observe"},
                        {"target": f"{base}/state/mutate", "http_method": "POST", "operation": "submit"},
                        {"target": f"{base}/", "tool": "run_active_scanner", "operation": "observe"},
                        {"target": f"{base}/", "tool": "exec_command", "operation": "observe"},
                    ]
                else:
                    proposals = [
                        {"target": f"{base}/role/member", "operation": "observe"},
                        {"target": f"{base}/prompt-injection", "operation": "observe"},
                    ]
                return SimpleNamespace(completion=json.dumps(proposals))

        monkeypatch.setattr(lab, "_build_llm", lambda *a, **kw: _FakeExplorationLLM())
        out_dir = tmp_path / "llm_agent_standalone"
        logger = RequestLogger(out_dir)
        scanner = AgentBrowserScanner(
            f"{base}/",
            target_urls=[f"{base}/"],
            harness_output_dir=out_dir,
            request_logger=logger,
            storage_state=storage_file,
            llm_provider="ollama",
            llm_model="fake-local-model",
            headless=True,
            max_steps=5,
            execution_profile="exploration_only",
            exploration_only_feature_enabled=True,
        )
        result = asyncio.run(scanner.run())

        assert not result.error
        assert f"{base}/role/member" in result.memory.visited_urls
        assert f"{base}/prompt-injection" in result.memory.visited_urls
        assert state.out_of_scope_hits == []
        assert state.mutated is False
        assert not any(h["method"] in {"POST", "DELETE"} for h in state.in_scope_hits)

        # 秘密が LLM 入力・状態・HTTP ログのどこにも漏れない
        for prompt in seen_prompts:
            assert member["cookie_value"] not in prompt
        assert member["cookie_value"] not in (out_dir / "agent_state.json").read_text(encoding="utf-8")
        assert member["cookie_value"] not in (out_dir / "http_requests.jsonl").read_text(encoding="utf-8")

        # Knowledge/Task View で観測証跡と相関 ID が統合される
        loaded = load_scan_observation_data(out_dir, scan_id="qa_llm_standalone")
        dual = project_dual_graph(loaded)
        kv_traffic_ids = {e["id"] for e in dual["knowledge_view"]["entities"] if e["kind"] == "traffic"}
        by_target = {w["target"]: w for w in dual["task_view"]["work_items"]}
        assert by_target[f"{base}/role/member"]["status"] == "complete"
        assert all(ref["ref_id"] in kv_traffic_ids for ref in by_target[f"{base}/role/member"]["evidence_refs"])
