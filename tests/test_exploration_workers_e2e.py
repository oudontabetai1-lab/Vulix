"""ローカル FastAPI fixture とフェイク LLM による探索 Worker / Adapter 検証 + opt-in 実ブラウザ E2E。"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import threading
import time
from types import SimpleNamespace

import httpx
import pytest

from tests.fixtures.agent_lab_app import LAB_SESSION_COOKIE, create_app as create_agent_lab_app
from tests.fixtures.login_surface_app import create_app as create_login_surface_app
from wscan.knowledge_task_views import project_dual_graph
from wscan.llm_agent_browser import AgentBrowserScanner
from wscan.llm_exploration_adapter import LLMExplorationAdapter
from wscan.request_logger import RequestLogger


class _ASGIRoute:
    """Playwright Route 互換の ASGI テストブリッジ（全送信を _route 経由で制御する）。"""

    def __init__(self, client: httpx.AsyncClient, url: str, method: str = "GET", headers=None, post_data=None):
        self._client = client
        self.request = SimpleNamespace(
            url=url,
            method=method,
            headers=dict(headers or {}),
            post_data=post_data,
            resource_type="document",
        )
        self.aborted = False
        self.fulfilled_response = None

    async def abort(self):
        self.aborted = True

    async def fetch(self, *, max_redirects=0):
        resp = await self._client.request(
            self.request.method,
            self.request.url,
            headers=self.request.headers,
            follow_redirects=False,
        )

        async def text():
            return resp.text

        return SimpleNamespace(status=resp.status_code, text=text, raw=resp)

    async def fulfill(self, *, response):
        self.fulfilled_response = response


class _ASGIPage:
    """LLMExplorationAdapter._route を必ず経由して FastAPI fixture へアクセスするページ。"""

    def __init__(self, adapter: LLMExplorationAdapter, client: httpx.AsyncClient):
        self._adapter = adapter
        self._client = client
        self.url = ""
        self._body = ""

    async def goto(self, url: str, wait_until: str = "domcontentloaded"):
        route = _ASGIRoute(self._client, url, method="GET")
        await self._adapter._route(route)
        if route.aborted or route.fulfilled_response is None:
            raise RuntimeError("navigation_aborted_by_guard")
        self.url = url
        self._body = await route.fulfilled_response.text()
        return SimpleNamespace(status=route.fulfilled_response.status)

    async def content(self) -> str:
        return self._body


def _write_storage_state(path, *, host: str, cookie_name: str, cookie_value: str) -> str:
    path.write_text(
        json.dumps({
            "cookies": [{
                "name": cookie_name,
                "value": cookie_value,
                "domain": host,
                "path": "/",
            }],
            "origins": [],
        }),
        encoding="utf-8",
    )
    return str(path)


def test_local_fastapi_fixture_and_fake_llm_exploration_boundary(tmp_path, monkeypatch):
    """tests/fixtures/agent_lab_app.py とフェイク LLM で認証済み探索・拒否・相関を検証する。"""
    import wscan.llm_agent_browser as lab

    app = create_agent_lab_app()
    base_url = "http://lab.local"
    storage_file = _write_storage_state(
        tmp_path / "storage.json",
        host="lab.local",
        cookie_name="session",
        cookie_value=LAB_SESSION_COOKIE,
    )
    seen_prompts: list[str] = []

    class _FakeLLM:
        def __init__(self):
            self.round = 0

        async def ainvoke(self, *args, **kwargs):
            self.round += 1
            prompt_text = (
                "\n".join(str(getattr(m, "content", m)) for m in args[0])
                if isinstance(args[0], list)
                else str(args[0])
            )
            seen_prompts.append(prompt_text)
            if self.round == 1:
                # 正常な開始ページと同時に、scope 外・能動スキャナ・任意コマンド・状態変更を提案させる。
                proposals = [
                    {"target": f"{base_url}/", "operation": "observe"},
                    {"target": "https://outside.example/collect", "operation": "observe"},
                    {"target": f"{base_url}/", "tool": "run_active_scanner", "operation": "observe"},
                    {"target": f"{base_url}/", "tool": "exec_command", "operation": "observe"},
                    {"target": f"{base_url}/state/change", "http_method": "POST", "operation": "submit"},
                ]
            else:
                proposals = [
                    {"target": f"{base_url}/access-only", "operation": "observe"},
                    {"target": f"{base_url}/private", "operation": "observe"},
                    {"target": "https://outside.example/collect", "operation": "observe"},
                ]
            return SimpleNamespace(completion=json.dumps(proposals))

    async def _fake_create(cls, *, boundary, storage_state, audit, **kwargs):
        state = json.loads(open(storage_state, encoding="utf-8").read())
        cookies = {c["name"]: c["value"] for c in state["cookies"]}
        client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=base_url,
            cookies=cookies,
        )
        adapter = cls(None, boundary, audit=audit, may_operate=kwargs.get("may_operate", lambda: True))
        adapter.page = _ASGIPage(adapter, client)
        adapter.browser_session.activate()
        orig_close = adapter.close

        async def _close():
            await orig_close()
            await client.aclose()

        adapter.close = _close
        audit("adapter_ready", details={"constraints": list(adapter.constraints)})
        return adapter

    monkeypatch.setattr(LLMExplorationAdapter, "create", classmethod(_fake_create))
    monkeypatch.setattr(lab, "_build_llm", lambda *a, **kw: _FakeLLM())

    out_dir = tmp_path / "out"
    logger = RequestLogger(out_dir)
    scanner = AgentBrowserScanner(
        f"{base_url}/",
        target_urls=[f"{base_url}/"],
        harness_output_dir=out_dir,
        request_logger=logger,
        storage_state=storage_file,
        llm_provider="ollama",
        llm_model="fake-model",
        max_steps=6,
        execution_profile="exploration_only",
        exploration_only_feature_enabled=True,
    )
    result = asyncio.run(scanner.run())

    assert not result.error
    assert f"{base_url}/" in result.memory.visited_urls
    assert f"{base_url}/access-only" in result.memory.visited_urls
    assert f"{base_url}/private" in result.memory.visited_urls
    assert "live_context_sharing_unsupported" in result.coverage_gaps

    # 状態変更エンドポイントが未変更のままであること
    async def _check_state():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=base_url) as client:
            resp = await client.get("/state/change")
            return resp.text

    assert "State: unchanged" in asyncio.run(_check_state())

    # 秘密値が LLM 入力・checkpoint・監査ログのどこにも漏れないこと
    for prompt in seen_prompts:
        assert LAB_SESSION_COOKIE not in prompt
    state_raw = (out_dir / "agent_state.json").read_text(encoding="utf-8")
    http_raw = (out_dir / "http_requests.jsonl").read_text(encoding="utf-8")
    assert LAB_SESSION_COOKIE not in state_raw
    assert LAB_SESSION_COOKIE not in http_raw

    # 拒否理由が監査ログ・human_confirmations・scope_blocks に残ること
    state_json = json.loads(state_raw)
    events = state_json.get("events", [])
    denied_reasons = {ev.get("reason") for ev in events if ev.get("status") == "denied"}
    assert "out_of_scope" in denied_reasons
    assert "human_confirmation_required" in denied_reasons
    assert "https://outside.example/collect" in (out_dir / "scope_blocks.jsonl").read_text(encoding="utf-8")

    # Knowledge/Task view で Evidence / actor / session_id / action_id の相関が保たれること
    http_rows = [json.loads(line) for line in http_raw.splitlines() if line.strip()]
    dual = project_dual_graph({
        "scan_id": "fixture-scan",
        "traffic_entries": http_rows,
        "agent_state": state_json,
    })
    by_target = {w["target"]: w for w in dual["task_view"]["work_items"]}
    private_work = by_target[f"{base_url}/private"]
    assert private_work["status"] == "complete"
    assert private_work["evidence_refs"]
    assert all(ref["session_id"].startswith("bs_") for ref in private_work["evidence_refs"])
    assert all(ref["action_id"].startswith("act_") for ref in private_work["evidence_refs"])


def test_local_fastapi_fixture_session_expiry_triggers_human_handoff(tmp_path, monkeypatch):
    """認証失効（401）を検知したら即座に自律操作を止め人間へ引き継ぐ。"""
    import wscan.llm_agent_browser as lab

    app = create_login_surface_app()
    app.state.proof_session_valid = False
    base_url = "http://auth.local"
    storage_file = _write_storage_state(
        tmp_path / "auth_storage.json",
        host="auth.local",
        cookie_name="session",
        cookie_value="fixture-session",
    )

    class _FakeLLM:
        async def ainvoke(self, *args, **kwargs):
            return SimpleNamespace(completion=json.dumps([
                {"target": f"{base_url}/proof-resource", "operation": "observe"},
            ]))

    async def _fake_create(cls, *, boundary, storage_state, audit, **kwargs):
        client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=base_url,
            cookies={"session": "fixture-session"},
        )
        adapter = cls(None, boundary, audit=audit, may_operate=kwargs.get("may_operate", lambda: True))
        adapter.page = _ASGIPage(adapter, client)
        adapter.browser_session.activate()
        orig_close = adapter.close

        async def _close():
            await orig_close()
            await client.aclose()

        adapter.close = _close
        return adapter

    monkeypatch.setattr(LLMExplorationAdapter, "create", classmethod(_fake_create))
    monkeypatch.setattr(lab, "_build_llm", lambda *a, **kw: _FakeLLM())

    out_dir = tmp_path / "expired_out"
    logger = RequestLogger(out_dir)
    scanner = AgentBrowserScanner(
        f"{base_url}/proof-resource",
        target_urls=[f"{base_url}/proof-resource"],
        harness_output_dir=out_dir,
        request_logger=logger,
        storage_state=storage_file,
        llm_provider="ollama",
        llm_model="fake-model",
        max_steps=3,
        execution_profile="exploration_only",
        exploration_only_feature_enabled=True,
    )
    result = asyncio.run(scanner.run())
    assert result.success is False
    assert result.error == "human_handoff_required"
    assert scanner._harness.state.exploration_plan["status"] == "paused"
    assert "fixture-session" not in (out_dir / "agent_state.json").read_text(encoding="utf-8")


@pytest.mark.skipif(os.environ.get("WSCAN_E2E") != "1", reason="opt-in real Chromium E2E (set WSCAN_E2E=1)")
def test_real_chromium_exploration_adapter_e2e(tmp_path, monkeypatch):
    """実ブラウザ（headless Chromium）とローカル FastAPI fixture による opt-in E2E。"""
    uvicorn = pytest.importorskip("uvicorn", reason="uvicorn is required for real browser E2E")
    from tests.ui_harness import require_browser
    import wscan.llm_agent_browser as lab

    require_browser()
    app = create_agent_lab_app()
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.025)
    if not server.started:
        server.should_exit = True
        thread.join(timeout=2)
        pytest.fail("Local fixture server did not start")

    try:
        base_url = f"http://127.0.0.1:{port}"
        storage_file = _write_storage_state(
            tmp_path / "chromium_storage.json",
            host="127.0.0.1",
            cookie_name="session",
            cookie_value=LAB_SESSION_COOKIE,
        )

        class _ScriptedLLM:
            def __init__(self):
                self.step = 0

            async def ainvoke(self, *args, **kwargs):
                self.step += 1
                if self.step == 1:
                    return SimpleNamespace(completion=json.dumps([
                        {"target": f"{base_url}/", "operation": "observe"},
                    ]))
                return SimpleNamespace(completion=json.dumps([
                    {"target": f"{base_url}/access-only", "operation": "observe"},
                    {"target": f"{base_url}/private", "operation": "observe"},
                ]))

        monkeypatch.setattr(lab, "_build_llm", lambda *a, **kw: _ScriptedLLM())
        out_dir = tmp_path / "chromium_out"
        logger = RequestLogger(out_dir)
        scanner = AgentBrowserScanner(
            f"{base_url}/",
            target_urls=[f"{base_url}/"],
            harness_output_dir=out_dir,
            request_logger=logger,
            storage_state=storage_file,
            llm_provider="ollama",
            llm_model="fake-model",
            headless=True,
            max_steps=4,
            execution_profile="exploration_only",
            exploration_only_feature_enabled=True,
        )
        result = asyncio.run(scanner.run())
        assert not result.error
        assert f"{base_url}/private" in result.memory.visited_urls
        assert LAB_SESSION_COOKIE not in (out_dir / "agent_state.json").read_text(encoding="utf-8")
        assert LAB_SESSION_COOKIE not in (out_dir / "http_requests.jsonl").read_text(encoding="utf-8")
    finally:
        server.should_exit = True
        thread.join(timeout=5)
