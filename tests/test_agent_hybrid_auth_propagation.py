import asyncio
import json
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock
import pytest
import uvicorn
from fastapi.testclient import TestClient
import main
from wscan.monitor import MonitorServer


@pytest.mark.parametrize("mode", ["agent", "hybrid"])
def test_agent_and_hybrid_phase1_kwargs_propagation(tmp_path, monkeypatch, mode):
    captured_kwargs = []
    fake_scan_engines = []
    emitted_statuses = []
    done = asyncio.Event()
    server_ref = []

    class FakeServer:
        should_exit = False

        def __init__(self, config):
            server_ref.append(self)

        async def serve(self):
            await done.wait()
            self.should_exit = True

    is_agent = mode == "agent"
    scan_data = {
        "url": "http://fixture.test/",
        "llm": "none",
        "agent_mode": is_agent,
        "hybrid_mode": not is_agent,
        "llm_budget_tokens": 100000,
        "mfa_totp_secret": "JBSWY3DPEHPK3PXP",
        "storage_state": "output/uploads/storage.json",
        "target_urls": ["http://fixture.test/api"],
        "access_urls": ["http://fixture.test/login"],
        "exclude_urls": ["http://fixture.test/logout"],
        "exclude_fields": ["csrf_token"],
    }
    if not is_agent:
        # llm=none だけでは偵察も飛ばすので、偵察の LLM を明示する（engine は偽物で送信しない）
        scan_data["hybrid_llm"] = "ollama"
        # ダッシュボードで切った決定論確認ツールが Hybrid 偵察まで届くこと
        scan_data["agent_grounding_tools"] = False

    submitted = False

    async def awaiting(monitor):
        nonlocal submitted
        if not submitted:
            submitted = True
            monitor.scan_request_data = scan_data
            monitor.scan_request_event.set()

    class FakeAgentEngine:
        def __init__(self, **kwargs):
            captured_kwargs.append(kwargs)
            self.output_dir = tmp_path

        async def run(self):
            if server_ref:
                server_ref[0].should_exit = True
            done.set()
            return MagicMock(error=None, success=True, findings=[])

        async def run_recon(self):
            from wscan.agent_engine import AgentHandoffData
            return AgentHandoffData(
                discovered_urls=["http://fixture.test/"],
                coverage_complete=False,
                coverage_gaps=["network_scope_blocked: request blocked"],
                network_guard_errors=["network_scope_blocked:out_of_scope_destination:https://outside.test/"],
            )

    class FakeScanEngine:
        def __init__(self, **kwargs):
            self.output_dir = tmp_path
            self.wave_errors = []
            self.payload_gen = SimpleNamespace(scan_budget_state=None)
            self._persist_llm_usage = lambda: True
            fake_scan_engines.append(self)

        async def run(self):
            if server_ref:
                server_ref[0].should_exit = True
            done.set()
            return

    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", awaiting)
    original_emit_status = MonitorServer.emit_status
    async def capture_status(self, message, state="running"):
        emitted_statuses.append((message, state))
        return await original_emit_status(self, message, state)
    monkeypatch.setattr(MonitorServer, "emit_status", capture_status)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr("wscan.agent_engine.AgentEngine", FakeAgentEngine)
    monkeypatch.setattr("wscan.engine.ScanEngine", FakeScanEngine)
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(main, "_CFG", {"report_lang": "ja", "llm_provider": "none"})
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1", "--port", "19876"])

    asyncio.run(asyncio.wait_for(main.run_serve(main.parse_args()), timeout=5))
    assert captured_kwargs[0]["scan_budget_state"].budget.tokens == 100000
    if not is_agent:
        assert fake_scan_engines[0].payload_gen.scan_budget_state is captured_kwargs[0]["scan_budget_state"]

    assert len(captured_kwargs) >= 1
    kw = captured_kwargs[0]
    assert kw["totp_secret"] == "JBSWY3DPEHPK3PXP"
    assert kw["storage_state"] == "output/uploads/storage.json"
    assert kw["target_urls"] == ["http://fixture.test/api"]
    assert kw["access_urls"] == ["http://fixture.test/login"]
    assert kw["exclude_urls"] == ["http://fixture.test/logout"]
    assert kw["exclude_fields"] == ["csrf_token"]
    # 未指定なら既定で有効、指定すれば無効化が届く
    assert kw["grounding_tools"] is is_agent
    if mode == "hybrid":
        assert fake_scan_engines[0].wave_errors == [
            "hybrid_agent_recon_incomplete:coverage_incomplete",
            "network_scope_blocked:out_of_scope_destination:https://outside.test/",
            "hybrid_agent_recon_coverage_gap:network_scope_blocked: request blocked",
        ]
        assert any("0 件でも安全・完了を意味しません" in msg for msg, _ in emitted_statuses)


def test_agent_receives_direct_totp_secret_key(tmp_path, monkeypatch):
    captured_kwargs = []
    done = asyncio.Event()
    server_ref = []

    class FakeServer:
        should_exit = False

        def __init__(self, config):
            server_ref.append(self)

        async def serve(self):
            await done.wait()
            self.should_exit = True

    scan_data = {
        "url": "http://fixture.test/",
        "llm": "none",
        "agent_mode": True,
        "totp_secret": "DIRECTSECRET123",
        "storage_state": "output/uploads/state.json",
    }

    submitted = False

    async def awaiting(monitor):
        nonlocal submitted
        if not submitted:
            submitted = True
            monitor.scan_request_data = scan_data
            monitor.scan_request_event.set()

    class FakeAgentEngine:
        def __init__(self, **kwargs):
            captured_kwargs.append(kwargs)
            self.output_dir = tmp_path

        async def run(self):
            if server_ref:
                server_ref[0].should_exit = True
            done.set()
            return MagicMock(error=None, success=True, findings=[])

    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", awaiting)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr("wscan.agent_engine.AgentEngine", FakeAgentEngine)
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(main, "_CFG", {"report_lang": "ja", "llm_provider": "none"})
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1", "--port", "19877"])

    asyncio.run(asyncio.wait_for(main.run_serve(main.parse_args()), timeout=5))

    assert len(captured_kwargs) == 1
    assert captured_kwargs[0]["totp_secret"] == "DIRECTSECRET123"
    assert captured_kwargs[0]["storage_state"] == "output/uploads/state.json"
    assert captured_kwargs[0]["target_urls"] == []
    assert captured_kwargs[0]["access_urls"] == []
    assert captured_kwargs[0]["exclude_urls"] == []
    assert captured_kwargs[0]["exclude_fields"] == []


def test_non_hybrid_serve_submission_constructs_scan_engine(tmp_path, monkeypatch):
    """Ensure non-hybrid serve scan submissions construct ScanEngine cleanly without UnboundLocalError."""
    captured_kwargs = []
    done = asyncio.Event()
    server_ref = []

    class FakeServer:
        should_exit = False

        def __init__(self, config):
            server_ref.append(self)

        async def serve(self):
            await done.wait()
            self.should_exit = True

    scan_data = {
        "url": "http://fixture.test/",
        "llm": "none",
        "agent_mode": False,
        "hybrid_mode": False,
    }

    submitted = False

    async def awaiting(monitor):
        nonlocal submitted
        if not submitted:
            submitted = True
            monitor.scan_request_data = scan_data
            monitor.scan_request_event.set()

    class FakeScanEngine:
        def __init__(self, **kwargs):
            captured_kwargs.append(kwargs)
            self.output_dir = tmp_path

        async def run(self):
            if server_ref:
                server_ref[0].should_exit = True
            done.set()

    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", awaiting)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr("wscan.engine.ScanEngine", FakeScanEngine)
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(main, "_CFG", {"report_lang": "ja", "llm_provider": "none"})
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1", "--port", "19878"])

    asyncio.run(asyncio.wait_for(main.run_serve(main.parse_args()), timeout=5))

    assert len(captured_kwargs) == 1
    assert captured_kwargs[0]["handoff_cookies"] == []
    assert captured_kwargs[0]["seed_urls"] is None


def test_serve_restores_redacted_form_urls_and_broadcasts_redacted(tmp_path, monkeypatch):
    """画面が伏字の URL を送り返しても、engine は実値・配信は伏せた値を受ける。"""
    url_cfg = {
        "proxy": "http://puser:Pr0xyPw9@proxy.test:8080",
        "login_url": "http://app.test/login?token=LoginTok99",
        "target_urls": ["http://tuser:TgtPw555@app.test/", "http://app.test/b#access_token=FragTok1"],
    }
    secrets = ("Pr0xyPw9", "LoginTok99", "TgtPw555", "FragTok1", "puser", "tuser")
    captured, events = [], []
    done = asyncio.Event()
    server_ref = []

    class FakeServer:
        should_exit = False

        def __init__(self, config):
            server_ref.append(self)

        async def serve(self):
            await done.wait()
            self.should_exit = True

    submitted = False

    async def awaiting(monitor):
        nonlocal submitted
        if not submitted:
            submitted = True
            form = TestClient(monitor.app).get("/api/config/defaults").json()
            monitor.scan_request_data = {
                "url": "http://app.test/", "llm": "none",
                **{k: form[k] for k in ("proxy", "login_url")},
                "target_urls": form["target_urls"].split("\n"),
            }
            monitor.scan_request_event.set()

    async def scan_started(monitor, config):
        events.append(config)

    class FakeScanEngine:
        def __init__(self, **kwargs):
            captured.append(kwargs)
            self.output_dir = tmp_path

        def _terminal_status(self):
            return "done"

        async def run(self):
            server_ref[0].should_exit = True
            done.set()

    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", awaiting)
    monkeypatch.setattr(MonitorServer, "emit_scan_started", scan_started)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr("wscan.engine.ScanEngine", FakeScanEngine)
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(main, "_CFG", {**url_cfg, "report_lang": "ja", "llm_provider": "none"})
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1", "--port", "19879"])

    asyncio.run(asyncio.wait_for(main.run_serve(main.parse_args()), timeout=5))

    assert captured[0]["proxy"] == url_cfg["proxy"]
    assert captured[0]["login_url"] == url_cfg["login_url"]
    assert captured[0]["target_urls"] == url_cfg["target_urls"]
    published = json.dumps(events) + (tmp_path / "scan_config.json").read_text(encoding="utf-8")
    for secret in secrets:
        assert secret not in published
