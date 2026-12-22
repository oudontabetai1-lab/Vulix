"""sasori_crawler 探索方式のライフサイクル結合テスト（モック REST + 偽子・孫プロセス + 併用・取消・障害）。"""
from __future__ import annotations

import asyncio
from pathlib import Path
import sys
import time

from fastapi.testclient import TestClient
import pytest

from tests.test_sasori_lifecycle import (
    _assert_no_orphans_and_workdir_cleaned,
    _setup_mock_install,
)
from wscan.monitor import MonitorServer
from wscan.runtime_scope_guard import ScopePolicy
from wscan.sasori_provider import SasoriProvider
from wscan.workspace_exploration import WorkspaceExplorationManager


def _wait_method_settled(
    mgr: WorkspaceExplorationManager,
    principal: str,
    assessment_id: str,
    method: str,
    timeout: float = 8.0,
) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        st = mgr.get_method_states(principal, assessment_id)[method]
        if st["state"] != "running":
            return st
        time.sleep(0.05)
    return mgr.get_method_states(principal, assessment_id)[method]


def test_workspace_sasori_complete_and_concurrent_with_manual_observation(tmp_path: Path):
    """sasori_crawler と manual_observation を同時併用実行し、完了状態・件数・境界渡し・孤児ゼロを確認。"""
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"
    scope = ScopePolicy(target_urls=("http://127.0.0.1:9000/",))
    captured_boundary = {}

    def _factory(**kw):
        captured_boundary["boundary"] = kw["permission_boundary"]
        return SasoriProvider(
            **kw,
            state_base_dir=state_base,
            poll_interval_seconds=0.05,
            startup_timeout_seconds=5.0,
            extra_env={"MOCK_SASORI_STATE_FILE": str(state_file), "MOCK_SASORI_MODE": "complete"},
        )

    async def _run():
        mgr = WorkspaceExplorationManager()
        await mgr.start_methods(
            principal="p1",
            assessment_id="default",
            scan_id="",
            methods=["sasori_crawler", "manual_observation"],
            scope_policy=scope,
            budget={"max_steps": 10, "max_requests": 20, "max_duration_seconds": 15, "max_concurrency": 1},
            exploration_only_enabled=True,
            sasori_crawl_enabled=True,
            sasori_dir=str(root),
            sasori_node_executable=sys.executable,
            sasori_control_proxy_available=True,
            sasori_provider_factory=_factory,
        )
        # sasori_crawler の完了を待つ間、manual_observation は独立して running を維持
        task = mgr._tasks.get(("p1", "default", "sasori_crawler"))
        if task is not None:
            await task
        states = mgr.get_method_states("p1", "default")
        await mgr.stop_methods(principal="p1", assessment_id="default", method="manual_observation")
        return states

    states = asyncio.run(_run())
    assert captured_boundary["boundary"].profile_name == "exploration_only"
    assert states["manual_observation"]["state"] == "running"
    assert states["sasori_crawler"]["state"] == "completed"
    assert states["sasori_crawler"]["completeness"] == "complete"
    assert states["sasori_crawler"]["observed_count"] == 1
    _assert_no_orphans_and_workdir_cleaned(state_file, state_base)


@pytest.mark.parametrize(
    "mock_mode,expected_state,expected_completeness",
    [
        ("empty", "unknown", "unknown"),
        ("crash_mid_scan", "failed", "partial"),
        ("remote_failed", "failed", "partial"),
    ],
)
def test_workspace_sasori_failure_and_empty_never_report_completed(
    tmp_path: Path, mock_mode: str, expected_state: str, expected_completeness: str
):
    """空スキャン・クラッシュ・失敗で偽の completed を出さず、子・孫プロセスも残らない。"""
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"
    scope = ScopePolicy(target_urls=("http://127.0.0.1:9000/",))

    def _factory(**kw):
        return SasoriProvider(
            **kw,
            state_base_dir=state_base,
            poll_interval_seconds=0.05,
            startup_timeout_seconds=5.0,
            extra_env={"MOCK_SASORI_STATE_FILE": str(state_file), "MOCK_SASORI_MODE": mock_mode},
        )

    async def _run():
        mgr = WorkspaceExplorationManager()
        await mgr.start_methods(
            principal="p1",
            assessment_id="default",
            scan_id="",
            methods=["sasori_crawler"],
            scope_policy=scope,
            budget={"max_steps": 10, "max_requests": 20, "max_duration_seconds": 10, "max_concurrency": 1},
            exploration_only_enabled=True,
            sasori_crawl_enabled=True,
            sasori_dir=str(root),
            sasori_node_executable=sys.executable,
            sasori_control_proxy_available=True,
            sasori_provider_factory=_factory,
        )
        task = mgr._tasks.get(("p1", "default", "sasori_crawler"))
        if task is not None:
            await task
        return mgr.get_method_states("p1", "default")["sasori_crawler"]

    st = asyncio.run(_run())
    assert st["state"] == expected_state
    assert st["state"] != "completed"
    assert st["completeness"] == expected_completeness
    _assert_no_orphans_and_workdir_cleaned(state_file, state_base)


def test_workspace_sasori_cancel_via_stop_methods_triggers_cooperative_stop(tmp_path: Path):
    """stop_methods による取消で協調停止（DELETE）→ 孤児ゼロ → state=cancelled / completeness=partial。"""
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"
    scope = ScopePolicy(target_urls=("http://127.0.0.1:9000/",))

    def _factory(**kw):
        return SasoriProvider(
            **kw,
            state_base_dir=state_base,
            poll_interval_seconds=0.05,
            startup_timeout_seconds=5.0,
            cooperative_stop_grace_seconds=0.8,
            term_grace_seconds=0.5,
            extra_env={"MOCK_SASORI_STATE_FILE": str(state_file), "MOCK_SASORI_MODE": "hang_running"},
        )

    async def _run():
        mgr = WorkspaceExplorationManager()
        await mgr.start_methods(
            principal="p1",
            assessment_id="default",
            scan_id="",
            methods=["sasori_crawler"],
            scope_policy=scope,
            budget={"max_steps": 10, "max_requests": 20, "max_duration_seconds": 30, "max_concurrency": 1},
            exploration_only_enabled=True,
            sasori_crawl_enabled=True,
            sasori_dir=str(root),
            sasori_node_executable=sys.executable,
            sasori_control_proxy_available=True,
            sasori_provider_factory=_factory,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not state_file.is_file():
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.25)
        res = await mgr.stop_methods(principal="p1", assessment_id="default", method="sasori_crawler")
        return res["methods"]["sasori_crawler"]

    st = asyncio.run(_run())
    assert st["state"] in ("cancelled", "stopped")
    assert st["state"] != "completed"
    meta = _assert_no_orphans_and_workdir_cleaned(state_file, state_base)
    assert meta["delete_called"] is True


def test_workspace_sasori_timeout_reports_partial_and_no_orphans(tmp_path: Path):
    """タイムアウト時に partial（偽の complete なし）となり、子・孫プロセスも残らない。"""
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"
    scope = ScopePolicy(target_urls=("http://127.0.0.1:9000/",))

    def _factory(**kw):
        # テストを高速化するため短い max_duration 相当でタイムアウトさせる
        return SasoriProvider(
            **kw,
            state_base_dir=state_base,
            poll_interval_seconds=0.05,
            startup_timeout_seconds=5.0,
            cooperative_stop_grace_seconds=0.3,
            term_grace_seconds=0.3,
            watchdog_grace_seconds=0.1,
            extra_env={"MOCK_SASORI_STATE_FILE": str(state_file), "MOCK_SASORI_MODE": "ignore_sigterm"},
        )

    async def _run():
        mgr = WorkspaceExplorationManager()
        # _run_sasori_crawler 内の max_duration は budget["max_duration_seconds"] から決まる（最小 5 秒）ため、
        # ここでは watchdog 発火を 0.4 秒で検証できるよう budget を 5 秒にしつつ、provider.run を短時間でラップ
        orig_factory = _factory

        def _short_factory(**kw):
            prov = orig_factory(**kw)
            orig_run = prov.run

            async def _short_run(entry_url, **rkw):
                assert rkw["max_duration_seconds"] == 12.0
                rkw["max_duration_seconds"] = 0.2
                return await orig_run(entry_url, **rkw)

            prov.run = _short_run  # type: ignore[method-assign]
            return prov

        await mgr.start_methods(
            principal="p1",
            assessment_id="default",
            scan_id="",
            methods=["sasori_crawler"],
            scope_policy=scope,
            budget={"max_steps": 10, "max_requests": 20, "max_duration_seconds": 12, "max_concurrency": 1},
            exploration_only_enabled=True,
            sasori_crawl_enabled=True,
            sasori_dir=str(root),
            sasori_node_executable=sys.executable,
            sasori_control_proxy_available=True,
            sasori_provider_factory=_short_factory,
        )
        task = mgr._tasks.get(("p1", "default", "sasori_crawler"))
        if task is not None:
            await task
        return mgr.get_method_states("p1", "default")["sasori_crawler"]

    st = asyncio.run(_run())
    assert st["state"] == "partial"
    assert st["completeness"] == "partial"
    assert st["last_reason"] == "sasori_timeout"
    _assert_no_orphans_and_workdir_cleaned(state_file, state_base)


def test_workspace_exploration_api_exposes_sasori_crawler_and_hides_sasori_dir(tmp_path: Path):
    """/api/v1/workspace/exploration/status が sasori_crawler と理由を返し sasori_dir を露出しない。"""
    srv = MonitorServer(port=0, output_dir=str(tmp_path))
    srv.default_scan_cfg = {
        "url": "http://127.0.0.1:9000/",
        "toggles": {
            "exploration_only_profile": True,
            "sasori_crawl": True,
        },
    }
    srv._sasori_operator_cfg = {"sasori_dir": "/secret/operator/sasori_path"}

    with TestClient(srv.app) as client:
        resp = client.get("/api/v1/workspace/exploration/status")
        assert resp.status_code == 200
        assert "/secret/operator/sasori_path" not in resp.text
        methods = {m["id"]: m for m in resp.json()["methods"]}
        assert "sasori_crawler" in methods
        assert methods["sasori_crawler"]["available"] is False
        assert methods["sasori_crawler"]["reason_code"] == "sasori_binary_missing"

    # 導入済み + フラグ ON + HTTP loopback なら制御プロキシ有効で利用可（node があれば available）
    root = _setup_mock_install(tmp_path)
    srv._sasori_operator_cfg = {"sasori_dir": str(root)}
    with TestClient(srv.app) as client:
        resp2 = client.get("/api/v1/workspace/exploration/status")
        assert resp2.status_code == 200
        assert str(root) not in resp2.text
        methods2 = {m["id"]: m for m in resp2.json()["methods"]}
        if methods2["sasori_crawler"]["available"]:
            assert methods2["sasori_crawler"]["reason_code"] == ""
        else:
            assert methods2["sasori_crawler"]["reason_code"] == "node_missing"

    # HTTPS loopback は TLS 復号未実装のため https_target_unsupported で利用不可
    srv.default_scan_cfg = {
        "url": "https://127.0.0.1:9443/",
        "toggles": {
            "exploration_only_profile": True,
            "sasori_crawl": True,
        },
    }
    with TestClient(srv.app) as client:
        resp3 = client.get("/api/v1/workspace/exploration/status")
        assert resp3.status_code == 200
        methods3 = {m["id"]: m for m in resp3.json()["methods"]}
        assert methods3["sasori_crawler"]["available"] is False
        assert methods3["sasori_crawler"]["reason_code"] in ("https_target_unsupported", "node_missing")


def test_workspace_sasori_double_cancel_during_stop_all_leaves_no_orphans(tmp_path: Path):
    """R1 再現テスト: provider.stop() の後始末中に 2 回目のキャンセルが入っても子・孫・workdir が残らない。"""
    import json as _json

    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"
    scope = ScopePolicy(target_urls=("http://127.0.0.1:9000/",))

    def _factory(**kw):
        return SasoriProvider(
            **kw,
            state_base_dir=state_base,
            poll_interval_seconds=0.05,
            startup_timeout_seconds=5.0,
            cooperative_stop_grace_seconds=2.0,
            term_grace_seconds=2.0,
            extra_env={"MOCK_SASORI_STATE_FILE": str(state_file), "MOCK_SASORI_MODE": "ignore_sigterm"},
        )

    async def _run():
        mgr = WorkspaceExplorationManager()
        await mgr.start_methods(
            principal="p1",
            assessment_id="default",
            scan_id="",
            methods=["sasori_crawler"],
            scope_policy=scope,
            budget={"max_steps": 10, "max_requests": 20, "max_duration_seconds": 30, "max_concurrency": 1},
            exploration_only_enabled=True,
            sasori_crawl_enabled=True,
            sasori_dir=str(root),
            sasori_node_executable=sys.executable,
            sasori_control_proxy_available=True,
            sasori_provider_factory=_factory,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if state_file.is_file():
                try:
                    if _json.loads(state_file.read_text(encoding="utf-8")).get("payload") is not None:
                        break
                except Exception:
                    pass
            await asyncio.sleep(0.05)
        task = mgr._tasks[("p1", "default", "sasori_crawler")]
        task.cancel()  # 1 回目: provider.stop() へ入る
        await asyncio.sleep(0.15)
        task.cancel()  # 2 回目: provider.stop() の途中で中断
        with pytest.raises(asyncio.CancelledError):
            await task
        await mgr.stop_all()

    asyncio.run(_run())
    _assert_no_orphans_and_workdir_cleaned(state_file, state_base)
