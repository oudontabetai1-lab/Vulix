"""sasori_crawler 探索方式の単体テストと headless UI コントラクトテスト（必須 CI・サーバー不使用）。"""
from __future__ import annotations

import ast
import asyncio
import json
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from wscan.crawler_provider import CrawlerProviderState, CrawlerRunResult
from wscan.permission_boundary import EXPLORATION_METHODS
from wscan.runtime_scope_guard import ScopePolicy
from wscan.sasori_provider import _ACTIVE_PROVIDERS, SASORI_PINNED_SHA
from wscan.state_paths import INSTALL_ROOT
from wscan.workspace_api import _sasori_crawl_flag_enabled, _sasori_required_flag_enabled
from wscan.workspace_exploration import (
    DEFAULT_EXPLORATION_BUDGET,
    EXPLORATION_METHOD_METADATA,
    EXPLORATION_METHOD_ORDER,
    WorkspaceExplorationManager,
    build_exploration_preflight_summary,
    evaluate_exploration_methods,
)
import wscan.workspace_exploration as we_mod


def _make_fake_sasori(tmp_path: Path, *, with_entry: bool = True, sha: str | None = SASORI_PINNED_SHA) -> Path:
    root = tmp_path / "sasori_install"
    (root / "dist" / "bin").mkdir(parents=True, exist_ok=True)
    if with_entry:
        (root / "dist" / "bin" / "index.js").write_text("// stub\n", encoding="utf-8")
    if sha is not None:
        (root / "dist" / ".vulix-sasori-sha").write_text(sha + "\n", encoding="utf-8")
    return root


def _make_fake_node(tmp_path: Path) -> Path:
    node = tmp_path / "fake_node"
    node.write_text("#!/bin/sh\n", encoding="utf-8")
    node.chmod(0o755)
    return node


def _by_id(rows: list[dict]) -> dict[str, dict]:
    return {row["id"]: row for row in rows}


def test_sasori_crawler_registered_in_methods_and_metadata():
    assert "sasori_crawler" in EXPLORATION_METHODS
    assert "sasori_crawler" in EXPLORATION_METHOD_ORDER
    meta = EXPLORATION_METHOD_METADATA["sasori_crawler"]
    assert meta["deterministic"] is True
    assert meta["requires_llm"] is False
    assert meta["requires_exploration_flag"] is True
    assert meta["requires_scope"] is True
    assert meta["zero_additional_tx"] is False


def test_sasori_crawler_availability_reason_order_and_control_proxy_gate(tmp_path: Path):
    """ADR §5 順序 + L1 (allowed_external_origins/login_url) + H1/H2 (control_proxy_required / exclude_urls)。"""
    loopback_scope = ScopePolicy(target_urls=("http://127.0.0.1:8000/",))
    external_scope = ScopePolicy(target_urls=("https://example.com/",))
    mixed_scope = ScopePolicy(
        target_urls=("http://127.0.0.1:8000/",),
        access_urls=("https://external.example.com/",),
    )
    ext_origin_scope = ScopePolicy(
        target_urls=("http://127.0.0.1:8000/",),
        allowed_external_origins=("https://cdn.example.com",),
    )
    ext_login_scope = ScopePolicy(
        target_urls=("http://127.0.0.1:8000/",),
        login_url="https://auth.example.com/login",
    )
    exclude_scope = ScopePolicy(
        target_urls=("http://127.0.0.1:8000/",),
        exclude_urls=("http://127.0.0.1:8000/logout",),
    )
    fake_node = _make_fake_node(tmp_path)

    # 0. exploration_only_profile=False -> feature_disabled (insufficient_permission)
    r0 = _by_id(evaluate_exploration_methods(exploration_only_enabled=False, scope_policy=loopback_scope))
    assert not r0["sasori_crawler"]["available"]
    assert r0["sasori_crawler"]["reason_code"] == "feature_disabled"
    assert r0["sasori_crawler"]["availability_status"] == "insufficient_permission"

    # 1. features.sasori_crawl=False -> feature_disabled
    r1 = _by_id(
        evaluate_exploration_methods(
            exploration_only_enabled=True,
            scope_policy=loopback_scope,
            sasori_crawl_enabled=False,
            sasori_dir="",
        )
    )
    assert not r1["sasori_crawler"]["available"]
    assert r1["sasori_crawler"]["reason_code"] == "feature_disabled"

    # 2. sasori_dir 未設定 -> sasori_binary_missing
    r2 = _by_id(
        evaluate_exploration_methods(
            exploration_only_enabled=True,
            scope_policy=loopback_scope,
            sasori_crawl_enabled=True,
            sasori_dir="",
        )
    )
    assert not r2["sasori_crawler"]["available"]
    assert r2["sasori_crawler"]["reason_code"] == "sasori_binary_missing"

    # 3. SHA 欠如 / 不一致 -> unsupported_version
    no_sha = _make_fake_sasori(tmp_path / "nosha", with_entry=True, sha=None)
    r3a = _by_id(
        evaluate_exploration_methods(
            exploration_only_enabled=True,
            scope_policy=loopback_scope,
            sasori_crawl_enabled=True,
            sasori_dir=str(no_sha),
            sasori_node_executable=str(fake_node),
        )
    )
    assert r3a["sasori_crawler"]["reason_code"] == "unsupported_version"

    bad_sha = _make_fake_sasori(tmp_path / "badsha", with_entry=True, sha="f" * 40)
    r3b = _by_id(
        evaluate_exploration_methods(
            exploration_only_enabled=True,
            scope_policy=loopback_scope,
            sasori_crawl_enabled=True,
            sasori_dir=str(bad_sha),
            sasori_node_executable=str(fake_node),
        )
    )
    assert r3b["sasori_crawler"]["reason_code"] == "unsupported_version"

    # 4. node 不在 -> node_missing
    valid_dir = _make_fake_sasori(tmp_path / "valid", with_entry=True, sha=SASORI_PINNED_SHA)
    r4 = _by_id(
        evaluate_exploration_methods(
            exploration_only_enabled=True,
            scope_policy=loopback_scope,
            sasori_crawl_enabled=True,
            sasori_dir=str(valid_dir),
            sasori_node_executable="",
        )
    )
    assert r4["sasori_crawler"]["reason_code"] == "node_missing"

    # 5. loopback 以外のスコープ（target/access/allowed_external_origins/login_url）-> non_loopback_scope_unsupported
    for scope in (external_scope, mixed_scope, ext_origin_scope, ext_login_scope):
        r5 = _by_id(
            evaluate_exploration_methods(
                exploration_only_enabled=True,
                scope_policy=scope,
                sasori_crawl_enabled=True,
                sasori_dir=str(valid_dir),
                sasori_node_executable=str(fake_node),
            )
        )
        assert not r5["sasori_crawler"]["available"]
        assert r5["sasori_crawler"]["reason_code"] == "non_loopback_scope_unsupported"
        assert str(valid_dir) not in json.dumps(r5["sasori_crawler"], ensure_ascii=False)

    # 6. 制御プロキシが無効化された場合のみ -> control_proxy_required
    r6 = _by_id(
        evaluate_exploration_methods(
            exploration_only_enabled=True,
            scope_policy=loopback_scope,
            sasori_crawl_enabled=True,
            sasori_dir=str(valid_dir),
            sasori_node_executable=str(fake_node),
            sasori_control_proxy_available=False,
        )
    )
    assert not r6["sasori_crawler"]["available"]
    assert r6["sasori_crawler"]["reason_code"] == "control_proxy_required"
    assert str(valid_dir) not in json.dumps(r6["sasori_crawler"], ensure_ascii=False)

    # 7. HTTPS の loopback 対象 -> https_target_unsupported
    https_loopback_scope = ScopePolicy(target_urls=("https://127.0.0.1:8443/",))
    r_https = _by_id(
        evaluate_exploration_methods(
            exploration_only_enabled=True,
            scope_policy=https_loopback_scope,
            sasori_crawl_enabled=True,
            sasori_dir=str(valid_dir),
            sasori_node_executable=str(fake_node),
        )
    )
    assert not r_https["sasori_crawler"]["available"]
    assert r_https["sasori_crawler"]["reason_code"] == "https_target_unsupported"
    assert "TLS 復号が未実装" in r_https["sasori_crawler"]["reason"]

    # 8. 制御プロキシあり（既定）+ loopback + exclude_urls あり -> available
    r7 = _by_id(
        evaluate_exploration_methods(
            exploration_only_enabled=True,
            scope_policy=exclude_scope,
            sasori_crawl_enabled=True,
            sasori_dir=str(valid_dir),
            sasori_node_executable=str(fake_node),
        )
    )
    assert r7["sasori_crawler"]["available"] is True
    assert r7["sasori_crawler"]["reason_code"] == ""

    # 9. 制御プロキシあり + loopback + LLM 無効 -> available
    r8 = _by_id(
        evaluate_exploration_methods(
            llm_cfg={"provider": "none", "send_policy": "disabled"},
            exploration_only_enabled=True,
            scope_policy=loopback_scope,
            sasori_crawl_enabled=True,
            sasori_dir=str(valid_dir),
            sasori_node_executable=str(fake_node),
        )
    )
    assert r8["sasori_crawler"]["available"] is True
    assert r8["sasori_crawler"]["reason_code"] == ""


def test_production_path_fail_closed_and_provider_construction_contract(monkeypatch):
    """H1/H2/M2/M3/M5/L2: 本番経路の fail-closed、SasoriProvider 生成引数、複数 seed partial、fallback note 除去。"""
    loopback_scope = ScopePolicy(target_urls=("http://127.0.0.1:8000/",))
    multi_seed_scope = ScopePolicy(
        target_urls=("http://127.0.0.1:8000/", "http://127.0.0.1:8000/page2"),
    )

    # 1. sasori_control_proxy_available=False では起動しない
    mgr = WorkspaceExplorationManager()
    called = []

    class _ForbiddenProvider:
        def __init__(self, **kw):
            called.append(kw)

    monkeypatch.setattr(we_mod, "SasoriProvider", _ForbiddenProvider)
    asyncio.run(
        mgr._run_sasori_crawler(
            principal="p0",
            assessment_id="default",
            scan_id="",
            run_id="r0",
            scope_policy=loopback_scope,
            budget=DEFAULT_EXPLORATION_BUDGET,
            exploration_only_enabled=True,
            sasori_crawl_enabled=True,
            sasori_control_proxy_available=False,
        )
    )
    st0 = mgr.get_method_states("p0", "default")["sasori_crawler"]
    assert st0["state"] == "failed"
    assert st0["last_reason"] == "control_proxy_required"
    assert called == []

    # 2. 制御プロキシありの本番生成経路（factory なし）: permission_boundary・controller・共有セマフォ・複数 seed partial・fallback note 除去
    captured_init: list[dict] = []

    class _FakeProdProvider:
        def __init__(self, **kw):
            captured_init.append(kw)

        async def run(self, entry_url, **kw):
            # N2/R1: 実行中は _owned_sasori_providers に登録されていること（owned.add 削除変異を検出）
            assert self in mgr._owned_sasori_providers
            return CrawlerRunResult(
                provider="sasori",
                state=CrawlerProviderState.COMPLETED,
                completeness="complete",
                completeness_reasons=("scan_completed",),
                node_count=2,
                fallback_provider="playwright_bfs",
                notes=("sasori_fallback_to_bfs:dummy", "sasori_note:ok"),
            )

    monkeypatch.setattr(we_mod, "SasoriProvider", _FakeProdProvider)
    asyncio.run(
        mgr._run_sasori_crawler(
            principal="p1",
            assessment_id="default",
            scan_id="",
            run_id="r1",
            scope_policy=multi_seed_scope,
            budget=DEFAULT_EXPLORATION_BUDGET,
            exploration_only_enabled=True,
            sasori_crawl_enabled=True,
            sasori_required=True,
            sasori_control_proxy_available=True,
        )
    )
    assert len(captured_init) == 1
    assert captured_init[0]["permission_boundary"] is not None
    assert captured_init[0]["permission_boundary"].profile_name == "exploration_only"
    assert captured_init[0]["controller"] is not None
    assert captured_init[0]["sasori_required"] is True
    assert "concurrency_semaphore" not in captured_init[0]  # M2: 既定の共有セマフォを使う

    st1 = mgr.get_method_states("p1", "default")["sasori_crawler"]
    assert st1["state"] == "partial"  # M3: 2 件目以降スキップで complete にしない
    assert st1["completeness"] == "partial"
    assert "sasori_additional_seeds_skipped:1" in st1["notes"]
    assert not any(n.startswith("sasori_fallback_to_bfs:") for n in st1["notes"])  # L2
    assert st1["fallback_provider"] == ""


@pytest.mark.parametrize(
    "prov_state,comp,expected_ui",
    [
        (CrawlerProviderState.PARTIAL, "partial", "partial"),
        (CrawlerProviderState.UNKNOWN, "unknown", "unknown"),
        (CrawlerProviderState.CANCELLED, "partial", "cancelled"),
        (CrawlerProviderState.FAILED, "partial", "failed"),
    ],
)
def test_non_complete_states_never_become_completed_in_required_ci(
    monkeypatch, prov_state: CrawlerProviderState, comp: str, expected_ui: str
):
    """M5 (必須 CI): partial / unknown / cancelled / failed が偽の completed にならないことを検証。"""
    scope = ScopePolicy(target_urls=("http://127.0.0.1:8000/",))

    class _FakeProvider:
        def __init__(self, **kw):
            pass

        async def run(self, entry_url, **kw):
            return CrawlerRunResult(
                provider="sasori",
                state=prov_state,
                completeness=comp,
                reason="test_reason",
            )

    monkeypatch.setattr(we_mod, "SasoriProvider", _FakeProvider)
    mgr = WorkspaceExplorationManager()
    asyncio.run(
        mgr._run_sasori_crawler(
            principal="p1",
            assessment_id="default",
            scan_id="",
            run_id="r1",
            scope_policy=scope,
            budget=DEFAULT_EXPLORATION_BUDGET,
            exploration_only_enabled=True,
            sasori_crawl_enabled=True,
            sasori_control_proxy_available=True,
        )
    )
    st = mgr.get_method_states("p1", "default")["sasori_crawler"]
    assert st["state"] == expected_ui
    assert st["state"] != "completed"
    assert st["completeness"] != "complete"


def test_run_id_guard_stop_abort_controller_stop_all_cleanup_and_api_flags(monkeypatch):
    """M1 + M5 + L3 + L4: run_id 保護、stop の controller abort、stop_all の強制 cleanup、API フラグ・preflight 注記。"""
    mgr = WorkspaceExplorationManager()
    # M1: 新しい run_id の状態を古い run_id が上書きできないこと
    with mgr._lock:
        mgr._bucket_locked("p1", "default")["methods"]["sasori_crawler"].update(
            state="running", run_id="run-new"
        )
    updated = mgr._update_sasori_state_if_current("p1", "default", "run-old", {"state": "cancelled"})
    assert updated is False
    assert mgr.get_method_states("p1", "default")["sasori_crawler"]["state"] == "running"

    # M5: stop_methods が _sasori_controllers の _abort を立てること
    ctrl = SimpleNamespace(_abort=False)
    mgr._sasori_controllers[("p1", "default")] = ctrl
    asyncio.run(mgr.stop_methods(principal="p1", assessment_id="default", method="sasori_crawler"))
    assert ctrl._abort is True

    # L4 + N2: stop_all がタイムアウトしても自 manager 所有の provider のみ回収し、外部の通常スキャン provider を巻き込まない
    owned_cleaned: list[bool] = []
    foreign_cleaned: list[bool] = []

    class _FakeOwned:
        def _force_cleanup_sync(self):
            owned_cleaned.append(True)

    class _FakeForeign:
        def _force_cleanup_sync(self):
            foreign_cleaned.append(True)

    owned_prov = _FakeOwned()
    foreign_prov = _FakeForeign()
    mgr._owned_sasori_providers.add(owned_prov)
    _ACTIVE_PROVIDERS.add(foreign_prov)

    async def _slow_stop(**kw):
        await asyncio.sleep(5.0)

    monkeypatch.setattr(mgr, "stop_methods", _slow_stop)

    async def _timeout_stop_all():
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(mgr.stop_all(), timeout=0.05)

    try:
        asyncio.run(_timeout_stop_all())
    finally:
        mgr._owned_sasori_providers.discard(owned_prov)
        _ACTIVE_PROVIDERS.discard(foreign_prov)
    assert owned_cleaned == [True]
    assert foreign_cleaned == []

    # M5: workspace_api の sasori_crawl / sasori_required フラグヘルパー
    srv_off = SimpleNamespace(default_scan_cfg={"toggles": {"sasori_crawl": False, "sasori_required": False}})
    srv_on = SimpleNamespace(default_scan_cfg={"toggles": {"sasori_crawl": True, "sasori_required": True}})
    assert _sasori_crawl_flag_enabled(srv_off) is False
    assert _sasori_required_flag_enabled(srv_off) is False
    assert _sasori_crawl_flag_enabled(srv_on) is True
    assert _sasori_required_flag_enabled(srv_on) is True

    # L3: preflight に max_steps / max_requests 非適用と制御プロキシ注記が含まれる
    pre = build_exploration_preflight_summary(
        assessment_id="default",
        scan_id="",
        scope_policy=ScopePolicy(target_urls=("http://127.0.0.1:8000/",)),
        auth_session={},
        budget=DEFAULT_EXPLORATION_BUDGET,
        selected_methods=["sasori_crawler"],
        llm_governance={"llm_enabled": False},
    )
    assert any("max_steps" in note and "max_requests" in note for note in pre["budget_notes"])
    assert "制御プロキシ" in pre["operation_scope"]["description"]


def test_start_methods_gates_run_id_and_start_api_wiring(monkeypatch):
    """N4 (必須 CI): start_methods 既定で proxy 有効・exclude_urls でも実行可、run_id 保護、M-B 初期化、start API 配線を検証。"""
    loopback_scope = ScopePolicy(target_urls=("http://127.0.0.1:8000/",))
    exclude_scope = ScopePolicy(
        target_urls=("http://127.0.0.1:8000/",),
        exclude_urls=("http://127.0.0.1:8000/logout",),
    )

    instantiated: list[dict] = []

    class _SpyProvider:
        def __init__(self, **kw):
            instantiated.append(kw)

        async def run(self, entry_url, **kw):
            await asyncio.sleep(0.2)
            return CrawlerRunResult(
                provider="sasori",
                state=CrawlerProviderState.COMPLETED,
                completeness="complete",
                node_count=1,
            )

    monkeypatch.setattr(we_mod, "SasoriProvider", _SpyProvider)

    async def _run_cases():
        mgr = WorkspaceExplorationManager()

        # 1. start_methods 既定（sasori_control_proxy_available 省略）-> 制御プロキシ有効で実行
        await mgr.start_methods(
            principal="p_default",
            assessment_id="default",
            scan_id="",
            methods=["sasori_crawler"],
            scope_policy=loopback_scope,
            budget=DEFAULT_EXPLORATION_BUDGET,
            exploration_only_enabled=True,
            sasori_crawl_enabled=True,
        )
        t1 = mgr._tasks.get(("p_default", "default", "sasori_crawler"))
        assert t1 is not None
        await t1
        st_default = mgr.get_method_states("p_default", "default")["sasori_crawler"]
        assert st_default["state"] == "completed"
        assert len(instantiated) == 1
        assert instantiated[0]["scope_policy"] is loopback_scope

        # 2. start_methods + exclude_urls でも実行可（除外は制御プロキシと excludeRegexes で強制）
        await mgr.start_methods(
            principal="p_excl",
            assessment_id="default",
            scan_id="",
            methods=["sasori_crawler"],
            scope_policy=exclude_scope,
            budget=DEFAULT_EXPLORATION_BUDGET,
            exploration_only_enabled=True,
            sasori_crawl_enabled=True,
            sasori_control_proxy_available=True,
        )
        t2 = mgr._tasks.get(("p_excl", "default", "sasori_crawler"))
        assert t2 is not None
        await t2
        st_excl = mgr.get_method_states("p_excl", "default")["sasori_crawler"]
        assert st_excl["state"] == "completed"
        assert len(instantiated) == 2
        assert instantiated[1]["scope_policy"] is exclude_scope
        assert instantiated[1]["scope_policy"].exclude_urls == ("http://127.0.0.1:8000/logout",)

        # 2b. M-B: 2 回目の実行中に前回の completeness / reasons / notes が残らない
        with mgr._lock:
            st = mgr._bucket_locked("p_reset", "default")["methods"]["sasori_crawler"]
            st.update(
                completeness="partial",
                completeness_reasons=["scan_completed", "sasori_additional_seeds_skipped"],
                notes=["old_note_from_previous_run"],
            )
        release = asyncio.Event()

        class _SlowProvider:
            def __init__(self, **kw):
                pass

            async def run(self, entry_url, **kw):
                await release.wait()
                return CrawlerRunResult(
                    provider="sasori",
                    state=CrawlerProviderState.COMPLETED,
                    completeness="complete",
                    node_count=1,
                )

        monkeypatch.setattr(we_mod, "SasoriProvider", _SlowProvider)
        await mgr.start_methods(
            principal="p_reset",
            assessment_id="default",
            scan_id="",
            methods=["sasori_crawler"],
            scope_policy=loopback_scope,
            budget=DEFAULT_EXPLORATION_BUDGET,
            exploration_only_enabled=True,
            sasori_crawl_enabled=True,
        )
        reset_task = mgr._tasks[("p_reset", "default", "sasori_crawler")]
        st_running = mgr.get_method_states("p_reset", "default")["sasori_crawler"]
        assert st_running["state"] == "running"
        assert st_running["completeness"] == ""
        assert st_running["completeness_reasons"] == []
        assert st_running["notes"] == []
        release.set()
        await reset_task

        monkeypatch.setattr(we_mod, "SasoriProvider", _SpyProvider)

        # 3. start_methods が run_id を渡すため、旧 run の遅延終了・取消が新 run の running 状態を上書きしない
        release_first = asyncio.Event()
        started_count = 0

        class _GateProvider:
            def __init__(self, **kw):
                nonlocal started_count
                started_count += 1
                self._idx = started_count

            async def run(self, entry_url, **kw):
                if self._idx == 1:
                    try:
                        await release_first.wait()
                    except asyncio.CancelledError:
                        await asyncio.sleep(0.05)
                        raise
                else:
                    await asyncio.sleep(0.3)
                return CrawlerRunResult(
                    provider="sasori",
                    state=CrawlerProviderState.COMPLETED,
                    completeness="complete",
                    node_count=1,
                )

        monkeypatch.setattr(we_mod, "SasoriProvider", _GateProvider)
        await mgr.start_methods(
            principal="p_race",
            assessment_id="default",
            scan_id="",
            methods=["sasori_crawler"],
            scope_policy=loopback_scope,
            budget=DEFAULT_EXPLORATION_BUDGET,
            exploration_only_enabled=True,
            sasori_crawl_enabled=True,
            sasori_control_proxy_available=True,
        )
        old_task = mgr._tasks[("p_race", "default", "sasori_crawler")]
        await asyncio.sleep(0.02)
        old_task.cancel()
        # 1ms 以上ずらして新しい run_id で再開
        await asyncio.sleep(0.01)
        await mgr.start_methods(
            principal="p_race",
            assessment_id="default",
            scan_id="",
            methods=["sasori_crawler"],
            scope_policy=loopback_scope,
            budget=DEFAULT_EXPLORATION_BUDGET,
            exploration_only_enabled=True,
            sasori_crawl_enabled=True,
            sasori_control_proxy_available=True,
        )
        try:
            await old_task
        except asyncio.CancelledError:
            pass
        assert mgr.get_method_states("p_race", "default")["sasori_crawler"]["state"] == "running"
        await mgr.stop_methods(principal="p_race", assessment_id="default", method="sasori_crawler")

    asyncio.run(_run_cases())

    # 4. workspace_api.py の start_methods 呼び出しが sasori_required を渡し、proxy=True を渡していないこと
    api_src = (INSTALL_ROOT / "wscan" / "workspace_api.py").read_text(encoding="utf-8")
    api_tree = ast.parse(api_src)
    start_calls = [
        node for node in ast.walk(api_tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "start_methods"
    ]
    assert start_calls, "workspace_api.py に start_methods 呼び出しが見つかりません"
    kw_map = {kw.arg: ast.unparse(kw.value) for kw in start_calls[0].keywords if kw.arg}
    assert kw_map.get("sasori_required") == "_sasori_required_flag_enabled(server)"
    assert kw_map.get("sasori_crawl_enabled") == "_sasori_crawl_flag_enabled(server)"
    assert "sasori_control_proxy_available" not in kw_map


def test_exploration_launch_ui_renders_sasori_crawler_and_hides_sasori_dir():
    """headless UI テスト（route mock）: sasori_crawler の表示・理由表示・併用選択・sasori_dir 非露出。"""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node executable not available")

    script = r"""
const exp = require('./templates/ui/exploration-launch-module.js');

function makeEl(tag) {
  const el = {
    tagName: tag.toUpperCase(),
    textContent: '',
    value: '',
    type: '',
    checked: false,
    disabled: false,
    hidden: false,
    className: '',
    href: '',
    style: {},
    attrs: {},
    children: [],
    listeners: {},
    appendChild(child) { this.children.push(child); return child; },
    replaceChildren() { this.children = []; },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    removeEventListener() {},
  };
  return el;
}
function collectText(node) {
  if (!node) return '';
  let out = node.textContent || '';
  for (const c of (node.children || [])) out += ' ' + collectText(c);
  return out;
}
function collectInputs(node, acc = []) {
  if (!node) return acc;
  if (node.tagName === 'INPUT') acc.push(node);
  for (const c of (node.children || [])) collectInputs(c, acc);
  return acc;
}

const host = makeEl('div');
const doc = {
  createElement: makeEl,
  createTextNode: (t) => ({ tagName: '#TEXT', textContent: String(t), children: [] }),
  getElementById: (id) => (id === 'workspaceExploration' ? host : null),
};
global.location = { hash: '#/crawl' };
global.addEventListener = () => {};
global.removeEventListener = () => {};

const api = {
  createScope: () => ({
    cancelAll() {},
    async get(url) {
      if (url.startsWith('/api/v1/workspace/exploration/status')) {
        return {
          ok: true,
          data: {
            methods: [
              { id: 'http_crawler', label: 'HTTP Crawler', available: true, state: 'idle', reason: '' },
              { id: 'sasori_crawler', label: 'Sasori Browser Crawler', available: false, state: 'unavailable', reason_code: 'control_proxy_required', reason: '利用不可: Sasori の制御プロキシが利用できないため探索方式として利用できません。' },
              { id: 'manual_observation', label: '手動観測', available: true, state: 'idle', reason: '' },
            ],
            preflight: { budget: { max_steps: 25, max_requests: 50, max_duration_seconds: 180, max_concurrency: 1 } },
            graph_link: '#/crawl?mode=graph',
          },
        };
      }
      return { ok: false };
    },
    async post() { return { ok: true, data: {} }; },
  }),
};

(async () => {
  const ctrl = exp.createExplorationLaunchController({ document: doc, api, getActiveScanId: () => '' });
  await new Promise(r => setTimeout(r, 20));
  const text = collectText(host);
  const checks = collectInputs(host).filter(i => i.type === 'checkbox').map(i => ({ value: i.value, disabled: i.disabled }));
  ctrl.destroy();
  console.log(JSON.stringify({ methodOrder: exp.METHOD_ORDER, text, checks }));
})();
"""
    completed = subprocess.run(
        [node_bin, "-e", script],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    data = json.loads(completed.stdout)
    assert "sasori_crawler" in data["methodOrder"]
    assert "Sasori Browser Crawler" in data["text"]
    assert "制御プロキシ" in data["text"]
    assert "sasori_dir" not in data["text"]
    check_map = {c["value"]: c["disabled"] for c in data["checks"]}
    assert check_map["sasori_crawler"] is True
    assert check_map["http_crawler"] is False
    assert check_map["manual_observation"] is False
