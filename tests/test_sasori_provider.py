"""Sasori Provider と CrawlerProvider 契約の純粋単体テスト（サーバー/サブプロセス不使用）。"""
from __future__ import annotations

import ast
import asyncio
import os
from pathlib import Path
import re
import stat

import pytest

from wscan.batch_runner import BatchRunner
from wscan.crawler_provider import (
    BuiltinCrawlerProvider,
    CrawlerProviderState,
    CrawlerRunResult,
    evaluate_provider_completeness,
    record_provider_notes,
)
from wscan.permission_boundary import ExecutionProfile, PermissionBoundary
from wscan.runtime_scope_guard import ScopePolicy
from wscan.sasori_provider import (
    _ACTIVE_PROVIDERS,
    SASORI_BIND_HOST,
    SASORI_PINNED_SHA,
    SasoriProvider,
    _default_sasori_state_base,
    _filter_verified_targets,
    build_child_env,
    build_phase2_include_regex,
    build_sasori_scan_payload,
    check_sasori_availability,
    cleanup_active_providers_sync,
    is_loopback_target_url,
    resolve_sasori_dir,
    should_fallback_to_bfs,
)
from wscan.state_paths import INSTALL_ROOT
from wscan.settings_schema import engine_args_from_request


def _make_fake_sasori_dir(
    tmp_path: Path,
    *,
    with_entry: bool = True,
    sha: str | None = SASORI_PINNED_SHA,
) -> Path:
    root = tmp_path / "sasori"
    (root / "dist" / "bin").mkdir(parents=True, exist_ok=True)
    if with_entry:
        (root / "dist" / "bin" / "index.js").write_text("// stub\n", encoding="utf-8")
    if sha is not None:
        (root / "dist" / ".vulix-sasori-sha").write_text(sha + "\n", encoding="utf-8")
    return root


def _make_fake_node(tmp_path: Path, *, executable: bool = True) -> Path:
    fake_node = tmp_path / "fake_node"
    fake_node.write_text("#!/bin/sh\n", encoding="utf-8")
    mode = 0o755 if executable else 0o644
    fake_node.chmod(mode)
    return fake_node


def test_availability_order_feature_disabled_first(tmp_path: Path):
    avail = check_sasori_availability(feature_enabled=False, sasori_dir="")
    assert not avail.available
    assert avail.status == "unavailable"
    assert avail.reason == "feature_disabled"
    pub = avail.to_public_dict()
    assert pub == {
        "provider": "sasori",
        "status": "unavailable",
        "available": False,
        "reason": "feature_disabled",
    }
    assert "sasori_dir" not in pub


def test_availability_binary_missing_when_dir_empty_or_no_index(tmp_path: Path):
    avail_empty = check_sasori_availability(feature_enabled=True, sasori_dir="")
    assert avail_empty.reason == "sasori_binary_missing"

    root = _make_fake_sasori_dir(tmp_path, with_entry=False, sha=SASORI_PINNED_SHA)
    avail_no_bin = check_sasori_availability(feature_enabled=True, sasori_dir=str(root))
    assert avail_no_bin.reason == "sasori_binary_missing"


def test_availability_unsupported_version_when_sha_missing_or_mismatch(tmp_path: Path):
    fake_node = _make_fake_node(tmp_path)
    root_missing_sha = _make_fake_sasori_dir(tmp_path / "a", with_entry=True, sha=None)
    avail1 = check_sasori_availability(
        feature_enabled=True, sasori_dir=str(root_missing_sha), node_executable=str(fake_node)
    )
    assert not avail1.available
    assert avail1.reason == "unsupported_version"

    root_wrong_sha = _make_fake_sasori_dir(tmp_path / "b", with_entry=True, sha="0" * 40)
    avail2 = check_sasori_availability(
        feature_enabled=True, sasori_dir=str(root_wrong_sha), node_executable=str(fake_node)
    )
    assert not avail2.available
    assert avail2.reason == "unsupported_version"


def test_availability_node_missing_non_executable_and_available(tmp_path: Path):
    root = _make_fake_sasori_dir(tmp_path, with_entry=True, sha=SASORI_PINNED_SHA)
    fake_node_ok = _make_fake_node(tmp_path / "ok", executable=True) if False else _make_fake_node(tmp_path, executable=True)
    non_exec = tmp_path / "non_exec_node"
    non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
    non_exec.chmod(stat.S_IRUSR | stat.S_IWUSR)

    avail_no_node = check_sasori_availability(
        feature_enabled=True, sasori_dir=str(root), node_executable=""
    )
    assert not avail_no_node.available
    assert avail_no_node.reason == "node_missing"

    if os.name == "posix" and os.geteuid() != 0:
        avail_non_exec = check_sasori_availability(
            feature_enabled=True, sasori_dir=str(root), node_executable=str(non_exec)
        )
        assert not avail_non_exec.available
        assert avail_non_exec.reason == "node_missing"

    avail_ok = check_sasori_availability(
        feature_enabled=True, sasori_dir=str(root), node_executable=str(fake_node_ok)
    )
    assert avail_ok.available
    assert avail_ok.status == "available"
    assert avail_ok.reason == ""
    assert str(root) not in str(avail_ok.to_public_dict())


def test_resolve_sasori_dir_env_overrides_config():
    assert resolve_sasori_dir({"browser": {"sasori_dir": "/opt/sasori"}}, env={}) == "/opt/sasori"
    assert (
        resolve_sasori_dir(
            {"browser": {"sasori_dir": "/opt/sasori"}},
            env={"WSCAN_SASORI_DIR": "/env/sasori"},
        )
        == "/env/sasori"
    )
    assert resolve_sasori_dir({}, env={}) == ""


@pytest.mark.parametrize(
    "url,expected",
    [
        ("http://127.0.0.1:8000/", True),
        ("http://localhost:3000/app", True),
        ("http://LOCALHOST:3000/app", True),
        ("https://127.0.0.1/login", True),
        ("http://example.com/", False),
        ("https://192.168.1.10/", False),
        ("http://127.0.0.1.evil.test/", False),
        ("http://evil.example\\@localhost/", False),
        ("http://user:pass@127.0.0.1:8000/", False),
        ("http://localhost@evil.example/", False),
        ("http://127.0.0.1:8000/a b", False),
        ("http://127.0.0.1:8000/\n", False),
        ("http://localhost:99999/", False),
        ("http://localhost:0/", False),
        ("http://localhost:abc/", False),
        ("file:///etc/passwd", False),
        ("", False),
    ],
)
def test_is_loopback_target_url_and_bypass_defenses(url: str, expected: bool):
    assert is_loopback_target_url(url) is expected


def test_phase2_include_regex_matches_origin_only():
    pattern = build_phase2_include_regex("http://127.0.0.1:3000/app?x=1")
    rx = re.compile(pattern)
    assert rx.search("http://127.0.0.1:3000")
    assert rx.search("http://127.0.0.1:3000/")
    assert rx.search("http://127.0.0.1:3000/api/items")
    assert rx.search("http://127.0.0.1:3000?tab=1")
    assert not rx.search("http://127.0.0.1:30001/")
    assert not rx.search("http://127.0.0.1:3000.evil.test/")

    upper_rx = re.compile(build_phase2_include_regex("http://LOCALHOST:3000/"))
    assert upper_rx.search("http://localhost:3000/page")

    # R7: 既定ポート :80 / :443 明示 URL の正規化
    http80_rx = re.compile(build_phase2_include_regex("http://127.0.0.1:80/app"))
    assert http80_rx.search("http://127.0.0.1/")
    assert http80_rx.search("http://127.0.0.1:80/app")
    assert not http80_rx.search("http://127.0.0.1:8080/")

    https443_rx = re.compile(build_phase2_include_regex("https://localhost:443/"))
    assert https443_rx.search("https://localhost/api")
    assert https443_rx.search("https://localhost:443/api")
    assert not https443_rx.search("https://localhost:4433/")


def test_build_sasori_scan_payload_exact_upstream_keys():
    """H2: 上流 configModel.ts (bfaba964) の全必須キーと型・範囲を厳密に検証する。"""
    with pytest.raises(ValueError, match="non_loopback_target_rejected"):
        build_sasori_scan_payload("https://example.com/")

    payload = build_sasori_scan_payload("http://127.0.0.1:8080/home", max_depth=3)
    assert set(payload.keys()) == {"browser", "crawler"}

    browser = payload["browser"]
    assert set(browser.keys()) == {"headless", "maximize", "proxy", "instances"}
    assert browser["headless"] is True
    assert browser["maximize"] is False
    assert browser["instances"] == 1
    assert set(browser["proxy"].keys()) == {"enabled", "host", "port"}
    assert browser["proxy"] == {"enabled": False, "host": "", "port": 0}

    crawler = payload["crawler"]
    assert set(crawler.keys()) == {
        "entryPoint",
        "eventTimeout",
        "navigationTimeout",
        "eventWait",
        "maxDuration",
        "elements",
        "maxChildren",
        "maxDepth",
        "authentication",
        "includeRegexes",
        "excludeRegexes",
        "recordCrawlGraph",
        "sitemap",
    }
    assert crawler["authentication"]["basicAuth"]["enabled"] is False
    assert crawler["authentication"]["recorderAuth"]["enabled"] is False
    assert crawler["authentication"]["sessionCheck"]["enabled"] is False
    assert crawler["sitemap"] == {"enabled": False}
    assert crawler["entryPoint"] == "http://127.0.0.1:8080/home"
    assert 1000 <= crawler["eventTimeout"] <= 300_000
    assert 1000 <= crawler["navigationTimeout"] <= 300_000
    assert 0 <= crawler["eventWait"] <= 10_000
    assert 1000 <= crawler["maxDuration"] <= 3_600_000
    assert isinstance(crawler["elements"], list) and len(crawler["elements"]) >= 1
    assert 0 <= crawler["maxChildren"] <= 1000
    assert crawler["maxDepth"] == 3
    assert len(crawler["includeRegexes"]) == 1
    assert crawler["excludeRegexes"] == []
    assert crawler["recordCrawlGraph"] is True


def test_launch_command_pins_loopback_host_and_resolves_relative_dir(tmp_path: Path, monkeypatch):
    """M4 + M6: 相対パス解決と --host 127.0.0.1 固定・PATH sasori 不使用を検証する。"""
    root = _make_fake_sasori_dir(tmp_path, with_entry=True, sha=SASORI_PINNED_SHA)
    fake_node = _make_fake_node(tmp_path)
    monkeypatch.chdir(tmp_path)

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir="sasori",
        node_executable=str(fake_node),
    )
    assert Path(provider.sasori_dir).is_absolute()
    assert provider.sasori_dir == str(root.resolve())

    cmd = provider._build_launch_command(18765)
    assert cmd[0] == str(fake_node.resolve())
    assert Path(cmd[1]).is_absolute()
    assert cmd[2:] == ["api", "--host", SASORI_BIND_HOST, "--port", "18765"]
    assert SASORI_BIND_HOST == "127.0.0.1"


def test_build_child_env_strips_secrets_and_keeps_runtime_allowlist():
    """L3 + R5: 子プロセス env は最小 allowlist のみ継承し、API キーや NODE_AUTH_TOKEN を渡さない。"""
    parent = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/tmp/home",
        "NODE_OPTIONS": "--max-old-space-size=512",
        "NODE_ENV": "production",
        "NODE_AUTH_TOKEN": "npm-secret-token",
        "PUPPETEER_CACHE_DIR": "/tmp/pptr",
        "OPENAI_API_KEY": "sk-secret",
        "ANTHROPIC_API_KEY": "sk-ant-secret",
        "GEMINI_API_KEY": "gem-secret",
        "WSCAN_AUTH_TOKEN": "tok-secret",
        "WSCAN_SASORI_DIR": "/opt/sasori",
    }
    child = build_child_env(parent)
    assert child["PATH"] == "/usr/bin:/bin"
    assert child["HOME"] == "/tmp/home"
    assert child["NODE_OPTIONS"] == "--max-old-space-size=512"
    assert child["NODE_ENV"] == "production"
    assert child["PUPPETEER_CACHE_DIR"] == "/tmp/pptr"
    for secret_key in (
        "NODE_AUTH_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "WSCAN_AUTH_TOKEN",
        "WSCAN_SASORI_DIR",
    ):
        assert secret_key not in child


def test_default_sasori_state_base_and_workdir_avoid_repo_checkout_config(tmp_path: Path, monkeypatch):
    """L2 + R6: WSCAN_STATE_DIR 未設定のソース checkout でも config/ 配下へ作業ディレクトリを作らない。"""
    monkeypatch.delenv("WSCAN_STATE_DIR", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg_state"))
    base = _default_sasori_state_base().resolve()
    assert base != (INSTALL_ROOT / "config").resolve()

    provider = SasoriProvider(feature_enabled=False)
    workdir = provider._create_workdir()
    try:
        assert (INSTALL_ROOT / "config").resolve() not in workdir.resolve().parents
        assert (tmp_path / "xdg_state" / "vulix").resolve() in workdir.resolve().parents
    finally:
        provider._workdir = workdir
        provider._cleanup_workdir()
    assert not workdir.exists()


def test_atexit_registration_and_cleanup_active_providers():
    """R6: atexit に cleanup_active_providers_sync が登録され、起動中 provider を回収する。"""
    src = (INSTALL_ROOT / "wscan" / "sasori_provider.py").read_text(encoding="utf-8")
    assert "atexit.register(cleanup_active_providers_sync)" in src

    called = []

    class _FakeActive:
        def _force_cleanup_sync(self):
            called.append(True)

    fake = _FakeActive()
    _ACTIVE_PROVIDERS.add(fake)
    try:
        cleanup_active_providers_sync()
    finally:
        _ACTIVE_PROVIDERS.discard(fake)
    assert called == [True]


def test_filter_verified_targets_rejects_reused_pid_and_no_post_reap_discovery():
    """N1: (pid, lstart) 不一致の再利用 PID と PGID を除外し、reap 済み親は探索しない。"""
    tracked = {
        2001: "Tue Dec 22 22:00:00 2026",
        2002: "Tue Dec 22 22:00:01 2026",
        2003: "Tue Dec 22 22:00:02 2026",
    }
    fresh_table = {
        2001: (1000, 2001, "Tue Dec 22 22:00:00 2026"),  # 一致
        2002: (1, 2002, "Tue Dec 22 22:05:00 2026"),     # 別時刻（PID 再利用）
        # 2003 は既に終了
    }
    pids, pgids = _filter_verified_targets(tracked, fresh_table)
    assert pids == {2001}
    assert pgids == {2001}

    provider = SasoriProvider(feature_enabled=False)

    class _ReapedProc:
        pid = 1000
        returncode = 0

    provider._proc = _ReapedProc()
    provider._update_tracked_from_table(
        {1000: (1, 1000, "Tue Dec 22 22:00:00 2026"), 2001: (1000, 2001, "Tue Dec 22 22:00:00 2026")},
        None,
    )
    assert provider._tracked_descendants == {}


def test_invalid_port_url_rejected_without_raising(tmp_path: Path):
    """R1: 不正ポート URL でも run() から ValueError が抜けない。"""
    root = _make_fake_sasori_dir(tmp_path, with_entry=True, sha=SASORI_PINNED_SHA)
    fake_node = _make_fake_node(tmp_path)
    provider = SasoriProvider(
        feature_enabled=True, sasori_dir=str(root), node_executable=str(fake_node)
    )
    res = asyncio.run(provider.run("http://localhost:99999/"))
    assert res.state == CrawlerProviderState.UNAVAILABLE
    assert res.reason == "non_loopback_target_rejected"


def test_sigterm_handler_wiring_sig_ign_and_force_cleanup_verification(monkeypatch):
    """Low 1 + Low 2 + Low 3: SIGTERM 無条件設置・SIG_DFL 再送出・SIG_IGN 保持・強制 cleanup 自PGID・reap後lstart照合。"""
    import signal as _sig
    import main as main_mod
    import wscan.sasori_provider as sp_mod

    # 1. main() は条件なしで _install_sigterm_sasori_cleanup を呼び、run_serve() / launcher.main() も配線済み
    src = (INSTALL_ROOT / "main.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    main_fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    top_level_calls = [
        ast.unparse(stmt) for stmt in main_fn.body if isinstance(stmt, ast.Expr)
    ]
    assert "_install_sigterm_sasori_cleanup()" in top_level_calls
    serve_fn = next(n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "run_serve")
    assert "cleanup_active_providers_sync" in ast.unparse(serve_fn)

    launcher_src = (INSTALL_ROOT / "launcher.py").read_text(encoding="utf-8")
    launcher_tree = ast.parse(launcher_src)
    launcher_main = next(
        n for n in launcher_tree.body if isinstance(n, ast.FunctionDef) and n.name == "main"
    )
    assert "_install_sigterm_sasori_cleanup()" in [
        ast.unparse(stmt) for stmt in launcher_main.body if isinstance(stmt, ast.Expr)
    ]

    # 2. serve/batch など sasori_crawl=False の起動でも main() が _install_sigterm_sasori_cleanup を呼ぶ
    installed_calls: list[bool] = []
    monkeypatch.setattr(main_mod, "_install_sigterm_sasori_cleanup", lambda: installed_calls.append(True))
    monkeypatch.setattr(main_mod, "parse_args", lambda: type("_Args", (), {"command": "checks", "sasori_crawl": False})())
    monkeypatch.setattr(main_mod, "run_check_catalog", lambda args: None)
    main_mod.main()
    assert installed_calls == [True]

    # テストのため元の _install_sigterm_sasori_cleanup を戻す
    monkeypatch.undo()

    # 3. SIG_IGN は上書きしない / 既存ハンドラへ連鎖 / SIG_DFL 時は SystemExit ではなく SIG_DFL + raise_signal
    if hasattr(_sig, "SIGTERM"):
        prev_orig = _sig.getsignal(_sig.SIGTERM)
        try:
            _sig.signal(_sig.SIGTERM, _sig.SIG_IGN)
            main_mod._install_sigterm_sasori_cleanup()
            assert _sig.getsignal(_sig.SIGTERM) == _sig.SIG_IGN

            events: list[str] = []
            monkeypatch.setattr(
                sp_mod, "cleanup_active_providers_sync", lambda: events.append("cleanup")
            )
            _sig.signal(_sig.SIGTERM, lambda s, f: events.append(f"prev:{s}"))
            main_mod._install_sigterm_sasori_cleanup()
            installed = _sig.getsignal(_sig.SIGTERM)
            assert callable(installed)
            installed(_sig.SIGTERM, None)
            assert events == ["cleanup", f"prev:{int(_sig.SIGTERM)}"]

            # Low 2: prev == SIG_DFL のとき raise_signal が呼ばれ SystemExit にならない
            dfl_events: list[str] = []
            monkeypatch.setattr(
                sp_mod, "cleanup_active_providers_sync", lambda: dfl_events.append("cleanup")
            )
            monkeypatch.setattr(
                _sig, "raise_signal", lambda s: dfl_events.append(f"raise:{int(s)}")
            )
            _sig.signal(_sig.SIGTERM, _sig.SIG_DFL)
            main_mod._install_sigterm_sasori_cleanup()
            installed_dfl = _sig.getsignal(_sig.SIGTERM)
            assert callable(installed_dfl)
            installed_dfl(_sig.SIGTERM, None)
            assert dfl_events == ["cleanup", f"raise:{int(_sig.SIGTERM)}"]
            assert _sig.getsignal(_sig.SIGTERM) == _sig.SIG_DFL
        finally:
            _sig.signal(_sig.SIGTERM, prev_orig)

    # 4. _force_cleanup_sync: (pid, lstart) 不一致 PID は無検証で signal せず、未 reap リーダーの自 PGID は killpg する
    signaled_pids: list[int] = []
    signaled_pgids: list[int] = []
    monkeypatch.setattr(sp_mod, "_signal_pid", lambda pid, sig: signaled_pids.append(pid))
    monkeypatch.setattr(sp_mod, "_signal_process_group", lambda pgid, sig: signaled_pgids.append(pgid))
    monkeypatch.setattr(
        sp_mod,
        "_read_process_table",
        lambda: ({42424: (1, 42424, "Tue Dec 22 22:55:00 2026")}, None),
    )
    provider = SasoriProvider(feature_enabled=False)
    provider._tracked_descendants[42424] = "Mon Jan  1 00:00:00 2000"  # 別時刻（PID 再利用）
    provider._force_cleanup_sync()
    assert signaled_pids == []
    assert signaled_pgids == []

    # 未 reap リーダーの自 PGID は ps 不在でも _force_cleanup_sync で killpg される
    class _AliveProc:
        pid = 55555
        returncode = None

        def kill(self):
            return None

    monkeypatch.setattr(sp_mod, "_read_process_table", lambda: ({}, "ps_missing"))
    provider_alive = SasoriProvider(feature_enabled=False)
    provider_alive._proc = _AliveProc()
    provider_alive._pgid = 55555
    provider_alive._force_cleanup_sync()
    assert 55555 in signaled_pgids

    # 5. reap 後の _should_kill_own_pgid は lstart 不一致（PID 再利用）を拒否し、一致または不在のみ許可する
    class _ReapedProc:
        pid = 66666
        returncode = 0

    provider_reaped = SasoriProvider(feature_enabled=False)
    provider_reaped._proc = _ReapedProc()
    provider_reaped._pgid = 66666
    provider_reaped._child_lstart = "Tue Dec 22 22:00:00 2026"
    assert provider_reaped._should_kill_own_pgid(
        {66666: (1, 66666, "Tue Dec 22 22:10:00 2026")}, None
    ) is False
    assert provider_reaped._should_kill_own_pgid(
        {66666: (1, 66666, "Tue Dec 22 22:00:00 2026")}, None
    ) is True
    assert provider_reaped._should_kill_own_pgid({}, None) is True


def test_run_finally_calls_force_cleanup_sync_when_stop_is_cancelled(tmp_path: Path, monkeypatch):
    """R1 (必須 CI): 後始末の stop() 中に CancelledError が入ったら _force_cleanup_sync() を呼んで再送出し、合成 finally のプロキシ停止も実行する。

    起動処理は CancelledError ではなく RuntimeError で失敗させる（CancelledError を先に出すると
    finally 内の握りつぶし変異を検出できないため）。
    """
    root = _make_fake_sasori_dir(tmp_path, with_entry=True, sha=SASORI_PINNED_SHA)
    fake_node = _make_fake_node(tmp_path)
    events: list[str] = []

    class _FakeProxy:
        def __init__(self, policy):
            self.policy = policy

        async def start(self):
            return "127.0.0.1", 18081

        def is_alive(self):
            return True

        def wave_errors(self):
            return []

        async def stop(self):
            events.append("proxy_stop")

        def force_close_sync(self):
            events.append("proxy_force_close")

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        node_executable=str(fake_node),
        state_base_dir=tmp_path / "state",
        control_proxy_factory=_FakeProxy,
    )

    async def _fail_exec(*a, **kw):
        raise RuntimeError("boom")

    async def _cancelled_stop():
        events.append("stop_called")
        raise asyncio.CancelledError()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fail_exec)
    monkeypatch.setattr(provider, "stop", _cancelled_stop)
    monkeypatch.setattr(provider, "_force_cleanup_sync", lambda: events.append("force_cleanup"))

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(provider.run("http://127.0.0.1:9000/"))
    assert events == ["stop_called", "force_cleanup", "proxy_stop"]
    assert provider._control_proxy is None


def test_run_stops_control_proxy_and_leaves_it_closed(tmp_path: Path, monkeypatch):
    """M-C: run() 復帰時に制御プロキシを stop し、is_alive() が False（閉鎖済み）になっている。"""
    import wscan.sasori_provider as sp_mod

    root = _make_fake_sasori_dir(tmp_path, with_entry=True, sha=SASORI_PINNED_SHA)
    fake_node = _make_fake_node(tmp_path)

    class _FakeProxy:
        def __init__(self, policy):
            self.policy = policy
            self.stop_calls = 0
            self._alive = False

        async def start(self):
            self._alive = True
            return "127.0.0.1", 18081

        def is_alive(self):
            return self._alive

        def wave_errors(self):
            return []

        async def stop(self):
            self.stop_calls += 1
            self._alive = False

    created: list[_FakeProxy] = []

    def _factory(policy):
        proxy = _FakeProxy(policy)
        created.append(proxy)
        return proxy

    class _FakeProc:
        pid = 424242
        returncode = None

    async def _fake_exec(*args, **kwargs):
        return _FakeProc()

    class _FakeApiClient:
        def __init__(self, base_url, *, timeout=5.0):
            self.base_url = base_url
            self.timeout = timeout
            self.closed = False

        async def health(self):
            return True

        async def start_scan(self, payload):
            return {"id": "s1"}

        async def get_scan(self, scan_id):
            return {"status": "completed"}

        async def get_inventory(self, scan_id):
            return {"states": [{"url": "http://127.0.0.1:9000/"}], "stats": {}}

        async def get_crawl_graph(self, scan_id):
            return {"nodes": [{"url": "http://127.0.0.1:9000/"}]}

        async def close(self):
            self.closed = True

    monkeypatch.setattr(sp_mod, "SasoriApiClient", _FakeApiClient)
    monkeypatch.setattr(sp_mod, "_pick_ephemeral_port", lambda *a, **kw: 18081)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_exec)

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        node_executable=str(fake_node),
        state_base_dir=tmp_path / "state",
        control_proxy_factory=_factory,
    )

    async def _fake_stop():
        provider._proc = None
        provider._cleanup_workdir()
        if provider._client is not None:
            await provider._client.close()
            provider._client = None

    monkeypatch.setattr(provider, "stop", _fake_stop)

    result = asyncio.run(provider.run("http://127.0.0.1:9000/", max_duration_seconds=5.0))
    assert result.state == CrawlerProviderState.COMPLETED
    assert len(created) == 1
    assert created[0].stop_calls >= 1
    assert created[0].is_alive() is False


def test_run_rejects_https_targets_without_starting_control_proxy(tmp_path: Path, monkeypatch):
    """M-C: https 対象（entry または scope_policy 内）は https_target_unsupported で拒否し、プロキシを起動しない。"""
    root = _make_fake_sasori_dir(tmp_path, with_entry=True, sha=SASORI_PINNED_SHA)
    fake_node = _make_fake_node(tmp_path)
    started = []

    def _factory(policy):
        started.append(policy)
        raise AssertionError("control proxy factory must not be called for https target")

    async def _forbid_exec(*args, **kwargs):
        raise AssertionError("subprocess must not be spawned for https target")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _forbid_exec)

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        node_executable=str(fake_node),
        control_proxy_factory=_factory,
    )
    res_https = asyncio.run(provider.run("https://127.0.0.1:8443/"))
    assert res_https.state == CrawlerProviderState.UNAVAILABLE
    assert res_https.reason == "https_target_unsupported"
    assert started == []

    scope = ScopePolicy(
        target_urls=("http://127.0.0.1:8443/",),
        access_urls=("https://127.0.0.1:8443/secure",),
    )
    provider_scope = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        node_executable=str(fake_node),
        scope_policy=scope,
        control_proxy_factory=_factory,
    )
    res_scope = asyncio.run(provider_scope.run("http://127.0.0.1:8443/"))
    assert res_scope.state == CrawlerProviderState.UNAVAILABLE
    assert res_scope.reason == "https_target_unsupported"
    assert started == []


def test_main_serve_keeps_sasori_dir_operator_only():
    """M6: serve の起動経路がリクエスト cfg から sasori_dir を受理しないことを保証する。"""
    operator = {"sasori_dir": "/operator/cfg/sasori"}
    request = {"sasori_dir": "/from/request"}
    assert engine_args_from_request(request, operator)["sasori_dir"] == operator["sasori_dir"]
    assert engine_args_from_request(request, {})["sasori_dir"] == ""
    # 呼び出し側が別の式で上書きしていないこと。
    tree = ast.parse((INSTALL_ROOT / "main.py").read_text(encoding="utf-8"))
    overrides = [ast.unparse(kw.value) for node in ast.walk(tree) if isinstance(node, ast.Call)
                 for kw in node.keywords if kw.arg == "sasori_dir"]
    assert all("cfg.get" not in expr or "_CFG" in expr for expr in overrides), overrides


def test_batch_runner_forwards_sasori_flags_and_resolves_cfg_dir(tmp_path: Path, monkeypatch):
    """L5 + R3: batch_runner が global に両フラグがあっても常に _CFG から sasori_dir を解決する。"""
    batch_file = tmp_path / "batch.yaml"
    batch_file.write_text(
        "global:\n"
        "  sasori_crawl: true\n"
        "  sasori_required: true\n"
        "targets:\n"
        "  - url: http://127.0.0.1:9000/\n",
        encoding="utf-8",
    )
    runner = BatchRunner.load_from_yaml(str(batch_file))
    assert runner.global_kwargs["sasori_crawl"] is True
    assert runner.global_kwargs["sasori_required"] is True

    monkeypatch.delenv("WSCAN_SASORI_DIR", raising=False)
    import main as main_mod
    monkeypatch.setitem(main_mod._CFG, "sasori_dir", "/operator/cfg/sasori")

    captured = {}

    class _DummyEngine:
        def __init__(self, **kw):
            captured.update(kw)
            self.all_findings = []
            self.crawled_pages = []
            self.wave_errors = []

        async def run(self):
            return None

        def _terminal_status(self):
            return "done"

    import wscan.engine as engine_mod
    monkeypatch.setattr(engine_mod, "ScanEngine", _DummyEngine)
    asyncio.run(runner._run_one(runner.targets[0]))
    assert captured["sasori_crawl"] is True
    assert captured["sasori_required"] is True
    assert captured["sasori_dir"] == "/operator/cfg/sasori"


def test_completeness_invariants_never_false_complete():
    comp, reasons = evaluate_provider_completeness(CrawlerProviderState.FAILED, node_count=0)
    assert comp == "partial"
    assert "scan_error" in reasons

    comp, reasons = evaluate_provider_completeness(CrawlerProviderState.CANCELLED, node_count=5)
    assert comp == "partial"
    assert "scan_aborted" in reasons

    comp, reasons = evaluate_provider_completeness(CrawlerProviderState.COMPLETED, node_count=0)
    assert comp == "unknown"
    assert "empty_scan" in reasons

    comp, reasons = evaluate_provider_completeness(
        CrawlerProviderState.COMPLETED, node_count=3, duration_exhausted=True
    )
    assert comp == "partial"
    assert "scan_gaps_present" in reasons

    comp, reasons = evaluate_provider_completeness(
        CrawlerProviderState.COMPLETED, node_count=3, record_crawl_graph=False
    )
    assert comp == "unknown"
    assert "crawl_graph_not_recorded" in reasons

    comp, reasons = evaluate_provider_completeness(
        CrawlerProviderState.COMPLETED, node_count=3, record_crawl_graph=True
    )
    assert comp == "complete"
    assert reasons == ["scan_completed"]


def test_should_fallback_to_bfs_respects_sasori_required():
    failed = CrawlerRunResult(
        provider="sasori",
        state=CrawlerProviderState.FAILED,
        completeness="partial",
        reason="sasori_process_crashed",
    )
    timeout = CrawlerRunResult(
        provider="sasori",
        state=CrawlerProviderState.PARTIAL,
        completeness="partial",
        reason="sasori_timeout",
    )
    assert should_fallback_to_bfs(failed, sasori_required=False) is True
    assert should_fallback_to_bfs(failed, sasori_required=True) is False
    assert should_fallback_to_bfs(timeout, sasori_required=False) is True
    assert should_fallback_to_bfs(timeout, sasori_required=True) is False


def test_flag_off_and_non_loopback_and_advisor_boundary_do_not_launch(tmp_path: Path):
    root = _make_fake_sasori_dir(tmp_path, with_entry=True, sha=SASORI_PINNED_SHA)
    fake_node = _make_fake_node(tmp_path)

    p_off = SasoriProvider(
        feature_enabled=False, sasori_dir=str(root), node_executable=str(fake_node)
    )
    res_off = asyncio.run(p_off.run("http://127.0.0.1:8000/"))
    assert res_off.state == CrawlerProviderState.UNAVAILABLE
    assert res_off.reason == "feature_disabled"
    assert res_off.fallback_provider == "playwright_bfs"
    assert res_off.completeness != "complete"

    p_on = SasoriProvider(
        feature_enabled=True, sasori_dir=str(root), node_executable=str(fake_node)
    )
    res_ext = asyncio.run(p_on.run("https://example.com/"))
    assert res_ext.state == CrawlerProviderState.UNAVAILABLE
    assert res_ext.reason == "non_loopback_target_rejected"
    assert res_ext.completeness != "complete"

    boundary = PermissionBoundary(ExecutionProfile.ADVISOR, feature_enabled=True)
    p_adv = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        node_executable=str(fake_node),
        permission_boundary=boundary,
    )
    res_adv = asyncio.run(p_adv.run("http://127.0.0.1:8000/"))
    assert res_adv.state == CrawlerProviderState.UNAVAILABLE
    assert res_adv.reason == "network_forbidden"


def test_record_provider_notes_works_without_monitor():
    class _DummyEngine:
        def __init__(self):
            self.monitor = None
            self.wave_errors: list[str] = []

        def _record_scan_note(self, note: str) -> None:
            self.wave_errors.append(note)

    eng = _DummyEngine()
    record_provider_notes(
        eng,
        ("sasori_unavailable:sasori_binary_missing", "sasori_fallback_to_bfs:sasori_binary_missing"),
    )
    assert eng.wave_errors == [
        "sasori_unavailable:sasori_binary_missing",
        "sasori_fallback_to_bfs:sasori_binary_missing",
    ]
    assert BuiltinCrawlerProvider().check_availability().available is True
