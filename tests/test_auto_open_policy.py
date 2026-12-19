import ast
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import webbrowser

import pytest

import main
import scripts.run_required_tests as run_required_tests
from tests.ui_harness import SAFE_PASSTHROUGH_KEYS, build_sanitized_env
from wscan.open_policy import NO_AUTO_OPEN_ENV, auto_open_disabled, open_in_browser

ROOT = Path(__file__).resolve().parents[1]


def test_no_auto_open_environment_suppresses_browser_calls(monkeypatch):
    opened = []
    monkeypatch.setenv("WSCAN_NO_AUTO_OPEN", "1")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(webbrowser, "open", lambda url: opened.append(url) or True)

    assert open_in_browser("file:///tmp/report.html") is False
    assert main._effective_open_report(SimpleNamespace(open_report=True)) is False
    assert opened == []


def test_normal_environment_keeps_explicit_browser_open_behavior(monkeypatch):
    opened = []
    monkeypatch.delenv("WSCAN_NO_AUTO_OPEN", raising=False)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(webbrowser, "open", lambda url: opened.append(url) or True)

    assert open_in_browser("http://localhost:8765/app") is True
    assert opened == ["http://localhost:8765/app"]


def test_ci_environment_suppresses_browser_calls(monkeypatch):
    opened = []
    monkeypatch.delenv("WSCAN_NO_AUTO_OPEN", raising=False)
    monkeypatch.setenv("CI", "true")
    monkeypatch.setattr(webbrowser, "open", lambda url: opened.append(url) or True)

    assert open_in_browser("http://localhost:8765/app") is False
    assert opened == []


@pytest.mark.parametrize(
    "env,expected",
    [
        ({}, False),
        ({"WSCAN_NO_AUTO_OPEN": "0", "CI": "false"}, False),
        ({"WSCAN_NO_AUTO_OPEN": "1"}, True),
        ({"WSCAN_NO_AUTO_OPEN": "true"}, True),
        ({"CI": "1"}, True),
        ({"WSCAN_TEST_MODE": "1"}, True),
        ({"WSCAN_UI_TEST": "yes"}, True),
    ],
)
def test_auto_open_disabled_pure_env_matrix(env, expected):
    assert auto_open_disabled(env) is expected


def test_serve_effective_open_report_respects_no_open_browser_and_policy():
    normal_env: dict[str, str] = {}
    disabled_env = {"WSCAN_NO_AUTO_OPEN": "1"}

    # 通常ローカル serve（open_browser=True）は設定値どおり（安全ツイン）
    assert main._effective_serve_open_report(True, True, env=normal_env) is True
    assert main._effective_serve_open_report(True, False, env=normal_env) is False
    # --no-open-browser（または非ローカルバインド）時は常に抑止
    assert main._effective_serve_open_report(False, True, env=normal_env) is False
    # no-auto-open 環境下では open_browser=True でも抑止
    assert main._effective_serve_open_report(True, True, env=disabled_env) is False


def test_conftest_sets_no_auto_open_env_at_import_time():
    # 親環境から WSCAN_NO_AUTO_OPEN / PLAYWRIGHT_HTML_OPEN を外して新規 Python で import する
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"WSCAN_NO_AUTO_OPEN", "PLAYWRIGHT_HTML_OPEN", "CI", "WSCAN_TEST_MODE", "WSCAN_UI_TEST"}
    }
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import os, tests.conftest; "
                "assert os.environ.get('WSCAN_NO_AUTO_OPEN') == '1'; "
                "assert os.environ.get('PLAYWRIGHT_HTML_OPEN') == 'never'"
            ),
        ],
        cwd=ROOT,
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_build_sanitized_env_always_enforces_no_auto_open(tmp_path, monkeypatch):
    assert "WSCAN_NO_AUTO_OPEN" in SAFE_PASSTHROUGH_KEYS
    assert "PLAYWRIGHT_HTML_OPEN" in SAFE_PASSTHROUGH_KEYS

    # 親環境に未設定でも、extra_env で無効化を試みても強制されること
    monkeypatch.delenv("WSCAN_NO_AUTO_OPEN", raising=False)
    monkeypatch.delenv("PLAYWRIGHT_HTML_OPEN", raising=False)
    monkeypatch.delenv("CI", raising=False)

    env = build_sanitized_env(
        tmp_path,
        extra_env={"WSCAN_NO_AUTO_OPEN": "0", "PLAYWRIGHT_HTML_OPEN": "always"},
    )
    assert env["WSCAN_NO_AUTO_OPEN"] == "1"
    assert env["PLAYWRIGHT_HTML_OPEN"] == "never"


def test_report_generation_in_sanitized_subprocess_does_not_open_browser(tmp_path):
    # build_sanitized_env 経由の子プロセスで open_report=True のレポート生成を動かしても
    # webbrowser.open が一切呼ばれないことを検証する。
    env = build_sanitized_env(ROOT)
    script = (
        "from pathlib import Path; import webbrowser; "
        "called = []; "
        "webbrowser.open = lambda url, *a, **k: (called.append(url), True)[1]; "
        "from wscan.engine import ScanEngine; "
        f"eng = ScanEngine('http://127.0.0.1:1', checks=['xss'], llm_provider='none', "
        f"output_dir={str(tmp_path / 'out')!r}, open_report=True); "
        "eng._render_report_templates = lambda: Path(eng.output_dir) / 'report.html'; "
        "eng._generate_report(); "
        "assert called == [], f'unexpected browser open: {called}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_engines_have_no_direct_webbrowser_imports_and_serve_uses_policy():
    for rel in ("wscan/engine.py", "wscan/agent_engine.py"):
        tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert all(a.name != "webbrowser" for a in node.names), f"{rel} imports webbrowser directly"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "webbrowser", f"{rel} imports from webbrowser directly"

    main_tree = ast.parse((ROOT / "main.py").read_text(encoding="utf-8"))
    run_serve = next(
        n for n in ast.walk(main_tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == "run_serve"
    )
    engine_calls = [
        n
        for n in ast.walk(run_serve)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id in {"ScanEngine", "AgentEngine"}
    ]
    assert len(engine_calls) >= 2
    for call in engine_calls:
        open_kw = next((kw for kw in call.keywords if kw.arg == "open_report"), None)
        assert open_kw is not None
        # Hybrid 偵察フェーズの明示 False 以外は _effective_serve_open_report 経由であること
        if isinstance(open_kw.value, ast.Constant) and open_kw.value.value is False:
            continue
        assert isinstance(open_kw.value, ast.Call)
        assert isinstance(open_kw.value.func, ast.Name)
        assert open_kw.value.func.id == "_effective_serve_open_report"


def test_run_required_tests_propagates_no_auto_open_env(monkeypatch, tmp_path):
    captured = {}

    def fake_run(command, cwd=None, env=None, **kwargs):
        captured["command"] = command
        captured["env"] = env
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(run_required_tests, "validate", lambda root: [])
    monkeypatch.setattr(run_required_tests, "_read_entries", lambda path: [("tests/test_auto_open_policy.py", "ok")])
    monkeypatch.setattr(run_required_tests.subprocess, "run", fake_run)
    monkeypatch.delenv("WSCAN_NO_AUTO_OPEN", raising=False)
    monkeypatch.delenv("PLAYWRIGHT_HTML_OPEN", raising=False)

    assert run_required_tests.main(tmp_path) == 0
    for key, val in NO_AUTO_OPEN_ENV.items():
        assert captured["env"][key] == val
