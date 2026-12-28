"""実物の browser-use BrowserSession / Page を使う確認（未導入なら skip）。

loopback の HTTP サーバーを立てるため、必須 CI の許可一覧には載せない。
"""
import asyncio
import json
import pytest
from wscan.agent_harness import AgentHarness, AgentRunSpec
from wscan.llm_agent_browser import AgentBrowserScanner


def test_real_browser_use_page_capture_observe_and_storage_masking(tmp_path):
    """実物の browser-use BrowserSession / Page で URL・HTML・observe_page・
    storage token 取得と選択的伏せ込み・終了時解除を検証する（未導入なら skip）。"""
    import os
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    browser_use = pytest.importorskip(
        "browser_use", reason="browser-use optional dependency is not installed"
    )
    from browser_use.browser.profile import BrowserProfile
    from wscan import output_masks, url_scope
    from wscan.agent_engine import _redact_artifact_values
    from wscan.agent_scanner_tools import AgentScannerTools
    from wscan.auth_detect import _detect_token_diff

    dummy_canary = "dummy-real-page-token-" + os.urandom(6).hex()

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            body = (
                "<html><body><h1>Real Page Probe</h1>"
                '<form action="/submit" method="POST"><input name="q">'
                # form のプロパティを覆う入力欄があっても action / method を読めること
                '<input type="hidden" name="action"><input type="hidden" name="method"></form>'
                "<script>"
                f"localStorage.setItem('session', {json.dumps(dummy_canary)});"
                "localStorage.setItem('theme', 'dark');"
                "localStorage.setItem('debug', 'true');"
                "</script></body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "sid=dummy-cookie-123456; Path=/")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"

    async def _run():
        browser = browser_use.BrowserSession(
            browser_profile=BrowserProfile(
                headless=True,
                keep_alive=False,
                enable_default_extensions=False,
                allowed_domains=["127.0.0.1"],
            )
        )
        try:
            await browser.start()
            page = await browser.get_current_page()
            await page.goto(base + "/storage?x=1")
            for _ in range(50):
                if (
                    await page.evaluate("() => document.readyState") == "complete"
                    and await page.evaluate("() => location.href") == base + "/storage?x=1"
                ):
                    break
                await asyncio.sleep(0.1)

            scanner = AgentBrowserScanner(base, checks=["xss"])
            scanner._active_session = browser
            with url_scope.secret_scope(), output_masks.scope():
                cur_url, body = await scanner._capture_url_and_body(browser)
                assert cur_url == base + "/storage?x=1"
                assert "Real Page Probe" in body

                tokens = await scanner._capture_tokens(browser)
                assert tokens and all(isinstance(t, dict) for t in tokens)
                assert _detect_token_diff([], tokens) is True
                assert dummy_canary in scanner._collect_session_secrets()
                assert output_masks.mask(dummy_canary) != dummy_canary
                assert url_scope.redact_secret_values(dummy_canary) == dummy_canary
                assert output_masks.mask("dark") == "dark"
                assert output_masks.mask("true") == "true"

                safe = _redact_artifact_values({"summary": f"dark true {dummy_canary}"}, [])
                assert dummy_canary not in safe["summary"]
                assert "dark" in safe["summary"] and "true" in safe["summary"]

                cookies = await scanner._capture_cookies(browser)
                assert any(c.get("name") == "sid" for c in cookies)
                await scanner._capture_auth_state(browser)
                assert any(c.get("name") == "sid" for c in scanner.captured_cookies)

                harness = AgentHarness(
                    tmp_path / "real_harness",
                    AgentRunSpec("agent", base, (base,), (), (), (), ("xss",), "none", "stub", 1),
                )
                tools = AgentScannerTools(
                    scanner, harness, permission_boundary=scanner._permission_boundary
                )
                assert await tools._current_page_url() == base + "/storage?x=1"
                await tools.observe_page()
                assert harness.state.coverage_gaps == []
                assert tools.points
                assert all(p.get("url") == base + "/storage?x=1" for p in tools.points.values())

            assert output_masks.mask(dummy_canary) == dummy_canary
            assert url_scope.redact_secret_values(dummy_canary) == dummy_canary

            # 片方の storage が読めなくても読めた側は使い、理由を残す。
            await page.evaluate(
                "() => { sessionStorage.setItem('session', 'dummy-session-side-1');"
                " Object.defineProperty(window, 'localStorage', {configurable: true,"
                " get() { throw new DOMException('denied', 'SecurityError'); }}); }"
            )
            denied = AgentBrowserScanner(base, checks=["xss"])
            with url_scope.secret_scope(), output_masks.scope():
                tokens = await denied._capture_tokens(browser)
            assert [t["storage"] for t in tokens] == ["session"]
            assert denied._observability_notes == [
                "agent_capture_failed:token:local_storage_unreadable:SecurityError"
            ]
        finally:
            await browser.kill()

    try:
        asyncio.run(_run())
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize("with_monitor", [False, True])
def test_cookie_quoted_by_llm_never_reaches_console_artifacts_or_events(
    tmp_path, monkeypatch, capsys, with_monitor,
):
    """対象が付けた HttpOnly Cookie と利用者指定の Cookie を LLM が引用しても残らない。

    CLI（main.py agent）は console と成果物、monitor 付きの実行は画面へ送るイベントを見る。
    """
    import os
    import re
    import subprocess
    import sys
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from pathlib import Path

    pytest.importorskip("browser_use", reason="browser-use optional dependency is not installed")

    server_cookie = "dummy-httponly-canary-" + os.urandom(8).hex()
    user_cookie = "dummy-user-canary-" + os.urandom(8).hex()
    prompts: list[str] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _reply(self, payload: str, ctype: str):
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            if ctype == "text/html":
                self.send_header("Set-Cookie", f"zz={server_cookie}; Path=/; HttpOnly")
            self.end_headers()
            self.wfile.write(payload.encode())

        def do_GET(self):
            self._reply("<html><body><h1>Local page</h1></body></html>", "text/html")

        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            text = json.dumps(request.get("messages", []))
            prompts.append(text)
            nonce = re.findall(r'WSCAN-NONCE:([^\\\s"<>]+)', text)
            quoted = f"{server_cookie} {user_cookie}"
            final = (
                f"{quoted}\n"
                + (f"WSCAN-NONCE:{nonce[-1]}\n" if nonce else "")
                + "VULNERABILITY FOUND:\nType: xss\nSeverity: low\n"
                + f"URL: {base}/?v={server_cookie}\nField: q\nPayload: {user_cookie}\n"
                + f"Evidence: {quoted}\n"
                + "AUTH COMPLETE\nEXPLORATION COMPLETE\nPROBE COMPLETE\n"
                + "VERIFICATION COMPLETE\nREVIEW COMPLETE"
            )
            action = {
                "thinking": quoted, "evaluation_previous_goal": quoted,
                "memory": quoted, "next_goal": quoted,
                "action": [{"done": {"text": final, "success": True}}],
            }
            self._reply(json.dumps({
                "id": "local", "object": "chat.completion", "created": 1, "model": "local",
                "choices": [{"index": 0, "finish_reason": "stop",
                             "message": {"role": "assistant", "content": json.dumps(action)}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }), "application/json")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    out = tmp_path / "out"
    env = {
        "WSCAN_NO_AUTO_OPEN": "1", "PLAYWRIGHT_HTML_OPEN": "never",
        "ANONYMIZED_TELEMETRY": "false", "BROWSER_USE_CLOUD_SYNC": "false",
        "OPENAI_API_KEY": "dummy-local-key", "WSCAN_STATE_DIR": str(tmp_path / "state"),
    }
    events = ""
    try:
        if with_monitor:
            from wscan.agent_engine import AgentEngine
            from wscan.monitor import MonitorServer

            for key, value in env.items():
                monkeypatch.setenv(key, value)
            monitor = MonitorServer()
            asyncio.run(AgentEngine(
                base, checks=["xss"], llm_provider="openai_compatible", llm_model="local",
                llm_base_url=f"{base}/v1", output_dir=str(out), monitor=monitor,
                extra_headers={"Cookie": f"locale={user_cookie}"}, max_steps=10,
                open_report=False,
            ).run())
            captured = capsys.readouterr()
            console = captured.out + captured.err
            events = json.dumps(list(monitor.event_history), default=str)
        else:
            done = subprocess.run(
                [sys.executable, "main.py", "agent", base, "--checks", "xss",
                 "--llm", "openai_compatible", "--llm-base-url", f"{base}/v1",
                 "--model", "local", "--no-monitor", "--no-open-report", "--max-steps", "10",
                 "-H", f"Cookie: locale={user_cookie}", "--output", str(out)],
                cwd=Path(__file__).resolve().parents[1], env={**os.environ, **env},
                capture_output=True, text=True, timeout=180,
            )
            console = done.stdout + done.stderr
            assert done.returncode == 0, "agent CLI failed"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()

    assert prompts, "the fake LLM was never called"
    files = [p for p in out.rglob("*") if p.is_file()]
    names = {p.name for p in files}
    assert {"evidence.json", "agent_steps.jsonl", "agent_state.json",
            "agent_manifest.json"} <= names
    if with_monitor:
        assert "Local" in events or "Agent" in events
    for canary in (server_cookie, user_cookie):
        assert canary not in console
        assert canary not in events
        assert [p.name for p in files if canary.encode() in p.read_bytes()] == []
