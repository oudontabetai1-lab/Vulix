"""実スキャンの console・成果物・読み取り API に、設定した秘密が残らないこと（``WSCAN_E2E=1`` の opt-in）。

127.0.0.1 の模擬対象・forward proxy・LLM・Webhook へ CLI の ``scan`` を 1 本流し、出力ディレクトリの
全ファイル（zip は展開）・console・読み取り API・Webhook の本文を、生とエンコード済みの形の
8 文字以上の部分文字列で検索する（切り詰めた出力に残る断片も落とす）。
書き出し口が増えて漏れた場合もここで落ちる。秘密はすべてダミー値。
"""
from __future__ import annotations

import base64
import html
import io
import json
import os
import re
import subprocess
import sys
import threading
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, quote_plus, urlsplit

import pytest

from tests.ui_harness import require_browser
from wscan.output_masks import _ARTIFACT

pytestmark = pytest.mark.skipif(
    os.environ.get("WSCAN_E2E", "").strip().lower() not in {"1", "true", "yes", "on"},
    reason="set WSCAN_E2E=1 to run the scan artifact leak check",
)

ROOT = Path(__file__).resolve().parent.parent
SECRETS = (
    "DumTargetPw-A1", "DumTargetTok-B2", "DumLoginQ-C3", "DumLoginFrag-D4", "DumProxyPw-E5",
    "DumLlmPw-F6", "DumLlmQ-G7", "DumHookPw-H8", "DumHookPath-I9", "DumHookQ-J0", "DumAuthPw-K1",
    "Dum+Enc/L2=", "DumBackupPw-M3", "DumBackupQ-N4", "DumBackupKey-O5",
)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _body(self) -> bytes:
        return self.rfile.read(int(self.headers.get("content-length") or 0))

    def _send(self, code: int, text: str, ctype: str = "text/html; charset=utf-8", extra=()):
        data = text.encode()
        self.send_response(code)
        for name, value in (("Content-Type", ctype), ("Content-Length", str(len(data))), *extra):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)


RECEIVED: list[str] = []  # 対象が受けた要求（行・ヘッダ・本文）


class _Target(_Handler):
    def _record(self, body: str = ""):
        headers = "".join(f"{name}: {value}\n" for name, value in self.headers.items())
        basic = self.headers.get("authorization", "").partition("Basic ")[2]
        RECEIVED.append(f"{self.path}\n{headers}{base64.b64decode(basic).decode()}\n{body}")

    def do_GET(self):
        self._record()
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/login":
            return self._send(200, '<form method="post"><input name="username">'
                                   '<input name="password" type="password"><button>in</button></form>')
        error = ("<p>You have an error in your SQL syntax</p>"
                 if "'" in query.get("id", [""])[0] + query.get("q", [""])[0] else "")
        # 自分の URL（資格情報つき）を、1 回・2 回 encode して hidden とリンクへ書き返す。
        basic = base64.b64decode(self.headers.get("authorization", "").partition("Basic ")[2]).decode()
        once = quote(f"http://{basic}{'@' if basic else ''}{self.headers.get('host')}{self.path}", safe="")
        twice = quote(once, safe="")
        # ブラウザ内で切り詰める 2 つの経路（リンクの表示文字列は 120 字、DOM に入る文字列は 200 字）で、
        # 切れ目が秘密の途中に来る長さにする。
        shown = f"http://{self.headers.get('host')}/?token={SECRETS[1]}"
        label = "x" * (112 - len(shown) + len(SECRETS[1])) + shown
        sink = ('<div id="out"></div><script>'
                'var s = new URLSearchParams(location.search), p = s.get("page"), t = s.get("token");'
                'if (p && t) { var head = location.origin + "/?token=";'
                ' document.getElementById("out").innerHTML ='
                ' p + "y".repeat(Math.max(0, 192 - p.length - head.length)) + head + t; }'
                '</script>')
        self._send(200, f"<h1>Shop</h1><p>you searched {query.get('q', [''])[0]}</p>{error}{sink}"
                        f'<a href="/about">{label}</a>'
                        '<form action="/search"><input name="q">'
                        f'<input type="hidden" name="return_to" value="{once}">'
                        f'<input type="hidden" name="twice" value="{twice}"><button>go</button></form>'
                        f'<a href="/item?id=2">item</a> <a href="/once?next={once}">once</a> '
                        f'<a href="/twice?next={twice}">twice</a>')

    def do_POST(self):
        self._record(self._body().decode("utf-8", "replace"))
        self._send(302, "", extra=[("Location", "/"), ("Set-Cookie", "session=abc123def; Path=/")])


class _Proxy(_Handler):
    """127.0.0.1 宛てだけを中継する forward proxy。"""

    def _relay(self):
        if not self.path.startswith("http://127.0.0.1"):
            return self._send(403, "external blocked")
        request = urllib.request.Request(self.path, data=self._body() or None, method=self.command)
        for name, value in self.headers.items():
            if name.lower() not in ("host", "proxy-authorization", "proxy-connection", "connection",
                                    "content-length", "accept-encoding"):
                request.add_header(name, value)

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
        try:
            response = opener.open(request, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        payload = response.read()
        self.send_response(response.code)
        for name, value in response.headers.items():
            if name.lower() not in ("connection", "content-length", "server", "date"):
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    do_GET = do_POST = do_HEAD = do_OPTIONS = do_PUT = do_DELETE = _relay


class _Llm(_Handler):
    def do_GET(self):
        self._send(200, '{"data":[{"id":"m"}]}', "application/json")

    def do_POST(self):
        if json.loads(self._body() or b"{}").get("stream"):
            chunk = json.dumps({"choices": [{"delta": {"content": "[]"}}]})
            return self._send(200, f"data: {chunk}\n\ndata: [DONE]\n\n", "text/event-stream")
        self._send(200, json.dumps({"choices": [{"message": {"content": "[]"}}]}), "application/json")


HOOKED: list[str] = []  # Webhook が受けた本文


class _Hook(_Handler):
    def do_POST(self):
        body = self._body().decode("utf-8", "replace")
        if self.path.startswith("/s"):
            HOOKED.append(body)
        self._send(500, "no")  # 送信失敗の表示にも URL を出さない


@pytest.fixture
def ports():
    servers = []
    for handler in (_Target, _Proxy, _Llm, _Hook):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
    yield [server.server_address[1] for server in servers]
    for server in servers:
        server.shutdown()
        server.server_close()


def _leaks(name: str, text: str) -> list[str]:
    found = []
    for secret in SECRETS:
        forms = {secret, quote(secret, safe=""), quote_plus(secret), quote(secret), html.escape(secret),
                 quote(quote(secret, safe=""), safe="")}
        # 16 進の小文字（``%2f``・``%252f``）。
        forms |= {re.sub("%[0-9A-F]{2}", lambda m: m[0].lower(), form) for form in forms}
        grams = {form[i:i + 8] for form in forms for i in range(len(form) - 7)}
        hit = next((g for g in sorted(grams) if g in text or g.lower() in text), None)
        if hit:
            found.append(f"{secret} in {name}: {hit}")
    return found


def test_scan_console_files_and_read_apis_contain_no_configured_secret(tmp_path, monkeypatch, ports):
    require_browser()
    target, proxy, llm, hook = ports
    output = tmp_path / "output" / "20261201_000000"
    HOOKED.clear()
    env = {**os.environ, "WSCAN_STATE_DIR": str(tmp_path / "state"), "WSCAN_NO_AUTO_OPEN": "1",
           "PLAYWRIGHT_HTML_OPEN": "never", "WSCAN_LLM_API_KEY": "dummy-key",
           "DUM_BACKUP_KEY": "DumBackupKey-O5"}
    # 主接続（送信先は常に 500）から、設定ファイルの候補へ切り替わる構成にする。
    backup = {"id": "backup", "provider": "openai_compatible", "model": "m", "api_key_env": "DUM_BACKUP_KEY",
              "base_url": f"http://bu:DumBackupPw-M3@127.0.0.1:{llm}/v1?k=DumBackupQ-N4"}
    config = {"llm_connections": [backup], "llm_fallback": {"fallback_connections": ["backup"]}}
    runner = (f"import sys; sys.path.insert(0, {str(ROOT)!r}); import main; "
              f"main._CFG.update({config!r}); main.main()")
    scan = subprocess.run([
        sys.executable, "-c", runner, "scan",
        f"http://op:DumTargetPw-A1@127.0.0.1:{target}/?page=1&view={'v' * 24}&token=DumTargetTok-B2&api_key=Dum%2BEnc%2FL2%3D",
        "--no-monitor", "--headless", "--checks", "xss", "sqli", "dom_xss", "--spa-crawl", "--depth", "1",
        "--max-payloads", "2", "--delay", "0", "--llm", "openai_compatible", "--openai-model", "m",
        "--llm-base-url", f"http://lu:DumLlmPw-F6@127.0.0.1:{hook}/v1?ver=DumLlmQ-G7",
        "--proxy", f"http://pu:DumProxyPw-E5@127.0.0.1:{proxy}",
        "--login-url", f"http://127.0.0.1:{target}/login?k=DumLoginQ-C3#DumLoginFrag-D4",
        "--auth-user", "loginuser", "--auth-pass", "DumAuthPw-K1",
        "--notify-webhook", f"http://hu:DumHookPw-H8@127.0.0.1:{hook}/s/DumHookPath-I9?tok=DumHookQ-J0",
        "--notify-severity", "low", "--output", str(output),
    ], capture_output=True, text=True, env=env, cwd=tmp_path, timeout=600)

    assert (output / "evidence.json").is_file() and (output / "report.html").is_file(), scan.stdout[-3000:]
    evidence = (output / "evidence.json").read_text(encoding="utf-8")
    assert json.loads(evidence)["findings"]
    assert '"dom_xss"' in evidence  # DOM の経路を通っている
    assert "x" * 40 in (output / "report.html").read_text(encoding="utf-8")  # リンクの表示文字列も出ている
    calls = (output / "llm_calls.jsonl").read_text(encoding="utf-8")
    assert '"connection_id": "backup"' in calls, calls[-2000:]  # 切り替えが実際に起きた
    assert HOOKED
    leaks = _leaks("console", scan.stdout + scan.stderr) + _leaks("webhook", "\n".join(HOOKED))
    for path in sorted(output.rglob("*")):
        if path.is_file():
            leaks += _leaks(path.name, path.read_bytes().decode("utf-8", "replace"))

    import wscan.monitor as monitor_mod
    from starlette.testclient import TestClient

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", output.parent)
    server = monitor_mod.MonitorServer(port=0, output_dir=str(output.parent))
    with TestClient(server.app) as client:
        assert [item["id"] for item in client.get("/api/v1/scans").json()["scans"]] == [output.name]
        for suffix in ("diff", "findings", "preflight", "crawl-graph", "knowledge-view", "task-view",
                       "dual-graph", "traffic"):
            leaks += _leaks(suffix, client.get(f"/api/v1/scans/{output.name}/{suffix}").text)
        archive = client.get(f"/api/v1/scans/{output.name}/download")
        assert archive.status_code == 200
        with zipfile.ZipFile(io.BytesIO(archive.content)) as bundle:
            for member in bundle.namelist():
                leaks += _leaks(f"zip:{member}", bundle.read(member).decode("utf-8", "replace"))

    assert not leaks, "\n".join(leaks[:20])
    # 既存のディレクトリへの出力では、掃き出しはこの名前の出力だけを扱う。
    unknown = [p.relative_to(output).parts[0] for p in output.rglob("*")
               if p.is_file() and p.suffix not in (".png", ".jpg")
               and not _ARTIFACT.fullmatch(p.relative_to(output).parts[0])]
    assert not unknown, unknown


def test_resume_with_changed_urls_sends_no_secret_of_another_destination(tmp_path, ports):
    require_browser()
    target, proxy, llm, hook = ports
    output = tmp_path / "output" / "20261201_000001"
    env = {**os.environ, "WSCAN_STATE_DIR": str(tmp_path / "state"), "WSCAN_NO_AUTO_OPEN": "1",
           "PLAYWRIGHT_HTML_OPEN": "never", "WSCAN_LLM_API_KEY": "dummy-key"}
    command = [
        sys.executable, str(ROOT / "main.py"), "scan",
        f"http://op:DumTargetPw-A1@127.0.0.1:{target}/?page=1&view={'v' * 24}&token=DumTargetTok-B2",
        "--no-monitor", "--headless", "--checks", "xss", "sqli", "--depth", "1", "--max-payloads", "2",
        "--delay", "0",
    ]

    def run(*args):
        RECEIVED.clear()
        done = subprocess.run([*command, *args], capture_output=True, text=True, env=env,
                              cwd=tmp_path, timeout=600)
        assert RECEIVED, done.stdout[-3000:]
        return done

    run("--llm", "none", "--output", str(output))
    findings = json.loads((output / "checkpoint.json").read_text(encoding="utf-8"))["findings"]
    # 秘密を含む URL の finding が再検証される（dialog で確定したものは再送されない）。
    assert any("token=__redacted__" in f["url"] and not f.get("dialog_confirmed") for f in findings), findings
    # 同じ対象に、別の接続先（proxy・LLM・Webhook）を足して再開する。
    resumed = run(
        "--resume", str(output), "--llm", "openai_compatible", "--openai-model", "m",
        "--llm-base-url", f"http://lu:DumLlmPw-F6@127.0.0.1:{llm}/v1?token=DumLlmQ-G7",
        "--proxy", f"http://pu:DumProxyPw-E5@127.0.0.1:{proxy}",
        "--notify-webhook", f"http://hu:DumHookPw-H8@127.0.0.1:{hook}/s?token=DumHookQ-J0",
    )
    # 接続先を足しても checkpoint が使え、復元した finding が再検証される。
    assert "済み単位" in resumed.stdout and "Verification" in resumed.stdout, resumed.stdout[-3000:]
    received = "\n".join(RECEIVED)
    foreign = [s for s in SECRETS if not s.startswith("DumTarget") and s in received]
    assert not foreign, foreign
    # 対象の秘密は今回の巡回で知った実 URL から送り、伏せ字のままの要求は出ていない。
    assert "token=DumTargetTok-B2" in received and "__redacted" not in received, resumed.stdout[-3000:]
    leaks = _leaks("console", resumed.stdout + resumed.stderr)
    for path in output.rglob("*"):
        if path.is_file():
            leaks += _leaks(path.name, path.read_bytes().decode("utf-8", "replace"))
    assert not leaks, "\n".join(leaks[:20])
