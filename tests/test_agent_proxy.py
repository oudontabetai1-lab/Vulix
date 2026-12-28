import asyncio
import http.server
import os
import select
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import types
from types import SimpleNamespace
from urllib.parse import urlsplit
from unittest.mock import patch

import pytest

from wscan.agent_engine import AgentEngine
from wscan.llm_agent_browser import AgentBrowserScanner
from wscan.url_normalize import split_proxy_credentials


@pytest.mark.skipif(os.getenv("WSCAN_E2E") != "1", reason="WSCAN_E2E=1 でbrowser-useのloopback proxy回帰を実行")
def test_browser_use_agent_proxy_routes_http_https_and_fails_closed(tmp_path, monkeypatch):
    """Exercise the real profile helper and installed SDK against loopback-only fixtures."""
    monkeypatch.setenv("ANONYMIZED_TELEMETRY", "false")
    monkeypatch.setenv("BROWSER_USE_CLOUD_SYNC", "false")
    monkeypatch.setenv("BROWSER_USE_VERSION_CHECK", "false")
    monkeypatch.setenv("BROWSER_USE_DISABLE_EXTENSIONS", "1")
    monkeypatch.setenv("BROWSER_USE_CONFIG_DIR", str(tmp_path / "browser-use"))
    browser_use = pytest.importorskip("browser_use", reason="browser-use optional dependency is not installed")
    profile_module = pytest.importorskip("browser_use.browser.profile")
    browser_session = getattr(browser_use, "BrowserSession", None)
    if browser_session is None:
        pytest.skip("installed browser-use does not expose BrowserSession")

    class TargetHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            target_events.append((self.server.scheme, f"127.0.0.1:{self.server.server_port}", self.path))
            body = b"loopback proxy fixture"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    class ThreadedHTTPServer(http.server.ThreadingHTTPServer):
        daemon_threads = True

    class ProxyHandler(socketserver.BaseRequestHandler):
        def _deny(self):
            self.request.sendall(b"HTTP/1.1 502 Fixture Denied\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

        def handle(self):
            data = b""
            self.request.settimeout(3)
            try:
                while b"\r\n\r\n" not in data and len(data) < 65536:
                    chunk = self.request.recv(4096)
                    if not chunk:
                        return
                    data += chunk
            except OSError:
                return
            pieces = data.split(b"\r\n", 1)[0].decode("latin1", "replace").split()
            if len(pieces) < 2:
                return
            method, destination = pieces[:2]
            connect = method.upper() == "CONNECT"
            parsed = urlsplit(destination) if not connect else None
            authority = destination if connect else parsed.netloc
            path = "" if connect else parsed.path + (("?" + parsed.query) if parsed.query else "")
            expected = (
                ("CONNECT", https_authority, https_authority, "") if connect else
                ("GET", f"http://{http_authority}/agent-http?via=fixture", http_authority, "/agent-http?via=fixture")
            )
            received = (method.upper(), destination, authority, path)
            proxy_events.append(received)
            if received != expected or not authority.startswith("127.0.0.1:"):
                self._deny()
                return
            host, port = authority.rsplit(":", 1)
            try:
                upstream = socket.create_connection((host, int(port)), timeout=2)
            except OSError:
                self._deny()
                return
            forwarded_events.append(received)
            if connect:
                self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                sockets = [self.request, upstream]
                try:
                    while True:
                        readable, _, _ = select.select(sockets, [], [], 1)
                        for current in readable:
                            chunk = current.recv(65536)
                            if not chunk:
                                return
                            (upstream if current is self.request else self.request).sendall(chunk)
                except OSError:
                    return
                finally:
                    upstream.close()
            else:
                remainder = data.split(b"\r\n", 1)[1]
                upstream.sendall(f"{method} {path} {pieces[2]}\r\n".encode() + remainder)
                try:
                    while chunk := upstream.recv(65536):
                        self.request.sendall(chunk)
                except OSError:
                    pass
                finally:
                    upstream.close()

    class ThreadedTCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    def serve(server):
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return thread

    target_events = []
    proxy_events = []
    forwarded_events = []
    http_server = ThreadedHTTPServer(("127.0.0.1", 0), TargetHandler)
    http_server.scheme = "http"
    https_server = ThreadedHTTPServer(("127.0.0.1", 0), TargetHandler)
    https_server.scheme = "https"
    cert, key = tmp_path / "fixture-cert.pem", tmp_path / "fixture-key.pem"
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl is required to create the local self-signed target certificate")
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
         "-out", str(cert), "-days", "1", "-subj", "/CN=127.0.0.1",
         "-addext", "subjectAltName=IP:127.0.0.1"],
        check=True, capture_output=True,
    )
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    https_server.socket = tls.wrap_socket(https_server.socket, server_side=True)
    http_authority = f"127.0.0.1:{http_server.server_port}"
    https_authority = f"127.0.0.1:{https_server.server_port}"
    proxy_server = ThreadedTCPServer(("127.0.0.1", 0), ProxyHandler)
    proxy_url = f"http://127.0.0.1:{proxy_server.server_address[1]}"
    servers = (http_server, https_server, proxy_server)
    for server in servers:
        serve(server)

    async def navigate(session, url):
        page = await session.must_get_current_page()
        await page.goto(url)
        deadline = time.monotonic() + 5
        current_url = ""
        while time.monotonic() < deadline:
            current_url = await page.get_url()
            if current_url == url:
                return current_url
            await asyncio.sleep(0.05)
        return current_url

    async def exercise():
        scanner = AgentBrowserScanner(f"http://{http_authority}/agent-http?via=fixture", proxy=proxy_url)
        profile = scanner._build_browser_profile(profile_module.BrowserProfile)
        profile.enable_default_extensions = False
        profile.use_cloud = False
        profile.args = list(profile.args or []) + [
            "--disable-background-networking", "--disable-component-update", "--disable-sync",
            "--ignore-certificate-errors",
        ]
        session = browser_session(browser_profile=profile, is_local=True)
        before = len(target_events)
        try:
            await session.start()
            http_url = f"http://{http_authority}/agent-http?via=fixture"
            assert await navigate(session, http_url) == http_url, {
                "proxy_events": proxy_events, "forwarded_events": forwarded_events, "target_events": target_events,
            }
            https_url = f"https://{https_authority}/agent-https?via=fixture"
            assert await navigate(session, https_url) == https_url
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and len(target_events) < before + 2:
                await asyncio.sleep(0.05)
        finally:
            await asyncio.wait_for(session.kill(), timeout=10)

        assert ("GET", f"http://{http_authority}/agent-http?via=fixture", http_authority, "/agent-http?via=fixture") in forwarded_events
        assert ("CONNECT", https_authority, https_authority, "") in forwarded_events
        assert ("http", http_authority, "/agent-http?via=fixture") in target_events[before:]
        assert ("https", https_authority, "/agent-https?via=fixture") in target_events[before:]

        dead_proxy = AgentBrowserScanner(http_url, proxy="http://127.0.0.1:1")
        dead_profile = dead_proxy._build_browser_profile(profile_module.BrowserProfile)
        dead_profile.enable_default_extensions = False
        dead_profile.use_cloud = False
        dead_profile.args = list(dead_profile.args or []) + ["--disable-background-networking", "--disable-sync"]
        dead_session = browser_session(browser_profile=dead_profile, is_local=True)
        target_count = len(target_events)
        failure_text = ""
        try:
            await dead_session.start()
            page = await dead_session.must_get_current_page()
            try:
                await asyncio.wait_for(page.goto(http_url), timeout=8)
            except Exception as exc:
                failure_text = str(exc)
            try:
                failure_text += " " + await page.evaluate("() => document.body ? document.body.innerText : ''")
            except Exception:
                pass
        finally:
            await asyncio.wait_for(dead_session.kill(), timeout=10)
        assert len(target_events) - target_count == 0
        assert "ERR_PROXY_CONNECTION_FAILED" in failure_text or "chrome-error://" in failure_text

    try:
        asyncio.run(exercise())
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


@pytest.mark.parametrize(
    "configured, cli, expected",
    [
        ("", [], ""),
        ("http://127.0.0.1:8080", [], "http://127.0.0.1:8080"),
        ("http://127.0.0.1:8080", ["--proxy", "127.0.0.1:9090"], "127.0.0.1:9090"),
        ("http://127.0.0.1:8080", ["--proxy", ""], ""),
    ],
)
def test_agent_cli_proxy_uses_config_and_explicit_override(monkeypatch, configured, cli, expected):
    import main

    monkeypatch.setitem(main._CFG, "proxy", configured)
    monkeypatch.setattr(sys, "argv", ["main.py", "agent", "http://fixture.test", *cli])
    assert main.parse_args().proxy == expected


def _proxy_sdk_modules():
    browser_use = types.ModuleType("browser_use")
    browser_use.__path__ = []
    browser = types.ModuleType("browser_use.browser")
    browser.__path__ = []
    profile = types.ModuleType("browser_use.browser.profile")

    class ProxySettings:
        def __init__(self, *, server, bypass=None, **credentials):
            self.server = server
            self.bypass = bypass
            self.credential_kwargs = credentials
            self.username = credentials.get("username")
            self.password = credentials.get("password")

    profile.ProxySettings = ProxySettings
    return {
        "browser_use": browser_use,
        "browser_use.browser": browser,
        "browser_use.browser.profile": profile,
    }


def _install_proxy_sdk_modules(monkeypatch):
    for name, module in _proxy_sdk_modules().items():
        monkeypatch.setitem(sys.modules, name, module)


def test_agent_browser_profile_receives_normalized_proxy_without_sdk_global_config(monkeypatch):
    scanner = AgentBrowserScanner("http://fixture.test", proxy="127.0.0.1:8080")
    captured = {}

    class Profile:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    _install_proxy_sdk_modules(monkeypatch)
    scanner._build_browser_profile(Profile)

    assert captured["proxy"].server == "http://127.0.0.1:8080"
    assert captured["proxy"].bypass == "<-loopback>"
    assert captured["proxy"].credential_kwargs == {}


def test_proxy_profile_rejects_sdk_without_proxy_support(monkeypatch):
    scanner = AgentBrowserScanner("http://fixture.test", proxy="http://127.0.0.1:8080")

    class LegacyProfile:
        def __init__(self, *, headless, disable_security, allowed_domains, storage_state):
            pass

    _install_proxy_sdk_modules(monkeypatch)
    with pytest.raises(RuntimeError, match="proxy を browser-use profile"):
        scanner._build_browser_profile(LegacyProfile)


def test_agent_browser_profile_keeps_no_proxy_default():
    scanner = AgentBrowserScanner("http://fixture.test")
    captured = {}

    class Profile:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    scanner._build_browser_profile(Profile)

    assert "proxy" not in captured


def test_agent_engine_run_forwards_proxy_to_scanner(tmp_path):
    captured = {}

    class Scanner:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        async def run(self):
            return SimpleNamespace(error="fixture stop", findings=[], preserve_existing_artifacts=True)

    engine = AgentEngine(
        "http://fixture.test", proxy="127.0.0.1:8080", output_dir=str(tmp_path)
    )
    with patch("wscan.llm_agent_browser.AgentBrowserScanner", Scanner):
        result = asyncio.run(engine.run())

    assert result.error == "fixture stop"
    assert captured["proxy"] == "http://127.0.0.1:8080"


@pytest.mark.asyncio
async def test_agent_engine_recon_forwards_proxy_to_scanner(tmp_path):
    captured = {}

    class Scanner:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        async def run(self):
            return SimpleNamespace(error="fixture stop")

    engine = AgentEngine(
        "http://fixture.test", proxy="http://127.0.0.1:8080", output_dir=str(tmp_path)
    )
    with patch("wscan.llm_agent_browser.AgentBrowserScanner", Scanner):
        with pytest.raises(RuntimeError, match="Agent recon failed"):
            await engine.run_recon()

    assert captured["proxy"] == "http://127.0.0.1:8080"


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("", ("", None, None)),
        ("http://127.0.0.1:8080", ("http://127.0.0.1:8080", None, None)),
        ("socks5://proxy.test:1080", ("socks5://proxy.test:1080", None, None)),
        ("http://user:pass@proxy.test:3128", ("http://proxy.test:3128", "user", "pass")),
        ("https://u%40corp:p%3Aw%40rd@proxy.test:8443", ("https://proxy.test:8443", "u@corp", "p:w@rd")),
        ("http://user:p@ss@proxy.test:3128", ("http://proxy.test:3128", "user", "p@ss")),
        ("http://user@proxy.test:3128", ("http://proxy.test:3128", "user", None)),
        ("http://user:@proxy.test:3128", ("http://proxy.test:3128", "user", "")),
        ("http://user:pass@[::1]:8080", ("http://[::1]:8080", "user", "pass")),
    ],
)
def test_split_proxy_credentials(raw, expected):
    assert split_proxy_credentials(raw) == expected


def test_agent_browser_profile_uses_relay_url_without_passing_credentials(monkeypatch):
    scanner = AgentBrowserScanner(
        "http://fixture.test", proxy="http://agent:s%40cret@proxy.test:3128"
    )
    captured = {}

    class Profile:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    _install_proxy_sdk_modules(monkeypatch)
    # 中継未起動のまま認証付き HTTP(S) proxy で profile を作ろうとすると fail-closed で拒否する
    with pytest.raises(RuntimeError, match="proxy を browser-use profile"):
        scanner._build_browser_profile(Profile)

    # 中継起動後は中継の server URL と bypass だけを渡し、資格情報は一切渡さない
    scanner._proxy_relay = SimpleNamespace(
        url="http://once-u:once-p@127.0.0.1:41234",
        username="once-u",
        password="once-p",
    )
    scanner._build_browser_profile(Profile)

    proxy = captured["proxy"]
    assert proxy.server == "http://127.0.0.1:41234"
    assert "@" not in proxy.server
    assert proxy.credential_kwargs == {}
    assert proxy.username is None
    assert proxy.password is None
    assert proxy.bypass == "<-loopback>"


def test_agent_browser_profile_passes_relay_server_only_with_installed_sdk():
    profile_module = pytest.importorskip(
        "browser_use.browser.profile", reason="browser-use optional dependency is not installed"
    )
    scanner = AgentBrowserScanner("http://fixture.test", proxy="user:pass@127.0.0.1:8080")
    scanner._proxy_relay = SimpleNamespace(
        url="http://once-u:once-p@127.0.0.1:41235",
        username="once-u",
        password="once-p",
    )
    captured = {}

    class Profile:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    scanner._build_browser_profile(Profile)

    proxy = captured["proxy"]
    assert isinstance(proxy, profile_module.ProxySettings)
    assert proxy.server == "http://127.0.0.1:41235"
    assert (proxy.username, proxy.password) == (None, None)
    assert proxy.bypass == "<-loopback>"


def test_agent_engine_forwards_authenticated_proxy_and_scanner_splits_it(tmp_path):
    captured = {}

    class Scanner:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        async def run(self):
            return SimpleNamespace(error="fixture stop", findings=[], preserve_existing_artifacts=True)

    engine = AgentEngine(
        "http://fixture.test", proxy="http://user:pass@127.0.0.1:8080", output_dir=str(tmp_path)
    )
    with patch("wscan.llm_agent_browser.AgentBrowserScanner", Scanner):
        asyncio.run(engine.run())

    assert captured["proxy"] == "http://user:pass@127.0.0.1:8080"
    assert split_proxy_credentials(captured["proxy"]) == ("http://127.0.0.1:8080", "user", "pass")


@pytest.mark.skipif(
    os.getenv("WSCAN_E2E") != "1",
    reason="WSCAN_E2E=1 で認証付き loopback proxy + 401 対象の Agent 完走回帰を実行",
)
def test_agent_browser_authenticated_proxy_finishes_and_never_leaks_to_401_target(
    tmp_path, monkeypatch
):
    """認証付き proxy と 401 対象で AgentBrowserScanner がハングせず完走し、資格情報を漏らさない。"""
    import base64
    import json

    monkeypatch.setenv("ANONYMIZED_TELEMETRY", "false")
    monkeypatch.setenv("BROWSER_USE_CLOUD_SYNC", "false")
    monkeypatch.setenv("BROWSER_USE_VERSION_CHECK", "false")
    monkeypatch.setenv("BROWSER_USE_DISABLE_EXTENSIONS", "1")
    monkeypatch.setenv("BROWSER_USE_CONFIG_DIR", str(tmp_path / "browser-use"))
    monkeypatch.setenv("OPENAI_API_KEY", "fake-loopback-key")
    monkeypatch.setenv("WSCAN_LLM_SEND_POLICY", "local_only")
    pytest.importorskip("browser_use", reason="browser-use optional dependency is not installed")

    proxy_user, proxy_pass = "px-agent-user", "px-agent-pass"
    token = base64.b64encode(f"{proxy_user}:{proxy_pass}".encode()).decode()
    upstream_auth = f"Basic {token}"

    async def read_head(reader):
        data = await reader.readuntil(b"\r\n\r\n")
        start, *lines = data.decode("latin-1").split("\r\n")
        headers = [
            (k.strip().lower(), v.strip())
            for k, _, v in (line.partition(":") for line in lines if line)
        ]
        return start, headers

    def make_resp(status, body=b"", *headers, content_type="text/html"):
        head = "".join(f"{line}\r\n" for line in headers)
        return (
            f"HTTP/1.1 {status} X\r\n{head}Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        ).encode() + body

    async def exercise():
        target_seen, proxy_seen = [], []
        servers = []

        async def serve(handler):
            async def run(reader, writer):
                try:
                    await handler(reader, writer)
                except (OSError, asyncio.IncompleteReadError):
                    pass
                finally:
                    writer.close()

            srv = await asyncio.start_server(run, "127.0.0.1", 0)
            servers.append(srv)
            return srv.sockets[0].getsockname()[1]

        async def handle_target(reader, writer):
            start, headers = await read_head(reader)
            method, path, _ = start.split(" ", 2)
            cl = int(dict(headers).get("content-length", 0) or 0)
            if cl:
                await reader.readexactly(cl)
            target_seen.append((method, path, headers))
            if path.startswith("/basic"):
                writer.write(
                    make_resp(
                        401,
                        b"<html><body>401</body></html>",
                        'WWW-Authenticate: Basic realm="target"',
                    )
                )
            else:
                writer.write(
                    make_resp(200, b'<html><body>ok<img src="/basic-img"></body></html>')
                )
            await writer.drain()

        async def handle_proxy(reader, writer):
            start, headers = await read_head(reader)
            method, target, _ = start.split(" ", 2)
            cl = int(dict(headers).get("content-length", 0) or 0)
            body = await reader.readexactly(cl) if cl else b""
            auth = dict(headers).get("proxy-authorization", "")
            proxy_seen.append((method, target, auth == upstream_auth))
            if auth != upstream_auth:
                writer.write(
                    make_resp(407, b"", 'Proxy-Authenticate: Basic realm="fixture-proxy"')
                )
                await writer.drain()
                return
            parsed = urlsplit(target)
            if method.upper() == "CONNECT" or parsed.hostname != "127.0.0.1":
                writer.write(make_resp(502, b"loopback only"))
                await writer.drain()
                return
            up_r, up_w = await asyncio.open_connection(parsed.hostname, parsed.port or 80)
            fwd = [
                (k, v)
                for k, v in headers
                if k not in ("proxy-authorization", "proxy-connection")
            ]
            path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
            req = f"{method} {path} HTTP/1.1\r\n".encode()
            for k, v in fwd:
                req += f"{k}: {v}\r\n".encode()
            req += b"connection: close\r\n\r\n" + body
            up_w.write(req)
            await up_w.drain()
            while chunk := await up_r.read(65536):
                writer.write(chunk)
                await writer.drain()
            up_w.close()

        async def handle_llm(reader, writer):
            start, headers = await read_head(reader)
            cl = int(dict(headers).get("content-length", 0) or 0)
            if cl:
                await reader.readexactly(cl)
            done = json.dumps(
                {
                    "thinking": "done",
                    "evaluation_previous_goal": "checked",
                    "memory": "checked",
                    "next_goal": "finish",
                    "action": [{"done": {"text": "EXPLORATION COMPLETE", "success": True}}],
                }
            )
            payload = json.dumps(
                {
                    "id": "chatcmpl-fixture",
                    "object": "chat.completion",
                    "created": 1,
                    "model": "fake-model",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": done},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 5,
                        "completion_tokens": 5,
                        "total_tokens": 10,
                    },
                }
            ).encode()
            writer.write(make_resp(200, payload, content_type="application/json"))
            await writer.drain()

        target_port = await serve(handle_target)
        proxy_port = await serve(handle_proxy)
        llm_port = await serve(handle_llm)
        try:
            scanner = AgentBrowserScanner(
                target_url=f"http://127.0.0.1:{target_port}/basic",
                llm_provider="openai_compatible",
                llm_model="fake-model",
                llm_base_url=f"http://127.0.0.1:{llm_port}/v1",
                checks=["xss"],
                headless=True,
                max_steps=2,
                agent_vision="off",
                harness_output_dir=tmp_path / "out",
                proxy=f"http://{proxy_user}:{proxy_pass}@127.0.0.1:{proxy_port}",
                extra_headers={"X-Target-Scope": "allowed"},
                llm_send_policy="local_only",
            )
            await asyncio.wait_for(scanner.run(), timeout=25)
            assert scanner._proxy_relay is None
            assert scanner._proxy_auth_answered == {}
            assert scanner._proxy_auth_network_to_fetch == {}
            assert any(
                t.startswith(f"http://127.0.0.1:{target_port}/basic") and matched
                for _, t, matched in proxy_seen
            )
            assert any(path == "/basic" for _, path, _ in target_seen)
            # 対象 401 へプロキシ資格情報が漏れていないこと（値を出力せずに検証）
            for _, path, headers in target_seen:
                if path == "/basic":
                    header_map = dict(headers)
                    assert header_map.get("x-target-scope") == "allowed"
                    assert "proxy-authorization" not in header_map
                    assert "authorization" not in header_map
                    assert not any(
                        token in v or proxy_user in v or proxy_pass in v
                        for _, v in headers
                    )
        finally:
            for srv in servers:
                srv.close()
                await srv.wait_closed()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "kill_mode",
    ["hung_kill", "kill_error", "cancel_during_kill", "swallow_hang", "swallow_hang_cancel"],
)
def test_agent_browser_real_relay_socket_closes_on_hung_failed_or_cancelled_kill(
    monkeypatch, kill_mode
):
    """実 loopback ProxyRelay の待ち受けソケットが kill ハング・取り消し握りつぶし・例外・取り消しで必ず閉じる。"""
    import sys
    import types
    import wscan.llm_agent_browser as agent_mod
    from wscan.proxy_relay import start_proxy_relay
    from tests.fixtures.agent_eval_fake import FakeController

    relays = []
    kill_entered = asyncio.Event()
    never_finish = asyncio.Event()
    stop_swallow = False

    async def relay_factory(proxy, **kwargs):
        relay = await start_proxy_relay(proxy, **kwargs)
        relays.append((relay, relay._server))
        return relay

    class BrowserSession:
        def __init__(self, *, browser_profile):
            self.browser_profile = browser_profile

        async def kill(self):
            kill_entered.set()
            if kill_mode in ("hung_kill", "cancel_during_kill"):
                await never_finish.wait()
            elif kill_mode in ("swallow_hang", "swallow_hang_cancel"):
                while not stop_swallow:
                    try:
                        await never_finish.wait()
                    except asyncio.CancelledError:
                        await asyncio.sleep(0.01)
                return
            raise RuntimeError("synthetic kill failure")

    class FakeHistory:
        def final_result(self):
            return "EXPLORATION COMPLETE"

        def extracted_content(self):
            return []

        def is_successful(self):
            return True

        def errors(self):
            return []

    class FakeAgent:
        def __init__(self, **_kwargs):
            pass

        async def run(self, **_kwargs):
            return FakeHistory()

    browser_use = types.ModuleType("browser_use")
    browser_use.__path__ = []
    browser_use.Agent = FakeAgent
    browser_use.BrowserSession = BrowserSession
    browser_use.Controller = FakeController
    bu_browser = types.ModuleType("browser_use.browser")
    bu_browser.__path__ = []
    bu_profile = types.ModuleType("browser_use.browser.profile")
    bu_profile.BrowserProfile = lambda **kwargs: SimpleNamespace(**kwargs)
    bu_profile.ProxySettings = lambda **kwargs: SimpleNamespace(**kwargs)
    for name, mod in (
        ("browser_use", browser_use),
        ("browser_use.browser", bu_browser),
        ("browser_use.browser.profile", bu_profile),
    ):
        monkeypatch.setitem(sys.modules, name, mod)

    monkeypatch.setattr(agent_mod, "start_proxy_relay", relay_factory)
    monkeypatch.setattr(agent_mod, "_BROWSER_KILL_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(
        agent_mod,
        "_build_llm",
        lambda *_a, **_kw: SimpleNamespace(model="fake-model"),
    )

    async def exercise():
        nonlocal stop_swallow
        scanner = agent_mod.AgentBrowserScanner(
            "http://fixture.test",
            llm_provider="openai_compatible",
            llm_model="fake-model",
            llm_base_url="http://127.0.0.1:9/v1",
            checks=["xss"],
            max_steps=1,
            agent_vision="off",
            proxy="http://fixture-user:fixture-pass@127.0.0.1:9",
        )

        async def ok_guard(_session):
            return True

        scanner._enable_request_scoped_headers = ok_guard
        task = asyncio.create_task(scanner.run())
        try:
            await asyncio.wait_for(kill_entered.wait(), timeout=2.0)
            if kill_mode in ("cancel_during_kill", "swallow_hang_cancel"):
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await asyncio.wait_for(task, timeout=2.0)
            else:
                result = await asyncio.wait_for(task, timeout=2.0)
                assert result.success
            assert len(relays) == 1
            relay, server = relays[0]
            assert not server.is_serving()
            assert not relay._tasks
            assert scanner._proxy_relay is None
        finally:
            stop_swallow = True
            never_finish.set()
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            await asyncio.sleep(0.02)
            for relay, _ in relays:
                await relay.close()

    asyncio.run(exercise())
