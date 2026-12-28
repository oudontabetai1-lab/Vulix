"""Loopback E2E regression tests for:
1. Plaintext http:// page checks through a forward proxy that rejects non-443 CONNECT.
2. Proxy-generated 403/407 rejection vs target 403 (vulnerable and safe targets).
3. header_injection form (<input> vs <textarea> vs query) execution counting.
4. mail_header + nosql non-target field plan/scope alignment (no write_failed cascade).
"""
from __future__ import annotations

import asyncio
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import select
import socket
import threading
import urllib.request
from urllib.parse import parse_qs, urlparse

import pytest

from wscan.engine import ScanEngine


SAFE_SEC_HEADERS = {
    "X-Frame-Options": "DENY",
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}


class _LoopbackTarget:
    """Minimal loopback HTTP target supporting vulnerable/safe pages, 403s, and CRLF forms."""

    def __init__(self, *, host: str = "127.0.0.1", url_host: str | None = None, ipv6: bool = False):
        self.host = host
        self.url_host = url_host or host
        self.ipv6 = ipv6
        self.received_requests: list[dict] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> str:
        target = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                target.received_requests.append({
                    "method": "GET",
                    "path": parsed.path,
                    "query": parsed.query,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                })
                if parsed.path == "/vuln":
                    body = b"<html><body><h1>Vuln Page</h1></body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/safe":
                    body = b"<html><body><h1>Safe Page</h1></body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    for hk, hv in SAFE_SEC_HEADERS.items():
                        self.send_header(hk, hv)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/set":
                    body = b"<html><body>set</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Set-Cookie", "valid=one; Path=/")
                    self.send_header("Set-Cookie", "localhostsecure=three; Secure; Path=/")
                    self.send_header(
                        "Set-Cookie",
                        "badage=four; Max-Age=invalid; "
                        "Expires=Thu, 01 Jan 1970 00:00:01 GMT; Path=/",
                    )
                    self.send_header(
                        "Set-Cookie",
                        "freshbad=four; Max-Age=not-a-number; "
                        "Expires=Thu, 01 Jan 1990 00:00:01 GMT; Path=/",
                    )
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/check":
                    body = b"<html><body>check</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/cp932":
                    body = "日本語".encode("cp932")
                    self.send_response(200)
                    # charset-less: Chromium/Playwright must still decode the observed bytes.
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/headers":
                    body = b"<html><body>headers</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/target403/vuln":
                    body = b"<html><body>Forbidden: AWS_ACCESS_KEY_ID=AKIA9876543210ZYXWVU</body></html>"
                    self.send_response(403)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/target403/safe":
                    body = b"<html><body>Forbidden</body></html>"
                    self.send_response(403)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/form/input/safe":
                    body = (
                        b'<html><body><form action="/echo" method="GET">'
                        b'<input type="text" name="q">'
                        b'<button type="submit">Go</button></form></body></html>'
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/form/textarea/safe":
                    body = (
                        b'<html><body><form action="/echo" method="GET">'
                        b'<textarea name="q"></textarea>'
                        b'<button type="submit">Go</button></form></body></html>'
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/echo":
                    q_val = (qs.get("q") or [""])[0]
                    body = f"<html><body>echo: {q_val}</body></html>".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = b"not found"
                    self.send_response(404)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        if self.ipv6:
            class _IPv6Server(ThreadingHTTPServer):
                address_family = socket.AF_INET6

            server_cls = _IPv6Server
        else:
            server_cls = ThreadingHTTPServer
        self._server = server_cls((self.host, 0), Handler)
        port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        url_host = f"[{self.url_host}]" if ":" in self.url_host else self.url_host
        return f"http://{url_host}:{port}"

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


class _ForwardHttpProxy:
    """Loopback HTTP forward proxy that rejects non-443 CONNECT with 403 X-Squid-Error
    and forwards normal plaintext HTTP GET requests (with optional auth or path-based denial)."""

    def __init__(
        self,
        *,
        required_auth: tuple[str, str] | None = None,
        deny_path: str = "",
        deny_status: int = 403,
        accept_connect: bool = False,
    ):
        self.required_auth = required_auth
        self.deny_path = deny_path
        self.deny_status = deny_status
        self.accept_connect = accept_connect
        self.connect_count = 0
        self.connect_auth_headers: list[str | None] = []
        self.get_count = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> str:
        proxy = self

        class ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def _check_auth(self) -> bool:
                if proxy.required_auth is None:
                    return True
                expected = "Basic " + base64.b64encode(
                    f"{proxy.required_auth[0]}:{proxy.required_auth[1]}".encode()
                ).decode()
                if self.headers.get("Proxy-Authorization") == expected:
                    return True
                body = b"Proxy Auth Required"
                self.send_response(407)
                self.send_header("Proxy-Authenticate", 'Basic realm="testproxy"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return False

            def do_CONNECT(self):
                proxy.connect_count += 1
                proxy.connect_auth_headers.append(self.headers.get("Proxy-Authorization"))
                if proxy.accept_connect:
                    if not self._check_auth():
                        return
                    authority = self.path
                    if authority.startswith("["):
                        end = authority.index("]")
                        host = authority[1:end]
                        port = int(authority[end + 1:].lstrip(":"))
                    else:
                        host, port = authority.rsplit(":", 1)
                        port = int(port)
                    try:
                        remote = socket.create_connection((host, port), timeout=10)
                    except OSError:
                        self.send_response(502)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    try:
                        self.send_response(200, "Connection Established")
                        self.end_headers()
                        self.wfile.flush()
                        peers = [self.connection, remote]
                        while True:
                            readable, _, _ = select.select(peers, [], [], 5)
                            if not readable:
                                continue
                            for source in readable:
                                data = source.recv(65536)
                                if not data:
                                    return
                                (remote if source is self.connection else self.connection).sendall(data)
                    except OSError:
                        pass
                    finally:
                        remote.close()
                        self.close_connection = True
                    return
                # Reject non-443 CONNECT like default Squid acl SSL_ports 443
                body = b"CONNECT to non-443 denied"
                self.send_response(403)
                self.send_header("X-Squid-Error", "ERR_ACCESS_DENIED 0")
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                proxy.get_count += 1
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
                if proxy.deny_path and parsed.path == proxy.deny_path:
                    body = b"<html>Proxy blocked this path</html>"
                    self.send_response(proxy.deny_status)
                    if proxy.deny_status == 407:
                        self.send_header("Proxy-Authenticate", 'Basic realm="testproxy"')
                    else:
                        self.send_header("X-Squid-Error", "ERR_ACCESS_DENIED 0")
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                # Forward to target without leaking Proxy-Authorization
                fwd_headers = {
                    k: v for k, v in self.headers.items()
                    if k.lower() not in ("proxy-authorization", "proxy-connection", "connection", "host")
                }
                req = urllib.request.Request(self.path, headers=fwd_headers, method="GET")
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                try:
                    with opener.open(req, timeout=10) as resp:
                        status = resp.status
                        data = resp.read()
                        hdrs = list(resp.headers.items())
                except urllib.error.HTTPError as err:
                    status = err.code
                    data = err.read()
                    hdrs = list(err.headers.items())

                self.send_response(status)
                for hk, hv in hdrs:
                    if hk.lower() not in ("transfer-encoding", "connection", "content-length"):
                        self.send_header(hk, hv)
                self.send_header("Via", "1.1 testproxy")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
        port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        if self.required_auth:
            return f"http://{self.required_auth[0]}:{self.required_auth[1]}@127.0.0.1:{port}"
        return f"http://127.0.0.1:{port}"

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


@pytest.mark.asyncio
@pytest.mark.parametrize("required_auth", [None, ("puser", "ppass")])
async def test_e2e_connect_rejecting_proxy_page_checks_vuln_and_safe(tmp_path, required_auth):
    """Non-443 CONNECT-rejecting proxy forwards normal http:// GET; vuln/safe findings match direct scan."""
    target = _LoopbackTarget()
    proxy = _ForwardHttpProxy(required_auth=required_auth)
    base_url = target.start()
    proxy_url = proxy.start()
    try:
        checks = ["clickjacking", "security_headers", "outdated_components"]
        for path, expected_cj, expected_sh in [("/vuln", 1, 6), ("/safe", 0, 0)]:
            engine = ScanEngine(
                f"{base_url}{path}",
                checks=checks,
                llm_provider="none",
                headless=True,
                open_report=False,
                depth=0,
                timeout=10,
                proxy=proxy_url,
                output_dir=str(tmp_path / path.strip("/")),
            )
            await asyncio.wait_for(engine.run(), timeout=60)
            cj = [f for f in engine.all_findings if f.check_type == "clickjacking"]
            sh = [f for f in engine.all_findings if f.check_type == "security_headers"]
            oc = [f for f in engine.all_findings if f.check_type == "outdated_components"]
            assert len(cj) == expected_cj
            assert len(sh) == expected_sh
            assert len(oc) == 0
            assert not engine.wave_errors, engine.wave_errors
            assert engine.checkpoint is not None
            assert len(engine.checkpoint.completed_units) == 3

        # The browser starts with CONNECT; after the upstream proxy rejects it, the relay
        # forwards the plaintext HTTP requests with absolute-URI GETs through the upstream proxy.
        assert proxy.connect_count > 0
        assert proxy.get_count > 0
        # Proxy credentials MUST NEVER reach target.
        for req in target.received_requests:
            assert "proxy-authorization" not in req["headers"]
            assert "puser" not in str(req["headers"])
            assert "ppass" not in str(req["headers"])
    finally:
        proxy.stop()
        target.stop()


@pytest.mark.asyncio
async def test_e2e_target_403_and_proxy_403_407_through_loopback_proxy(tmp_path):
    """Real loopback proxy + Chromium:
    - Target's own 403 (with proxy Via header) is inspected properly for vuln & safe targets.
    - Proxy-generated marked 403 (X-Squid-Error) and 407 raise PageDocumentUnavailable and never complete.
    """
    from wscan.scanners.base import PageDocumentUnavailable

    target = _LoopbackTarget()
    proxy_ok = _ForwardHttpProxy()
    proxy_403 = _ForwardHttpProxy(deny_path="/vuln", deny_status=403)
    proxy_407 = _ForwardHttpProxy(deny_path="/vuln", deny_status=407)
    base_url = target.start()
    proxy_ok_url = proxy_ok.start()
    proxy_403_url = proxy_403.start()
    proxy_407_url = proxy_407.start()
    try:
        # 1. Target 403 (vuln & safe) through proxy with Via header
        engine_t403 = ScanEngine(
            f"{base_url}/safe",
            checks=["secret_leak"],
            llm_provider="none",
            headless=True,
            open_report=False,
            depth=0,
            timeout=10,
            proxy=proxy_ok_url,
            output_dir=str(tmp_path / "t403"),
        )
        await engine_t403.browser.init()
        try:
            scanner = engine_t403.scanners["secret_leak"]
            vuln_findings = await scanner.scan_page(f"{base_url}/target403/vuln")
            assert len(vuln_findings) >= 1
            safe_findings = await scanner.scan_page(f"{base_url}/target403/safe")
            assert safe_findings == []
            assert not any("proxy_rejected" in n for n in engine_t403.wave_errors)
        finally:
            await engine_t403.browser.close()

        # 2. Proxy marked 403 (X-Squid-Error) -> PageDocumentUnavailable, never completes
        engine_p403 = ScanEngine(
            f"{base_url}/vuln",
            checks=["clickjacking", "security_headers"],
            llm_provider="none",
            headless=True,
            open_report=False,
            depth=0,
            timeout=10,
            proxy=proxy_403_url,
            output_dir=str(tmp_path / "p403"),
        )
        await engine_p403.browser.init()
        try:
            with pytest.raises(PageDocumentUnavailable):
                await engine_p403.scanners["clickjacking"].scan_page(f"{base_url}/vuln")
            assert any("proxy_rejected_403" in n for n in engine_p403.wave_errors), engine_p403.wave_errors
        finally:
            await engine_p403.browser.close()

        # 3. Proxy 407 -> PageDocumentUnavailable, never completes
        engine_p407 = ScanEngine(
            f"{base_url}/vuln",
            checks=["clickjacking"],
            llm_provider="none",
            headless=True,
            open_report=False,
            depth=0,
            timeout=10,
            proxy=proxy_407_url,
            output_dir=str(tmp_path / "p407"),
        )
        await engine_p407.browser.init()
        try:
            with pytest.raises(PageDocumentUnavailable):
                await engine_p407.scanners["clickjacking"].scan_page(f"{base_url}/vuln")
            assert any("proxy_auth_required" in n for n in engine_p407.wave_errors), engine_p407.wave_errors
        finally:
            await engine_p407.browser.close()
    finally:
        proxy_ok.stop()
        proxy_403.stop()
        proxy_407.stop()
        target.stop()


@pytest.mark.asyncio
async def test_e2e_header_injection_input_vs_textarea_and_mail_header_nosql(tmp_path):
    """Fix 2 & Fix 3 E2E: <input> has no count_mismatch, <textarea> sends all 6, mail_header+nosql has no write_failed."""
    target = _LoopbackTarget()
    base_url = target.start()
    try:
        # 1. <input type="text"> + header_injection + mail_header + nosql
        out_in = tmp_path / "input_form"
        engine_in = ScanEngine(
            f"{base_url}/form/input/safe",
            checks=["header_injection", "mail_header", "nosql"],
            llm_provider="none",
            headless=True,
            open_report=False,
            depth=0,
            timeout=10,
            output_dir=str(out_in),
        )
        await asyncio.wait_for(engine_in.run(), timeout=60)
        assert not any("count_mismatch" in n for n in engine_in.wave_errors), engine_in.wave_errors
        assert not any("write_failed" in n for n in engine_in.wave_errors), engine_in.wave_errors
        manifest_path = out_in / "probe_attempts_manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest.get("had_write_error") is False
        assert "completion_plan_changed" not in (manifest.get("gaps") or [])

        # 2. <textarea> + header_injection -> preserves bare \n + 3 encoded (4/6 sent), 0 count_mismatch
        target.received_requests.clear()
        out_ta = tmp_path / "textarea_form"
        engine_ta = ScanEngine(
            f"{base_url}/form/textarea/safe",
            checks=["header_injection"],
            llm_provider="none",
            headless=True,
            open_report=False,
            depth=0,
            timeout=10,
            output_dir=str(out_ta),
        )
        await asyncio.wait_for(engine_ta.run(), timeout=60)
        echo_reqs = [r for r in target.received_requests if r["path"] == "/echo"]
        assert len(echo_reqs) == 4
        assert not any("count_mismatch" in n for n in engine_ta.wave_errors), engine_ta.wave_errors

        # 3. URL query param + header_injection -> all 6/6 payloads sent, 0 count_mismatch
        target.received_requests.clear()
        out_qs = tmp_path / "query_param"
        engine_qs = ScanEngine(
            f"{base_url}/echo?q=init",
            checks=["header_injection"],
            llm_provider="none",
            headless=True,
            open_report=False,
            depth=0,
            timeout=10,
            output_dir=str(out_qs),
        )
        await asyncio.wait_for(engine_qs.run(), timeout=60)
        qs_reqs = [r for r in target.received_requests if r["path"] == "/echo" and r["query"] != "q=init"]
        assert len(qs_reqs) >= 6
        assert not any("count_mismatch" in n for n in engine_qs.wave_errors), engine_qs.wave_errors
    finally:
        target.stop()


@pytest.mark.asyncio
async def test_e2e_real_chromium_four_proxy_modes_parity(tmp_path):
    """Real Chromium + loopback parity across:
    no proxy, CONNECT-accepting proxy, CONNECT-rejecting proxy (no auth/auth).

    Covers localhost Secure cookies, invalid Max-Age + past Expires deletion,
    IPv6 cookies, charset-less CP932 body, default request headers, and equal
    target request counts in every mode.
    """
    target_v4 = _LoopbackTarget(url_host="localhost")
    target_v6 = _LoopbackTarget(host="::1", ipv6=True)
    proxy_accept = _ForwardHttpProxy(accept_connect=True)
    proxy_reject = _ForwardHttpProxy(accept_connect=False)
    proxy_reject_auth = _ForwardHttpProxy(
        required_auth=("puser", "ppass"), accept_connect=False
    )
    base_url = target_v4.start()
    try:
        v6_url = target_v6.start()
    except OSError:
        target_v4.stop()
        pytest.skip("IPv6 loopback is unavailable")
    proxy_accept_url = proxy_accept.start()
    proxy_reject_url = proxy_reject.start()
    proxy_reject_auth_url = proxy_reject_auth.start()

    modes = [
        ("direct", "", None),
        ("connect_accept", proxy_accept_url, proxy_accept),
        ("connect_reject_no_auth", proxy_reject_url, proxy_reject),
        ("connect_reject_auth", proxy_reject_auth_url, proxy_reject_auth),
    ]
    header_names = ("user-agent", "accept", "accept-encoding", "accept-language")
    results = {}
    try:
        for mode, proxy_url, proxy_obj in modes:
            target_v4.received_requests.clear()
            target_v6.received_requests.clear()
            engine = ScanEngine(
                f"{base_url}/set",
                checks=["clickjacking"],
                llm_provider="none",
                headless=True,
                open_report=False,
                depth=0,
                timeout=10,
                proxy=proxy_url,
                output_dir=str(tmp_path / mode),
            )
            await engine.browser.init()
            v6_notes = []
            v6_cookie_domains = {}
            try:
                ctx = engine.browser._context
                await ctx.add_cookies([{"name": "badage", "value": "old", "url": base_url}])
                scanner = engine.scanners["clickjacking"]
                resp_set = await scanner._get(f"{base_url}/set")
                assert resp_set.status_code == 200
                cookies = {c["name"]: c for c in await ctx.cookies()}
                assert "valid" in cookies
                assert "localhostsecure" in cookies
                assert cookies["localhostsecure"]["value"] == "three"
                # Invalid Max-Age must not suppress the past-Expires deletion (existing + new).
                assert "badage" not in cookies
                assert "freshbad" not in cookies

                resp_check = await scanner._get(f"{base_url}/check")
                assert resp_check.status_code == 200
                check_req = [r for r in target_v4.received_requests if r["path"] == "/check"][-1]
                check_cookie = check_req["headers"].get("cookie", "")
                assert "valid=one" in check_cookie, (mode, check_cookie)
                assert "localhostsecure=three" in check_cookie, (mode, check_cookie)
                assert "badage=" not in check_cookie
                assert "freshbad=" not in check_cookie

                resp_cp932 = await scanner._get(f"{base_url}/cp932")
                assert resp_cp932.status_code == 200
                assert resp_cp932.text == "日本語"

                resp_headers = await scanner._get(f"{base_url}/headers")
                assert resp_headers.status_code == 200
                headers_req = [r for r in target_v4.received_requests if r["path"] == "/headers"][-1]
                observed_headers = {
                    name: headers_req["headers"].get(name, "") for name in header_names
                }
                assert all(observed_headers.values()), observed_headers
                assert "Chrome/" in observed_headers["user-agent"]

                v6_engine = ScanEngine(
                    f"{v6_url}/set",
                    checks=["clickjacking"],
                    llm_provider="none",
                    headless=True,
                    open_report=False,
                    depth=0,
                    timeout=10,
                    proxy=proxy_url,
                    output_dir=str(tmp_path / f"{mode}_v6"),
                )
                await v6_engine.browser.init()
                try:
                    v6_scanner = v6_engine.scanners["clickjacking"]
                    await v6_scanner._get(f"{v6_url}/set")
                    await v6_scanner._get(f"{v6_url}/check")
                    v6_cookies = await v6_engine.browser._context.cookies()
                    v6_cookie_domains = {
                        c["name"]: c.get("domain", "")
                        for c in v6_cookies
                        if c["name"] in ("valid", "localhostsecure")
                    }
                    assert set(v6_cookie_domains) == {"valid", "localhostsecure"}
                    assert set(v6_cookie_domains.values()) == {"[::1]"}
                    v6_check = [r for r in target_v6.received_requests if r["path"] == "/check"][-1]
                    v6_cookie_hdr = v6_check["headers"].get("cookie", "")
                    # Chromium only treats the hostname "localhost" as trustworthy for
                    # sending Secure cookies over http; [::1] retains non-Secure cookies.
                    assert "valid=one" in v6_cookie_hdr, (mode, v6_cookie_hdr)
                    assert "badage=" not in v6_cookie_hdr
                    v6_notes = list(v6_engine.wave_errors)
                finally:
                    await v6_engine.browser.close()
                assert not engine.wave_errors, engine.wave_errors
                assert not v6_notes, v6_notes
            finally:
                await engine.browser.close()

            if proxy_obj is not None:
                assert proxy_obj.connect_count > 0
            if mode.startswith("connect_reject"):
                assert proxy_obj.get_count > 0
            # Proxy credentials never reach the target in any mode.
            for receiver in (target_v4, target_v6):
                for req in receiver.received_requests:
                    assert "proxy-authorization" not in req["headers"]
                    assert "puser" not in str(req["headers"])
                    assert "ppass" not in str(req["headers"])

            results[mode] = {
                "headers": observed_headers,
                "v4_paths": [r["path"] for r in target_v4.received_requests],
                "v6_paths": [r["path"] for r in target_v6.received_requests],
                "v6_cookie_domains": v6_cookie_domains,
            }

        base = results["direct"]
        assert base["v4_paths"] == ["/set", "/check", "/cp932", "/headers"]
        assert base["v6_paths"] == ["/set", "/check"]
        for mode, _url, _proxy_obj in modes[1:]:
            result = results[mode]
            assert result["headers"] == base["headers"], (mode, result["headers"])
            assert result["v4_paths"] == base["v4_paths"], mode
            assert result["v6_paths"] == base["v6_paths"], mode
            assert result["v6_cookie_domains"] == base["v6_cookie_domains"], mode
            assert len(result["v4_paths"]) + len(result["v6_paths"]) == 6
    finally:
        proxy_accept.stop()
        proxy_reject.stop()
        proxy_reject_auth.stop()
        target_v6.stop()
        target_v4.stop()
