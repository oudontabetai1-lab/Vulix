"""認証付き proxy の中継。proxy の資格情報が検査対象へ届かないことと、経路が今どおり通ること。

127.0.0.1 の模擬だけを使う。proxy と対象の両方が認証を求める。
"""
import asyncio
import base64
import datetime
import ipaddress
import ssl

import pytest

from wscan import output_masks, url_scope
from wscan.proxy_relay import start_proxy_relay

USER, PASSWORD = "px-user-7f3a", "px-pass-9c1e"
TOKEN = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
UPSTREAM_AUTH = f"Basic {TOKEN}"


async def _head(reader):
    data = await reader.readuntil(b"\r\n\r\n")
    start, *lines = data.decode("latin-1").split("\r\n")
    headers = [(k.strip().lower(), v.strip()) for k, _, v in (line.partition(":") for line in lines if line)]
    return start, headers


def _response(status, body=b"", *headers):
    head = "".join(f"{line}\r\n" for line in headers)
    return (f"HTTP/1.1 {status} X\r\n{head}Content-Type: text/html\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode() + body


class Lab:
    """認証を求める proxy と、401 を返すページを持つ http / https の対象。"""

    def __init__(self, *, challenge='Basic realm="p"', proxy_ssl=None):
        self.challenge = challenge
        self.reject_once = False  # 正しい認証を一度だけ 407 で拒む
        self.proxy_ssl = proxy_ssl
        self.target_seen = []   # (path, headers)
        self.proxy_seen = []    # (method, url, headers)
        self.servers = []

    async def __aenter__(self):
        self.http = await self._serve(self._target)
        self.https = await self._serve(self._target, ssl=_server_tls())
        self.proxy_port = await self._serve(self._proxy, ssl=self.proxy_ssl)
        scheme = "https" if self.proxy_ssl else "http"
        self.proxy = f"{scheme}://{USER}:{PASSWORD}@127.0.0.1:{self.proxy_port}"
        return self

    async def __aexit__(self, *exc):
        for server in self.servers:
            server.close()

    async def _serve(self, handler, **kwargs):
        async def run(reader, writer):
            try:
                await handler(reader, writer)
            except (OSError, asyncio.IncompleteReadError, ssl.SSLError):
                pass
            finally:
                writer.close()

        server = await asyncio.start_server(run, "127.0.0.1", 0, **kwargs)
        self.servers.append(server)
        return server.sockets[0].getsockname()[1]

    async def _target(self, reader, writer):
        while True:
            start, headers = await _head(reader)
            method, path, _ = start.split(" ")
            body = await reader.readexactly(int(dict(headers).get("content-length", 0)))
            self.target_seen.append((path, headers))
            auth = dict(headers).get("authorization", "")
            if path.startswith(("/basic", "/ws", "/sw")):
                writer.write(_response(401, b"401", 'WWW-Authenticate: Basic realm="t"'))
            elif path.startswith("/digest"):
                writer.write(_response(401, b"401",
                                       'WWW-Authenticate: Digest realm="t", nonce="n", qop="auth"'))
            elif path.startswith("/own") and auth != "Basic " + base64.b64encode(b"tu:tp").decode():
                writer.write(_response(401, b"401", 'WWW-Authenticate: Basic realm="own"'))
            elif path.startswith("/go?"):
                writer.write(_response(302, b"", f"Location: {path[4:]}"))
            elif path == "/target407":
                writer.write(_response(407, b"<script>window.ran = 1</script>",
                                       'Proxy-Authenticate: Basic realm="t"'))
            elif path == "/chunked":
                writer.write(b"HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\n\r\n"
                             b"5\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n")
            elif path == "/login":
                # 新しい context の最初の要求では proxy 認証が先に答えるため、副資源で 401 を返す。
                writer.write(_response(200, b'<script src="/basic-login"></script>'))
            elif path == "/echo":
                writer.write(_response(200, body))
            else:
                writer.write(_response(200, b"<html><body>ok</body></html>"))
            await writer.drain()

    async def _proxy(self, reader, writer):
        upstream = None
        while True:
            start, headers = await _head(reader)
            method, url, _ = start.split(" ")
            self.proxy_seen.append((method, url, headers))
            authorized = dict(headers).get("proxy-authorization") == UPSTREAM_AUTH
            if authorized and self.reject_once:
                authorized = self.reject_once = False
            if not authorized:
                writer.write(_response(407, b"407", f"Proxy-Authenticate: {self.challenge}"))
                await writer.drain()
                return
            if method == "CONNECT":
                up_reader, up_writer = await asyncio.open_connection("127.0.0.1", int(url.rsplit(":", 1)[1]))
                writer.write(b"HTTP/1.1 200 OK\r\n\r\n")

                async def pipe(source, sink):
                    while data := await source.read(65536):
                        sink.write(data)
                        await sink.drain()
                    sink.close()

                await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer), return_exceptions=True)
                return
            authority, _, rest = url.partition("://")[2].partition("/")
            if upstream is None:
                upstream = await asyncio.open_connection("127.0.0.1", int(authority.rpartition(":")[2]))
            up_reader, up_writer = upstream
            forwarded = "".join(f"{k}: {v}\r\n" for k, v in headers if k != "proxy-authorization")
            body = await reader.readexactly(int(dict(headers).get("content-length", 0)))
            up_writer.write(f"{method} /{rest} HTTP/1.1\r\n{forwarded}\r\n".encode("latin-1") + body)
            answer = await up_reader.readuntil(b"\r\n\r\n")
            if b"chunked" in answer:
                answer += await up_reader.readuntil(b"X-Trailer: 1\r\n\r\n")
            else:
                length = int(answer.split(b"Content-Length: ")[1].split(b"\r\n")[0])
                answer += await up_reader.readexactly(length)
            writer.write(answer)
            await writer.drain()

    def leaked(self):
        """対象が受けたヘッダのうち、proxy の資格情報を含むもの。"""
        found = []
        for path, headers in self.target_seen:
            for name, value in headers:
                decoded = ""
                if value.startswith("Basic "):
                    decoded = base64.b64decode(value[6:]).decode("latin-1")
                if any(secret in text for secret in (USER, PASSWORD, TOKEN) for text in (value, decoded)):
                    found.append((path, name, value))
        return found


def _self_signed():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
                           critical=False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


_CERT: list = []


def _cert_files():
    if not _CERT:
        import tempfile
        from pathlib import Path
        holder = tempfile.TemporaryDirectory()
        cert, key = _self_signed()
        Path(holder.name, "c.pem").write_bytes(cert)
        Path(holder.name, "k.pem").write_bytes(key)
        _CERT.extend([holder, f"{holder.name}/c.pem", f"{holder.name}/k.pem"])
    return _CERT[1], _CERT[2]


def _server_tls():
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(*_cert_files())
    return context


async def _ask(relay, request: bytes) -> bytes:
    """中継へ生の要求を送り、閉じられるか静かになるまで読む。"""
    reader, writer = await asyncio.open_connection("127.0.0.1", int(relay.url.rsplit(":", 1)[1]))
    writer.write(request)
    received = b""
    try:
        while data := await asyncio.wait_for(reader.read(65536), 0.5):
            received += data
    except (asyncio.TimeoutError, ConnectionError):
        pass
    writer.close()
    return received


def _auth(relay):
    token = base64.b64encode(f"{relay.username}:{relay.password}".encode()).decode()
    return f"Proxy-Authorization: Basic {token}\r\n"


def test_relay_only_for_authenticated_http_proxies():
    async def run():
        for proxy in ("", "http://127.0.0.1:8080", "socks5://u:p@127.0.0.1:1080", "http://:p@127.0.0.1:8080"):
            assert await start_proxy_relay(proxy) is None
        first = await start_proxy_relay("http://u:p@127.0.0.1:8080")
        second = await start_proxy_relay("http://u:p@127.0.0.1:8080")
        try:
            assert first.username != second.username and first.password != second.password
        finally:
            await first.close()
            await second.close()
            await second.close()

    asyncio.run(run())


def test_relay_registers_its_random_credentials_for_redaction():
    async def run():
        with output_masks.scope({}):
            relay = await start_proxy_relay("http://u:p@127.0.0.1:8080")
            try:
                for value in (relay.username, relay.password, relay._token):
                    assert value not in url_scope.redact_secret_values(f"echoed {value}")
                assert relay.password not in output_masks.mask(f"see {relay.url}")
            finally:
                await relay.close()

    asyncio.run(run())


def test_relay_rejects_other_clients_before_contacting_upstream():
    async def run():
        async with Lab() as lab:
            relay = await start_proxy_relay(lab.proxy)
            url = f"http://127.0.0.1:{lab.http}/"
            try:
                wrong = base64.b64encode(b"a:b").decode()
                for extra in ("", f"Proxy-Authorization: Basic {wrong}\r\n",
                              f"Proxy-Authorization: {UPSTREAM_AUTH}\r\n"):
                    for line in (f"GET {url} HTTP/1.1", "CONNECT 127.0.0.1:1 HTTP/1.1"):
                        answer = await _ask(relay, f"{line}\r\nHost: x\r\n{extra}\r\n".encode())
                        assert answer.startswith(b"HTTP/1.1 407")
                assert lab.proxy_seen == []
            finally:
                await relay.close()

    asyncio.run(run())


def test_relay_swaps_credentials_on_every_request_of_a_connection():
    async def run():
        async with Lab() as lab:
            relay = await start_proxy_relay(lab.proxy)
            base = f"http://127.0.0.1:{lab.http}"
            seen = []

            async def upstream(reader, writer):
                # 同じ接続の 2 件目以降も記録する上流。
                while True:
                    start, headers = await _head(reader)
                    body = b""
                    if dict(headers).get("transfer-encoding") == "chunked":
                        body = await reader.readuntil(b"0\r\n\r\n")
                    else:
                        body = await reader.readexactly(int(dict(headers).get("content-length", 0)))
                    seen.append((start, headers, body))
                    writer.write(_response(200, body))
                    await writer.drain()

            relay._upstream = ("127.0.0.1", await lab._serve(upstream))
            big = b"a" * 3_000_000
            chunked = b"3\r\nabc\r\n0\r\n\r\n"
            try:
                auth = _auth(relay)
                answer = await _ask(relay, (
                    f"POST {base}/1 HTTP/1.1\r\n{auth}Content-Length: {len(big)}\r\n\r\n").encode() + big + (
                    f"POST {base}/2 HTTP/1.1\r\n{auth}Transfer-Encoding: chunked\r\n\r\n").encode() + chunked
                    + f"GET {base}/3 HTTP/1.1\r\n{auth}X-Keep: v\r\n\r\n".encode())
            finally:
                await relay.close()
            assert [s[0].split(" ")[1][-2:] for s in seen] == ["/1", "/2", "/3"]
            assert [s[2] for s in seen] == [big, chunked, b""]
            for _start, headers, _body in seen:
                assert [v for k, v in headers if k == "proxy-authorization"] == [UPSTREAM_AUTH]
            assert ("x-keep", "v") in seen[2][1]
            assert answer.count(b"HTTP/1.1 200") == 3 and big in answer

    asyncio.run(run())


def test_relay_passes_chunked_responses_tunnels_and_truncation():
    async def run():
        async with Lab() as lab:
            relay = await start_proxy_relay(lab.proxy)
            try:
                auth = _auth(relay)
                answer = await _ask(relay, f"GET http://127.0.0.1:{lab.http}/chunked HTTP/1.1\r\n{auth}\r\n".encode())
                assert answer.endswith(b"5\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n")
                tunnel = await _ask(relay, (
                    f"CONNECT 127.0.0.1:{lab.http} HTTP/1.1\r\n{auth}\r\n"
                    "GET /inside HTTP/1.1\r\n\r\n").encode())
                assert tunnel.startswith(b"HTTP/1.1 200") and b"<body>ok</body>" in tunnel
                assert lab.target_seen[-1] == ("/inside", [])
                # 本文の途中で切れた要求は、接続を閉じて終える。
                reader, writer = await asyncio.open_connection("127.0.0.1", int(relay.url.rsplit(":", 1)[1]))
                writer.write(f"POST http://127.0.0.1:{lab.http}/echo HTTP/1.1\r\n{auth}"
                             "Content-Length: 100\r\n\r\nabc".encode())
                writer.write_eof()
                await asyncio.wait_for(reader.read(), 3)
                writer.close()
            finally:
                await relay.close()
            assert lab.leaked() == []

    asyncio.run(run())


@pytest.mark.parametrize("challenge, code", [
    ('Basic realm="p"', "auth_rejected"),
    ('Digest realm="p", nonce="n"', "auth_scheme_unsupported"),
    ("NTLM", "auth_scheme_unsupported"),
])
def test_upstream_407_is_reported_and_only_basic_is_left_for_the_browser(challenge, code, capsys):
    async def run():
        async with Lab(challenge=challenge) as lab:
            notes = []
            relay = await start_proxy_relay(
                f"http://{USER}:wrong-pass-value@127.0.0.1:{lab.proxy_port}", on_error=notes.append)
            try:
                plain = await _ask(
                    relay, f"GET http://127.0.0.1:{lab.http}/ HTTP/1.1\r\n{_auth(relay)}\r\n".encode())
                assert plain.startswith(b"HTTP/1.1 407") and plain.endswith(b"407")
                assert (b"proxy-authenticate" in plain.lower()) == challenge.startswith("Basic")
                assert await _ask(
                    relay, f"CONNECT 127.0.0.1:1 HTTP/1.1\r\n{_auth(relay)}\r\n".encode()) == b""
            finally:
                await relay.close()
            assert notes == [f"proxy_error:{code}"]
            output = capsys.readouterr().err
            assert "proxy" in output and "wrong-pass-value" not in output and relay.password not in output

    asyncio.run(run())


def test_https_proxy_certificate_is_verified():
    async def run():
        async with Lab(proxy_ssl=_server_tls()) as lab:
            request = f"GET http://127.0.0.1:{lab.http}/ HTTP/1.1\r\n"
            notes = []
            untrusted = await start_proxy_relay(lab.proxy, on_error=notes.append)
            trusted = await start_proxy_relay(lab.proxy, ca_cert=_cert_files()[0])
            try:
                assert await _ask(untrusted, f"{request}{_auth(untrusted)}\r\n".encode()) == b""
                assert notes == ["proxy_error:tls_verification_failed"]
                assert lab.proxy_seen == []
                answer = await _ask(trusted, f"{request}{_auth(trusted)}\r\n".encode())
                assert answer.startswith(b"HTTP/1.1 200")
            finally:
                await untrusted.close()
                await trusted.close()

    asyncio.run(run())


def test_close_ends_open_connections():
    async def run():
        async with Lab() as lab:
            relay = await start_proxy_relay(lab.proxy)
            port = int(relay.url.rsplit(":", 1)[1])
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(f"CONNECT 127.0.0.1:{lab.http} HTTP/1.1\r\n{_auth(relay)}\r\n".encode())
            await reader.readuntil(b"\r\n\r\n")
            await asyncio.wait_for(relay.close(), 3)
            try:
                assert await asyncio.wait_for(reader.read(), 3) == b""
            except ConnectionError:
                pass
            writer.close()
            with pytest.raises(OSError):
                await asyncio.open_connection("127.0.0.1", port)

    asyncio.run(run())


def test_browser_recovers_from_one_407_and_gives_up_on_a_wrong_password():
    from wscan.browser import BrowserManager

    async def run():
        async with Lab() as lab:
            base = f"http://127.0.0.1:{lab.http}"
            browser = BrowserManager(headless=True, timeout=10, proxy=lab.proxy, target_url=base)
            await browser.init()
            try:
                assert (await browser.page.goto(base + "/")).status == 200
                lab.reject_once = True
                assert (await browser.page.goto(base + "/again")).status == 200
                assert not lab.reject_once
            finally:
                await browser.close()
            wrong = BrowserManager(headless=True, timeout=10, target_url=base,
                                   proxy=f"http://{USER}:wrong-pass-value@127.0.0.1:{lab.proxy_port}")
            await wrong.init()
            try:
                for path in ("/first", "/second"):
                    lab.proxy_seen.clear()
                    assert (await wrong.page.goto(base + path)).status == 407
                    await asyncio.sleep(0.5)  # 再送が続かないこと
                    assert 1 <= len(lab.proxy_seen) <= 2
            finally:
                await wrong.close()
            assert lab.leaked() == []

    asyncio.run(asyncio.wait_for(run(), 60))


def test_browser_never_sends_proxy_credentials_to_targets(tmp_path):
    """実ブラウザ。ページ遷移・fetch・context.request・popup・iframe・WebSocket・別 context・手動巡回。"""
    from wscan.browser import BrowserManager
    from wscan.manual_crawl import ManualCrawlSession

    async def visit(browser, page, base):
        assert (await page.goto(base + "/")).status == 200
        for path in ("/basic", "/digest"):
            assert (await page.goto(base + path)).status == 401
            await page.goto(base + "/")
            assert await page.evaluate(f"fetch('{path}-fetch').then(r => r.status)") == 401
            assert (await page.context.request.get(base + path + "-api")).status == 401
        async with page.expect_popup() as popup:
            await page.evaluate("window.open('/basic-popup'); null")
        await (await popup.value).wait_for_load_state()
        await page.evaluate("""new Promise(done => {
            const frame = document.createElement('iframe');
            frame.onload = done; frame.src = '/basic-frame'; document.body.appendChild(frame); })""")
        await page.evaluate("""new Promise(done => {
            const socket = new WebSocket(location.origin.replace('http', 'ws') + '/ws');
            socket.onerror = socket.onopen = done; })""")

    async def run():
        async with Lab() as lab:
            http, https = f"http://127.0.0.1:{lab.http}", f"https://127.0.0.1:{lab.https}"
            browser = BrowserManager(
                headless=True, timeout=10, proxy=lab.proxy, target_url=http,
                extra_headers={"X-Target-Key": "configured"}, header_scope_enforce=False)
            notes = []
            browser.on_proxy_error = notes.append
            await browser.init()
            try:
                assert PASSWORD not in browser._browser_proxy
                worker = await browser.create_worker()
                for base in (http, https):
                    await visit(browser, browser.page, base)
                    await visit(browser, worker.page, base)
                    # 対象 URL の userinfo は今までどおり使える。
                    owned = base.replace("://", "://tu:tp@") + "/own"
                    assert (await browser.page.goto(owned)).status == 200
                    await browser.create_session_for_account(
                        "account", "account-pass", base + "/login")
                await worker.close()
                # 対象自身の 407（平文 HTTP）は、画面も script も今どおり動く。
                assert notes == []
                assert (await browser.page.goto(http + "/target407")).status == 407
                assert await browser.page.evaluate("window.ran") == 1
                assert notes == ["proxy_error:auth_rejected"]
                # Basic の要求にはブラウザが一度だけ答え直す（main と同じ 2 回）。
                assert sum(path == "/target407" for path, _ in lab.target_seen) == 2
            finally:
                await browser.close()
            assert browser._proxy_relay is None
            configured = [dict(headers).get("x-target-key") for path, headers in lab.target_seen if path == "/"]
            assert configured and set(configured) == {"configured"}
            manual = ManualCrawlSession()
            await manual.start(http + "/", str(tmp_path / "manual.json"), proxy=lab.proxy, headless=True)
            try:
                await manual._page.wait_for_url(http + "/")   # 最初の遷移は start が裏で行う
                assert await manual._page.evaluate("fetch('/basic-manual-fetch').then(r => r.status)") == 401
            finally:
                await manual.stop()
            assert manual._proxy_relay is None
            paths = {path for path, _ in lab.target_seen}
            assert {"/basic-popup", "/basic-frame", "/ws", "/basic-login", "/basic-api",
                    "/basic-manual-fetch"} <= paths
            assert lab.leaked() == []
            # 使い捨ての資格情報もトンネルの中（対象）へは送らない。
            assert "proxy-authorization" not in {name for _, headers in lab.target_seen for name, _ in headers}
            forwarded = [dict(headers).get("proxy-authorization") for _, _, headers in lab.proxy_seen]
            assert forwarded and set(forwarded) == {UPSTREAM_AUTH}

    asyncio.run(asyncio.wait_for(run(), 90))


async def _expect_target_401(page, url):
    assert (await page.goto(url)).status == 401


@pytest.mark.parametrize("popup_intercept", [False, True])
def test_browser_scoped_headers_work_with_an_authenticated_proxy(popup_intercept):
    """実ブラウザ。範囲限定の追加ヘッダと認証付き proxy の併用。

    ヘッダ付与の傍受中も proxy の認証に答え、ヘッダは範囲内の origin にだけ届く。
    """
    from wscan.browser import BrowserManager

    load_frame = """url => new Promise(done => {
        const frame = document.createElement('iframe');
        frame.onload = done; frame.src = url; document.body.appendChild(frame); })"""
    web_worker = """url => new Promise(done => {
        const code = `fetch('${url}').then(r => postMessage(r.status), e => postMessage(String(e)))`;
        const worker = new Worker(URL.createObjectURL(new Blob([code])));
        worker.onmessage = event => done(event.data); })"""

    async def run(lab, base, other):
        browser = BrowserManager(
            headless=True, timeout=10, proxy=lab.proxy, target_url=base,
            extra_headers={"X-Target-Key": "configured"}, header_scope_origins={base},
            popup_header_intercept=popup_intercept)
        await browser.init()
        try:
            relay = browser._proxy_relay
            assert browser._header_intercept_mode == "cdp"
            assert browser._header_auto_attach_active is popup_intercept
            page = browser.page
            assert (await page.goto(base + "/in-first")).status == 200
            assert await page.evaluate("fetch('/in-fetch').then(r => r.status)") == 200
            await page.evaluate(load_frame, base + "/in-frame")
            assert await page.evaluate(web_worker, base + "/in-webworker") == 200
            async with page.expect_popup() as popup:
                await page.evaluate("window.open('/in-popup'); null")
            await (await popup.value).wait_for_load_state()
            # 範囲外の origin（直接・fetch・iframe・redirect の先）
            await page.evaluate(f"fetch('{other}/out-fetch', {{mode: 'no-cors'}}).then(() => 1)")
            await page.evaluate(load_frame, other + "/out-frame")
            assert (await page.goto(f"{base}/go?{other}/out-redirect")).status == 200
            assert (await page.goto(other + "/out-first")).status == 200
            # 対象の 401 は 401 のまま。中継の乱数で答え直さない。
            await _expect_target_401(page, base + "/basic-scoped")
            worker = await browser.create_worker()
            try:
                assert (await worker.page.goto(base + "/in-worker")).status == 200
            finally:
                await worker.close()
        finally:
            await browser.close()
        return relay

    async def main():
        async with Lab() as lab:
            http, https = f"http://127.0.0.1:{lab.http}", f"https://127.0.0.1:{lab.https}"
            for base, other in ((http, https), (https, http)):
                lab.target_seen.clear()
                relay = await run(lab, base, other)
                sent = {}
                for path, headers in lab.target_seen:
                    sent.setdefault(path, set()).add(dict(headers).get("x-target-key"))
                inside = ["/in-first", "/in-fetch", "/in-frame", "/in-worker", "/basic-scoped"]
                if popup_intercept:   # 既定では popup の初回要求にヘッダを付けない（main と同じ）。
                    inside.append("/in-popup")
                assert {path: sent.get(path) for path in inside} == {path: {"configured"} for path in inside}
                outside = ["/out-fetch", "/out-frame", "/out-redirect", "/out-first"]
                assert {path: sent.get(path) for path in outside} == {path: {None} for path in outside}
                assert {"/in-webworker", "/in-popup"} <= sent.keys()
                assert [dict(h).get("authorization") for path, h in lab.target_seen
                        if path == "/basic-scoped"] == [None]
                assert relay.password not in str(lab.target_seen)
                assert lab.leaked() == []
            # 誤った資格情報では 407 で終わり、答え直しを繰り返さない。
            wrong = BrowserManager(
                headless=True, timeout=10, target_url=http, extra_headers={"X-Target-Key": "configured"},
                header_scope_origins={http}, popup_header_intercept=popup_intercept,
                proxy=f"http://{USER}:wrong-pass-value@127.0.0.1:{lab.proxy_port}")
            await wrong.init()
            try:
                for path in ("/first", "/second"):
                    lab.proxy_seen.clear()
                    assert (await wrong.page.goto(http + path)).status == 407
                    await asyncio.sleep(0.5)
                    assert 1 <= len(lab.proxy_seen) <= 2
            finally:
                await wrong.close()

    asyncio.run(asyncio.wait_for(main(), 90))
