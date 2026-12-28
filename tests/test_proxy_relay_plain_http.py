"""CONNECT を断る proxy で平文 HTTP を中継し直す経路の単体テスト。

127.0.0.1 の模擬だけを使う。上流 proxy と対象はこのファイル内の server が演じる。
"""
import asyncio
import base64

import pytest

from wscan.proxy_relay import start_proxy_relay

USER, PASSWORD = "plain-user-4a", "plain-pass-8b"
TOKEN = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
UPSTREAM_AUTH = f"Basic {TOKEN}"


async def _head(reader):
    data = await reader.readuntil(b"\r\n\r\n")
    start, *lines = data.decode("latin-1").split("\r\n")
    headers = [(k.strip().lower(), v.strip()) for k, _, v in
               (line.partition(":") for line in lines if line)]
    return start, headers


def _response(status, body=b"", headers=()):
    lines = "".join(f"{line}\r\n" for line in headers)
    return (f"HTTP/1.1 {status} X\r\n{lines}Content-Type: text/html\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode() + body


async def _read_response(reader):
    head = await reader.readuntil(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for line in lines[1:]:
        if line:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = b""
        while True:
            line = await reader.readline()
            body += line
            size = int(line.split(b";")[0].strip(), 16)
            if size == 0:
                while True:
                    trailer = await reader.readline()
                    body += trailer
                    if trailer in (b"\r\n", b"\n", b""):
                        return head + body
            body += await reader.readexactly(size + 2)
    if "content-length" in headers:
        length = int(headers["content-length"])
        body = await reader.readexactly(length) if length else b""
        return head + body
    return head + await reader.read()


async def _serve(handler):
    async def run(reader, writer):
        try:
            await handler(reader, writer)
        except (OSError, asyncio.IncompleteReadError, asyncio.CancelledError, ValueError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(run, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


class Proxy:
    """非 443 の CONNECT を 403 で断り、通常の絶対 URI 要求を扱う loopback proxy。"""

    def __init__(self, *, required_auth=None, connect_status=403, handler=None):
        self.required_auth = required_auth
        self.connect_status = connect_status
        self.handler = handler
        self.connect_requests = []
        self.plain_requests = []
        self.plain_connections = 0
        self._server = None
        self.port = None

    async def __aenter__(self):
        self._server, self.port = await _serve(self._handle)
        return self

    async def __aexit__(self, *exc):
        self._server.close()
        await self._server.wait_closed()

    async def _handle(self, reader, writer):
        plain_conn = None
        while True:
            start, headers = await _head(reader)
            method, target, _ = start.split(" ")
            auth = dict(headers).get("proxy-authorization")
            if self.required_auth and auth != self.required_auth:
                writer.write(_response(407, b"auth", [('Proxy-Authenticate', 'Basic realm="p"')]))
                await writer.drain()
                return
            if method == "CONNECT":
                self.connect_requests.append((target, headers))
                body = f"CONNECT {target} denied".encode()
                writer.write(_response(self.connect_status, body, [("X-Squid-Error", "ERR_ACCESS_DENIED 0")]))
                await writer.drain()
                return
            if plain_conn is None:
                self.plain_connections += 1
                plain_conn = self.plain_connections
            length = int(dict(headers).get("content-length", 0))
            body = await reader.readexactly(length) if length else b""
            record = (plain_conn, start, headers, body)
            self.plain_requests.append(record)
            index = len(self.plain_requests)
            if self.handler is not None:
                keep = await self.handler(self, writer, index, start, headers, body)
            else:
                writer.write(_response(200, f"ok:{target}".encode()))
                await writer.drain()
                keep = True
            if keep is False:
                return


async def _open_relay(relay):
    port = int(relay.url.rsplit(":", 1)[1])
    return await asyncio.open_connection("127.0.0.1", port)


def _relay_auth(relay):
    if not relay.username:
        return ""
    token = base64.b64encode(f"{relay.username}:{relay.password}".encode()).decode()
    return f"Proxy-Authorization: Basic {token}\r\n"


async def _open_tunnel(relay, authority, *, send_auth=True, extra_headers=""):
    reader, writer = await _open_relay(relay)
    auth = _relay_auth(relay) if send_auth else ""
    writer.write(
        f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{auth}{extra_headers}\r\n".encode())
    await writer.drain()
    answer = await reader.readuntil(b"\r\n\r\n")
    assert answer.startswith(b"HTTP/1.1 200"), answer
    return reader, writer


async def _ask(relay, request: bytes, timeout=2.0) -> bytes:
    reader, writer = await _open_relay(relay)
    writer.write(request)
    received = b""
    try:
        while data := await asyncio.wait_for(reader.read(65536), timeout):
            received += data
    except (asyncio.TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()
    return received


def test_unauthenticated_proxy_requires_explicit_opt_in():
    async def run():
        for proxy in ("", "socks5://127.0.0.1:1080"):
            assert await start_proxy_relay(proxy, allow_unauthenticated=True) is None
        assert await start_proxy_relay("http://127.0.0.1:8080") is None
        assert await start_proxy_relay("http://:p@127.0.0.1:8080", allow_unauthenticated=True) is None
        plain = await start_proxy_relay("http://127.0.0.1:8080", allow_unauthenticated=True)
        authenticated = await start_proxy_relay(
            "http://u:p@127.0.0.1:8080", allow_unauthenticated=True)
        try:
            assert plain.url.startswith("http://127.0.0.1:")
            assert "@" not in plain.url
            assert plain.username == plain.password == ""
            assert "@" in authenticated.url and authenticated.username
        finally:
            await plain.close()
            await authenticated.close()

    asyncio.run(asyncio.wait_for(run(), 10))


def test_unauthenticated_relay_forwards_plain_without_proxy_auth():
    async def run():
        async with Proxy() as proxy:
            relay = await start_proxy_relay(
                f"http://127.0.0.1:{proxy.port}", allow_unauthenticated=True)
            try:
                # 中継への認証を求めず、直接の絶対 URI 要求も通す。
                direct_reader, direct_writer = await _open_relay(relay)
                direct_writer.write(
                    f"GET http://127.0.0.1:{proxy.port}/direct HTTP/1.1\r\n"
                    "Host: 127.0.0.1\r\n"
                    "Proxy-Authorization: Basic Y2xpZW50OnNlY3JldA==\r\n\r\n".encode())
                await direct_writer.drain()
                direct = await _read_response(direct_reader)
                direct_writer.close()
                assert direct.startswith(b"HTTP/1.1 200") and b"ok:" in direct
                # CONNECT を断られたあとも、CONNECT にも中の要求にも Proxy-Authorization を付けない。
                reader, writer = await _open_tunnel(
                    relay, f"127.0.0.1:{proxy.port}")
                writer.write(
                    f"GET /inside HTTP/1.1\r\nHost: 127.0.0.1:{proxy.port}\r\n"
                    "Proxy-Authorization: Basic Y2xpZW50OnNlY3JldA==\r\n\r\n".encode())
                await writer.drain()
                answer = await _read_response(reader)
                writer.close()
                assert answer.startswith(b"HTTP/1.1 200") and b"ok:http://127.0.0.1" in answer
                assert proxy.connect_requests
                assert all(dict(headers).get("proxy-authorization") is None
                           for _target, headers in proxy.connect_requests)
                assert all(dict(headers).get("proxy-authorization") is None
                           for _conn, _start, headers, _body in proxy.plain_requests)
                assert "client:secret" not in str(proxy.plain_requests)
                assert not relay.password
            finally:
                await relay.close()

    asyncio.run(asyncio.wait_for(run(), 15))


def test_authenticated_relay_keeps_client_auth_and_adds_upstream_auth_on_fallback():
    async def run():
        async with Proxy(required_auth=UPSTREAM_AUTH) as proxy:
            notes = []
            relay = await start_proxy_relay(
                f"http://{USER}:{PASSWORD}@127.0.0.1:{proxy.port}", on_error=notes.append)
            try:
                # 中継への認証は今までどおり必要。
                rejected = await _ask(
                    relay,
                    f"CONNECT 127.0.0.1:{proxy.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
                assert rejected.startswith(b"HTTP/1.1 407")
                assert proxy.connect_requests == []
                reader, writer = await _open_tunnel(
                    relay, f"127.0.0.1:{proxy.port}")
                writer.write(
                    f"GET /inside HTTP/1.1\r\nHost: 127.0.0.1:{proxy.port}\r\n\r\n".encode())
                await writer.drain()
                answer = await _read_response(reader)
                writer.close()
                assert answer.startswith(b"HTTP/1.1 200") and b"ok:" in answer
                assert all(dict(headers).get("proxy-authorization") == UPSTREAM_AUTH
                           for _target, headers in proxy.connect_requests)
                assert all(dict(headers).get("proxy-authorization") == UPSTREAM_AUTH
                           for _conn, _start, headers, _body in proxy.plain_requests)
                assert notes == []
                assert USER not in str(proxy.plain_requests)
                assert PASSWORD not in str(proxy.plain_requests)
            finally:
                await relay.close()

    asyncio.run(asyncio.wait_for(run(), 15))


def test_fallback_rewrites_every_request_and_reuses_upstream_connection():
    async def run():
        async with Proxy() as proxy:
            relay = await start_proxy_relay(
                f"http://127.0.0.1:{proxy.port}", allow_unauthenticated=True)
            try:
                authority = f"127.0.0.1:{proxy.port}"
                reader, writer = await _open_tunnel(relay, authority)
                writer.write(
                    f"GET /first HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                first = await _read_response(reader)
                writer.write(
                    f"POST /second HTTP/1.1\r\nHost: {authority}\r\n"
                    "Content-Length: 5\r\n\r\nhello".encode())
                await writer.drain()
                second = await _read_response(reader)
                writer.close()
                assert first.startswith(b"HTTP/1.1 200") and b"/first" in first
                assert second.startswith(b"HTTP/1.1 200") and b"/second" in second
                assert proxy.plain_connections == 1
                assert [r[1] for r in proxy.plain_requests] == [
                    f"GET http://{authority}/first HTTP/1.1",
                    f"POST http://{authority}/second HTTP/1.1",
                ]
                assert proxy.plain_requests[1][3] == b"hello"
            finally:
                await relay.close()

    asyncio.run(asyncio.wait_for(run(), 15))


def test_fallback_preserves_ipv6_brackets_in_rewritten_target():
    async def run():
        async with Proxy() as proxy:
            relay = await start_proxy_relay(
                f"http://127.0.0.1:{proxy.port}", allow_unauthenticated=True)
            try:
                authority = "[::1]:8443"
                reader, writer = await _open_tunnel(relay, authority)
                writer.write(
                    f"GET /v6?q=1 HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                await writer.drain()
                answer = await _read_response(reader)
                writer.close()
                assert answer.startswith(b"HTTP/1.1 200")
                assert proxy.plain_requests[0][1] == (
                    "GET http://[::1]:8443/v6?q=1 HTTP/1.1")
            finally:
                await relay.close()

    asyncio.run(asyncio.wait_for(run(), 15))


def test_fallback_records_plain_switch_once_without_error_note(capsys):
    async def run():
        async with Proxy() as proxy:
            notes = []
            relay = await start_proxy_relay(
                f"http://127.0.0.1:{proxy.port}", allow_unauthenticated=True,
                on_error=notes.append)
            try:
                authority = f"127.0.0.1:{proxy.port}"
                for path in ("/one", "/two"):
                    reader, writer = await _open_tunnel(relay, authority)
                    writer.write(
                        f"GET {path} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                    await writer.drain()
                    assert (await _read_response(reader)).startswith(b"HTTP/1.1 200")
                    writer.close()
                assert notes == []
            finally:
                await relay.close()

    asyncio.run(asyncio.wait_for(run(), 15))
    err = capsys.readouterr().err
    assert err.count("平文 HTTP として転送します") == 1
    assert "平文 HTTP として転送します" in err


def test_fallback_chunked_large_and_truncated_responses():
    async def run():
        mode = {"value": "chunked"}

        async def handler(_proxy, writer, _index, _start, _headers, _body):
            if mode["value"] == "chunked":
                writer.write(b"HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\n\r\n"
                             b"5\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n")
                await writer.drain()
                return True
            if mode["value"] == "large":
                body = b"z" * 2_000_000
                writer.write(_response(200, body))
                await writer.drain()
                return True
            writer.write(b"HTTP/1.1 200 X\r\nContent-Length: 100\r\n\r\n0123456789")
            await writer.drain()
            return False

        async with Proxy(handler=handler) as proxy:
            relay = await start_proxy_relay(
                f"http://127.0.0.1:{proxy.port}", allow_unauthenticated=True)
            try:
                authority = f"127.0.0.1:{proxy.port}"
                for name in ("chunked", "large", "truncated"):
                    mode["value"] = name
                    reader, writer = await _open_tunnel(relay, authority)
                    writer.write(
                        f"GET /{name} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                    await writer.drain()
                    if name == "chunked":
                        data = await _read_response(reader)
                        assert data.endswith(b"5\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n")
                    elif name == "large":
                        data = await _read_response(reader)
                        assert data.startswith(b"HTTP/1.1 200")
                        assert len(data.split(b"\r\n\r\n", 1)[1]) == 2_000_000
                    else:
                        data = await asyncio.wait_for(reader.read(), 2)
                        assert data.endswith(b"0123456789")
                        assert b"Content-Length: 100" in data
                    writer.close()
            finally:
                await relay.close()

    asyncio.run(asyncio.wait_for(run(), 30))


def test_fallback_streams_trickle_and_cancels_on_timeout_and_close():
    async def run():
        async def handler(_proxy, writer, _index, _start, _headers, _body):
            writer.write(b"HTTP/1.1 200 X\r\nContent-Length: 10\r\n\r\n")
            await writer.drain()
            try:
                for _ in range(10):
                    writer.write(b"x")
                    await writer.drain()
                    await asyncio.sleep(0.05)
            except OSError:
                return False
            return True

        async with Proxy(handler=handler) as proxy:
            relay = await start_proxy_relay(
                f"http://127.0.0.1:{proxy.port}", allow_unauthenticated=True)
            try:
                authority = f"127.0.0.1:{proxy.port}"
                reader, writer = await _open_tunnel(relay, authority)
                writer.write(
                    f"GET /slow HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                await writer.drain()
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
                assert head.startswith(b"HTTP/1.1 200")
                first = await asyncio.wait_for(reader.readexactly(1), 0.5)
                assert first == b"x"  # 応答全体を待たずに届く
                with pytest.raises(asyncio.TimeoutError):
                    await asyncio.wait_for(reader.readexactly(10), 0.02)
                await asyncio.wait_for(relay.close(), 2)
                assert await asyncio.wait_for(reader.read(), 2) == b""
                writer.close()
            finally:
                await relay.close()

    asyncio.run(asyncio.wait_for(run(), 15))


@pytest.mark.parametrize("mode", ["tls", "non_http", "upgrade", "host_mismatch"])
def test_rejected_connect_refuses_tls_non_http_upgrade_and_host_mismatch(mode, capsys):
    async def run():
        async with Proxy() as proxy:
            notes = []
            relay = await start_proxy_relay(
                f"http://127.0.0.1:{proxy.port}", allow_unauthenticated=True,
                on_error=notes.append)
            try:
                authority = f"127.0.0.1:{proxy.port}"
                reader, writer = await _open_tunnel(relay, authority)
                if mode == "tls":
                    writer.write(b"\x16\x03\x01\x00\x05hello")
                elif mode == "non_http":
                    writer.write(b"\x05\x01\x00plain")
                elif mode == "upgrade":
                    writer.write(
                        f"GET /ws HTTP/1.1\r\nHost: {authority}\r\n"
                        "Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n".encode())
                else:
                    writer.write(
                        f"GET /x HTTP/1.1\r\nHost: other.example:{proxy.port}\r\n\r\n".encode())
                await writer.drain()
                rest = await asyncio.wait_for(reader.read(), 2)
                writer.close()
                assert rest == b""
                assert proxy.plain_requests == []
                assert notes == ["proxy_error:connect_rejected"]
            finally:
                await relay.close()

    asyncio.run(asyncio.wait_for(run(), 15))
    err = capsys.readouterr().err
    assert "非 443 の CONNECT を拒否しました（HTTP 403）" in err


def test_rejected_connect_mismatched_second_request_is_not_forwarded():
    async def run():
        async with Proxy() as proxy:
            notes = []
            relay = await start_proxy_relay(
                f"http://127.0.0.1:{proxy.port}", allow_unauthenticated=True,
                on_error=notes.append)
            try:
                authority = f"127.0.0.1:{proxy.port}"
                reader, writer = await _open_tunnel(relay, authority)
                writer.write(
                    f"GET /ok HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                await writer.drain()
                assert (await _read_response(reader)).startswith(b"HTTP/1.1 200")
                writer.write(
                    f"GET /bad HTTP/1.1\r\nHost: evil.example:{proxy.port}\r\n\r\n".encode())
                await writer.drain()
                assert await asyncio.wait_for(reader.read(), 2) == b""
                writer.close()
                assert [r[1] for r in proxy.plain_requests] == [
                    f"GET http://{authority}/ok HTTP/1.1"]
                assert notes == ["proxy_error:connect_rejected"]
            finally:
                await relay.close()

    asyncio.run(asyncio.wait_for(run(), 15))


def test_connect_rejection_is_reported_once_across_connections(capsys):
    async def run():
        async with Proxy() as proxy:
            notes = []
            relay = await start_proxy_relay(
                f"http://127.0.0.1:{proxy.port}", allow_unauthenticated=True,
                on_error=notes.append)
            try:
                authority = f"127.0.0.1:{proxy.port}"
                for _ in range(2):
                    reader, writer = await _open_tunnel(relay, authority)
                    writer.write(b"\x16\x03\x01hello")
                    await writer.drain()
                    assert await asyncio.wait_for(reader.read(), 2) == b""
                    writer.close()
                assert notes == ["proxy_error:connect_rejected"]
            finally:
                await relay.close()

    asyncio.run(asyncio.wait_for(run(), 15))
    err = capsys.readouterr().err
    assert err.count("非 443 の CONNECT を拒否しました") == 1


def test_connect_to_port_443_rejection_is_forwarded_unchanged():
    async def run():
        async with Proxy() as proxy:
            notes = []
            relay = await start_proxy_relay(
                f"http://127.0.0.1:{proxy.port}", allow_unauthenticated=True,
                on_error=notes.append)
            try:
                port = int(relay.url.rsplit(":", 1)[1])
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.write(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
                await writer.drain()
                answer = await asyncio.wait_for(reader.read(), 2)
                writer.close()
                assert answer.startswith(b"HTTP/1.1 403")
                assert answer.endswith(b"CONNECT example.com:443 denied")
                assert proxy.plain_requests == []
                assert notes == []
            finally:
                await relay.close()

    asyncio.run(asyncio.wait_for(run(), 15))


def test_successful_connect_tunnel_still_passes_bytes_through():
    async def run():
        async def tunnel_handler(reader, writer):
            start, _headers = await _head(reader)
            assert start.startswith("CONNECT ")
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            while data := await reader.read(65536):
                writer.write(b"echo:" + data)
                await writer.drain()

        server, port = await _serve(tunnel_handler)
        try:
            notes = []
            relay = await start_proxy_relay(
                f"http://127.0.0.1:{port}", allow_unauthenticated=True,
                on_error=notes.append)
            try:
                reader, writer = await _open_tunnel(relay, "127.0.0.1:8443")
                writer.write(b"raw-bytes")
                await writer.drain()
                answer = await asyncio.wait_for(reader.readexactly(14), 2)
                writer.close()
                assert answer == b"echo:raw-bytes"
                assert notes == []
            finally:
                await relay.close()
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(asyncio.wait_for(run(), 15))
