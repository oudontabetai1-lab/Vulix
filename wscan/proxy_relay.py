"""認証付き proxy を、ブラウザに資格情報を渡さずに使うための手元の中継。

Playwright は proxy の資格情報を、送り先を限らない HTTP 認証としても持つ。そのまま渡すと、
検査対象の 401 へも proxy のユーザー名とパスワードが送られる。ブラウザには実行ごとの
使い捨ての資格情報と中継の URL だけを渡し、上流 proxy の資格情報はここで付ける。
使い捨ての資格情報は 127.0.0.1 の中継にしか使えず、中継を閉じると無効になる。
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hmac
import secrets
import ssl
import sys
from collections import deque
from urllib.parse import urlsplit

from . import output_masks, url_scope
from .url_normalize import split_proxy_credentials

# 1 行の上限。長い URL や大きいヘッダを持つ要求・応答を切らない。
_LINE_LIMIT = 1 << 22
_CHUNK = 65536
_PROXY_AUTH = b"proxy-authorization"


def _basic(username: str, password: str) -> str:
    return base64.b64encode(f"{username}:{password}".encode()).decode("ascii")


async def _read_head(reader) -> list[bytes]:
    """開始行から空行までを受けたままの byte で返す。何も来ずに閉じられたら ``[]``。"""
    lines: list[bytes] = []
    while True:
        line = await reader.readline()
        if not line.endswith(b"\n"):
            if lines or line:
                raise ConnectionError("head truncated")
            return []
        lines.append(line)
        if line in (b"\r\n", b"\n"):
            return lines


def _values(head: list[bytes], name: bytes) -> list[bytes]:
    out = []
    for line in head[1:]:
        key, sep, value = line.partition(b":")
        if sep and key.strip().lower() == name:
            out.append(value.strip())
    return out


def _without(lines: list[bytes], name: bytes) -> list[bytes]:
    return [line for line in lines if line.partition(b":")[0].strip().lower() != name]


def _with_proxy_auth(head: list[bytes], auth: bytes) -> bytes:
    """ブラウザの ``Proxy-Authorization`` を除き、上流のものに差し替える。他は受けたまま。"""
    kept = _without(head[1:-1], _PROXY_AUTH)
    return b"".join([head[0], *kept, b"Proxy-Authorization: " + auth + b"\r\n", head[-1]])


def _framing(head: list[bytes], default: int | None) -> tuple[bool, int | None]:
    """本文の区切り方 ``(chunked, length)``。length が None なら接続が閉じるまで。"""
    if any(b"chunked" in value.lower() for value in _values(head, b"transfer-encoding")):
        return True, None
    lengths = set(_values(head, b"content-length"))
    if not lengths:
        return False, default
    if len(lengths) == 1 and (value := lengths.pop()).isdigit():
        return False, int(value)
    return False, None


async def _send(writer, data: bytes) -> None:
    if writer is not None and data:
        writer.write(data)
        await writer.drain()


async def _copy(reader, writer, length: int | None = None) -> None:
    """*length* byte（None なら閉じるまで）を、届いた分ずつ送る。*writer* が None なら捨てる。"""
    while length is None or length > 0:
        data = await reader.read(_CHUNK if length is None else min(_CHUNK, length))
        if not data:
            if length is None:
                return
            raise ConnectionError("body truncated")
        await _send(writer, data)
        if length is not None:
            length -= len(data)


async def _copy_body(reader, writer, chunked: bool, length: int | None) -> None:
    if not chunked:
        await _copy(reader, writer, length)
        return
    while True:
        line = await reader.readline()
        await _send(writer, line)
        size = int(line.split(b";")[0].strip(), 16)
        if size == 0:
            break
        await _copy(reader, writer, size)
        await _send(writer, await reader.readline())
    while True:  # trailer
        line = await reader.readline()
        await _send(writer, line)
        if line in (b"\r\n", b"\n", b""):
            return


async def _first_done(*coros) -> None:
    """どれかが終わったら残りを止める（片側が閉じた接続を残さない）。"""
    tasks = [asyncio.ensure_future(coro) for coro in coros]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


class ProxyRelay:
    """127.0.0.1 の空き port で待ち受け、認証した接続だけを上流 proxy へ中継する。"""

    def __init__(self, proxy: str, *, ca_cert: str = "", on_error=None):
        server, username, password = split_proxy_credentials(proxy)
        parsed = urlsplit(server)
        secure = parsed.scheme.lower() == "https"
        self._upstream = (parsed.hostname, parsed.port or (443 if secure else 80))
        self._upstream_auth = b"Basic " + _basic(username or "", password or "").encode()
        self._ssl = None
        if secure:
            self._ssl = ssl.create_default_context()
            if ca_cert:
                self._ssl.load_verify_locations(cafile=ca_cert)
        self.username = secrets.token_hex(12)
        self.password = secrets.token_hex(24)
        self._token = _basic(self.username, self.password)
        self._expected = b"Basic " + self._token.encode()
        self._on_error = on_error
        self._reported: set[str] = set()
        self._tasks: set = set()
        self._server = None
        self.url = ""

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0, limit=_LINE_LIMIT)
        port = self._server.sockets[0].getsockname()[1]
        self.url = f"http://{self.username}:{self.password}@127.0.0.1:{port}"
        # 対象が要求ヘッダを本文へ返すと成果物に残るため、使い捨ての値も伏せる。
        url_scope.register_secret_values(
            ("proxy_relay", value) for value in (self.username, self.password, self._token))
        output_masks.add_urls({"proxy": self.url})

    async def close(self) -> None:
        if self._server is None:
            return
        server, self._server = self._server, None
        server.close()
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        await server.wait_closed()

    def _report(self, code: str, message: str) -> None:
        """上流の失敗を理由ごとに一度だけ知らせる（資格情報は含めない）。"""
        if code in self._reported:
            return
        self._reported.add(code)
        print(f"[wscan] proxy: {message}", file=sys.stderr)
        if self._on_error:
            self._on_error(f"proxy_error:{code}")

    def _rejected(self, head: list[bytes], source: str = "上流 proxy") -> None:
        schemes = {value.split(None, 1)[0].lower() for value in _values(head, b"proxy-authenticate") if value}
        if schemes and b"basic" not in schemes:
            self._report("auth_scheme_unsupported",
                         f"{source}が 407 を返し、Basic 以外の認証を要求しました。対応しているのは Basic だけです。")
        else:
            self._report("auth_rejected",
                         f"{source}が 407 を返しました。proxy のユーザー名とパスワードを確認してください。")

    async def _open_upstream(self):
        try:
            return await asyncio.open_connection(*self._upstream, ssl=self._ssl, limit=_LINE_LIMIT)
        except ssl.SSLCertVerificationError:
            self._report("tls_verification_failed",
                         "上流 proxy の証明書を検証できません。CA 証明書の指定を確認してください。")
            raise
        except OSError as exc:
            self._report(f"unreachable:{type(exc).__name__}", "上流 proxy へ接続できません。")
            raise

    async def _handle(self, reader, writer) -> None:
        task = asyncio.current_task()
        self._tasks.add(task)
        upstream = None
        try:
            # 認証できるまで上流へは接続もしない。
            while True:
                head = await _read_head(reader)
                if not head:
                    return
                if self._authorized(head):
                    break
                await _copy_body(reader, None, *_framing(head, 0))
                await self._challenge(writer)
            up_reader, upstream = await self._open_upstream()
            if head[0].startswith(b"CONNECT "):
                await self._tunnel(reader, writer, up_reader, upstream, head)
            else:
                methods: deque = deque()
                await _first_done(self._requests(reader, writer, upstream, head, methods),
                                  self._responses(up_reader, writer, methods))
        except asyncio.CancelledError:
            writer.transport.abort()  # 中止・終了時は送り残しを待たない
            raise
        except (OSError, ValueError, ssl.SSLError):
            pass  # 途中切断や壊れた区切り。接続を閉じて相手に伝える
        finally:
            self._tasks.discard(task)
            for side in (upstream, writer):
                if side is not None:
                    side.close()

    def _authorized(self, head: list[bytes]) -> bool:
        values = _values(head, _PROXY_AUTH)
        return len(values) == 1 and hmac.compare_digest(values[0], self._expected)

    async def _challenge(self, writer) -> None:
        await _send(writer, b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                            b'Proxy-Authenticate: Basic realm="proxy"\r\nContent-Length: 0\r\n\r\n')

    async def _requests(self, reader, writer, upstream, head, methods) -> None:
        """平文 HTTP の要求を 1 件ずつ区切り、毎回資格情報を差し替えて送る。"""
        while head:
            if not self._authorized(head) or head[0].startswith(b"CONNECT "):
                if not methods:  # 応答の途中には割り込めない
                    await self._challenge(writer)
                return
            chunked, length = _framing(head, 0)
            if not chunked and length is None:
                return  # 区切りが分からない要求は、素通しせずに閉じる
            methods.append(head[0].split(b" ", 1)[0])
            await _send(upstream, _with_proxy_auth(head, self._upstream_auth))
            await _copy_body(reader, upstream, chunked, length)
            head = await _read_head(reader)

    async def _responses(self, up_reader, writer, methods) -> None:
        """応答は受けたまま返す。区切りを追うのは 407 を見分けるため。"""
        while head := await _read_head(up_reader):
            parts = head[0].split(None, 2)
            status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            if status == 407 and (challenges := _values(head, b"proxy-authenticate")):
                # 平文 HTTP の 407 は対象も返せるので、応答は最後まで通す。Basic はブラウザが中継の
                # 資格情報で答え直せるので残す（一度きりの 407 から回復する）。他の方式を含むときは外す。
                self._rejected(head, "上流 proxy（または対象）")
                if any(not value.lower().startswith(b"basic") for value in challenges):
                    head = _without(head, b"proxy-authenticate")
            await _send(writer, b"".join(head))
            # ponytail: 平文 HTTP の Upgrade は中継しない（ブラウザの WebSocket は CONNECT を使う）。
            if status == 101:
                return
            if 100 <= status < 200:
                continue
            method = methods.popleft() if methods else b""
            if method == b"HEAD" or status in (204, 304):
                continue
            chunked, length = _framing(head, None)
            await _copy_body(up_reader, writer, chunked, length)
            if not chunked and length is None:
                return

    async def _tunnel(self, reader, writer, up_reader, upstream, head) -> None:
        await _send(upstream, _with_proxy_auth(head, self._upstream_auth))
        answer = await _read_head(up_reader)
        if not answer:
            return
        parts = answer[0].split(None, 2)
        status = parts[1] if len(parts) > 1 else b""
        if status == b"407":
            self._rejected(answer)
            return
        await _send(writer, b"".join(answer))
        if not status.startswith(b"2"):
            await _copy_body(up_reader, writer, *_framing(answer, None))
            return
        await _first_done(_copy(reader, upstream), _copy(up_reader, writer))


async def start_proxy_relay(proxy: str, *, ca_cert: str = "", on_error=None) -> ProxyRelay | None:
    """ユーザー名を持つ HTTP(S) proxy のときだけ中継を起動する。それ以外は None。"""
    if not proxy:
        return None
    server, username, _password = split_proxy_credentials(proxy)
    if not username or urlsplit(server).scheme.lower() not in ("http", "https"):
        return None
    relay = ProxyRelay(proxy, ca_cert=ca_cert, on_error=on_error)
    await relay.start()
    return relay


@contextlib.asynccontextmanager
async def browser_proxy(proxy: str, *, ca_cert: str = ""):
    """ブラウザへ渡す proxy URL を、この範囲の間だけ用意する。"""
    relay = await start_proxy_relay(proxy, ca_cert=ca_cert)
    try:
        yield relay.url if relay else proxy
    finally:
        if relay:
            await relay.close()
