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
import ipaddress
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
_TCHARS = frozenset(
    b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)


def _is_token(value: bytes) -> bool:
    return bool(value) and all(byte in _TCHARS for byte in value)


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


def _host_key(host: str, port: int) -> tuple[str, int]:
    host = url_scope.idna_host(host.strip("[]"))
    with contextlib.suppress(ValueError):
        host = ipaddress.ip_address(host).compressed
    return host, port


def endpoint(url: str) -> tuple[str, int] | None:
    """URL の接続先 (host, port)。読めなければ None。中継の許可一覧のキー。"""
    _, host, port = url_scope.origin_tuple(url)
    return _host_key(host, port) if host and port else None


def _values(head: list[bytes], name: bytes) -> list[bytes]:
    out = []
    for line in head[1:]:
        key, sep, value = line.partition(b":")
        if sep and key.strip().lower() == name:
            out.append(value.strip())
    return out


def _without(lines: list[bytes], name: bytes) -> list[bytes]:
    return [line for line in lines if line.partition(b":")[0].strip().lower() != name]


def _with_proxy_auth(head: list[bytes], auth: bytes | None) -> bytes:
    """ブラウザの ``Proxy-Authorization`` を除き、上流のものに差し替える。他は受けたまま。

    *auth* が None なら上流の資格情報がないので、付加もせず既存の値も除く。
    """
    kept = _without(head[1:-1], _PROXY_AUTH)
    extra = [b"Proxy-Authorization: " + auth + b"\r\n"] if auth is not None else []
    return b"".join([head[0], *kept, *extra, head[-1]])


def _connect_authority(head: list[bytes]) -> bytes | None:
    """CONNECT の要求行から宛先 authority を取り出す（IPv6 の角括弧はそのまま）。"""
    parts = head[0].rstrip(b"\r\n").split(b" ")
    if len(parts) != 3 or parts[0].upper() != b"CONNECT" or not parts[1]:
        return None
    return parts[1]


def _split_host_port(value: bytes) -> tuple[bytes, int | None] | None:
    value = value.strip()
    if not value:
        return None
    if value.startswith(b"["):
        end = value.find(b"]")
        if end < 0:
            return None
        host, rest = value[:end + 1].lower(), value[end + 1:]
        if not rest:
            return host, None
        if not rest.startswith(b":") or not rest[1:].isdigit():
            return None
        return host, int(rest[1:])
    if value.count(b":") > 1:
        return None
    if b":" in value:
        host, port = value.split(b":", 1)
        if not host or not port.isdigit():
            return None
        return host.lower(), int(port)
    return value.lower(), None


def _connect_port(authority: bytes) -> int | None:
    parsed = _split_host_port(authority)
    return parsed[1] if parsed else None


def _host_matches_authority(host: bytes, authority: bytes) -> bool:
    """Host ヘッダが CONNECT の authority と同じ宛先を指すか（省略された port は 80）。"""
    left, right = _split_host_port(host), _split_host_port(authority)
    if left is None or right is None:
        return False
    if left[0] != right[0]:
        return False
    left_port = 80 if left[1] is None else left[1]
    right_port = 80 if right[1] is None else right[1]
    return left_port == right_port


def _has_upgrade(head: list[bytes]) -> bool:
    if _values(head, b"upgrade"):
        return True
    for value in _values(head, b"connection"):
        if any(token.strip().lower() == b"upgrade" for token in value.split(b",")):
            return True
    return False


def _prepare_plain_head(head: list[bytes], authority: bytes) -> tuple[list[bytes] | None, str]:
    """CONNECT の内側に来た平文 HTTP の要求行と Host を確かめ、絶対 URI に書き換える。"""
    parts = head[0].rstrip(b"\r\n").split(b" ")
    if len(parts) != 3:
        return None, "平文 HTTP の要求行ではありません。"
    method, target, version = parts
    if (not _is_token(method) or version not in (b"HTTP/1.1", b"HTTP/1.0")
            or not target.startswith(b"/")):
        return None, "平文 HTTP の要求行ではありません。"
    if _has_upgrade(head):
        return None, "Upgrade を求める要求は転送できません。"
    hosts = _values(head, b"host")
    if len(hosts) != 1 or not _host_matches_authority(hosts[0], authority):
        return None, "Host が CONNECT の宛先と一致しません。"
    start = method + b" http://" + authority + target + b" " + version + b"\r\n"
    return [start, *head[1:]], ""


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
    """127.0.0.1 の空き port で待ち受け、認証した接続だけを上流 proxy へ中継する。

    ``approved`` に集合を入れると、そこにある (host, port) 宛てだけを通す (権限付きの検査)。
    None は制限なし。
    """

    approved: set | None = None
    authenticates = True  # Fetch の認証要求 (proxy の 407) に答える相手か。

    def __init__(self, proxy: str, *, ca_cert: str = "", on_error=None):
        server, username, password = split_proxy_credentials(proxy)
        parsed = urlsplit(server)
        secure = parsed.scheme.lower() == "https"
        self._upstream = (parsed.hostname, parsed.port or (443 if secure else 80))
        has_credentials = username is not None or password is not None
        self._upstream_auth = (
            b"Basic " + _basic(username or "", password or "").encode()
            if has_credentials else None
        )
        self._require_auth = has_credentials
        self._ssl = None
        if secure:
            self._ssl = ssl.create_default_context()
            if ca_cert:
                self._ssl.load_verify_locations(cafile=ca_cert)
        if self._require_auth:
            self.username = secrets.token_hex(12)
            self.password = secrets.token_hex(24)
            self._token = _basic(self.username, self.password)
            self._expected = b"Basic " + self._token.encode()
        else:
            self.username = self.password = self._token = ""
            self._expected = b""
        self._on_error = on_error
        self._reported: set[str] = set()
        self._tasks: set = set()
        self._server = None
        self.url = ""

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0, limit=_LINE_LIMIT)
        port = self._server.sockets[0].getsockname()[1]
        if self._require_auth:
            self.url = f"http://{self.username}:{self.password}@127.0.0.1:{port}"
            # 対象が要求ヘッダを本文へ返すと成果物に残るため、使い捨ての値も伏せる。
            url_scope.register_secret_values(
                ("proxy_relay", value) for value in (self.username, self.password, self._token))
            output_masks.add_urls({"proxy": self.url})
        else:
            self.url = f"http://127.0.0.1:{port}"

    async def close(self) -> None:
        if self._server is None:
            return
        server, self._server = self._server, None
        server.close()
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        await server.wait_closed()

    def _note(self, code: str, message: str) -> None:
        """理由ごとに一度だけ stderr へ残す（資格情報は含めない）。"""
        if code in self._reported:
            return
        self._reported.add(code)
        print(f"[wscan] proxy: {message}", file=sys.stderr)

    def _report(self, code: str, message: str) -> None:
        """上流の失敗を理由ごとに一度だけ知らせる（資格情報は含めない）。"""
        if code in self._reported:
            return
        self._note(code, message)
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
            if not self._approves(head):
                await self._refuse(writer)
                return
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
        if not self._require_auth:
            return True
        values = _values(head, _PROXY_AUTH)
        return len(values) == 1 and hmac.compare_digest(values[0], self._expected)

    def _approves(self, head: list[bytes]) -> bool:
        """開始行の宛先 (CONNECT の authority か絶対 URI) を通してよいか。"""
        if self.approved is None:
            return True
        parts = head[0].decode("latin-1").split()
        if len(parts) < 2:
            return False
        return endpoint(f"https://{parts[1]}" if parts[0] == "CONNECT" else parts[1]) in self.approved

    async def _refuse(self, writer) -> None:
        # 承認の無い宛先は browser 自身の通信。対象の失敗ではないので記録も通知もしない。
        await _send(writer, b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    async def _challenge(self, writer) -> None:
        await _send(writer, b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                            b'Proxy-Authenticate: Basic realm="proxy"\r\nContent-Length: 0\r\n\r\n')

    async def _requests(self, reader, writer, upstream, head, methods, *,
                        connect_authority: bytes | None = None,
                        require_auth: bool = True,
                        head_is_prepared: bool = False) -> None:
        """平文 HTTP の要求を 1 件ずつ区切り、毎回資格情報を差し替えて送る。

        *connect_authority* があれば、CONNECT の内側に来た平文 HTTP の開始行を、その authority を
        使った絶対 URI に毎回書き換える。中継への認証は CONNECT で済んでいるので *require_auth* は
        偽にできる。
        """
        while head:
            if head[0].startswith(b"CONNECT "):
                if require_auth and not methods:  # 応答の途中には割り込めない
                    await self._challenge(writer)
                return
            if require_auth and not self._authorized(head):
                if not methods:
                    await self._challenge(writer)
                return
            if connect_authority is not None and not head_is_prepared:
                prepared, reason = _prepare_plain_head(head, connect_authority)
                if prepared is None:
                    self._report("connect_rejected",
                                 f"上流 proxy が非 443 の CONNECT を拒否した接続で、{reason}")
                    return
                head = prepared
            head_is_prepared = False
            if not self._approves(head):
                if not methods:
                    await self._refuse(writer)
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

    async def _read_plain_head(self, reader, status: bytes) -> list[bytes] | None:
        """CONNECT を断られた内側の最初の要求を読む。TLS や非 HTTP は記録して None。"""
        status_text = status.decode("ascii", "replace") if status else "不明"
        prefix = f"上流 proxy が非 443 の CONNECT を拒否しました（HTTP {status_text}）。"
        first = await reader.read(1)
        if not first:
            return None
        if first[0] == 0x16:
            self._report("connect_rejected", prefix + "TLS 接続は転送できません。")
            return None
        if not (ord("A") <= first[0] <= ord("Z")):
            self._report("connect_rejected",
                         prefix + "平文 HTTP 以外の要求は転送できません。")
            return None
        line = first + await reader.readline()
        if not line.endswith(b"\n"):
            self._report("connect_rejected", prefix + "平文 HTTP の要求を読めません。")
            return None
        head = [line]
        while True:
            more = await reader.readline()
            if not more:
                self._report("connect_rejected", prefix + "要求ヘッダが途中で切れました。")
                return None
            head.append(more)
            if more in (b"\r\n", b"\n"):
                return head

    async def _plain_after_reject(self, reader, writer, upstream, head, status: bytes) -> None:
        """CONNECT を断られた非 443 の宛先へ、平文 HTTP を絶対 URI にして転送し直す。"""
        authority = _connect_authority(head)  # 呼び出し元が port を読めたものだけを渡す
        await _send(writer, b"HTTP/1.1 200 Connection Established\r\n\r\n")
        first_head = await self._read_plain_head(reader, status)
        if first_head is None:
            return
        prepared, reason = _prepare_plain_head(first_head, authority)
        if prepared is None:
            status_text = status.decode("ascii", "replace") if status else "不明"
            self._report("connect_rejected",
                         f"上流 proxy が非 443 の CONNECT を拒否しました（HTTP {status_text}）。"
                         f"{reason}")
            return
        upstream.close()
        up_reader, new_upstream = await self._open_upstream()
        try:
            self._note("plain_http_fallback",
                       "上流 proxy が非 443 の CONNECT を拒否したため、平文 HTTP として転送します。")
            methods: deque = deque()
            await _first_done(
                self._requests(reader, writer, new_upstream, prepared, methods,
                               connect_authority=authority, require_auth=False,
                               head_is_prepared=True),
                self._responses(up_reader, writer, methods))
        finally:
            new_upstream.close()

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
        authority = _connect_authority(head)
        port = _connect_port(authority) if authority is not None else None
        if not status.startswith(b"2") and port is not None and port != 443:
            await self._plain_after_reject(reader, writer, upstream, head, status)
            return
        await _send(writer, b"".join(answer))
        if not status.startswith(b"2"):
            await _copy_body(up_reader, writer, *_framing(answer, None))
            return
        await _first_done(_copy(reader, upstream), _copy(up_reader, writer))


class SocksGate(ProxyRelay):
    """proxy を指定しない権限付きの検査で、承認した宛先へだけ直接つなぐ SOCKS5。

    TCP をそのまま通すので、対象が受ける要求は直接接続と同じ。127.0.0.1 だけで待ち受ける。
    """

    authenticates = False

    def __init__(self):
        self.approved = set()
        self.username = self.password = ""
        self._require_auth = False
        self._tasks: set = set()
        self._server = None
        self.url = ""

    async def start(self) -> None:
        await super().start()
        self.url = self.url.replace("http://", "socks5://")

    async def _handle(self, reader, writer) -> None:
        task = asyncio.current_task()
        self._tasks.add(task)
        upstream = None
        try:
            _, methods = await reader.readexactly(2)
            await reader.readexactly(methods)
            await _send(writer, b"\x05\x00")
            version, command, _, kind = await reader.readexactly(4)
            if kind == 3:
                host = (await reader.readexactly((await reader.readexactly(1))[0])).decode("ascii")
            elif kind in (1, 4):
                host = str(ipaddress.ip_address(await reader.readexactly(4 if kind == 1 else 16)))
            else:
                return
            port = int.from_bytes(await reader.readexactly(2), "big")
            if version != 5 or command != 1 or _host_key(host, port) not in self.approved:
                await _send(writer, b"\x05\x02\x00\x01" + bytes(6))
                return
            # Chromium は *.localhost と localhost. を loopback にする。OS の名前解決は知らないことがある。
            bare = host.rstrip(".")
            name = "localhost" if bare == "localhost" or bare.endswith(".localhost") else host
            try:
                up_reader, upstream = await asyncio.open_connection(name, port)
            except OSError:
                await _send(writer, b"\x05\x05\x00\x01" + bytes(6))
                return
            await _send(writer, b"\x05\x00\x00\x01" + bytes(6))
            await _first_done(_copy(reader, upstream), _copy(up_reader, writer))
        except asyncio.CancelledError:
            writer.transport.abort()
            raise
        except (OSError, ValueError, asyncio.IncompleteReadError):
            pass
        finally:
            self._tasks.discard(task)
            for side in (upstream, writer):
                if side is not None:
                    side.close()


async def start_proxy_relay(proxy: str, *, ca_cert: str = "", on_error=None,
                            allow_unauthenticated: bool = False) -> ProxyRelay | None:
    """中継を起動する HTTP(S) proxy を選ぶ。それ以外は None。

    既定ではユーザー名を持つ proxy だけを中継する。*allow_unauthenticated* を真にしたときは、
    資格情報を持たない HTTP(S) proxy も中継する（上流へは Proxy-Authorization を付けず、
    中継への認証も求めない）。上流に資格情報があるときは、この引数に関係なく認証を残す。
    """
    if not proxy:
        return None
    server, username, password = split_proxy_credentials(proxy)
    if urlsplit(server).scheme.lower() not in ("http", "https"):
        return None
    has_credentials = username is not None or password is not None
    if has_credentials:
        if not username:
            return None
    elif not allow_unauthenticated:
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
