"""
Manual crawl recorder.

Opens a visible Chromium session, lets the operator browse naturally, and
records visited URLs, form structure, simple input/click steps, and cookies.
The saved JSON can be fed back into the normal scanner as seed URLs.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
import secrets
import struct
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from wscan import url_scope
from wscan.browser import _goto_with_error_page, _playwright_proxy_options
from wscan.mfa import seconds_until_next_window
from wscan.proxy_relay import start_proxy_relay
from wscan.totp import generate_totp, resolve_totp_secret
from wscan.url_normalize import normalize_proxy_server


_TOTP_MIN_REMAINING_SECONDS = 3


@dataclass
class ManualCrawlSeed:
    urls: list[str] = field(default_factory=list)
    cookies: list[dict] = field(default_factory=list)
    forms_by_url: dict[str, list[dict]] = field(default_factory=dict)
    steps: list[dict] = field(default_factory=list)
    # 起動時リダイレクト（http→https 等・同一ホスト）後の実効 start origin。engine が
    # scope（access/target）へ反映して、scheme 差で seed が全滅するのを防ぐ。
    effective_origin: str = ""


def _origin_tuple(u: str):
    """(scheme, host, 実効ポート) を返す。既定ポートを正規化し scheme を含める。

    正典は ``url_scope.origin_tuple``（IDNA 正規化・既定ポート補完）。Chromium は page.url の
    IDN ホストを Punycode（ASCII）へ正規化するため、Unicode のまま比較すると同一サイトの
    遷移/request/snapshot/cookie が全て cross-origin 扱いになる。
    """
    return url_scope.origin_tuple(u)


def _same_origin(url: str, origin: str) -> bool:
    """同一 origin か（scheme+host+実効ポートで判定・``url_scope.same_origin`` へ委譲）。

    netloc だけの比較は (1) scheme を無視して http↔https を同一視し（cross-origin の SSO/決済
    popup の URL を same-origin と誤判定して記録し得る）、(2) 明示ポートと既定ポート
    （app.test と app.test:443）を別 origin 扱いして記録を取りこぼす。両方を正す。
    """
    return url_scope.same_origin(url, origin)


def _cookie_host_matches(cookie_domain: str, host: str) -> bool:
    """cookie の domain が target host のものか（純粋）。

    先頭ドットを除いて完全一致、または host がその domain のサブドメインなら True。
    別サイト（IdP 等）の cookie を除外するために使う。空は False。
    """
    return url_scope.host_matches(host, cookie_domain)


def _matches_scope(url: str, scopes: list[str]) -> bool:
    """URL がいずれかの scope（full URL / パス系 / ホスト系）に含まれるか。

    ホスト系 scope（``auth.example.com`` 等）を許すのが engine 側 scope 判定との意図的な差で、
    monitor の allowed_target_hosts と同じホスト許可判定を共有する。
    """
    return url_scope.url_matches_any_scope(url, scopes, host_scope=True)



def _unique_urls(values: list[str], origin: str = "", allowed_scopes: list[str] | None = None) -> list[str]:
    seen: set[str] = set()
    urls: list[str] = []
    allowed_scopes = allowed_scopes or []
    for raw in values:
        url = _strip_in_page_anchor(str(raw or "").strip())
        if not url.startswith(("http://", "https://")):
            continue
        if origin and not _same_origin(url, origin) and not _matches_scope(url, allowed_scopes):
            continue
        if url in seen:
            continue
        seen.add(url)
        urls.append(url)
    return urls


def load_manual_crawl_seed(
    path: str,
    same_origin_as: str = "",
    allowed_scopes: list[str] | None = None,
) -> ManualCrawlSeed:
    """Load a saved manual crawl JSON file and normalize seed URLs."""
    from .textio import read_text_resilient
    data = json.loads(read_text_resilient(path))
    if not isinstance(data, dict):
        raise ValueError("manual crawl file must be a JSON object")

    raw_urls: list[str] = []
    raw_urls.extend(data.get("seed_urls") or [])
    raw_urls.extend(data.get("urls") or [])
    for event in data.get("events") or []:
        if isinstance(event, dict) and event.get("url"):
            raw_urls.append(event["url"])

    # 取込時に許可・検証済みのスコープ（import_scopes）も合算する。これが無いと
    # クロスホストの許可 URL（SSO/コールバック等）が再読込時の同一オリジン
    # 正規化で落ちてしまう（build_seed_payload が書き出す）。
    scopes = list(allowed_scopes or []) + [
        str(s) for s in (data.get("import_scopes") or [])
    ]

    # 起動時リダイレクト（http→https 等・同一ホスト）後の実効 origin を保存してあるので、
    # 同一ホストなら caller の same_origin_as より優先する。これをしないと、target が http の
    # まま保存が https のとき、厳密 origin 判定で全 seed が scheme 差で落ちる。
    # 別ホストへは昇格しない（host 一致を条件にする）。ただし primary（same_origin_as）だけでなく
    # **明示設定された追加ターゲット/アクセス scope のホスト**とも突き合わせる。副 target が
    # https へリダイレクトすると saved_start が primary と別ホストになり、従来は落として
    # 副 target が丸ごと未スキャンになっていた（追加ターゲットのリダイレクト追従）。
    effective_origin = same_origin_as
    saved_start = str(data.get("start_url") or "")
    if saved_start.startswith(("http://", "https://")):
        _configured_hosts = {
            _origin_tuple(s)[1] for s in ([same_origin_as] + scopes) if s
        }
        _configured_hosts.discard("")
        if not same_origin_as or _origin_tuple(saved_start)[1] in _configured_hosts:
            effective_origin = saved_start

    return ManualCrawlSeed(
        urls=_unique_urls(raw_urls, effective_origin, scopes),
        cookies=data.get("cookies") or [],
        forms_by_url=data.get("forms_by_url") or {},
        steps=data.get("steps") or [],
        # caller と scheme だけ違う（同一ホスト）実効 origin を engine へ伝える。
        effective_origin=(
            effective_origin if effective_origin and effective_origin != same_origin_as else ""
        ),
    )


def _strip_in_page_anchor(url: str) -> str:
    """ページ内アンカー（``#section`` 等）のみ除去し、SPA ハッシュルートは保持する。

    ``https://app/#/admin`` のような hash ルーティングや DOM XSS 対象は、``#`` 以降を
    捨てると別ページ（``https://app/``）になってしまうため落とさない。``/`` や ``!`` を
    含む（=ルート風の）フラグメントは保持し、単純なアンカーだけ除去する
    （判定は ``url_scope.is_route_fragment`` が正典）。
    """
    head, sep, frag = url.partition("#")
    if not sep or not frag:
        return head
    return url if url_scope.is_route_fragment(frag) else head


def parse_url_list(text: str | list[str]) -> list[str]:
    """貼り付けテキスト or リストから http(s) URL を抽出して順序保持で返す。

    改行・空白・カンマ区切りのいずれにも対応。サーバ/ヘッドレス環境では
    可視ブラウザを操作できないため、利用者が手元のブラウザで控えた URL を
    そのまま貼り付けてシード化できるようにする。
    """
    if isinstance(text, str):
        tokens = re.split(r"[\s,]+", text)
    else:
        tokens: list[str] = []
        for item in text or []:
            tokens.extend(re.split(r"[\s,]+", str(item or "")))
    seen: set[str] = set()
    urls: list[str] = []
    for tok in tokens:
        url = _strip_in_page_anchor(tok.strip())
        if not url.startswith(("http://", "https://")):
            continue
        if url in seen:
            continue
        seen.add(url)
        urls.append(url)
    return urls


def build_seed_payload(
    start_url: str,
    urls: list[str],
    *,
    cookies: list[dict] | None = None,
    allowed_scopes: list[str] | None = None,
) -> dict:
    """手入力の URL リストから ``save()`` と同形式のシード JSON を構築する（純粋関数）。

    通常スキャンの ``load_manual_crawl_seed`` がそのまま読める構造を返す。
    可視ブラウザの記録（events/steps/forms）は持たないが、``seed_urls`` を
    巡回起点として供給できる。

    ``allowed_scopes`` を渡すと start_url と異なるオリジンでも許可スコープ内なら
    seed に残す（複数の許可ホストにまたがる SSO/コールバック URL を落とさない）。
    """
    now = time.time()
    normalized = (
        _unique_urls(urls, start_url, allowed_scopes) if start_url
        else _unique_urls(urls, "", allowed_scopes)
    )
    return {
        "version": 1,
        "source": "manual_url_import",
        "start_url": start_url,
        "started_at": now,
        "stopped_at": now,
        "seed_urls": normalized,
        "urls": list(urls),
        # 再読込時にクロスホストの許可 URL を落とさないよう、許可スコープを残す。
        "import_scopes": [str(s) for s in (allowed_scopes or [])],
        "events": [{"type": "url", "source": "import", "url": u, "ts": now} for u in normalized],
        "steps": [],
        "forms_by_url": {},
        "cookies": cookies or [],
    }


def save_seed_payload(output_path: str, payload: dict) -> Path:
    """シード JSON をファイルへ書き出してパスを返す。"""
    output = Path(output_path or "flows/manual_crawl.json")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return output


# ── 遠隔操作（スクリーンキャスト）の入力正規化（純粋関数） ─────────────────
# ダッシュボードから届く生の入力イベントを検証・正規化する。座標は表示画像に
# 対する 0..1 の正規化値（nx, ny）で受け取り、ここでビューポート実座標へ変換
# できる形に整える。ブラウザ→サーバ間の untrusted 入力なので種類とキーを白
# リストで絞る。
_ALLOWED_KEYS = frozenset(
    {
        "Enter",
        "Backspace",
        "Tab",
        "Delete",
        "Escape",
        "ArrowUp",
        "ArrowDown",
        "ArrowLeft",
        "ArrowRight",
        "Home",
        "End",
        "PageUp",
        "PageDown",
    }
)
_ALLOWED_BUTTONS = frozenset({"left", "right", "middle"})


def _clamp01(value) -> float:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return 0.0
    if f < 0.0:
        return 0.0
    if f > 1.0:
        return 1.0
    return f


def coerce_input_event(ev: dict) -> dict | None:
    """遠隔操作イベントを検証して正規化する。不正なら ``None``。

    返す dict は ``type`` を持ち、種類ごとに以下を含む:
    - ``click`` / ``move`` … ``nx``,``ny``（0..1）、click は ``button``。
    - ``scroll``            … ``dy``（ピクセル、範囲制限）。
    - ``text``             … ``text``（長さ制限）。
    - ``key``              … ``key``（白リスト）。
    - ``navigate``         … ``url``（http(s) のみ）。
    - ``refresh``          … 今の画面を送り直す（利用者の操作ではない）。
    """
    if not isinstance(ev, dict):
        return None
    etype = str(ev.get("type") or "").lower()
    if etype in ("click", "move"):
        out = {"type": etype, "nx": _clamp01(ev.get("nx")), "ny": _clamp01(ev.get("ny"))}
        if etype == "click":
            btn = str(ev.get("button") or "left").lower()
            out["button"] = btn if btn in _ALLOWED_BUTTONS else "left"
        return out
    if etype == "scroll":
        try:
            dy = float(ev.get("dy") or 0.0)
        except (TypeError, ValueError):
            return None
        dy = max(-2000.0, min(2000.0, dy))
        return {"type": "scroll", "dy": dy}
    if etype == "text":
        text = str(ev.get("text") or "")
        if not text:
            return None
        return {"type": "text", "text": text[:500]}
    if etype == "key":
        key = str(ev.get("key") or "")
        if key not in _ALLOWED_KEYS:
            return None
        return {"type": "key", "key": key}
    if etype == "navigate":
        url = str(ev.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            return None
        return {"type": "navigate", "url": url}
    if etype == "refresh":
        return {"type": "refresh"}
    return None


def scale_point(nx: float, ny: float, width: int, height: int) -> tuple[float, float]:
    """正規化座標（0..1）をビューポート実座標へ変換する（純粋関数）。"""
    return (_clamp01(nx) * width, _clamp01(ny) * height)


# ── 遠隔ブラウザの放置自動停止（純粋判定＋監視タイマー） ─────────────────────
REMOTE_DISCONNECT_GRACE_SECONDS = 30.0
REMOTE_IDLE_TIMEOUT_SECONDS = 900.0
AUTO_STOP_REASON_MESSAGES: dict[str, str] = {
    "ws_disconnected": (
        "すべての接続が切れて30秒経過したため、遠隔ブラウザを自動停止し記録を保存しました。"
    ),
    "idle_timeout": (
        "最後の操作から15分経過したため、遠隔ブラウザを自動停止し記録を保存しました。"
    ),
}


AUTO_STOP_SAVE_FAILED_MESSAGE = "遠隔ブラウザを自動停止しましたが、記録の保存に失敗しました。"


def evaluate_remote_auto_stop(
    *,
    running: bool,
    streaming: bool,
    now: float,
    last_activity_at: float,
    disconnected_at: float | None,
    disconnect_grace: float = REMOTE_DISCONNECT_GRACE_SECONDS,
    idle_timeout: float = REMOTE_IDLE_TIMEOUT_SECONDS,
) -> tuple[str | None, float | None]:
    """遠隔ブラウザの自動停止要否と次回確認までの待ち秒数を返す（純粋関数）。

    可視ブラウザ（``streaming=False``）や停止済みセッションは対象外として ``(None, None)`` を返す。
    """
    if not running or not streaming:
        return (None, None)
    idle_remaining = (last_activity_at + idle_timeout) - now
    if idle_remaining <= 0.0:
        return ("idle_timeout", 0.0)
    if disconnected_at is not None:
        disc_remaining = (disconnected_at + disconnect_grace) - now
        if disc_remaining <= 0.0:
            return ("ws_disconnected", 0.0)
        return (None, min(idle_remaining, disc_remaining))
    return (None, idle_remaining)


class RemoteBrowserWatchdog:
    """遠隔ブラウザ（``stream=True``）の放置・全 WS 切断を監視して安全に自動停止する。

    検査本体や可視ブラウザ（``stream=False``）の手動巡回には一切触れない。
    """

    def __init__(
        self,
        *,
        on_auto_stop=None,
        clock=time.monotonic,
        disconnect_grace: float = REMOTE_DISCONNECT_GRACE_SECONDS,
        idle_timeout: float = REMOTE_IDLE_TIMEOUT_SECONDS,
    ) -> None:
        self._on_auto_stop = on_auto_stop
        self.clock = clock
        self.disconnect_grace = float(disconnect_grace)
        self.idle_timeout = float(idle_timeout)
        self._session: Any = None
        self._last_activity_at: float = 0.0
        self._disconnected_at: float | None = None
        self._timer_handle: asyncio.TimerHandle | None = None
        self._stop_tasks: set[asyncio.Task] = set()
        self._stop_lock = asyncio.Lock()

    def _cancel_timer(self) -> None:
        if self._timer_handle is not None:
            try:
                self._timer_handle.cancel()
            except Exception:
                pass
            self._timer_handle = None

    def _reschedule(self) -> None:
        self._cancel_timer()
        session = self._session
        if session is None or not getattr(session, "running", False) or not getattr(session, "streaming", False):
            return
        reason, delay = evaluate_remote_auto_stop(
            running=bool(session.running),
            streaming=bool(session.streaming),
            now=float(self.clock()),
            last_activity_at=self._last_activity_at,
            disconnected_at=self._disconnected_at,
            disconnect_grace=self.disconnect_grace,
            idle_timeout=self.idle_timeout,
        )
        wait_seconds = 0.0 if reason is not None else (delay if delay is not None else None)
        if wait_seconds is None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._timer_handle = loop.call_later(max(0.0, wait_seconds), self._on_timer_fired)

    def _on_timer_fired(self) -> None:
        self._timer_handle = None
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(self.check_and_stop())
        self._stop_tasks.add(task)
        task.add_done_callback(self._stop_tasks.discard)

    def on_start(self, session: Any, *, client_count: int) -> None:
        """手動巡回開始時に監視対象を登録する。可視ブラウザは対象外。"""
        self._cancel_timer()
        if session is None or not getattr(session, "running", False) or not getattr(session, "streaming", False):
            self._session = None
            self._disconnected_at = None
            return
        now = float(self.clock())
        self._session = session
        self._last_activity_at = now
        self._disconnected_at = now if client_count <= 0 else None
        self._reschedule()

    def on_activity(self, session: Any) -> None:
        """遠隔ブラウザへの有効な操作を受けたら無操作タイマーを延長する。"""
        if (
            session is None
            or session is not self._session
            or not getattr(session, "running", False)
            or not getattr(session, "streaming", False)
        ):
            return
        self._last_activity_at = float(self.clock())
        self._reschedule()

    def on_clients_changed(self, client_count: int) -> None:
        """WebSocket 接続数の変化に応じて 30 秒猶予を開始・取消する。"""
        session = self._session
        if session is None or not getattr(session, "running", False) or not getattr(session, "streaming", False):
            return
        if client_count <= 0:
            if self._disconnected_at is None:
                self._disconnected_at = float(self.clock())
                self._reschedule()
        else:
            if self._disconnected_at is not None:
                self._disconnected_at = None
                self._reschedule()

    async def stop_session(self, session: Any, *, reason: str = "manual") -> bool:
        """セッションを排他的に停止し、記録保存と停止理由の記録を行う（二重停止に安全）。"""
        if session is None:
            return False
        async with self._stop_lock:
            if session is self._session:
                self._cancel_timer()
            if not getattr(session, "running", False):
                if session is self._session:
                    self._session = None
                    self._disconnected_at = None
                return False
            try:
                await session.stop()
                session.stop_reason_message = AUTO_STOP_REASON_MESSAGES.get(reason, "")
            finally:
                session.stop_reason = reason
                if session is self._session:
                    self._session = None
                    self._disconnected_at = None
            return True

    async def check_and_stop(self) -> str | None:
        """現在時刻で自動停止条件を判定し、期限超過なら停止して通知する。"""
        session = self._session
        if session is None or not getattr(session, "running", False) or not getattr(session, "streaming", False):
            self._cancel_timer()
            self._session = None
            self._disconnected_at = None
            return None
        reason, _delay = evaluate_remote_auto_stop(
            running=bool(session.running),
            streaming=bool(session.streaming),
            now=float(self.clock()),
            last_activity_at=self._last_activity_at,
            disconnected_at=self._disconnected_at,
            disconnect_grace=self.disconnect_grace,
            idle_timeout=self.idle_timeout,
        )
        if reason is None:
            self._reschedule()
            return None
        try:
            stopped = await self.stop_session(session, reason=reason)
        except Exception as exc:
            session.last_error = f"manual crawl save failed: {type(exc).__name__}"
            session.stop_reason_message = AUTO_STOP_SAVE_FAILED_MESSAGE
            stopped = True
        if stopped and self._on_auto_stop is not None:
            await self._on_auto_stop(session, reason, getattr(session, "stop_reason_message", ""))
        return reason if stopped else None


def pick_active_page(pages: list[Any], closed_page: Any) -> Any | None:
    """閉じたページを除く最後のページを、次のアクティブページとして返す。"""
    remaining = [page for page in pages if page is not closed_page]
    return remaining[-1] if remaining else None


# ── 遠隔画面の描画確定待ち（空フレーム抑止・純粋関数） ─────────────────────
# 遷移直後の Chromium は描画前の真っ白なフレームを screencast で送る。screencast は
# 画面変化時にしかフレームを送らないため、そのフレームが次の描画まで（描画が止まれば
# 無期限に）ダッシュボードに残る。新しい document の開始から描画確定までのフレームは
# 保留し、縮小サムネイル（PNG）で空白か判定して、描画を確認したら新しい画面を送る。
# 判定は有界回数で打ち切り、本当に空白のページも最後は表示する（凍結させない）。
_PAINT_SETTLE_DELAYS = (0.1, 0.2, 0.4, 0.8, 1.5)
_BLANK_THUMB_SCALE = 0.1
_BLANK_TOLERANCE = 2
_BLANK_MAX_PIXELS = 1_000_000
_CAPTURE_TIMEOUT = 2.0
_PAINT_LIFECYCLE_EVENTS = frozenset(
    {
        "firstPaint",
        "firstContentfulPaint",
        "firstImagePaint",
        "firstMeaningfulPaintCandidate",
        "firstMeaningfulPaint",
    }
)
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PNG_CHANNELS = {0: 1, 2: 3, 4: 2, 6: 4}


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    return b if pb <= pc else c


def png_is_blank(png: bytes, tolerance: int = _BLANK_TOLERANCE) -> bool | None:
    """PNG 画像が単色（＝描画前の空フレーム）かを判定する（純粋関数・標準ライブラリのみ）。

    各色チャネルの最大値と最小値の差がすべて ``tolerance`` 以下なら ``True``。
    1 画素でも差があれば ``False``。PNG として解釈できない・未対応形式（8bit 以外、
    パレット、インターレース）・過大サイズは判定不能として ``None`` を返す
    （呼び出し側は判定不能を「空白ではない」として扱い、画面を止めない）。
    alpha チャネルは無視する（スクリーンショットは不透明）。
    """
    try:
        if (not isinstance(png, (bytes, bytearray)) or not png.startswith(_PNG_SIGNATURE)
                or len(png) > _BLANK_MAX_PIXELS * 5):
            return None
        pos = len(_PNG_SIGNATURE)
        header = None
        idat = bytearray()
        while pos + 8 <= len(png):
            length, ctype = struct.unpack(">I4s", png[pos:pos + 8])
            chunk = png[pos + 8:pos + 8 + length]
            if len(chunk) != length:
                return None
            pos += 12 + length
            if ctype == b"IHDR":
                header = struct.unpack(">IIBBBBB", chunk[:13])
            elif ctype == b"IDAT":
                idat.extend(chunk)
            elif ctype == b"IEND":
                break
        if header is None or not idat:
            return None
        width, height, depth, color_type, compression, filtering, interlace = header
        channels = _PNG_CHANNELS.get(color_type)
        if depth != 8 or channels is None or (compression, filtering, interlace) != (0, 0, 0):
            return None
        if width <= 0 or height <= 0 or width * height > _BLANK_MAX_PIXELS:
            return None
        color_channels = channels - 1 if color_type in (4, 6) else channels
        stride = width * channels
        expected = (stride + 1) * height
        decoder = zlib.decompressobj()
        raw = decoder.decompress(bytes(idat), expected + 1)
        if len(raw) != expected or not decoder.eof:
            return None
        lo = [255] * color_channels
        hi = [0] * color_channels
        prev = bytearray(stride)
        for y in range(height):
            base = y * (stride + 1)
            ftype = raw[base]
            line = bytearray(raw[base + 1:base + 1 + stride])
            if ftype == 1:
                for i in range(channels, stride):
                    line[i] = (line[i] + line[i - channels]) & 0xFF
            elif ftype == 2:
                for i in range(stride):
                    line[i] = (line[i] + prev[i]) & 0xFF
            elif ftype == 3:
                for i in range(stride):
                    left = line[i - channels] if i >= channels else 0
                    line[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF
            elif ftype == 4:
                for i in range(stride):
                    left = line[i - channels] if i >= channels else 0
                    upleft = prev[i - channels] if i >= channels else 0
                    line[i] = (line[i] + _paeth(left, prev[i], upleft)) & 0xFF
            elif ftype != 0:
                return None
            for c in range(color_channels):
                values = line[c::channels]
                lo[c] = min(lo[c], min(values))
                hi[c] = max(hi[c], max(values))
                if hi[c] - lo[c] > tolerance:
                    return False
            prev = line
        return True
    except Exception:
        return None


def decide_settle_action(blank: bool | None, attempt: int, max_attempts: int) -> str:
    """保留中フレームの扱いを決める（純粋関数）。

    - ``"forward"``  … 描画を確認（空白でない）または判定不能。最新画面を送る。
    - ``"retry"``    … まだ空白。残り試行があるので待って再判定する。
    - ``"fallback"`` … 空白のまま試行上限。保留を解いて最新フレームを送る（凍結防止）。
    """
    if blank is not True:
        return "forward"
    if attempt + 1 < max_attempts:
        return "retry"
    return "fallback"


def classify_lifecycle_event(
    params: dict, main_frame_id: str | None, loader_id: str | None = None
) -> str | None:
    """CDP ``Page.lifecycleEvent`` をメインフレームの遷移開始/描画に分類する（純粋関数）。

    メインフレームの ``init``（新しい document の開始）は ``"navigation"``、
    描画系イベント（firstPaint 等）は ``"paint"``。iframe・未知のメインフレーム・
    その他のイベントは ``None``（保留判定に使わない）。``loader_id`` を渡すと、
    別 document（遷移前のページ）の遅れて届いた描画通知も ``None`` にする。
    """
    if not main_frame_id or not isinstance(params, dict):
        return None
    if params.get("frameId") != main_frame_id:
        return None
    name = params.get("name")
    if name == "init":
        return "navigation"
    if name in _PAINT_LIFECYCLE_EVENTS:
        if loader_id and params.get("loaderId") and params.get("loaderId") != loader_id:
            return None
        return "paint"
    return None


def classify_frame_navigated(
    params: Any, main_frame_id: str | None, loader_id: str | None
) -> str | None:
    """CDP ``Page.frameNavigated`` を保留開始の要否に分類する（純粋関数）。

    - ``"swap"``       … 親無しフレームの ID が変わった（process swap / 初回確定）。ID を取り直す。
    - ``"navigation"`` … 同じメインフレームの新しい document（loader が変わった）。
      lifecycle 通知が使えないときの遷移検知の代替。
    - ``None``         … iframe・同一 document の重複通知など。保留しない。
    """
    frame = params.get("frame") if isinstance(params, dict) else None
    if not isinstance(frame, dict) or frame.get("parentId"):
        return None
    frame_id = frame.get("id")
    if not frame_id:
        return None
    if str(frame_id) != main_frame_id:
        return "swap"
    new_loader = frame.get("loaderId")
    if new_loader and new_loader != loader_id:
        return "navigation"
    return None


def classify_screencast_frame(same_cdp: bool, epoch: Any, current_epoch: Any) -> str:
    """受信フレームの扱いを決める（純粋関数）。``epoch`` は (gen, loader, settling)。

    - ``"drop"`` … 別 CDP・受信後に document/保留状態が変わった古いフレーム。
    - ``"hold"`` … 保留中の現 document のフレーム。送らず撮り直し失敗時の代替として保持。
    - ``"emit"`` … 通常配信。
    """
    if not same_cdp or epoch != current_epoch:
        return "drop"
    return "hold" if epoch[2] else "emit"


def thumbnail_clip(metrics: Any, default_width: int, default_height: int,
                   scale: float = _BLANK_THUMB_SCALE) -> dict:
    """空白判定用サムネイルの clip を、現在の表示領域から作る（純粋関数）。

    clip はページ座標なので、スクロール中は ``cssVisualViewport`` の pageX/pageY を
    使わないと先頭（未表示部分）を撮って誤判定する。値が無い/不正なら既定ビューポート。
    """
    vv = metrics.get("cssVisualViewport") if isinstance(metrics, dict) else None
    vv = vv if isinstance(vv, dict) else {}

    def _num(value, default, positive=False):
        try:
            f = float(value)
        except (TypeError, ValueError):
            return float(default)
        if f != f or f in (float("inf"), float("-inf")) or f < 0 or (positive and f <= 0):
            return float(default)
        return f

    return {
        "x": _num(vv.get("pageX"), 0),
        "y": _num(vv.get("pageY"), 0),
        "width": _num(vv.get("clientWidth"), default_width, positive=True),
        "height": _num(vv.get("clientHeight"), default_height, positive=True),
        "scale": scale,
    }


class ManualCrawlSession:
    """Stateful visible-browser recorder used by CLI and dashboard APIs."""

    def __init__(self, observation_pipeline=None) -> None:
        from .browser_session import BrowserSession
        self.browser_session = BrowserSession(actor="human", mode="inspection")
        self.start_url = ""
        # 遅延 origin 昇格を採用してよい唯一のページ（起動時ナビゲーションのページ）。
        self._origin_page = None
        self.output_path = ""
        self.headless = False
        self.proxy = ""
        self.started_at = 0.0
        self.stopped_at = 0.0
        self.running = False
        self.urls: list[str] = []
        self.events: list[dict[str, Any]] = []
        self.steps: list[dict[str, Any]] = []
        self.forms_by_url: dict[str, list[dict]] = {}
        self.cookies: list[dict] = []
        self.last_error = ""
        self.stop_reason = ""
        self.stop_reason_message = ""
        self.saved = False
        self.save_failed = False
        self.start_failed = False
        self.observation_pipeline = observation_pipeline
        self._obs_seq: int = 0

        self._pw = None
        self._proxy_relay = None
        self._browser = None
        self._context = None
        self._page = None
        self._lock = asyncio.Lock()
        # start と stop を直列にする。起動の途中で停止すると、停止後にブラウザが残るため。
        self._lifecycle = asyncio.Lock()
        self._refresh_pending = False
        self._snapshot_tasks: set[asyncio.Task] = set()
        self._page_tasks: set[asyncio.Task] = set()
        self._bound_pages: list[Any] = []
        self._fill_fn = ""
        self._click_fn = ""
        self._recorder_script = ""

        # TOTP はメモリ上だけに保持し、status/save/log には含めない。
        self.totp_uri = ""
        self.totp_secret = ""
        self.totp_qr = ""
        self.totp_digits = 6
        self.totp_period = 30
        self.totp_algorithm = "SHA1"
        self.last_mfa_selector = ""

        # 遠隔操作（スクリーンキャスト）用。
        self.streaming = False
        self.view_width = 1280
        self.view_height = 800
        self._cdp = None
        self._frame_callback = None
        self._frame_tasks: set[asyncio.Task] = set()
        # 描画確定待ち（空フレーム抑止）用。
        self._main_frame_id: str | None = None
        self._settling = False
        self._settle_cdp = None
        self._settle_task: asyncio.Task | None = None
        self._settle_gen = 0
        self._settle_finishing = False
        self._loader_id: str | None = None
        self._paint_event: asyncio.Event | None = None
        # 保留中に受けた直近フレーム（撮り直し失敗時のフォールバック）。
        self._held_frame: str = ""

    async def start(self, *args, **kwargs) -> dict:
        """記録セッションを開始する。起動途中のどの例外でも資格情報とブラウザを解放する。

        Playwright 未導入・proxy 正規化・_bind_page 失敗等、ブラウザ生成の前後を問わず失敗すると
        TOTP secret が残り、running=True のまま以降の start を塞ぐことがあった。
        実行中セッションは片付けないよう、running 判定だけは cleanup 対象の外で先に行う。
        """
        async with self._lifecycle:
            if self.running:
                raise RuntimeError("manual crawl session is already running")
            self.start_failed = False
            try:
                return await self._start_impl(*args, **kwargs)
            except BaseException:
                try:
                    await self._cleanup_browser()  # TOTP 資格情報の消去も含む
                finally:
                    self.running = False
                    self.streaming = False
                    self.start_failed = True
                raise

    async def _start_impl(
        self,
        start_url: str,
        output_path: str,
        headless: bool = False,
        proxy: str = "",
        stream: bool = False,
        frame_callback=None,
        totp_uri: str = "",
        totp_secret: str = "",
        totp_qr: str = "",
        totp_digits: int = 6,
        totp_period: int = 30,
        totp_algorithm: str = "SHA1",
    ) -> dict:
        if self.running:
            raise RuntimeError("manual crawl session is already running")
        if not start_url.startswith(("http://", "https://")):
            raise ValueError("start_url must begin with http:// or https://")

        # 遠隔操作モードでは、サーバ側のヘッドレス Chromium の画面を CDP
        # スクリーンキャストでダッシュボードへ配信し、座標入力を返して操作する。
        # 可視ウィンドウは不要なので headless を強制する。
        if stream:
            headless = True
        self.streaming = bool(stream)
        self._frame_callback = frame_callback if stream else None
        self.totp_uri = str(totp_uri or "")
        self.totp_secret = str(totp_secret or "")
        self.totp_qr = str(totp_qr or "")
        self.totp_digits = totp_digits
        self.totp_period = totp_period
        self.totp_algorithm = str(totp_algorithm or "SHA1").upper()
        self.last_mfa_selector = ""

        try:
            from playwright.async_api import async_playwright
        except ImportError as exc:
            raise RuntimeError(
                "Playwright がインストールされていません。`pip install playwright` "
                "の後に `playwright install chromium` を実行してください。"
            ) from exc

        from .browser_session import BrowserSession
        self.browser_session = BrowserSession(
            actor="human", mode="inspection", engine="chromium",
            engine_capabilities=frozenset({"navigate", "click", "fill", "observe", "pause", "handoff", "resume", "cdp", "screencast"}),
            scope={"start_url": start_url},
        )
        self.browser_session.activate()
        self.start_url = start_url
        self.output_path = output_path
        self.headless = headless
        # 空白のみ/scheme 欠落/不正値を正規化（launch の "Invalid URL" 回避）。
        self.proxy = proxy = normalize_proxy_server(proxy)
        self.started_at = time.time()
        self.stopped_at = 0.0
        self.stop_reason = ""
        self.stop_reason_message = ""
        self.saved = False
        self.save_failed = False
        self.running = True
        self.urls = []
        self.events = []
        self.steps = [{"action": "navigate", "url": start_url, "ts": self.started_at}]
        self.forms_by_url = {}
        self.cookies = []
        self.last_error = ""

        try:
            self._pw = await async_playwright().start()
            launch_kwargs: dict[str, Any] = {"headless": headless}
            self._proxy_relay = await start_proxy_relay(proxy)
            proxy_opt = _playwright_proxy_options(self._proxy_relay.url if self._proxy_relay else proxy)
            if proxy_opt:
                launch_kwargs["proxy"] = proxy_opt
            try:
                self._browser = await self._pw.chromium.launch(**launch_kwargs)
            except Exception as exc:
                msg = str(exc)
                if "Executable doesn't exist" in msg or "playwright install" in msg.lower():
                    raise RuntimeError(
                        "Chromium ブラウザが見つかりません。ターミナルで "
                        "`playwright install chromium` を実行してから再度お試しください。"
                    ) from exc
                raise
            context_kwargs: dict[str, Any] = {"ignore_https_errors": True}
            if proxy_opt:
                context_kwargs["proxy"] = proxy_opt
            if stream:
                context_kwargs["viewport"] = {
                    "width": self.view_width,
                    "height": self.view_height,
                }
            self._context = await self._browser.new_context(**context_kwargs)
            self._page = await self._context.new_page()
        except Exception:
            await self._cleanup_browser()
            self.running = False
            raise

        token = secrets.token_hex(12)
        self._fill_fn = f"__wscan_manual_fill_{token}__"
        self._click_fn = f"__wscan_manual_click_{token}__"
        guard = f"__wscan_manual_bound_{token}__"
        # target=_blank のリンククリックは同一タブ化して screencast 1 枚に収める（追従も容易）。
        # window.open は上書きしない: 偽の window を返すと w.closed/w.postMessage を使うアプリや
        # OAuth ポップアップが壊れる。真の popup として開かせ、context.on("page") 追従で拾う。
        # target=_blank のリンクだけ同一タブ化する。名前付きターゲット（<a target="preview"> が
        # 名前付き iframe/window を指す等）はアプリの意図した browsing context なので触らない。
        same_tab_script = """
              document.addEventListener('click', (e) => {
                const link = e.target && e.target.closest ? e.target.closest('a[target]') : null;
                if (link && (link.getAttribute('target') || '').toLowerCase() === '_blank') {
                  link.setAttribute('target', '_self');
                }
              }, true);
        """ if stream else ""
        self._recorder_script = f"""
            (() => {{
              if (window['{guard}']) return;
              window['{guard}'] = true;
              {same_tab_script}
              const cssPath = (el) => {{
                if (!el || !el.tagName) return '';
                if (el.id) return '#' + CSS.escape(el.id);
                if (el.name) return el.tagName.toLowerCase() + '[name="' + CSS.escape(el.name) + '"]';
                const parts = [];
                while (el && el.nodeType === 1 && parts.length < 4) {{
                  let part = el.tagName.toLowerCase();
                  if (el.classList && el.classList.length) part += '.' + Array.from(el.classList).slice(0,2).map(CSS.escape).join('.');
                  parts.unshift(part);
                  el = el.parentElement;
                }}
                return parts.join(' > ');
              }};
              document.addEventListener('change', (e) => {{
                const el = e.target;
                if (!el || !['INPUT','TEXTAREA','SELECT'].includes(el.tagName)) return;
                window['{self._fill_fn}']({{
                  selector: cssPath(el),
                  name: el.name || '',
                  type: el.type || el.tagName.toLowerCase(),
                  url: location.href
                }});
              }}, true);
              document.addEventListener('click', (e) => {{
                const el = e.target && e.target.closest ? e.target.closest('a,button,input[type=submit],input[type=button]') : null;
                if (!el) return;
                window['{self._click_fn}']({{
                  selector: cssPath(el),
                  text: (el.innerText || el.value || '').slice(0,120),
                  href: el.href || '',
                  url: location.href
                }});
              }}, true);
            }})();
            """
        await self._bind_page(self._page)
        self._context.on("page", self._on_new_page)

        # goto は待たない: ナビゲーションが終わるまでブロックすると
        # 重いSPAや遅いサイトで API がタイムアウトしてしまうため、
        # バックグラウンドで実行する。ユーザは既に開いているブラウザ
        # 画面で操作できる。
        initial_page = self._page
        self._origin_page = initial_page

        async def _initial_goto() -> None:
            try:
                await _goto_with_error_page(initial_page, start_url, wait_until="commit", timeout=15_000)
                # 起動時の**同一ホストの正規リダイレクト**（http→https 等のスキーム/ポート変更）だけを
                # 記録基準に採用する。これをしないと start_url が旧 origin に固定され、以降の
                # snapshot/forms/requests や手入力 URL が軒並み out-of-scope になり artifact が空になる。
                # 一方、保護 URL が即座に cross-origin の IdP へリダイレクトするケースで IdP を記録
                # origin に昇格させると、IdP の URL(OAuth パラメータ含む)や cookie を取り込んでしまう。
                # そのため **ホストが変わるリダイレクトは採用しない**。
                landed = initial_page.url or ""
                if (landed.startswith(("http://", "https://"))
                        and _origin_tuple(landed)[1] == _origin_tuple(start_url)[1]):
                    self.start_url = landed
            except Exception as exc:
                self.last_error = f"goto failed: {exc}"
            try:
                await self.snapshot("start", page=initial_page)
            except Exception:
                pass

        task = asyncio.create_task(_initial_goto())
        self._snapshot_tasks.add(task)
        task.add_done_callback(lambda t: self._snapshot_tasks.discard(t))

        if stream:
            try:
                async with self._lock:
                    # popup の page イベントが先に処理済みなら、その CDP を維持する。
                    if self._cdp is None:
                        await self._start_screencast(self._page)
            except Exception as exc:
                self.last_error = f"screencast failed: {exc}"

        return self.status()

    def _track_page_task(self, coroutine) -> None:
        """Playwright の同期イベントからページ管理 coroutine を安全に起動する。"""
        try:
            task = asyncio.get_running_loop().create_task(coroutine)
        except RuntimeError:
            coroutine.close()
            return
        self._page_tasks.add(task)
        task.add_done_callback(lambda t: self._page_tasks.discard(t))

    def _on_new_page(self, page) -> None:
        self._track_page_task(self._activate_page(page, "new_page"))

    async def _bind_page(self, page) -> None:
        """URL/操作記録と close 監視をページごとに一度だけ設定する。"""
        if any(bound is page for bound in self._bound_pages):
            return
        await page.expose_function(self._fill_fn, self._record_fill)
        await page.expose_function(self._click_fn, self._record_click)
        await page.add_init_script(self._recorder_script)
        # popup は初期 document の読込後に通知される場合があるため即時にも注入する。
        try:
            await page.evaluate(self._recorder_script)
        except Exception:
            pass

        def on_navigate(frame) -> None:
            if frame == page.main_frame:
                # 遅延 origin 昇格は**起動時ナビゲーションのページだけ**に限る。全 bound popup に
                # 許すと、target ホストの別 scheme/port へ遷移した popup の URL が start_url になり
                # same-origin 扱いで記録・攻撃 scope へ昇格され得る。
                # http→https→IdP のように起動時 goto が最終 IdP URL しか返さず start_url が
                # 旧 scheme に固定されたケースで、認証後に同一ホストの https へ戻ってきたら
                # その scheme/port 昇格を start_url に採用する（別ホストの IdP は採用しない）。
                # これをしないと以降の navigate/snapshot が cross-origin 扱いで target を取りこぼす
                # （同一ホスト origin 昇格の遅延採用）。
                if page is self._origin_page:
                    self._maybe_adopt_origin_upgrade(page.url)
                # 追従タブ/popup が別オリジン（SSO/決済等）へ遷移したとき、その URL（クエリ含む）を
                # artifact に残さない。requestfinished と同じ same-origin 判定を記録前に適用。
                if _same_origin(page.url, self.start_url):
                    self._record_url(page.url, "navigate")
                    self._emit_passive_observation(
                        event_kind="navigation",
                        url=page.url,
                        method="GET",
                        action_type="navigate",
                        action_target="main_frame",
                    )
                    # 背景タブ（非アクティブ）でも same-origin なら form を snapshot する。active のみだと、
                    # 別 popup がアクティブな間に背景タブが新フォームを読み、そのまま停止すると
                    # forms_by_url に構造が残らず URL だけ保存される。
                    # snapshot() 自身が same-origin を再確認するため cross-origin の form は捕捉しない。
                    self._schedule_snapshot("navigate", page)

        def on_request_finished(request) -> None:
            if request.resource_type in {"document", "xhr", "fetch"}:
                url = request.url.split("#")[0]
                if _same_origin(url, self.start_url):
                    self._record_url(url, "request")
                    self._obs_seq += 1
                    self._emit_passive_observation(
                        event_kind="http_exchange",
                        url=url,
                        method=getattr(request, "method", "GET") or "GET",
                        request_headers=getattr(request, "headers", None) or {},
                        capture_id=f"mc_{id(request)}_{self._obs_seq}",
                    )

        page.on("framenavigated", on_navigate)
        page.on("requestfinished", on_request_finished)
        page.on("close", lambda *_: self._track_page_task(self._handle_page_closed(page)))
        self._bound_pages.append(page)

    def _maybe_adopt_origin_upgrade(self, url: str) -> None:
        """同一ホストの scheme/port 昇格を start_url へ採用する。

        起動時 goto が cross-origin IdP へ抜けて start_url が旧 origin に固定された後、
        認証後に同一ホストの別 scheme/port（例: http→https）へ戻ったときだけ採用する。
        別ホスト（IdP 等）・非 http(s)・既に同一 origin のときは何もしない（純粋条件）。
        """
        if not url.startswith(("http://", "https://")) or not self.start_url:
            return
        if _same_origin(url, self.start_url):
            return
        if _origin_tuple(url)[1] == _origin_tuple(self.start_url)[1]:
            self.start_url = url

    async def _activate_page(self, page, source: str) -> None:
        """新規ページを記録対象・入力対象・配信対象へ原子的に切り替える。"""
        if not self.running:
            return
        async with self._lock:
            previous = self._page
            try:
                await self._bind_page(page)
                self._page = page
                if self.streaming:
                    await self._stop_screencast(clear_callback=False)
                    try:
                        await self._start_screencast(page)
                    except Exception:
                        # 新ページの screencast 開始に失敗（一過性 popup が閉じた等）したら切替を確定せず、
                        # 直前のページと配信へ戻す。さもないと画面が凍結したまま、見えないページへ入力が
                        # 送られる。
                        self._page = previous
                        if previous is not None and not previous.is_closed():
                            try:
                                await self._start_screencast(previous)
                            except Exception:
                                pass
                        raise
            except Exception as exc:
                self.last_error = f"page switch failed: {exc}"
        # バインド/有効化直後に snapshot（初期ページと同様）。popup の初期 document が context の page
        # コールバック前に commit 済みだと framenavigated を観測できず、URL のみ記録では forms を
        # 取り逃す。snapshot は _lock を取得し same-origin のみ記録するため、
        # cross-origin popup の URL/forms を artifact に残さない（P2 とも整合）。lock 外で呼ぶ（再入防止）。
        try:
            await self.snapshot(source, page=page)
        except Exception:
            pass

    async def _handle_page_closed(self, closed_page) -> None:
        """アクティブページ終了時に、残存ページのうち最新へフォールバックする。"""
        if not self.running:
            return
        fallback = None
        async with self._lock:
            if closed_page is not self._page:
                return
            pages = list(self._context.pages) if self._context else []
            fallback = pick_active_page(pages, closed_page)
            self._page = fallback
            if self.streaming:
                await self._stop_screencast(clear_callback=False)
            if fallback is None:
                return
            # fallback への切替に失敗したら残りのページ（新しい順）を順に試す。全滅なら streaming を
            # 明示的に終え、凍結画面のまま見えないページへ入力を送り続けない。
            others = [p for p in reversed(pages) if p is not closed_page and p is not fallback]
            attached = None
            for cand in [fallback, *others]:
                try:
                    if hasattr(cand, "is_closed") and cand.is_closed():
                        continue
                    await self._bind_page(cand)
                    if self.streaming:
                        await self._start_screencast(cand)
                    attached = cand
                    break
                except Exception as exc:
                    self.last_error = f"page fallback failed: {exc}"
            self._page = attached
            fallback = attached
            if attached is None and self.streaming:
                self.streaming = False
                self.last_error = (self.last_error or "page fallback failed") + \
                    " — screencast を再開できないため streaming を終了しました"
        # フォールバック先も same-origin なら snapshot（forms 取りこぼし防止）。lock 外。
        if fallback is not None:
            try:
                await self.snapshot("page_fallback", page=fallback)
            except Exception:
                pass

    async def _start_screencast(self, page=None) -> None:
        """CDP スクリーンキャストを開始し、フレームを ``frame_callback`` へ流す。"""
        target = page or self._page
        if self._context is None or target is None:
            return
        cdp = await self._context.new_cdp_session(target)
        cdp.on(
            "Page.screencastFrame",
            lambda params: self._on_screencast_frame(params, cdp),
        )
        cdp.on(
            "Page.lifecycleEvent",
            lambda params: self._on_lifecycle_event(params, cdp),
        )
        cdp.on(
            "Page.frameNavigated",
            lambda params: self._on_frame_navigated(params, cdp),
        )
        main_frame_id = await self._enable_lifecycle_events(cdp)
        try:
            await cdp.send(
                "Page.startScreencast",
                {
                    "format": "jpeg",
                    "quality": 55,
                    "maxWidth": self.view_width,
                    "maxHeight": self.view_height,
                    "everyNthFrame": 1,
                },
            )
        except Exception:
            # startScreencast 失敗時に死んだ CDP セッションを self._cdp に残さない
            # （running/streaming=true なのに画面が届かない状態を防ぐ）。
            try:
                await cdp.detach()
            except Exception:
                pass
            raise
        self._cdp = cdp  # 開始成功後にだけ確定する
        self._main_frame_id = main_frame_id
        self._loader_id = None
        # 切替直後のページは描画済みとは限らない（popup の about:blank→遷移等）。
        # 最初のフレームも描画確定まで保留する（描画済みなら最初の判定ですぐ送る）。
        self._begin_settle(cdp)

    async def _enable_lifecycle_events(self, cdp) -> str | None:
        """遷移開始/描画の lifecycle 通知を有効化し、メインフレーム ID を返す。

        失敗しても配信は止めない（描画の早期検知が効かなくなるだけで、保留は
        サムネイル判定と有界リトライで解除される）。
        """
        try:
            await cdp.send("Page.enable")
            await cdp.send("Page.setLifecycleEventsEnabled", {"enabled": True})
            tree = await cdp.send("Page.getFrameTree")
            frame_id = tree["frameTree"]["frame"]["id"]
            return str(frame_id) if frame_id else None
        except Exception:
            return None

    def _on_lifecycle_event(self, params: dict, cdp) -> None:
        """メインフレームの遷移開始で保留を始め、描画通知で保留解除を早める。"""
        if cdp is not self._cdp:
            return
        kind = classify_lifecycle_event(params, self._main_frame_id, self._loader_id)
        if kind == "navigation":
            self._loader_id = params.get("loaderId") or None
            self._held_frame = ""  # 遷移前 document のフレームは持ち越さない。
            self._begin_settle(cdp)
        elif kind == "paint" and self._settling and self._paint_event is not None:
            self._paint_event.set()

    def _on_frame_navigated(self, params: dict, cdp) -> None:
        """メインフレームの新しい document で保留を始める（lifecycle 通知の取りこぼし補完）。

        renderer の process swap では置換後のメインフレームに新しい ID が付き、
        その ``init`` は旧 ID と一致せず取りこぼす。lifecycle 有効化に失敗した場合は
        同じ ID の遷移も ``init`` が来ないため、loader の変化で検知する。
        """
        if cdp is not self._cdp:
            return
        kind = classify_frame_navigated(params, self._main_frame_id, self._loader_id)
        if kind is None:
            return
        frame = params["frame"]
        if kind == "swap":
            self._main_frame_id = str(frame["id"])
        self._loader_id = frame.get("loaderId") or None
        self._held_frame = ""
        self._begin_settle(cdp)

    def _begin_settle(self, cdp) -> None:
        """描画確定待ちを開始する。待機中の連続遷移では試行予算を延長しない。"""
        if (
            self._settling
            and self._settle_cdp is cdp
            and not self._settle_finishing
            and self._settle_task is not None
            and not self._settle_task.done()
        ):
            # 高速な連続遷移（リダイレクト連鎖等）。前 document の描画通知は捨てるが、
            # 待機の上限は最初の遷移から数える（遷移し続けるページでも画面を凍結させない）。
            if self._paint_event is not None:
                self._paint_event.clear()
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        if self._settle_task is not None and not self._settle_task.done():
            self._settle_task.cancel()
        self._settle_gen += 1
        self._settling = True
        self._settle_finishing = False
        self._settle_cdp = cdp
        self._paint_event = asyncio.Event()
        self._held_frame = ""
        self._settle_task = loop.create_task(self._settle_loop(cdp, self._settle_gen))

    def _settle_stale(self, cdp, gen: int) -> bool:
        return gen != self._settle_gen or cdp is not self._cdp

    async def _settle_loop(self, cdp, gen: int) -> None:
        """描画を確認するまでフレームを保留し、有界回数で判定をリトライする。"""
        try:
            max_attempts = len(_PAINT_SETTLE_DELAYS)
            attempt = 0
            while True:
                event = self._paint_event
                loader_id = self._loader_id
                if attempt == 0 and event is not None:
                    try:
                        await asyncio.wait_for(
                            event.wait(), _PAINT_SETTLE_DELAYS[min(attempt, max_attempts - 1)]
                        )
                        event.clear()
                    except asyncio.TimeoutError:
                        pass
                else:
                    # 複数の描画通知で試行予算を早く使い切らない。
                    await asyncio.sleep(_PAINT_SETTLE_DELAYS[attempt])
                if self._settle_stale(cdp, gen):
                    return
                # firstPaint でも白一色になり得る。通知は判定を早めるだけに使う。
                blank = await self._probe_blank(cdp)
                if loader_id != self._loader_id:
                    blank = True  # 遷移前の描画確認は現 document の証拠にならない。
                if self._settle_stale(cdp, gen):
                    return
                if decide_settle_action(blank, attempt, max_attempts) == "retry":
                    attempt += 1
                    continue
                await self._finish_settle(cdp, gen)
                return
        except asyncio.CancelledError:
            raise
        except Exception:
            if not self._settle_stale(cdp, gen):
                await self._finish_settle(cdp, gen)

    async def _probe_blank(self, cdp) -> bool | None:
        """表示領域の縮小 PNG を撮って空白か判定する。失敗は ``None``（判定不能）。"""
        try:
            metrics = await asyncio.wait_for(
                cdp.send("Page.getLayoutMetrics"), _CAPTURE_TIMEOUT
            )
        except Exception:
            metrics = None
        try:
            shot = await asyncio.wait_for(
                cdp.send(
                    "Page.captureScreenshot",
                    {
                        "format": "png",
                        "clip": thumbnail_clip(metrics, self.view_width, self.view_height),
                    },
                ),
                _CAPTURE_TIMEOUT,
            )
            return png_is_blank(base64.b64decode(shot["data"]))
        except Exception:
            return None

    async def _capture_viewport(self, cdp) -> str:
        """描画確定後の画面を撮り直す（保留中の古い空フレームを送らないため）。"""
        try:
            shot = await asyncio.wait_for(
                cdp.send("Page.captureScreenshot", {"format": "jpeg", "quality": 55}),
                _CAPTURE_TIMEOUT,
            )
            data = shot.get("data") if isinstance(shot, dict) else None
            return data if isinstance(data, str) and data else ""
        except Exception:
            return ""

    async def _finish_settle(self, cdp, gen: int) -> None:
        """保留を解除し、撮り直した画面を送る。撮り直し失敗時は保留中の直近フレームを送る。

        保留中のフレームは ACK 済みで次は届かないことがある（静止ページ）。
        何も送らないと空/古い画面が残るため、直近の保持フレームで補う。
        """
        self._settle_finishing = True
        data = await self._capture_viewport(cdp)
        if self._settle_stale(cdp, gen):
            return
        data = data or self._held_frame
        self._held_frame = ""
        self._settling = False
        self._settle_finishing = False
        self._settle_cdp = None
        self._paint_event = None
        if data:
            await self._emit_frame(data)

    async def _emit_frame(self, data: str) -> None:
        cb = self._frame_callback
        if cb is None:
            return
        try:
            await cb(
                {
                    "data": data,
                    "width": self.view_width,
                    "height": self.view_height,
                }
            )
        except Exception:
            pass

    def _reset_settle(self) -> None:
        if self._settle_task is not None and not self._settle_task.done():
            self._settle_task.cancel()
        self._settle_task = None
        self._settle_gen += 1
        self._settling = False
        self._settle_finishing = False
        self._settle_cdp = None
        self._paint_event = None
        self._held_frame = ""
        self._main_frame_id = None
        self._loader_id = None

    def _on_screencast_frame(self, params: dict, cdp=None) -> None:
        """CDP のフレームイベント（同期コールバック）→ 配信タスクを起こす。"""
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            return
        epoch = (self._settle_gen, self._loader_id, self._settling)
        t = loop.create_task(self._handle_frame(params, cdp or self._cdp, epoch))
        self._frame_tasks.add(t)
        t.add_done_callback(lambda x: self._frame_tasks.discard(x))

    async def _handle_frame(self, params: dict, cdp, epoch=None) -> None:
        # ACK の完了より前に受信時の document/保留状態を固定する。
        if epoch is None:
            epoch = (self._settle_gen, self._loader_id, self._settling)
        data = params.get("data", "")
        # ACK 待ちの間に撮り直しが失敗して保留が終わっても代替に使えるよう、先に保持する。
        if self._frame_disposition(cdp, epoch) == "hold" and isinstance(data, str) and data:
            self._held_frame = data
        # フレームを ack しないと次が届かない。ack 後にコールバックへ渡す。
        session_id = params.get("sessionId")
        if cdp is not None and session_id is not None:
            try:
                await cdp.send(
                    "Page.screencastFrameAck", {"sessionId": session_id}
                )
            except Exception:
                pass
        # 保留中のフレームは送らない（ACK 前に保持済み）。
        if self._frame_disposition(cdp, epoch) == "emit":
            await self._emit_frame(data)

    def _frame_disposition(self, cdp, epoch) -> str:
        return classify_screencast_frame(
            cdp is self._cdp, epoch, (self._settle_gen, self._loader_id, self._settling)
        )

    async def select_mfa_field(self, nx: float, ny: float) -> dict:
        """遠隔画面で OTP 欄を特定し、TOTP 設定済みなら現在コードを入力する。"""
        if not self.running or not self._page or not self.streaming:
            raise ValueError("遠隔ブラウザを起動してください")
        x, y = scale_point(nx, ny, self.view_width, self.view_height)
        async with self._lock:
            if not self.running or not self.streaming:
                raise ValueError("遠隔ブラウザを起動してください")
            page = self._page
            if page is None:
                raise ValueError("操作できるページがありません")
            selector = await page.evaluate(
                """([x, y]) => {
                const el = document.elementFromPoint(x, y);
                if (!el || el.tagName !== 'INPUT' || el.disabled || el.readOnly ||
                    !['text','tel','number','password'].includes(el.type)) return '';
                const unique = s => document.querySelectorAll(s).length === 1;
                if (el.id) {
                    const s = '#' + CSS.escape(el.id);
                    if (unique(s)) return s;
                }
                if (el.name) {
                    const s = 'input[name="' + CSS.escape(el.name) + '"]';
                    if (unique(s)) return s;
                }
                const parts = [];
                for (let node = el; node && node.nodeType === 1; node = node.parentElement) {
                    const tag = node.tagName.toLowerCase();
                    const siblings = node.parentElement ?
                        Array.from(node.parentElement.children).filter(n => n.tagName === node.tagName) : [node];
                    parts.unshift(tag + ':nth-of-type(' + (siblings.indexOf(node) + 1) + ')');
                    const s = parts.join(' > ');
                    if (unique(s)) return s;
                }
                return '';
                }""", [x, y],
            )
            if not selector:
                raise ValueError("編集可能な OTP 入力欄そのものをクリックしてください")
            self.last_mfa_selector = selector
            result = {"selector": selector}
            if self._has_totp_config():
                filled = await self._fill_totp_locked(selector, page)
                result.update(filled)
            return result

    def _has_totp_config(self) -> bool:
        return bool(self.totp_uri or self.totp_secret or self.totp_qr)

    async def _current_totp_code(self) -> str | None:
        """設定を解決し、期限切れ直前なら次の TOTP 窓を待ってコードを生成する。"""
        resolved = resolve_totp_secret(
            uri=self.totp_uri,
            secret=self.totp_secret,
            qr=self.totp_qr,
            digits=self.totp_digits,
            period=self.totp_period,
            algorithm=self.totp_algorithm,
        )
        if not resolved:
            return None
        period = int(resolved["period"])
        remaining = seconds_until_next_window(time.time(), period)
        if remaining < _TOTP_MIN_REMAINING_SECONDS:
            await asyncio.sleep(min(remaining + 0.2, float(period)))
        return generate_totp(
            resolved["secret"],
            digits=resolved["digits"],
            period=period,
            algorithm=resolved["algorithm"],
        )

    async def _fill_totp_locked(self, selector: str, page) -> dict:
        if not self._has_totp_config():
            return {"ok": False, "error": "TOTP が設定されていません"}
        try:
            code = await self._current_totp_code()
        except Exception:
            code = None
        if not code:
            return {
                "ok": False,
                "error": "TOTP 設定を解決できません。URI・secret・QR と生成条件を確認してください",
            }
        try:
            await page.fill(selector, code)
        except Exception:
            try:
                await page.focus(selector)
                await page.keyboard.press("Control+A")
                await page.keyboard.type(code)
            except Exception:
                return {
                    "ok": False,
                    "error": "OTP 入力欄へ入力できません。selector と欄の表示・編集可否を確認してください",
                }
        self.last_mfa_selector = selector
        # cross-origin SSO ページの page.url（OAuth の state/code/token を含む）は steps に残さない。
        # URL のスコープ判定は _record_fill（_safe_step_url）へ集約している。
        self._record_fill({
            "selector": selector,
            "name": "",
            "type": "totp",
            "url": page.url,
        })
        return {"ok": True, "filled": True, "digits": len(code)}

    async def fill_totp(self, selector: str) -> dict:
        """現在の TOTP をアクティブページの指定欄へ入力する（コードは返さない）。"""
        selector = str(selector or "").strip()
        if not selector:
            return {"ok": False, "error": "OTP 入力欄の selector を指定してください"}
        if not self.running or not self._page or not self.streaming:
            return {"ok": False, "error": "遠隔ブラウザを起動してください"}
        async with self._lock:
            if not self.running or not self.streaming:
                return {"ok": False, "error": "遠隔ブラウザを起動してください"}
            page = self._page
            if page is None:
                return {"ok": False, "error": "操作できるページがありません"}
            return await self._fill_totp_locked(selector, page)

    async def input_event(self, ev: dict) -> dict:
        """遠隔操作イベントを実ブラウザへ適用する。

        ``ev`` はダッシュボードからの生入力。``coerce_input_event`` で検証・正規化
        してから Playwright の mouse/keyboard へ反映する。戻り値は適用結果。
        """
        if not self.running or not self._page or not self.streaming:
            return {"ok": False, "error": "remote session not running"}
        norm = coerce_input_event(ev)
        if norm is None:
            return {"ok": False, "error": "invalid input event"}
        is_refresh = norm["type"] == "refresh"
        if is_refresh:
            # 撮り直しは 1 件だけ待たせる。積むと、後の操作と停止がその分だけ遅れる。
            if self._refresh_pending:
                return {"ok": False, "error": "refresh already pending"}
            self._refresh_pending = True
        try:
            async with self._lock:
                if not self.running or not self.streaming:
                    return {"ok": False, "error": "remote session not running"}
                page = self._page
                if page is None:
                    return {"ok": False, "error": "remote page not available"}
                etype = norm["type"]
                if etype == "click":
                    x, y = scale_point(
                        norm["nx"], norm["ny"], self.view_width, self.view_height
                    )
                    await page.mouse.click(x, y, button=norm["button"])
                elif etype == "move":
                    x, y = scale_point(norm["nx"], norm["ny"], self.view_width, self.view_height)
                    await page.mouse.move(x, y)
                elif etype == "scroll":
                    await page.mouse.wheel(0, norm["dy"])
                elif etype == "text":
                    await page.keyboard.insert_text(norm["text"])
                elif etype == "key":
                    await page.keyboard.press(norm["key"])
                elif etype == "navigate":
                    # 同一オリジン内に限定（recorder と同じスコープ）。
                    if not _same_origin(norm["url"], self.start_url):
                        return {"ok": False, "error": "out of scope"}
                    await _goto_with_error_page(page, norm["url"], wait_until="commit", timeout=15_000)
                elif etype == "refresh":
                    # 静止ページは次のフレームが来ないので撮り直す（描画確定待ち中は確定側が送る）。
                    if self._cdp is not None and not self._settling:
                        data = await self._capture_viewport(self._cdp)
                        if data:
                            await self._emit_frame(data)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        finally:
            if is_refresh:
                self._refresh_pending = False
        return {"ok": True, "type": norm["type"]}

    async def _stop_screencast(self, *, clear_callback: bool = True) -> None:
        self._reset_settle()
        for t in list(self._frame_tasks):
            t.cancel()
        self._frame_tasks.clear()
        if self._cdp is not None:
            try:
                await self._cdp.send("Page.stopScreencast")
            except Exception:
                pass
            try:
                await self._cdp.detach()
            except Exception:
                pass
        self._cdp = None
        if clear_callback:
            self._frame_callback = None

    async def _cleanup_browser(self) -> None:
        self.browser_session.close()
        await self._stop_screencast()
        self.streaming = False
        for task in list(self._snapshot_tasks):
            task.cancel()
        self._snapshot_tasks.clear()
        for task in list(self._page_tasks):
            task.cancel()
        self._page_tasks.clear()
        try:
            if self._browser:
                await self._browser.close()
        except Exception:
            pass
        try:
            if self._pw:
                await self._pw.stop()
        except Exception:
            pass
        if self._proxy_relay:
            await self._proxy_relay.close()
            self._proxy_relay = None
        self._browser = None
        self._context = None
        self._page = None
        self._pw = None
        self._bound_pages = []
        self._origin_page = None
        # TOTP は実行時限りの資格情報。stop/起動失敗後もセッションが MonitorServer から参照され
        # 続けるため、Base32 secret や secret 入り otpauth URI をメモリに残さない。
        self.totp_uri = ""
        self.totp_secret = ""
        self.totp_qr = ""

    async def stop(self) -> dict:
        async with self._lifecycle:
            return await self._stop_locked()

    async def _stop_locked(self) -> dict:
        if not self.running:
            return self.status()

        self.running = False
        self.stopped_at = time.time()
        try:
            await self.snapshot("stop")
            # 背景タブの遅延 snapshot（_schedule_snapshot の 0.3s 待ち）が stop 時点で未発火だと、
            # この後の _cleanup_browser がそのタスクを cancel し、当該タブの forms が forms_by_url に
            # 残らない。cleanup 前に bound page をすべて snapshot して取りこぼしを防ぐ（snapshot は
            # same-origin 再確認＋URL 単位 dedup なので二重・cross-origin は無害）。
            for bound in list(self._bound_pages):
                await self.snapshot("stop_flush", page=bound)
            if self._context:
                try:
                    # 保存 cookie は target **ホスト**のものに限定する。cross-origin SSO popup で
                    # 認証しても IdP の cookie を JSON に書かない。ただし URL フィルタ（cookies([url])）だと
                    # 起動パス（/login）に送られる cookie しか返らず、認証後に path=/app 等へスコープされた
                    # セッション cookie を取りこぼす。そこで全 cookie を取得し host ドメイン一致で絞る
                    # （path に依らず同一ホストは保持・別ホストは除外）。
                    all_cookies = await self._context.cookies()
                    host = _origin_tuple(self.start_url)[1] if self.start_url else ""
                    self.cookies = (
                        [c for c in all_cookies if _cookie_host_matches(c.get("domain", ""), host)]
                        if host else all_cookies
                    )
                except Exception:
                    pass
        finally:
            async with self._lock:
                await self._cleanup_browser()

        try:
            self.save()
        except Exception as exc:
            self.save_failed = True
            self.last_error = f"manual crawl save failed: {type(exc).__name__}"
            raise
        self.saved = True
        return self.status()

    def status(self) -> dict:
        return {
            "running": self.running,
            "start_url": self.start_url,
            "output_path": self.output_path,
            "started_at": self.started_at,
            "stopped_at": self.stopped_at,
            "url_count": len(self.urls),
            "step_count": len(self.steps),
            "form_page_count": len(self.forms_by_url),
            "last_error": self.last_error,
            "stop_reason": self.stop_reason,
            "stop_reason_message": self.stop_reason_message,
            "saved": self.saved,
            "save_failed": self.save_failed,
            "start_failed": self.start_failed,
            "urls": list(self.urls[-20:]),
            "streaming": self.streaming,
            "view_width": self.view_width,
            "view_height": self.view_height,
        }

    def save(self) -> Path:
        output = Path(self.output_path or "manual_crawl.json")
        output.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "version": 1,
            "start_url": self.start_url,
            "started_at": self.started_at,
            "stopped_at": self.stopped_at or time.time(),
            "seed_urls": _unique_urls(self.urls, self.start_url),
            "urls": self.urls,
            "events": self.events,
            "steps": self.steps,
            "forms_by_url": self.forms_by_url,
            "cookies": self.cookies,
        }
        output.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        return output

    async def snapshot(self, reason: str = "manual", page=None) -> None:
        if not (page or self._page):
            return
        async with self._lock:
            try:
                target = page or self._page
                if target is None:
                    return
                url = target.url.split("#")[0]
                if not _same_origin(url, self.start_url):
                    return
                self._record_url(url, reason)
                forms = await target.eval_on_selector_all(
                    "form",
                    """forms => forms.map((f, index) => ({
                      index,
                      action: f.action || location.href,
                      method: (f.method || 'get').toLowerCase(),
                      inputs: Array.from(f.querySelectorAll('input,select,textarea')).map(el => ({
                        name: el.name || '',
                        id: el.id || '',
                        type: el.type || el.tagName.toLowerCase(),
                        tag: el.tagName.toLowerCase(),
                        placeholder: el.placeholder || ''
                      }))
                    }))""",
                )
                self.forms_by_url[url] = forms
            except Exception as exc:
                self.last_error = str(exc)

    def _schedule_snapshot(self, reason: str, page=None) -> None:
        async def _run() -> None:
            await asyncio.sleep(0.3)
            await self.snapshot(reason, page=page)

        task = asyncio.create_task(_run())
        self._snapshot_tasks.add(task)
        task.add_done_callback(lambda t: self._snapshot_tasks.discard(t))

    def _record_url(self, url: str, source: str) -> None:
        url = url.split("#")[0]
        if not url.startswith(("http://", "https://")):
            return
        if url not in self.urls:
            self.urls.append(url)
            self.events.append({"type": "url", "source": source, "url": url, "ts": time.time()})

    def _safe_step_url(self, url: str) -> str:
        """steps に保存してよい URL に整える。

        cross-origin（SSO/決済 popup 等）の URL は state/code/token をクエリに含み得る。save() は
        steps をスコープ無しで永続化するため、same-origin のときだけ URL を残し、それ以外は空にする
        （urls/events/TOTP と同じ privacy 方針）。
        """
        url = url or ""
        return url if _same_origin(url, self.start_url) else ""

    def _step_out_of_scope(self, url: str) -> bool:
        """操作 step の発生元 URL が cross-origin（記録 origin 外）か。

        cross-origin なら selector/name/text 等も含め step を丸ごと省略する（IdP のアカウント選択
        ボタンがユーザーのメール等を label に持つ場合に steps へ書き出さない）。
        発生元 URL が http(s) で cross-origin のときのみ True（空/不明は in-scope 扱いで保持）。
        """
        url = url or ""
        return url.startswith(("http://", "https://")) and not _same_origin(url, self.start_url)

    def _emit_passive_observation(
        self,
        *,
        event_kind: str,
        url: str,
        method: str = "GET",
        status: int | None = None,
        request_headers: dict | None = None,
        response_headers: dict | None = None,
        action_type: str = "",
        action_target: str = "",
        capture_id: str = "",
    ) -> None:
        """手動ブラウザの受動イベントを共通パイプラインへノンブロッキング投入する（再送なし）。"""
        pipeline = self.observation_pipeline
        if pipeline is None:
            return
        try:
            from .passive_observation import from_manual_crawl_event
            from .browser_session import correlate_action
            action = correlate_action(
                self.browser_session, action_type, action_target
            ) if action_type else None
            envelope = from_manual_crawl_event(
                    event_kind=event_kind,
                    url=url,
                    method=method,
                    status=status,
                    request_headers=request_headers,
                    response_headers=response_headers,
                    action_type=action_type,
                    action_target=action.target if action is not None else "",
                    capture_id=capture_id,
                    session_id=self.browser_session.session_id,
                )
            envelope["actor"] = self.browser_session.actor
            envelope["action_id"] = action.action_id if action is not None else ""
            pipeline.ingest(envelope)
        except Exception as exc:
            import logging
            logging.getLogger(__name__).debug("manual_crawl observation ingest failed: %s", type(exc).__name__)

    def _record_fill(self, data: dict) -> None:
        if self._step_out_of_scope(data.get("url", "")):
            return  # cross-origin の入力 step は一切残さない
        step = {
            "action": "fill",
            "selector": data.get("selector", ""),
            "name": data.get("name", ""),
            "type": data.get("type", ""),
            "url": self._safe_step_url(data.get("url", "")),
            "ts": time.time(),
        }
        self.steps.append(step)
        self._emit_passive_observation(
            event_kind="browser_action",
            url=step["url"],
            method="ACTION",
            action_type="fill",
            action_target=step["selector"] or step["name"],
        )

    def _record_click(self, data: dict) -> None:
        if self._step_out_of_scope(data.get("url", "")):
            return  # cross-origin のクリック step（IdP のアカウント選択等）は一切残さない
        href = data.get("href", "")
        same_origin_href = bool(href) and _same_origin(href, self.start_url)
        step = {
            "action": "click",
            "selector": data.get("selector", ""),
            "text": data.get("text", ""),
            # cross-origin の href（OAuth callback 等）は残さない。
            "href": href if same_origin_href else "",
            "url": self._safe_step_url(data.get("url", "")),
            "ts": time.time(),
        }
        self.steps.append(step)
        self._emit_passive_observation(
            event_kind="browser_action",
            url=step["url"],
            method="ACTION",
            action_type="click",
            action_target=step["selector"],
        )
        if same_origin_href:
            self._record_url(href, "click")
