"""URL / origin / scope 判定の正典ヘルパー（すべて純粋関数）。

origin 同一性（scheme＋IDNA ホスト＋実効ポート）・scope 包含（path 境界・query・``;params``）・
永続化用 URL の redaction（userinfo・機微 query 値）は、engine / manual_crawl / url_normalize /
scanners / request_logger に散在して細部が食い違っていた。ここへ集約して 1 つの規則にする。

HTTP/ブラウザには依存しない（判定だけを持つ）。解析不能な入力は例外を投げず安全側
（scope 判定は False、redaction は入力を最大限伏せた形）へ倒す。
"""
from __future__ import annotations

import contextlib
import ipaddress
import re
from urllib.parse import quote, quote_plus, unquote, unquote_plus, urlparse, urlsplit

# 既定ポート。``http://h:80`` と ``http://h`` を同一 origin として扱うために補完する。
# ws/wss を含めないのは header_scope 由来の既存挙動（明示ポートをそのまま残す）を保つため。
DEFAULT_PORTS = {"http": 80, "https": 443}


def idna_host(host: str) -> str:
    """ホスト名を小文字＋IDNA（Punycode）へ正規化する。

    Chromium は page.url の IDN ホストを Punycode で保存するため、Unicode 設定のまま比較すると
    同一サイトが cross-origin 扱いになる。変換不能（壊れたホスト名）なら小文字表現へ戻す。
    """
    low = str(host or "").lower()
    try:
        return low.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeDecodeError):
        return low


def origin_tuple(url: str) -> tuple[str, str, int | None]:
    """``(scheme, IDNA ホスト, 実効ポート)`` を返す。既定ポートは補完する。

    解析不能・ポート不正（範囲外）などは ``("", "", None)`` を返し、呼び出し側の比較を
    False へ倒す（例外で巡回や scope 判定を落とさない）。
    """
    try:
        parsed = urlsplit(str(url or "").strip())
        scheme = (parsed.scheme or "").lower()
        host = idna_host(parsed.hostname or "")
        port = parsed.port or DEFAULT_PORTS.get(scheme)
    except (TypeError, ValueError):
        return "", "", None
    return scheme, host, port


def same_origin(url: str, other: str) -> bool:
    """同一 origin か（scheme＋IDNA ホスト＋実効ポート）。

    netloc だけの比較は (1) scheme を無視して http↔https を同一視し、(2) 明示既定ポートと省略
    （``app.test:443`` と ``app.test``）を別 origin 扱いする。どちらも正す。scheme かホストを
    取れない入力は常に False。
    """
    a, b = origin_tuple(url), origin_tuple(other)
    return bool(a[0] and a[1]) and a == b


def origin_string(url: str) -> str:
    """比較用の ``scheme://host[:port]`` を返す（既定ポートは省略・IPv6 は括弧）。

    scheme/ホストを取れない入力は ""。``same_origin`` と同じ正規化規則を文字列で表したもの。
    """
    scheme, host, port = origin_tuple(url)
    if not scheme or not host:
        return ""
    if ":" in host:
        host = f"[{host}]"
    suffix = f":{port}" if port is not None and port != DEFAULT_PORTS.get(scheme) else ""
    return f"{scheme}://{host}{suffix}"


# ブラウザが送る Origin の形（scheme://host[:port]）。path・userinfo・``*``・``null`` は一致しない。
_SERIALIZED_ORIGIN_RE = re.compile(
    r"https?://(?:\[[0-9a-f:.]+\]|[^\s/\\?#@:,*\[\]]+)(?::[1-9][0-9]{0,4})?/?", re.IGNORECASE
)


def _strict_origin(value: str) -> str:
    """Origin 1 件を ``origin_string`` 形へ正規化する。形が違えば ""（末尾 ``/`` は 1 つ許す）。"""
    value = str(value or "")
    return origin_string(value) if _SERIALIZED_ORIGIN_RE.fullmatch(value) else ""


def invalid_origins(values) -> list[str]:
    """設定された Origin のうち、どの接続にも一致しない書き方のものを返す。"""
    return [v for v in values if not _strict_origin(v)]


def ws_origin_allowed(origin: str | None, host: str | None, ws_scheme: str, trusted=()) -> bool:
    """WebSocket 接続の ``Origin`` を信頼できるか。認証の代わりではなく追加の条件。

    - ``Origin`` なし（``None``）は許可。ブラウザは WebSocket に必ず付けるので非ブラウザのみ。
    - ``Host`` と同じホスト・実効ポートなら許可。待受が TLS(``wss``)なら https のみ、平文なら
      手前の TLS 終端を想定して http / https の両方。
    - ``trusted`` に完全一致（正規化後）すれば許可。ワイルドカードは解釈しない。
    """
    if origin is None:
        return True
    got = _strict_origin(origin)
    if not got:
        return False
    if any(got == _strict_origin(item) for item in trusted):
        return True
    scheme = got.split(":", 1)[0]
    if scheme == "http" and ws_scheme in ("wss", "https"):
        return False
    # Host にポートが無ければ、Origin 側の scheme の既定ポートとして比べる。
    return got == _strict_origin(f"{scheme}://{host or ''}")


# 認証トークンが無い serve で、IP アドレス以外に常に受け付ける接続先名。
LOCAL_HOST_NAMES = frozenset({"localhost"})
_HOST_HEADER_RE = re.compile(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]+)(?::([0-9]{1,5}))?")


def host_header_name(value: str) -> str:
    """``Host`` ヘッダのホスト名を小文字で返す（末尾の ``.`` は 1 つ落とす）。解釈できなければ ""。"""
    match = _HOST_HEADER_RE.fullmatch(value or "")
    if not match or int(match[2] or 0) > 65535:
        return ""
    name = match[1].lower()
    if name.startswith("["):
        try:
            ipaddress.IPv6Address(name[1:-1])
        except ValueError:
            return ""
        return name
    return name[:-1] if name.endswith(".") else name


def host_header_allowed(values, allowed_origins=(), bind_host: str = "") -> bool:
    """``Host`` ヘッダ（出現したすべての値）を受け付けるか。

    IP アドレスと localhost は常に可。それ以外の名前は、信頼 Origin のホストか
    待受に指定した名前に一致するときだけ可。IP アドレスは 10 進 4 組（IPv4）と
    ``[...]``（IPv6）だけを IP とみなし、短縮形や 16 進表記は名前として扱う。
    """
    if len(values) != 1:
        return False
    name = host_header_name(values[0])
    if not name:
        return False
    if name.startswith("["):
        return True
    try:
        ipaddress.IPv4Address(name)
        return True
    except ValueError:
        pass
    allowed = set(LOCAL_HOST_NAMES)
    for item in allowed_origins:
        if _strict_origin(item):
            allowed.add(origin_tuple(item)[1].rstrip("."))
    if bind_host:
        allowed.add(bind_host.lower().rstrip("."))
    return name in allowed


def is_local_resource_url(value: str) -> bool:
    """ブラウザに開かせるとサーバー側の資源を読む URL（``file:`` 等の http(s) 以外の scheme）か。

    ``localhost:3000`` のような scheme 省略の host:port は対象外。
    """
    # ブラウザは前後の制御文字・空白と、途中のタブ・改行を捨てて解釈する。
    text = re.sub(r"[\t\r\n]", "", str(value or "")).lstrip("".join(map(chr, range(33))))
    match = re.match(r"([A-Za-z][A-Za-z0-9+.-]*):(.*)", text, re.DOTALL)
    if not match:
        return False
    scheme = match[1].lower()
    if scheme in ("http", "https"):
        return False
    if scheme not in ("file", "view-source") and re.match(r"[0-9]{1,5}(?:[/?#]|$)", match[2]):
        return False
    return True


_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# multipart で受ける API。Content-Type の制限外（Origin の判定で守る）。
_MULTIPART_PATHS = frozenset({"/api/v1/upload", "/api/v1/mfa/totp/preview"})


def cross_site_rejection(method: str, path: str, headers, scheme: str, trusted=()) -> tuple[int, str] | None:
    """状態を変える HTTP 要求を拒否するなら (status, 理由)、通すなら None。

    *headers* は小文字キーで引けるマッピング。``Origin`` も ``Sec-Fetch-Site`` も無い
    非ブラウザ（curl / CLI）は通す。``/api/`` は本文があるなら JSON に限り、
    preflight の無い単純リクエストを受けない。
    """
    if method.upper() in _SAFE_METHODS:
        return None
    origin = headers.get("origin")
    if origin is None:
        if headers.get("sec-fetch-site", "").lower() == "cross-site":
            return 403, "別サイトからの要求は受け付けません"
    elif not ws_origin_allowed(origin, headers.get("host"), scheme, trusted):
        return 403, "別オリジンからの要求は受け付けません（monitor.allowed_ws_origins を確認してください）"
    if path.startswith("/api/") and path not in _MULTIPART_PATHS:
        # 本文が無ければ通す（urllib は空 POST にも form の Content-Type を付ける）。
        content_type = headers.get("content-type", "").split(";")[0].strip().lower()
        has_body = headers.get("content-length", "0") != "0" or "transfer-encoding" in headers
        if has_body and content_type != "application/json":
            return 415, "Content-Type: application/json が必要です"
    return None


def host_matches(host: str, domain: str, *, allow_subdomain: bool = True) -> bool:
    """ホストが domain 自身か、その配下（サブドメイン）かを返す。

    cookie の domain 属性（先頭ドット）とホスト系 scope（``auth.example.com``）で共有する。
    *allow_subdomain* を False にすると完全一致のみ（host-only cookie 用）。空はどちらも False。
    ホスト表記の揺れ（大小・IDN）は ``idna_host`` で吸収する。
    """
    h = idna_host(host)
    d = idna_host(str(domain or "").strip(".")) if domain else ""
    if not h or not d:
        return False
    if h == d:
        return True
    return allow_subdomain and h.endswith("." + d)


def request_path(url: str) -> str:
    """要求パスを ``;params`` 込みで返す（空は ``/``）。

    ``/dav;jsessionid=...`` の ``;params`` は crawl したリソースの一部なので落とさない
    （落とすと別リソースを probe して tested 扱いにしてしまう）。
    """
    parsed = urlparse(str(url or ""))
    path = parsed.path or "/"
    return f"{path};{parsed.params}" if parsed.params else path


def path_within(path: str, scope_path: str) -> bool:
    """*path* が *scope_path* 自身かその配下か（境界は ``/``）。

    ``/admin`` が ``/administrator`` に誤マッチしないよう、プレフィックス一致に加えて境界が
    スラッシュであることを要求する。RFC6265 の cookie path-match とも同じ規則。
    """
    p = path or "/"
    s = scope_path or "/"
    if p == s:
        return True
    if not p.startswith(s):
        return False
    return s.endswith("/") or p[len(s):len(s) + 1] == "/"


def url_in_scope(url: str, scope: str, *, host_scope: bool = False) -> bool:
    """URL が 1 つの scope に含まれるか。

    scope の形で規則が変わる:
    - ``http(s)://`` 始まり … URL 全体の前方一致（境界は ``/``）。query を書いた scope は
      query ごと厳密一致になる（query 限定 target を access-only へ落とさないため、query は
      呼び出し側が必要に応じて除いてから再判定する）。
    - ``/`` を含む（パス系。``/admin`` 等）… パス境界一致。``;params`` は比較から外し
      ``/dav;jsessionid=1`` を ``/dav`` 配下とみなす（URL 文字列側の ``;params`` は保持）。
    - それ以外（``auth.example.com`` 等）… *host_scope* が True のときだけホスト系として
      完全一致/サブドメイン一致で判定する。False ならパス系として扱う（従来の engine 挙動）。

    両辺の末尾スラッシュは比較時にだけ落とす（``/app/`` と ``/app`` を同一視）。空 scope は False。
    """
    candidate = str(url or "").rstrip("/")
    target = str(scope or "").strip().rstrip("/")
    if not target:
        return False
    if target.startswith(("http://", "https://")):
        return candidate == target or candidate.startswith(target + "/")
    if host_scope and "/" not in target:
        return host_matches(urlsplit(candidate).hostname or "", target)
    return path_within(urlparse(candidate).path, target)


def url_matches_any_scope(url: str, scopes, *, host_scope: bool = False) -> bool:
    """いずれかの scope に含まれるか（``url_in_scope`` の総当たり）。"""
    return any(url_in_scope(url, scope, host_scope=host_scope) for scope in (scopes or []))


def without_fragment(url: str) -> str:
    """fragment を除いた URL（サーバへ送られない成分を落として scope 再判定するため）。"""
    try:
        return urlsplit(url)._replace(fragment="").geturl()
    except ValueError:
        return url


def without_query(url: str) -> str:
    """query と fragment を除いた URL（path 限定 scope との突合に使う）。"""
    try:
        return urlsplit(url)._replace(query="", fragment="").geturl()
    except ValueError:
        return url


def is_route_fragment(fragment: str) -> bool:
    """fragment が SPA のクライアントルート（``#/admin`` / ``#!/x``）かを返す。

    単なるページ内アンカー（``#section``）は別ページではないので False。route らしい fragment を
    落とすと ``/app#/users`` と ``/app#/admin`` が同一 URL になり、2 つ目が「既知」として
    probe されなくなる。
    """
    frag = str(fragment or "")
    return bool(frag) and (frag[:1] in ("/", "!") or "/" in frag)


def same_page(current: str, target: str) -> bool:
    """flow 選択・着地先検証用の URL 同一ページ判定（純粋関数）。

    規則（checkpoint 用 ``url_normalize.normalize_url_for_key`` と**あえて別**）:
    - 通常の同一文書内アンカー（``#settings``）は無視して同一ページ扱い。
    - route 的 fragment（SPA の ``#/admin`` / ``#!/x``）は保持して区別。
    - path 末尾スラッシュは query も route fragment も無いときだけ吸収。query があれば
      ``/app/?x`` と ``/app?x`` を区別。
    - **query 値は厳密一致**を要求する（csrf/nonce 等のトークンを保持。checkpoint 正規化と別）。

    engine の flow マッチ／着地検証と flow 再生（flow_runner・flow_recorder）の via_click
    fallback 判定が共有する単一の正典。
    """

    def _norm(u: str):
        u = u or ""
        p = urlsplit(u)
        frag = p.fragment
        keep_frag = frag if is_route_fragment(frag) else ""
        path = p.path if (p.query or keep_frag) else p.path.rstrip("/")
        # 明示的な空クエリ ``?`` を保持する（``/confirm?`` と ``/confirm`` を区別）。urlsplit は
        # 両方 query="" で表すため、``?`` の有無を key に含める（url_normalize.py と整合）。
        had_query_delim = "?" in u.split("#", 1)[0]
        return (p.scheme, p.netloc, path, p.query, had_query_delim, keep_frag)

    try:
        return _norm(current) == _norm(target)
    except Exception:
        return False


# --- redaction -------------------------------------------------------------

REDACTED = "<redacted>"

# 値をマスクするキーのトークン（部分一致）。URL query/fragment と urlencoded/JSON ボディで
# 共有する単一の正典。
SENSITIVE_KEY_TOKENS = (
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
    "apitoken", "access_token", "refresh_token", "client_secret",
    "sessionid", "session_id", "csrf", "xsrf", "authenticity_token",
)
KEYS_ALT = "|".join(re.escape(k) for k in SENSITIVE_KEY_TOKENS)
# urlencoded: <key>=<value>（key が機微トークンを含むとき value をマスク）
# 先読み境界でトークン有無を先行判定し、[^&=]{0,256}+ により複数語・改行・記号（?等）の
# キーも線形 O(N) を保ったまま網羅的に伏せる（256 文字上限と所有格数量子で ReDoS を完全防止）。
_RE_URLENCODED = re.compile(
    rf"(?i)(?<![^&=?\s])(?=[^&=?\s]*?(?:{KEYS_ALT}))([^&=?\s]++[^&=]{{0,256}}+)=[^&\r\n]*"
)
# JSON: "<key>": "<value>"
# 値は escape-aware（`\"` を含む JSON scalar 全体を伏せる。`"[^"]*"` だと `\"` で切れて末尾漏れ）
_RE_AUTH_SCHEME_PREFIX = re.compile(
    r"^(bearer|basic|token|digest|oauth)\s+", re.IGNORECASE
)
# キーは先読みで機微トークンを確かめてから読み切る。キー長の上限なしで照合が長さに比例する。
_RE_JSON = re.compile(
    rf'("((?=[^"\\]*?(?:{KEYS_ALT}))[^"\\]*+)"\s*:\s*)"((?:\\.|[^"\\])*)"',
    re.IGNORECASE,
)

_RE_URL_SCHEME = re.compile(r"(?i)^[a-z][a-z0-9+.\-]*://")


# 設定済み資格情報の**値**そのもの（キー名に依らず伏せる）。値→label。プロセス全体で 1 つの登録簿で、
# 実行中の持ち主（``secret_scope``）がいる間は消さず、最後の持ち主が抜けるときに捨てる。
MIN_SECRET_LEN = 4  # これ未満は証跡（"a" 等）を壊すため登録しない（skipped_secret_labels に記録）
_SECRET_VALUES: dict[str, str] = {}
skipped_secret_labels: list[str] = []
_MAX_SECRET_PATTERN_VALUE_LENGTH = 4096
_MAX_SECRET_PATTERN_CHARS = 131072
_MAX_SECRET_PATTERN_TOTAL_CHARS = 262144
_secret_holders = 0


def clear_secret_values() -> None:
    """検査の境界で登録を捨てる。実行中の検査の内側から呼ばれた場合は何もしない。"""
    if _secret_holders:
        return
    _SECRET_VALUES.clear()
    skipped_secret_labels.clear()
    _compiled_secrets.clear()
    re.purge()   # re 自身のキャッシュにも値を含むパターンが残る


@contextlib.contextmanager
def secret_scope():
    """1 回の実行の間、登録値を保持する。入れ子・例外・抜ける順序に依らず最後の 1 つが抜けるまで残す。"""
    global _secret_holders
    _secret_holders += 1
    try:
        yield
    finally:
        _secret_holders -= 1
        clear_secret_values()


def register_secret_values(items) -> None:
    """(label, value) を登録する。マーカーは ``[REDACTED:<label>]``。短すぎる値は登録せず記録する。

    YAML 等で型が付いた数値の資格情報も伏せるため int/float は文字列化して登録する。
    bool は ``"True"``/``"False"`` を伏せると証跡を壊すため登録しない。
    """
    for label, value in items:
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            continue
        value = str(value)
        if not value:
            continue
        if len(value) < MIN_SECRET_LEN:
            skipped_secret_labels.append(label)
        else:
            _SECRET_VALUES[value] = label


def collect_configured_secret_values(
    auth_user=None,
    auth_pass=None,
    accounts=None,
    cookies="",
    low_priv_cookies="",
    cookie_list=None,
    low_priv_cookie_list=None,
    headers=None,
):
    """設定済み資格情報から redaction 登録用の値一覧と Cookie 名集合を作る（純粋関数）。

    ``ScanEngine`` と serve（``scan_started`` の配信前）が**同じ値集合**を登録するための
    単一の正典。文字列 Cookie / Cookie リスト / ヘッダ（``Cookie`` を含む）を横断して
    ``(label, value)`` と ``cookie_names`` を返す。登録・クリアのライフサイクルは呼出側が持つ。

    *headers* は呼出側で有効ヘッダ（Bearer 合成・文字列形式の解釈済み）を渡すこと。
    """
    items: list[tuple[str, object]] = [
        ("auth_user", auth_user),
        ("auth_password", auth_pass),
    ]
    for i, acct in enumerate(accounts or []):
        if isinstance(acct, dict):
            items += [
                (f"account{i}_user", acct.get("username")),
                (f"account{i}_password", acct.get("password")),
            ]
    cookie_names: set[str] = set()
    for label, raw in (("cookie", cookies), ("low_priv_cookie", low_priv_cookies)):
        for part in str(raw or "").split(";"):
            cookie_name, sep, value = part.partition("=")
            if sep and cookie_name.strip():
                cookie_names.add(cookie_name.strip())
                items.append((label, value.strip()))
    for cookie in [*(cookie_list or []), *(low_priv_cookie_list or [])]:
        if isinstance(cookie, dict):
            if isinstance(cookie.get("name"), str):
                cookie_names.add(cookie["name"])
            items.append(("cookie", cookie.get("value")))
    for name, value in (headers or {}).items():
        value = str(value or "")
        if str(name).lower() == "cookie":
            cookie_names.update(
                part.partition("=")[0].strip() for part in value.split(";") if "=" in part
            )
        # Authorization 等は "Bearer <token>" 形式なので値全体とトークン単体の両方を登録する。
        items += [(f"header:{name}", value), (f"header:{name}", value.rpartition(" ")[2])]
    return items, cookie_names


# 層の数 → (登録内容, 置換の手順)。組み立ては 1 回 2ms 程度かかるので登録が変わるまで使い回す。
# 秘密の値を含むので、登録と一緒に ``clear_secret_values`` が捨てる。
_compiled_secrets: dict[int, tuple] = {}


def _hex_pattern(number: int, width: int) -> str:
    return "".join(f"[{d.lower()}{d}]" if d.isalpha() else d for d in f"{number:0{width}X}")


def _json_escape_alternatives(character: str) -> list[str]:
    """JSON の書き手がこの文字をエスケープする形（``\\/``・``\\u003c``・``\\"`` など）。英数字は対象外。"""
    import json as _json

    if character.isascii() and character.isalnum():
        return []
    raw = character.encode("utf-16-be", "surrogatepass")
    units = [int.from_bytes(raw[i:i + 2], "big") for i in range(0, len(raw), 2)]
    found = ["".join(rf"\\[uU]{_hex_pattern(unit, 4)}" for unit in units)]
    short = "\\/" if character == "/" else _json.dumps(character)[1:-1]
    if short != character and not short.startswith("\\u"):
        found.append(re.escape(short))
    return found


def _configured_value_pattern(value: str, layers: int, max_pattern_chars: int):
    if len(value) > _MAX_SECRET_PATTERN_VALUE_LENGTH:
        return None
    pieces = []
    pattern_chars = 0
    for character in value:
        encoded = "".join(f"%{_hex_pattern(byte, 2)}" for byte in character.encode("utf-8"))
        double_encoded = "".join(f"%25{_hex_pattern(byte, 2)}" for byte in character.encode("utf-8"))
        # エスケープ形を素の形より先に試す
        alternatives = [*_json_escape_alternatives(character), re.escape(character), encoded]
        if character == " ":
            alternatives.extend((r"\+", r"%[2][bB]"))
        if layers >= 2:
            alternatives.append(double_encoded)
            if character == " ":
                alternatives.append(r"%252[bB]")
        # ``\`` は素の 1 字と 2 字の両方に当たるので、戻り読みで照合が指数時間にならないようにする
        atomic = "?>" if character == "\\" else "?:"
        piece = f"({atomic}" + "|".join(dict.fromkeys(alternatives)) + ")"
        pieces.append(piece)
        pattern_chars += len(piece)
        if pattern_chars > min(_MAX_SECRET_PATTERN_CHARS, max_pattern_chars):
            return None
    return re.compile("".join(pieces))


def _secret_replacements(layers: int):
    """登録値ごとの ``(印, パターン, 素の形)``。パターンが上限を超えるなら None。"""
    import html as _html, json as _json, shlex
    from urllib.parse import quote, quote_plus

    registered = tuple(_SECRET_VALUES.items())
    cached = _compiled_secrets.get(layers)
    if cached and cached[0] == registered:
        return cached[1]
    plan = []
    remaining_pattern_chars = _MAX_SECRET_PATTERN_TOTAL_CHARS
    for value, label in sorted(registered, key=lambda item: len(item[0]), reverse=True):
        pattern = None
        if layers:
            pattern = _configured_value_pattern(value, layers, remaining_pattern_chars)
            if pattern is None:
                plan = None
                break
            remaining_pattern_chars -= len(pattern.pattern)
        unicode_json = _json.dumps(value, ensure_ascii=False)[1:-1]
        forms = (
            value, quote(value, safe=""), quote_plus(value), _json.dumps(value)[1:-1], unicode_json,
            _json.dumps(value)[1:-1].replace("/", "\\/"), unicode_json.replace("/", "\\/"),
            _html.escape(value), _html.escape(value, quote=False),
            shlex.quote(value)[1:-1] if shlex.quote(value).startswith("'") else shlex.quote(value),
        )
        plan.append((f"[REDACTED:{label}]", pattern, tuple(dict.fromkeys(forms))))
    _compiled_secrets[layers] = (registered, plan)
    return plan


def redact_secret_values(text, *, encoded_layers=0):
    """登録済み値と指定層までの URL encoding 形を固定マーカーへ置換する。"""
    if not isinstance(text, str) or not text or not _SECRET_VALUES:
        return text
    plan = _secret_replacements(max(0, min(int(encoded_layers), 2)))
    if plan is None:
        return "[REDACTED]"
    for marker, pattern, forms in plan:
        if pattern is not None:
            text = pattern.sub(marker, text)
        for form in forms:
            if form in text:
                text = text.replace(form, marker)
    return text


# label は保存時の run が決めるため、再開側の登録状態に依存せず形だけで判定する。
# token_lifecycle の ``[REDACTED:len=N]`` は別マーカーなので除く。
_RE_SECRET_MARKER = re.compile(r"\[REDACTED:(?!len=\d+\])[^\]]+\]")


def has_secret_marker(text) -> bool:
    """*text* に資格情報の伏せ字マーカー（``[REDACTED:<label>]``）が含まれるか（label 非依存）。"""
    return isinstance(text, str) and _RE_SECRET_MARKER.search(text) is not None


def contains_secret_value(text: str) -> bool:
    """*text* に登録済みの資格情報値が含まれているか（または既に伏字マーカーを含むか）。"""
    if not isinstance(text, str) or not text:
        return False
    if has_secret_marker(text):
        return True
    if not _SECRET_VALUES:
        return False
    return redact_secret_values(text) != text


def redact_url_values(url):
    """URL の userinfo・query・fragment だけ登録済み値を伏せる。path（識別子）は変えない。"""
    if not isinstance(url, str) or not url or not _SECRET_VALUES:
        return url
    head, rest = "", url
    m = _RE_URL_SCHEME.match(url)
    if m:
        after = url[m.end():]
        cut = min((i for i in (after.find("/"), after.find("?"), after.find("#")) if i != -1),
                  default=len(after))
        userinfo, at, host = after[:cut].rpartition("@")
        head, rest = url[:m.end()] + redact_secret_values(userinfo) + at + host, after[cut:]
    cut = min((i for i in (rest.find("?"), rest.find("#")) if i != -1), default=len(rest))
    return head + rest[:cut] + redact_secret_values(rest[cut:])


# 証跡として永続化する finding のフィールド。これ以外（check_type/field_name/injection_*/
# 各種 id 等の識別子）は値ベース置換の対象にしない（resume のキー一致・再検証を壊さないため）。
# payload は埋め込まれたセッション資格情報を伏せるが、送信時の生攻撃バイトは壊さない。
_EVIDENCE_FIELDS = ("request", "response", "evidence", "response_body_excerpt", "evidence_details",
                    "reproduction_steps", "verification_note", "dialog_message", "payload")


def redact_leaves(value, key=""):
    """文字列葉だけを置換した複製を返す（構造・キー・非文字列は不変）。``*url`` キーは URL 規則。"""
    if isinstance(value, dict):
        return {k: redact_leaves(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_leaves(v, key) for v in value]
    if isinstance(value, str):
        return redact_url_values(value) if key.lower().endswith("url") else redact_secret_values(value)
    return value


# ダッシュボードが識別子として engine へ返す/照合に使うキー。値は伏せない（伏せると返送時に引けない）。
_EVENT_IDENTIFIER_KEYS = frozenset(
    ("name", "field", "field_name", "type", "check_type", "method", "selector", "id"))


def _looks_like_url(text: str) -> bool:
    """値の形で URL を判定する（キー名に依らない）。空白の無い 1 トークンで、絶対 URL か ``/`` 始まり。

    空白を含む文（``http://x 認証失敗: admin`` 等）は URL 規則だと path/本文が残るため自由文として全文置換する。"""
    return len(text.split()) == 1 and (bool(_RE_URL_SCHEME.match(text)) or text.startswith("/"))


def redact_event_data(value, key=""):
    """ダッシュボードのライブイベント用。文字列葉だけ伏せた複製を返す（構造・キー・非文字列は不変）。

    - 値が URL の形（または ``*url`` キー）なら userinfo・query・fragment だけ伏せ、path は不変
      （サイトマップの親子・plan 編集の戻りなど URL を照合キーに使うため）。
    - 識別子キー（name/field/type/check_type/method/selector/id 等）の文字列は伏せない。
    - それ以外（status・メッセージ・request/response 断片・payload 等の自由文）は値ベースで全文置換。
    画像（``image`` / ``*_b64``）は走査せず素通し。資格情報が未登録なら元の値をそのまま返す。"""
    if not _SECRET_VALUES:
        return value
    low = str(key).lower()
    if low == "image" or low.endswith("b64"):
        return value
    if isinstance(value, dict):
        return {k: redact_event_data(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_event_data(v, key) for v in value]
    if not isinstance(value, str) or low in _EVENT_IDENTIFIER_KEYS:
        return value
    if low.endswith("url") or _looks_like_url(value):
        return redact_url_values(value)
    return redact_secret_values(value)


def redact_url_fields(value, key=""):
    """``*url`` / ``*urls`` キーの URL だけ伏せた複製を返す（他の文字列・キー・構造は不変）。

    checkpoint/evidence の URL 系構造（reached_urls・scan_matrix・visited_urls 等）用。値ベースの
    全文置換と違い識別子を書き換えない。"""
    low = str(key).lower()
    if isinstance(value, dict):
        return {k: redact_url_fields(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [redact_url_fields(v, key) for v in value]
    if isinstance(value, str) and (low.endswith("url") or low.endswith("urls")):
        return redact_url_values(value)
    return value


def redact_finding_dict(finding: dict) -> dict:
    """永続化用に finding dict の証跡フィールドの文字列葉と url のクエリ等だけ伏せた複製を返す。

    JSON 文字列へ直列化した後ではなく、dict に対して適用する（値が ``true`` 等でも JSON を壊さない）。"""
    if not isinstance(finding, dict) or not _SECRET_VALUES:
        return finding
    out = dict(finding)
    for name in _EVIDENCE_FIELDS:
        if name in out:
            out[name] = redact_leaves(out[name], name)
    if "url" in out:
        out["url"] = redact_url_values(out["url"])
    return out


def redact_kv_values(text):
    """urlencoded / JSON の機微フィールド値をマスクする（URL query と body で共有）。

    キー名ベースに加え、登録済みの資格情報値はキー名に依らず伏せる。"""
    if not isinstance(text, str) or not text:
        return text
    text = redact_secret_values(text)
    def _redact_json(m):
        val = m.group(3)
        scheme_match = _RE_AUTH_SCHEME_PREFIX.match(val)
        if scheme_match:
            return f'{m.group(1)}"{scheme_match.group(1)} {REDACTED}"'
        return f'{m.group(1)}"{REDACTED}"'

    text = _RE_URLENCODED.sub(lambda m: f"{m.group(1)}={REDACTED}", text)
    text = _RE_JSON.sub(_redact_json, text)
    return text


def is_sensitive_query_key(key: str) -> bool:
    """query キーが機微（値を伏せる対象）かを返す。"""
    low = str(key or "").lower()
    return any(token in low for token in SENSITIVE_KEY_TOKENS)


def redact_url(url, *, drop_userinfo: bool = False):
    """永続化用に URL の資格情報を伏せる（userinfo・機微 query/fragment 値）。

    OAuth implicit 等はトークンを **fragment**（``#access_token=...``）に載せ、``user:pass@host`` の
    **userinfo** も資格情報。checkpoint/レポート/監査ログへ残す前にどちらも伏せる。
    query の**順序・キー・非機微値・``;params``** は保持する（証跡として URL を再現できるように）。

    *drop_userinfo* が True なら userinfo を ``<redacted>@`` ではなく丸ごと除去する
    （Basic 認証 probe の URL を finding へ載せる scanner 向けの意図的な差）。
    """
    if not isinstance(url, str) or not url:
        return url
    result = redact_secret_values(url)  # パス部の値も対象
    # userinfo: scheme://user:pass@host → 資格情報を伏せる
    m = _RE_URL_SCHEME.match(result)
    if m:
        after = result[m.end():]
        cut = [i for i in (after.find("/"), after.find("?"), after.find("#")) if i != -1]
        authority_end = min(cut) if cut else len(after)
        authority = after[:authority_end]
        if "@" in authority:
            host = authority.rpartition("@")[2]
            prefix = host if drop_userinfo else f"{REDACTED}@{host}"
            result = result[:m.end()] + prefix + after[authority_end:]
    # query（? 以降。# があれば分離してフラグメントも処理）
    if "?" in result:
        base, _, rest = result.partition("?")
        query, hsep, frag = rest.partition("#")
        result = f"{base}?{redact_kv_values(query)}"
        if hsep:
            result += f"#{redact_kv_values(frag)}"
    elif "#" in result:
        base, _, frag = result.partition("#")
        result = f"{base}#{redact_kv_values(frag)}"
    return result


# 設定 URL の伏字。画面の URL 解析（``new URL``）を通っても形が変わらない文字だけを使う。
CONFIG_REDACTED = "__redacted__"
# 書き出し形式の ``<redacted>`` が送られてきた場合も、実値としては使わない。
_RE_CONFIG_MARK = re.compile(r"__redacted\d*__|<redacted>")
# フォーム既定値（``/api/config/defaults``）に載る URL 型の設定キー。
CONFIG_URL_KEYS = ("proxy", "login_url", "openai_base_url", "ollama_url", "target_urls",
                   "access_urls", "exclude_urls", "allowed_llm_endpoints")
_RE_CONFIG_URL = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://|//)?([^/?#]*)([^?#]*)(.*)$", re.DOTALL)
_RE_HOST_PORT = re.compile(r"^(?:\[[^\]]*\]|[^:\[\]]*)(?::\d*)?$")
# query・fragment の中でカンマ区切りで始まる別の URL。
_RE_LISTED_URL = re.compile(r",\s*https?://", re.IGNORECASE)


def split_config_url(url: str):
    """設定 URL を ``(scheme, host[:port], path, query+fragment, userinfo)`` に分ける。

    authority を一意に解釈できなければ ``None``。authority より後ろの ``@`` は、userinfo に
    未エンコードの ``/ ? #`` がある形と区別できないので、解釈できない側に倒す。
    """
    scheme, authority, path, tail = _RE_CONFIG_URL.match(url.strip()).groups()
    userinfo, at, host = authority.rpartition("@")
    if "@" in path + tail or not _RE_HOST_PORT.match(host):
        return None
    return scheme or "", host, path, tail, userinfo + at


def redact_config_url(url):
    """設定 URL の表示用。scheme・host・port・path だけを残す。

    userinfo・query・fragment は中身を見ずに丸ごと ``CONFIG_REDACTED`` にする。
    query・fragment にカンマ区切りの URL が続く行は全体を伏せる（一部だけ残すと、続く URL が
    除外の一覧から黙って消えるため）。
    """
    if not isinstance(url, str) or not url.strip():
        return url
    parts = split_config_url(url)
    if parts is None or _RE_LISTED_URL.search(parts[3]):
        return CONFIG_REDACTED
    scheme, host, path, tail, userinfo = parts
    return (scheme + (f"{CONFIG_REDACTED}@" if userinfo else "") + host + path
            + (tail[0] + CONFIG_REDACTED if tail else ""))


def redact_config_lines(lines) -> list:
    """URL の並びを 1 行ずつ伏せる。違う URL が同じ形になる場合は番号を付けて区別する。

    番号の無い同じ形は対応が決まらないため復元されず、伏字残りとして拒否される。
    """
    lines = [str(line) for line in lines]
    shown = [redact_config_url(line) for line in lines]
    same: dict = {}
    for line, form in zip(lines, shown):
        same.setdefault(form, {}).setdefault(line.strip(), len(same[form]) + 1)
    return [
        form.replace(CONFIG_REDACTED, f"__redacted{same[form][line.strip()]}__")
        if len(same[form]) > 1 else form
        for line, form in zip(lines, shown)
    ]


def redact_nested_config_urls(value, key: str = ""):
    """入れ子の設定で、URL 型のキー（``*url`` / ``*urls`` / ``CONFIG_URL_KEYS``）の値だけ伏せた複製を返す。"""
    low = str(key).lower()
    url_key = low in CONFIG_URL_KEYS or low.endswith(("url", "urls"))
    if isinstance(value, dict):
        return {k: redact_nested_config_urls(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        if url_key and all(isinstance(v, str) for v in value):
            return redact_config_lines(value)
        return [redact_nested_config_urls(v, key) for v in value]
    if isinstance(value, str) and url_key:
        return "\n".join(redact_config_lines(value.split("\n")))
    return value


def unrestored_config_url_keys(cfg: dict) -> list:
    """実値へ戻した後も伏字が残る URL 設定キー（利用者が伏せた URL の一部を書き換えた）。"""
    return [
        key for key in CONFIG_URL_KEYS
        if any(_RE_CONFIG_MARK.search(unquote_plus(line)) for line in _config_url_lines((cfg or {}).get(key)))
    ]


def _config_url_lines(value) -> list:
    """設定値（改行区切りの文字列か list）を URL の list にする。"""
    items = value.split("\n") if isinstance(value, str) else value if isinstance(value, (list, tuple)) else []
    return [str(item).strip() for item in items]


def redact_config_urls(cfg: dict) -> dict:
    """URL 型の設定値だけ伏せた浅いコピーを返す（形は str / list のまま）。"""
    out = dict(cfg or {})
    for key in CONFIG_URL_KEYS:
        value = out.get(key)
        if isinstance(value, str):
            out[key] = "\n".join(redact_config_lines(value.split("\n")))
        elif isinstance(value, (list, tuple)):
            out[key] = redact_config_lines(value)
    return out


def restore_config_urls(cfg: dict, configured: dict) -> dict:
    """画面が伏せた URL をそのまま送り返したら、サーバー側の実値へ戻す（浅いコピー）。

    伏せた形と一致する URL だけを戻す。利用者が書き換えた値と空欄はそのまま使う。
    """
    out = dict(cfg or {})
    for key in CONFIG_URL_KEYS:
        value = out.get(key)
        lines = [url for url in _config_url_lines((configured or {}).get(key)) if url]
        originals = dict(zip(redact_config_lines(lines), lines))
        if not originals or not isinstance(value, (str, list, tuple)):
            continue

        def restore(item):
            return originals.get(item.strip(), item) if isinstance(item, str) else item

        if isinstance(value, str):
            out[key] = "\n".join(restore(line) for line in value.split("\n"))
        else:
            out[key] = [restore(item) for item in value]
    return out


# 値の続きがある場合は別の値（``?next=/`` と ``?next=/home``）なので置換しない。
_MASK_END = r"(?![A-Za-z0-9_\-/%=+~])"
_RE_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
# これより短い引数値は、そこで終わるときだけ伏せる（``page=1`` で ``page=12`` を壊さない）。
_MASK_PREFIX_MIN = 4


def _encoded_forms(text: str) -> list:
    """引数の名前・値が出力に現れ得る形（生・デコード後・エンコード。二重エンコードは扱わない）。長い順。"""
    decoded = {text, unquote(text), unquote_plus(text)}
    forms = decoded | {f for d in decoded for f in (quote(d), quote(d, safe=""), quote_plus(d))}
    for case in (str.upper, str.lower):
        forms |= {_RE_PCT.sub(lambda m: case(m[0]), f) for f in list(forms)}
    return sorted(forms - {""}, key=len, reverse=True)


def _url_params(tail: str):
    """``?query#fragment`` の値のある引数を ``(name, value)`` で返す。"""
    query, _, fragment = tail.partition("#")
    for part in (query[1:], fragment):
        # 値に未エンコードの ``;`` ``?`` がある形も残すため、``&`` だけで分けた組も使う。
        for piece in {*part.split("&"), *re.split(r"[?&;]", part)}:
            name, _, value = piece.partition("=")
            if value:
                yield name, value


def restored_url_masks(submitted: dict, resolved: dict) -> tuple:
    """実値へ戻した URL を出力から消すための ``(正規表現, 置換関数)``。適用順。

    URL 全体・``userinfo@``・``?query``・``#fragment`` を長い順に当て、続けて引数 1 個ずつ
    （``name=value``）を当てる。引数単位は、他の引数や順序を書き換えた URL のため。
    裸の値は無関係な path や語まで壊すので置換しない（単独で現れる値は消せない）。
    """
    masks: dict = {}
    params: set = set()
    for key in CONFIG_URL_KEYS:
        sent = set(_config_url_lines((submitted or {}).get(key)))
        for url in _config_url_lines((resolved or {}).get(key)):
            if not url or url in sent:
                continue
            parts = split_config_url(url)
            tail, userinfo = (parts[3], parts[4]) if parts else ("", "")
            if not parts:
                # path や query に生の ``@`` がある URL も、引数単位では伏せる。
                params.update(_url_params(re.sub(r"^[^?#]*", "", url)))
            last = re.split(r"[?&;#]", tail)[-1].partition("=")
            short = bool(last[1]) and len(unquote_plus(last[2])) < _MASK_PREFIX_MIN
            masks[url] = (re.escape(url) + (_MASK_END if short else ""), redact_config_url(url))
            query, _, fragment = tail.partition("#")
            if userinfo:
                masks.setdefault(userinfo, (r"(?<![A-Za-z0-9._%+-])" + re.escape(userinfo),
                                            f"{CONFIG_REDACTED}@"))
            for part in (query, f"#{fragment}"):
                if len(part) > 1:
                    masks.setdefault(part, (re.escape(part) + _MASK_END, part[0] + CONFIG_REDACTED))
            params.update(_url_params(tail))
    out = [(re.compile(pattern), lambda _m, shown=shown: shown)
           for _raw, (pattern, shown) in sorted(masks.items(), key=lambda i: len(i[0]), reverse=True)]
    for name, value in sorted(params, key=lambda p: (len(p[1]), p), reverse=True):
        names = "|".join(map(re.escape, _encoded_forms(name)))
        values = "|".join(map(re.escape, _encoded_forms(value)))
        end = _MASK_END if len(unquote_plus(value)) < _MASK_PREFIX_MIN else ""
        out.append((re.compile(rf"(?<![^?&;#])((?:{names})=)(?:{values}){end}"),
                    lambda m: m[1] + CONFIG_REDACTED))
    return tuple(out)


def apply_url_masks(value, masks: tuple):
    """文字列葉に ``restored_url_masks`` を適用した複製を返す。dict のキーは変えない。"""
    if not masks:
        return value
    if isinstance(value, dict):
        return {k: apply_url_masks(v, masks) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [apply_url_masks(v, masks) for v in value]
    if isinstance(value, str):
        for pattern, replace in masks:
            value = pattern.sub(replace, value)
    return value


def _config_url_range(line: str) -> str:
    """伏せた行が指していた範囲（userinfo・query・fragment を落とした URL）。分からなければ行のまま。"""
    parts = None if _RE_CONFIG_MARK.fullmatch(line) else split_config_url(line)
    if parts is None:
        return line
    shown = "".join(parts[:3])
    # ``*`` を含む除外は URL 全体との glob 照合なので、落とした query の分を足す。
    # 照合側（``is_url_excluded``）は全角 ``＊`` も ``*`` とみなす。
    wildcard = "*" in shown or "＊" in shown
    return shown + ("*" if wildcard and not shown.endswith(("*", "＊")) else "")


def restore_stored_config_urls(stored: dict, configured: dict) -> dict:
    """保存済みスキャン設定の伏字を戻す。対象を広げる側には倒さない。

    サーバー既定が保存後に変わると、伏せた行は別の値へ戻るか戻らない。そのため除外は伏せる前の
    範囲も残し（範囲が分からない行は伏字のまま残すので、呼び出し側は使わない）、全体が伏字の
    対象行はホストが変わり得るので捨てる。
    """
    stored = dict(stored or {})
    for key in ("target_urls", "access_urls"):
        if stored.get(key):
            lines = [u for u in _config_url_lines(stored[key]) if not _RE_CONFIG_MARK.fullmatch(u)]
            stored[key] = "\n".join(lines) if isinstance(stored[key], str) else lines
    out = restore_config_urls(stored, configured)
    marked = [u for u in _config_url_lines(stored.get("exclude_urls")) if has_config_mark(u)]
    if marked:
        lines = [u for u in _config_url_lines(out["exclude_urls"]) if u and not has_config_mark(u)]
        lines += [_config_url_range(u) for u in marked]
        out["exclude_urls"] = "\n".join(lines) if isinstance(stored["exclude_urls"], str) else lines
    return out


def has_config_mark(text) -> bool:
    """設定 URL の伏字が残っているか（このままアクセスしてはいけない）。"""
    return bool(_RE_CONFIG_MARK.search(unquote_plus(str(text))))


def numbered_shown_urls(urls, shown_url, table: dict = None) -> dict:
    """*urls* の ``{表示形: 実 URL}``。表示が同じになる別の URL は番号で区別する。

    *table* は割り当て済みの対応で、追記だけする（一度使った表示名を別の URL に付け替えない）。
    """
    table = {} if table is None else table
    names: dict = {}

    def numbered(shown, number):
        return (shown.replace(CONFIG_REDACTED, f"__redacted{number}__")
                if CONFIG_REDACTED in shown else f"{shown}#__redacted{number}__")

    for url in urls:
        shown = key = shown_url(url)
        number = 1
        while table.get(key, url) != url:
            number += 1
            key = numbered(shown, number)
        table[key] = names[key] = url
        if number > 1 and shown == shown_url(table[shown]):
            # 番号の無い表示は拒否されるので、1 件目にも指定できる名前を用意する。
            first, alias = table[shown], numbered(shown, 1)
            while table.get(alias, first) != first:  # 同じ文字列の実 URL を上書きしない
                alias = numbered(alias, 1)
            table[alias] = first
            if names.pop(shown, None) is not None:
                names[alias] = first
    return names
