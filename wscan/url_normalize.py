"""checkpoint キー専用の保守的な URL 正規化。"""
from __future__ import annotations

from typing import Any
from urllib.parse import parse_qsl, unquote, unquote_plus, urlencode, urlsplit, urlunsplit

from wscan import output_masks
from wscan.url_scope import is_route_fragment, redact_url_values


# `/` は **含めない**：``?next=/home`` と ``?next=/admin`` のような path/route 値まで空化すると
# 別ルートを「既知」と誤判定し、_enqueue_observed_probe_work が probe を作らず偽 COMPLETE に
# なる。真の注入マーカー（``<>"'`` 等）を含む値だけ空化して payload 変種を dedup
# する。純粋な path 値（``/`` と英数のみ）は routing 値として保持する。
_INJECTION_META_CHARS = frozenset("<>\"'`;(){}|\\%*")


def _looks_url_valued(value: str) -> bool:
    """値が URL/準 URL（SSRF・open-redirect payload）かを判定する（純粋）。

    ``http://127.0.0.1/``・``http://169.254.169.254/...``・``https://evil.com``・``//evil.com`` は
    メタ文字を含まず 64 字以下でも payload。scheme:// 始まり・protocol-relative ``//``・``://`` 含有を
    URL 値とみなす。単一スラッシュ始まりの routing 値（``/home``）は URL 値ではないので保持される。
    """
    low = value.strip().lower()
    return (
        low.startswith(("http://", "https://", "ftp://", "file://", "gopher://", "dict://", "ldap://", "//"))
        or "://" in low
    )


def _normalized_query(query: str) -> str:
    """注入らしい値だけを空化した query（query / fragment query 共通・純粋）。

    **観測順を保持**する。key ソートすると ``?action=transfer&stage=confirm`` と
    ``?stage=confirm&action=transfer`` のように順序で操作を選ぶアプリで別ページが同一 identity になり、
    後者を「既知」として probe せず偽の完全カバレッジになる。
    """
    pairs: list = []
    for key, value in parse_qsl(query, keep_blank_values=True):
        # ponytail: メタ文字・64文字超・URL 値の簡易判定。必要なら routing の明示契約へ。
        if (len(value) > 64
                or any(char in _INJECTION_META_CHARS or char.isspace() for char in value)
                or _looks_url_valued(value)):
            value = ""
        if (key, value) not in pairs:
            pairs.append((key, value))
    return urlencode(pairs)


def endpoint_identity(url: str) -> str:
    """routing 値は保持し、注入らしい値だけを空にして probe の重複を除く。"""
    parsed = urlsplit(url)
    return urlunsplit(parsed._replace(query=_normalized_query(parsed.query), fragment=""))


def _normalize_fragment_query(fragment: str) -> str:
    """route-like fragment 内の query payload を正規化する（純粋）。

    ``/search?q=' OR 1=1`` と ``/search?q=x`` が別 identity にならないよう、fragment の
    ``?`` 以降を endpoint_identity と同じ規則で正規化（注入値の空化＋key ソート）する。
    ``?`` を持たない fragment はそのまま返す。URL 値（SSRF/open-redirect payload）の空化も
    endpoint_identity と共通の判定で行う。
    """
    path, sep, query = fragment.partition("?")
    if not sep:
        return fragment
    return path + "?" + _normalized_query(query)


def route_aware_identity(url: str) -> str:
    """endpoint_identity（注入値の空化＋query ソートで payload 変種を dedup）に、
    client-side route を示す fragment を **保持**して合成した identity。

    endpoint_identity は fragment を落とすため、hash ルート SPA の ``/app#/users`` と
    ``/app#/admin`` が同一 identity になり、2つ目のルートが「既知」として probe queue から
    抑止されていた。route らしい fragment（``/`` や ``!`` 始まり、または ``/`` を含む）だけを
    付け直し、payload 変種の dedup（値の空化・query ソート）はそのまま活かす。純粋関数。
    """
    base = endpoint_identity(url)
    fragment = urlsplit(url).fragment
    if is_route_fragment(fragment):
        # fragment 内の query payload も正規化する。さもないと SPA route の payload 変種
        # （`/app#/search?q=<payload>`）が毎回別 identity になり probe queue を再帰的に膨張させ
        # global budget を食い潰す。route path 自体は保持する。
        return f"{base}#{_normalize_fragment_query(fragment)}"
    return base


# 名前だけで意味を持ち得ない、純粋なキャッシュバスター/CSRF トークン。
_ALWAYS_VOLATILE_KEYS = frozenset(
    {
        "_",
        "cb",
        "_cb",
        "cachebuster",
        "cache_buster",
        "cache-buster",
        "cachebust",
        "_dc",
        "csrf",
        "_csrf",
        "csrf-token",
        "csrf_token",
        "csrftoken",
        "csrfmiddlewaretoken",
        "xsrf",
        "xsrf-token",
        "xsrf_token",
        "x-csrf-token",
        "x_csrf_token",
        "x-xsrf-token",
        "x_xsrf_token",
        "anti-csrf-token",
        "anti_csrf_token",
        "authenticity_token",
        "requestverificationtoken",
        "__requestverificationtoken",
    }
)

# 名前自体がtransienceを強く示すため、epoch数字またはランダムトークンの場合に除くキー。
_TRANSIENT_NAME_KEYS = frozenset({"nonce", "_nonce", "rand", "random"})


def _looks_random_token(value: str) -> bool:
    """16文字以上のhex/base64url英数トークンらしさを判定する（純粋）。"""
    return len(value) >= 16 and all(
        char.isascii() and (char.isalnum() or char in "_-") for char in value
    )


def _looks_epoch_digits(value: str) -> bool:
    """8桁以上のASCII数字列かを判定する（純粋）。"""
    return len(value) >= 8 and value.isascii() and value.isdigit()


def _split_query_item(item: str) -> tuple[str, str]:
    """raw query item から判定用の key/value をデコードして返す。"""
    # 判定用のデコードのみ（raw item は kept で保持）。非 UTF-8 の
    # percent-encoded オクテット(blob=%FF 等)で例外を出して正規化全体を無効化
    # しないよう errors="replace" で寛容にデコードする。
    raw_key, separator, raw_value = item.partition("=")
    key = unquote_plus(raw_key, encoding="utf-8", errors="replace")
    value = (
        unquote_plus(raw_value, encoding="utf-8", errors="replace")
        if separator
        else ""
    )
    return key, value


def normalize_proxy_server(raw: str) -> str:
    """proxy サーバ URL を Playwright/httpx が受理できる形へ正規化する（純粋）。

    Playwright は ``proxy.server`` を内部で ``new URL()`` に通すため、host を取れない値や
    内部に空白を含む値だと ``BrowserType.launch: Invalid URL`` で launch 全体が落ちる。
    さらに呼び出し側の ``if self.proxy:`` ガードは空白のみ文字列（truthy）を素通りさせる。

    - 前後空白を除く（空白のみ＝proxy 無効として "" を返す）。
    - scheme が無ければ ``http://`` を補う（``127.0.0.1:8080`` 等の慣用表記を許容）。
    - host が取れない/内部に空白等の不正文字がある値は ``ValueError`` を投げ、
      Playwright の不可解な "Invalid URL" ではなく実行前に原因を明示する
      （セキュリティ用途上、不正 proxy を黙って無効化して攻撃通信を迂回させない）。

    戻り値は "" （proxy 無効）または正規化済み URL。
    """
    if not raw:
        return ""
    server = raw.strip()
    if not server:
        return ""
    if "://" not in server:
        # 127.0.0.1:8080 / localhost:3128 のような scheme 省略表記を許容。
        server = "http://" + server
    if any(char.isspace() for char in server):
        raise ValueError(
            f"proxy の値が不正です（空白を含み URL として解釈できません）。"
            "例: http://127.0.0.1:8080"
        )
    parsed = urlsplit(server)
    if not parsed.scheme or not parsed.hostname:
        raise ValueError(
            f"proxy の値が不正です（host を解釈できません）。"
            "例: http://127.0.0.1:8080"
        )
    return server


def split_proxy_credentials(server: str) -> tuple[str, str | None, str | None]:
    """proxy URL の userinfo を (server, username, password) へ分離する（純粋）。

    Chromium の ``--proxy-server`` は URL 内の ``user:pass@`` を認証に使わないため、
    browser-use の ``ProxySettings`` には userinfo を除いた server と username/password を
    別々に渡す必要がある（userinfo を残すと認証が有効化されず、引数にも資格情報が残る）。

    - userinfo が無い（非認証 proxy・空文字）なら入力をそのまま返し、資格情報は ``None``。
    - username/password はパーセントデコードする（``p%40ss`` → ``p@ss``）。
    - ``user@host`` のように password が無い場合は password を ``None`` にする。
    - host:port・path 等の userinfo 以外の部分は変更しない（IPv6 の角括弧も保持）。
    """
    if not server:
        return server, None, None
    parsed = urlsplit(server)
    if "@" not in parsed.netloc:
        return server, None, None
    userinfo, _, hostport = parsed.netloc.rpartition("@")
    raw_user, sep, raw_pass = userinfo.partition(":")
    username = unquote(raw_user) or None
    password = unquote(raw_pass) if sep else None
    stripped = urlunsplit(
        (parsed.scheme, hostport, parsed.path, parsed.query, parsed.fragment)
    )
    return stripped, username, password


def normalize_proxy_endpoint(raw: str) -> str:
    """プロキシ URL から認証情報を除いた正規化エンドポイントを返す（純粋）。

    normalize_proxy_server と split_proxy_credentials を再利用し、
    scheme/host:port/path を正規化して返す。
    ユーザー名・パスワード等の資格情報は一切含めない。
    空文字・空白のみの場合は ``""`` を返す。
    """
    if not raw:
        return ""
    server = normalize_proxy_server(raw)
    if not server:
        return ""
    stripped, _, _ = split_proxy_credentials(server)
    parsed = urlsplit(stripped)
    scheme = (parsed.scheme or "http").lower()
    netloc = parsed.netloc.lower()
    path = parsed.path.rstrip("/")
    if path:
        return f"{scheme}://{netloc}{path}"
    return f"{scheme}://{netloc}"


def extract_proxy_credentials(
    proxy: str = "",
    session: Any = None,
) -> tuple[str | None, str | None]:
    """プロキシ認証情報 (username, password) を抽出する（純粋）。

    proxy 文字列（userinfo 形式）または session.browser_profile.proxy から取得する。
    パスワード等の秘密情報は保持・ログ記録しない。
    """
    if proxy:
        _, username, password = split_proxy_credentials(proxy)
        if username is not None or password is not None:
            return username, password
    if session is not None:
        profile = getattr(session, "browser_profile", None)
        proxy_cfg = getattr(profile, "proxy", None)
        if proxy_cfg is not None:
            username = getattr(proxy_cfg, "username", None)
            password = getattr(proxy_cfg, "password", None)
            if username or password:
                return username, password
    return None, None


def has_proxy_auth(proxy: str = "", session: Any = None) -> bool:
    """プロキシ認証が設定されているかを判定する（純粋）。"""
    username, password = extract_proxy_credentials(proxy, session)
    return bool(username or password)


def strip_path_trailing_slash(url: str) -> str:
    """URL のパス成分の末尾スラッシュだけを除く（クエリ値/fragment は不変・純粋）。

    attempt_ledger の共有キー（stable_key_parts の url）を、旧来の whole-url ``rstrip("/")``
    と実質同一に保ちつつ、末尾がスラッシュのパス値クエリ（``?z=/admin/``）を壊さない。
    解析不能時は安全側として入力をそのまま返す。
    """
    try:
        parsed = urlsplit(url)
        raw_scheme = url[: url.find(":")] if parsed.scheme else ""
        return urlunsplit(
            parsed._replace(scheme=raw_scheme, path=parsed.path.rstrip("/"))
        )
    except Exception:
        return url


def normalize_url_for_key(url: str) -> str:
    """揮発クエリを除き、checkpoint identity 用の安定した URL を返す。

    未知のキー・パス・値・scheme/netloc の表記をすべて保持し、既知の揮発クエリだけを
    除く（クエリ項目の raw 表現も保持し、判定にだけデコード済みキーを使う）。パスは
    変更しないため冪等（normalize∘normalize=normalize）。解析不能時は安全側として入力を返す。
    """
    try:
        parsed = urlsplit(url)
        # urlsplit は scheme を暗黙に小文字化するため、入力時の表記を退避する。
        raw_scheme = url[: url.find(":")] if parsed.scheme else ""
        kept: list[tuple[str, str]] = []
        for item in parsed.query.split("&") if parsed.query else []:
            key, value = _split_query_item(item)
            folded_key = key.casefold()
            if folded_key in _ALWAYS_VOLATILE_KEYS:
                continue
            if folded_key in _TRANSIENT_NAME_KEYS and (
                _looks_epoch_digits(value) or _looks_random_token(value)
            ):
                continue
            # 曖昧名キー（時刻/版）は value だけで transience を確実に判定できず、
            # 通常層では偽陰性が最悪のため保持する。標準的 cache-buster 名は
            # ALWAYS set が吸収する。`t=<epoch>` 型の非標準 cache-buster は
            # 正規化しない（安全側の既知制約）。
            kept.append((key, item))

        # クエリ順は app 定義で order-sensitive なエンドポイント（?action=transfer&stage=confirm
        # vs ?stage=confirm&action=transfer）を潰さないよう、**非揮発パラメータの観測順を保持**する
        # （ソートすると別 operation を同一 checkpoint identity にして初回でも偽陰性）。
        # 揮発項目のみ除去済み。
        # route fragment の判定は url_scope.is_route_fragment が正典
        # （manual_crawl._strip_in_page_anchor / engine の flow マッチと同じ規則）。
        keep_frag = parsed.fragment if is_route_fragment(parsed.fragment) else ""
        # パス末尾スラッシュは **除去後クエリ(query_str)も保持 fragment(keep_frag)も無い**
        # ときだけ吸収する。query_str と keep_frag はどちらも正規化後に不変なので **冪等**
        # （normalize∘normalize=normalize）。同時に: (a) slash 非依存 /a/≡/a
        # （長年の中核契約）、(b) 生存クエリがあれば /app/?x と /app?x を区別、(c) 保持 SPA
        # fragment があれば /app/#/admin と /app#/admin を区別。volatile のみの
        # クエリ(/app/?nonce・fragment 無し)は除去後 slash だけの差になり /app へ収束する
        # （slash 非依存の帰結として容認）。クエリ値/ fragment は不変。
        query_str = "&".join(item for _, item in kept)
        norm_path = parsed.path if (query_str or keep_frag) else parsed.path.rstrip("/")
        # 元 URL に明示的な `?`（空クエリ含む）があったかを保持する。urlsplit は /p と /p?
        # を両方 query="" で表し urlunsplit は両方 /p に潰すため、アプリが両者を区別すると
        # 誤って同一 checkpoint キーになり片方を skip する。volatile 除去で
        # query が空になった場合も元に `?` があれば保持する。had_query_delim/query_str/keep_frag は
        # 正規化後も不変なので冪等。
        had_query_delim = bool(parsed.query) or ("?" in url.split("#", 1)[0])
        base = urlunsplit(
            parsed._replace(
                scheme=raw_scheme, path=norm_path, query="", fragment=""
            )
        )
        if query_str:
            q = "?" + query_str
        elif had_query_delim:
            q = "?"
        else:
            q = ""
        frag = "#" + keep_frag if keep_frag else ""
        return base + q + frag
    except Exception:
        return url


def key_url(url: str) -> str:
    """永続キー用の URL。正規化に加え、設定済み資格情報の値をクエリ等から伏せる（path は不変）。

    保存側・照合側が同じ関数を通るので、資格情報を伏せてもキーは一致する。設定 URL の秘密は
    ``output_masks.mask_key`` で伏せる（別の URL が同じキーにならない形）。"""
    return output_masks.mask_key(redact_url_values(normalize_url_for_key(url or "")))
