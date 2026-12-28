"""HTTP リクエスト / ペイロードのログを JSONL 形式で保存するユーティリティ。

スキャン中に送信したすべての HTTP リクエスト（メソッド・URL・ヘッダ・
``post_data``）とレスポンスのステータス、および各フィールドへ投入した
ペイロードを ``output_dir`` 配下のファイルへ追記する。スキャン後の監査・
再現・デバッグ用途に利用する。

- ``http_requests.jsonl`` … ブラウザが送信した全リクエスト/レスポンス
- ``payloads.jsonl``       … 各フィールドへ投入したペイロード

いずれも 1 行 1 レコードの JSON Lines 形式。ログ書き込みはスキャン本体を
妨げないよう、失敗しても例外を握りつぶす（ベストエフォート）。
"""
import collections
import json
import httpx
import math
import re
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
import uuid
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from wscan import output_masks, url_scope

# 巨大な post_data でログが肥大化するのを防ぐための上限（文字数）
_MAX_POST_DATA = 20000
# 画面の通信欄へ配る本文の上限（画面の表示は先頭 2000 文字）
_MAX_SCREEN_BODY = 2000
# 伏せ処理の対象を切るときの余白。切れ目で分断された値が残らないよう、切った場合はこの分を捨てる
_CUT_MARGIN = 4096
_CURRENT_PROBE = ContextVar("outgoing_probe", default=None)


def current_probe(logger):
    context = _CURRENT_PROBE.get()
    return context if context is not None and context["logger"] is logger else None


def redact_graphql_url(url):
    """GraphQL GET operations can contain arbitrary literals and variable secrets."""
    parts = urlsplit(redact_url(url))
    query = urlencode([(key, "<redacted>" if key.lower() in {"query", "variables", "extensions"} else value)
                       for key, value in parse_qsl(parts.query, keep_blank_values=True)])
    return urlunsplit(parts._replace(query=query))


def _count_existing_records(path: Path) -> int:
    """既存 JSONL の有効レコード行数を数える（純粋・ベストエフォート）。

    append 再利用時にカウンタを既存行数から始めるため。壊れた行/欠損ファイルは 0 側に倒す
    （空・非 JSON 行は数えない）。
    """
    try:
        # errors="replace": 中断で末尾に不完全な UTF-8 が残っても UnicodeDecodeError で
        # 初期化を落とさず、その行を非 JSON として数えないだけにする。
        with open(path, "r", encoding="utf-8", errors="replace") as fp:
            count = 0
            for line in fp:
                line = line.strip()
                if not line:
                    continue
                try:
                    json.loads(line)
                except Exception:
                    continue
                count += 1
            return count
    except OSError:
        return 0

# 監査ログは output/ 配下に保存され、ダッシュボードが（既定では認証なしで）
# 配信しうる。認証情報がそのまま残ると閲覧者に漏れるため、書き込み前に
# 機微なヘッダ値・ボディフィールドをマスクする。
_REDACTED = url_scope.REDACTED

# 値をマスクするヘッダ名（小文字・完全一致）。
# ここが機密ヘッダの**単一の正典**。scanners/base（merge_template_headers / evidence redaction）も
# この集合＋runtime 登録を `is_sensitive_header` 経由で共有する（二重管理の同期漏れ防止）。
_SENSITIVE_HEADERS = frozenset({
    "authorization", "proxy-authorization", "authentication",
    "cookie", "set-cookie", "x-api-key", "api-key", "apikey",
    "x-auth-token", "x-access-token", "x-amz-security-token",
    "csrf-token", "csrf_token", "xsrf-token", "xsrf_token",
    "x-csrf-token", "x-xsrf-token",
})

# ユーザーが --header/ダッシュボードで設定したカスタムヘッダ名（実行時登録）。
# 非標準名の認証ヘッダ（X-Company-Auth 等）も伏字化するために使う。
_RUNTIME_SENSITIVE_HEADERS: set[str] = set()


def register_sensitive_headers(names) -> None:
    """カスタムヘッダ名を伏字対象に登録する（小文字化。冪等）。"""
    _RUNTIME_SENSITIVE_HEADERS.update(str(name).lower() for name in names)


def clear_sensitive_headers() -> None:
    """登録済みのカスタムヘッダ名を消す（主にテスト用）。"""
    _RUNTIME_SENSITIVE_HEADERS.clear()


def _is_sensitive_header(name) -> bool:
    normalized = str(name).strip("\"'").lower()
    return (
        normalized in _SENSITIVE_HEADERS
        or normalized in _RUNTIME_SENSITIVE_HEADERS
    )


def is_sensitive_header(name) -> bool:
    """ヘッダ名が機密（静的集合 or runtime 登録）かを返す（正典の公開 API）。

    scanners/base の資格情報判定（テンプレ上書き禁止・evidence redaction）が独自集合を
    持たずにここへ委譲するための単一の正典。runtime 登録ヘッダも拾う。
    """
    return _is_sensitive_header(name)


# urlencoded / JSON ボディや URL クエリでマスクするキーのトークン（部分一致）。
# 正典は url_scope（URL redaction と同じ集合・正規表現を共有する）。名前は後方互換のため残す。
_SENSITIVE_BODY_KEYS = url_scope.SENSITIVE_KEY_TOKENS
_KEYS_ALT = url_scope.KEYS_ALT
# 切り詰め境界で閉じ引用符が切れた機微 JSON 値（`"password": "SUPERS`）。
# キーは先読みと所有格数量子で読み、長い文字列でも照合が長さに比例する。末尾の \ はエスケープの途中で切れた場合。
_RE_JSON_TAIL = re.compile(
    rf'(?is)("(?=[^"\\]*?(?:{_KEYS_ALT}))[^"\\]*+"\s*:\s*)"(?:\\.|[^"\\])*\\?\Z')

# RFC 3986 userinfo plus @ handles malformed credentials without crossing header structure.
_URL_USERINFO = re.compile(
    r"(?i)(?<![a-z0-9+.\-])((?:[a-z][a-z0-9+.\-]*+:)?//)([A-Za-z0-9._~%!$&'()*+,;=:@\-]*)@"
)
_FREEFORM_COOKIE_HEADER = re.compile(
    r"(?i)(?<![\w-])(set-cookie|cookie)(\s*[:=]\s*)([^\r\n]*)"
)

_DETERMINERS_BEFORE_BEARER = frozenset({
    "the", "a", "an", "this", "that", "every", "each", "any", "no", "which", "whose",
    "sole", "legal", "rightful", "valid", "passport", "standard", "torch", "pall", "armor", "cup",
})

_PROSE_WORDS = frozenset({
    "of", "to", "for", "in", "on", "at", "by", "from", "with", "and", "or",
    "the", "a", "an", "that", "this", "which", "who", "whom", "whose",
    "is", "was", "are", "were", "be", "been", "being", "has", "have", "had",
    "do", "does", "did", "shall", "will", "can", "could", "may", "might", "must", "should", "would",
    "bonds", "bond", "shares", "share", "cheque", "cheques", "check", "checks",
    "notes", "note", "certificate", "certificates", "instrument", "instruments",
    "paper", "papers", "security", "securities", "draft", "drafts",
    "passport", "passports", "document", "documents", "card", "cards",
    "letter", "letters", "message", "messages", "news", "name", "names",
    "party", "parties", "holder", "holders", "person", "persons", "owner", "owners", "identity",
    "token", "tokens", "auth", "authentication", "authorization", "scheme", "schemes",
    "header", "headers", "type", "types", "format", "formats", "credential", "credentials",
    "mode", "modes", "support", "specification", "spec", "standard", "standards",
    "protocol", "protocols", "flow", "flows", "exchange", "usage", "endpoint", "endpoints",
})

_HEADER_LINE_AUTH_PATTERN = re.compile(
    r"""(?<![\w-])(["']?[A-Za-z0-9_-]+["']?)"""
    r"""(\s*+[:=]\s*+)"""
    r"""(["']?)((?:bearer|basic|token|digest|oauth)\b)?(\s*)([^\r\n"'\],;}]+)(["']?)""",
    re.VERBOSE | re.IGNORECASE,
)

_QUOTED_AUTH_SCHEME_PATTERN = re.compile(
    r"""(["'])((?:bearer|basic|token|digest|oauth)\s+)([^\s"'\\]+)\1""",
    re.IGNORECASE,
)

_HEADER_AUTH_KEY_PATTERN = re.compile(
    r'''(?<![\w-])(["']?[A-Za-z0-9_-]++["']?)\s*+[:=]''',
    re.IGNORECASE,
)

_ADDITIONAL_HEADER_LINE_AUTH_PATTERN = re.compile(
    r"""(?<![\w-])(["']?[A-Za-z0-9_-]++["']?)"""
    r"""(\s*+[:=]\s*+)"""
    r"""(["']?)((?:bearer|basic|token|digest|oauth|aws4-hmac-sha256)\b)?(\s*+)([^\r\n"'\],;}]+(?:\s*+,\s*+(?!["']?[A-Za-z0-9_-]++["']?\s*+[:=])[^\r\n"'\],;}]+)*+)(["']?)""",
    re.VERBOSE | re.IGNORECASE,
)

_DIGEST_AUTH_PATTERN = re.compile(
    r"""(?i)(?<![\w-])(digest)(\s++)(?=[a-z_]+\s*+=)(?:[a-z_]+\s*+=\s*+(?:\\"[^"\\\r\n]*+\\"|"(?:\\[^\r\n]|[^"\\\r\n])*+"|'(?:\\[^\r\n]|[^'\\\r\n])*+'|[^\s,"'\r\n\],;}]+)(?:\s*+,\s*+(?=[a-z_]+\s*+=))?)++"""
)

_AWS_SIGV4_PATTERN = re.compile(
    r"""(?i)(?<![\w-])(aws4-hmac-sha256)(\s++)(?=credential=|signedheaders=|signature=)(?:(?:credential|signedheaders|signature)\s*+=\s*+[^\s,"'\r\n\]}]+(?:\s*+,\s*+(?=(?:credential|signedheaders|signature)\s*+=))?)++"""
)

_URLENCODED_HEADER_AUTH_PATTERN = re.compile(
    r"""(?i)(?<![\w%-])([A-Za-z0-9_-]++)((?:%20|\+)*+%3[aA](?:%20|\+|\s)*+)((?:(?:bearer|basic|token|digest|oauth|aws4-hmac-sha256)(?:%20|\+|\s)++)?+)([^\s"'&<>#\],;}]+)"""
)

_AUTH_VALUE_PATTERN = r'''(?:\\"[^"\\\r\n]*+\\"|"(?:\\[^\r\n]|[^"\\\r\n])*+"|'(?:\\[^\r\n]|[^'\\\r\n])*+'|[^\s,"'\r\n\],;}]+)'''
_MASKED_DIGEST_AUTH_PATTERN = re.compile(
    r'''(?i)(?<![\w-])(digest)(\s++)(''' + re.escape(_REDACTED)
    + r'''(?=["'][^\s,}\]])''' + _AUTH_VALUE_PATTERN
    + r'''(?:\s*+,\s*+[a-z_]+\s*+=\s*+''' + _AUTH_VALUE_PATTERN + r''')*+)'''
)
_SIGV4_FIELD_PATTERN = re.compile(
    r'''(?i)(?<![\w-])((?:credential|signedheaders|signature)\s*+=\s*+)([^\r\n,"'\]}]+)'''
)

_ADDITIONAL_QUOTED_AUTH_SCHEME_PATTERN = re.compile(
    r"""(["'])((?:bearer|basic|token|digest|oauth|aws4-hmac-sha256)\s+)([^\s"'\\]+)\1""",
    re.IGNORECASE,
)

_RAW_BEARER_PATTERN = re.compile(
    r"""(?<![\w-])(bearer)\s+([A-Za-z0-9._~+/=-]+)""",
    re.IGNORECASE,
)


def _shannon_entropy(text: str) -> float:
    """文字列のシャノンエントロピー（bit/char）を計算する。"""
    if not text:
        return 0.0
    counts = collections.Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_likely_token(token: str) -> bool:
    """トークンが認証情報（API キー/JWT/ハッシュ等）らしい形状か判定する。

    直前に「the」「valid」等の決定詞がある文脈でも、トークンらしい形状
    （数字や記号を含む、大小混在、または一定長以上かつ高エントロピー）であれば
    普通文と区別して伏せ字化の対象とする。
    """
    if not token or token == _REDACTED or token.lower() in _PROSE_WORDS:
        return False
    if any(c.isdigit() or c in "._~+/=-" for c in token):
        return True
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    if has_upper and has_lower and len(token) >= 6:
        return True
    if len(token) >= 12 and _shannon_entropy(token) >= 3.2:
        return True
    return False


def _redact_auth_text(text: str) -> str:
    """自由テキスト中の Authorization / Bearer / Basic / Token を伏せる。"""
    if not isinstance(text, str) or not text:
        return text

    def _sub_header(m):
        hdr, sep, q1, scheme, sp, token, q2 = m.groups()
        norm = hdr.strip("\"'").lower()
        if norm in ("cookie", "set-cookie") or not _is_sensitive_header(norm):
            return m.group(0)
        token_clean = token.rstrip()
        trailing_space = token[len(token_clean):]
        if token_clean == _REDACTED or (scheme and token_clean == f"{scheme} {_REDACTED}"):
            return m.group(0)
        if scheme:
            return f"{hdr}{sep}{q1}{scheme}{sp}{_REDACTED}{trailing_space}{q2}"
        else:
            return f"{hdr}{sep}{q1}{_REDACTED}{trailing_space}{q2}"

    text = _HEADER_LINE_AUTH_PATTERN.sub(_sub_header, text)

    def _sub_quoted(m):
        q, scheme_sp, token = m.groups()
        if token == _REDACTED:
            return m.group(0)
        return f"{q}{scheme_sp}{_REDACTED}{q}"

    text = _QUOTED_AUTH_SCHEME_PATTERN.sub(_sub_quoted, text)

    def _sub_raw(m):
        start_pos = m.start()
        prefix_text = text[max(0, start_pos - 64):start_pos]
        prev_m = re.search(r"(\b\w+)\s*$", prefix_text)
        prev_word = prev_m.group(1).lower() if prev_m else ""

        prefix, token = m.groups()
        if token == _REDACTED:
            return m.group(0)
        punct = ""
        while token and token[-1] in ".,;:!?)":
            punct = token[-1] + punct
            token = token[:-1]
        if not token or token == _REDACTED or token.lower() in _PROSE_WORDS:
            return m.group(0)
        if prev_word in _DETERMINERS_BEFORE_BEARER and not _is_likely_token(token):
            return m.group(0)
        return f"{prefix} {_REDACTED}{punct}"

    text = _RAW_BEARER_PATTERN.sub(_sub_raw, text)
    return text

def _mask_additional_value(value: str) -> str:
    """既存の伏せ字はそのまま残し、それ以外の値だけを捨てる。"""
    parts = re.split(f"({re.escape(_REDACTED)})", value)
    return "".join(part for part in parts if part == _REDACTED) or _REDACTED


def _redact_additional_auth_text(text: str) -> str:
    """既存の秘匿化済みテキストだけを受け取り、追加で値を伏せる。"""
    if not isinstance(text, str) or not text:
        return text

    def _sub_urlencoded_header(m):
        hdr, sep, scheme, val = m.groups()
        if not _is_sensitive_header(hdr) or val == _REDACTED:
            return m.group(0)
        return f"{hdr}{sep}{scheme}{_mask_additional_value(val)}"

    def _sub_structured_auth(m):
        value = m.group(0)[m.end(2) - m.start():]
        return f"{m.group(1)}{m.group(2)}{_mask_additional_value(value)}"

    def _sub_masked_digest(m):
        quote = text[m.start() - 1:m.start()] if m.start() else ""
        closing = quote if quote in ("\"", "'") and m.group(3).endswith(quote) and text[m.end():m.end() + 1] != quote else ""
        return f"{m.group(1)}{m.group(2)}{_mask_additional_value(m.group(3))}{closing}"

    text = _URLENCODED_HEADER_AUTH_PATTERN.sub(_sub_urlencoded_header, text)
    text = _MASKED_DIGEST_AUTH_PATTERN.sub(_sub_masked_digest, text)
    text = _AWS_SIGV4_PATTERN.sub(_sub_structured_auth, text)
    text = _DIGEST_AUTH_PATTERN.sub(_sub_structured_auth, text)
    text = _SIGV4_FIELD_PATTERN.sub(lambda m: m.group(1) + _mask_additional_value(m.group(2)), text)

    def _sub_header(m):
        hdr, sep, q1, scheme, sp, token, q2 = m.groups()
        norm = hdr.strip("\"'").lower()
        if norm in ("cookie", "set-cookie") or not _is_sensitive_header(norm):
            return m.group(0)
        token_clean = token.rstrip()
        trailing_space = token[len(token_clean):]
        if token_clean == _REDACTED or (scheme and token_clean == f"{scheme} {_REDACTED}"):
            return m.group(0)
        if scheme:
            return f"{hdr}{sep}{q1}{scheme}{sp}{_mask_additional_value(token_clean)}{trailing_space}{q2}"
        else:
            return f"{hdr}{sep}{q1}{_mask_additional_value(token_clean)}{trailing_space}{q2}"

    # 非機密ヘッダでは値を消費しない。機密値の一致範囲だけを一度ずつ処理する。
    pieces, end = [], 0
    for key in _HEADER_AUTH_KEY_PATTERN.finditer(text):
        norm = key.group(1).strip("\"'").lower()
        if key.start() < end or norm in ("cookie", "set-cookie") or not _is_sensitive_header(norm):
            continue
        match = _ADDITIONAL_HEADER_LINE_AUTH_PATTERN.match(text, key.start())
        if match:
            pieces.extend((text[end:match.start()], _sub_header(match)))
            end = match.end()
    pieces.append(text[end:])
    text = "".join(pieces)

    def _sub_quoted(m):
        q, scheme_sp, token = m.groups()
        if token == _REDACTED:
            return m.group(0)
        return f"{q}{scheme_sp}{_mask_additional_value(token)}{q}"

    text = _ADDITIONAL_QUOTED_AUTH_SCHEME_PATTERN.sub(_sub_quoted, text)

    def _sub_raw(m):
        start_pos = m.start()
        prefix_text = text[max(0, start_pos - 64):start_pos]
        prev_m = re.search(r"(\b\w+)\s*$", prefix_text)
        prev_word = prev_m.group(1).lower() if prev_m else ""

        prefix, token = m.groups()
        if token == _REDACTED:
            return m.group(0)
        punct = ""
        while token and token[-1] in ".,;:!?)":
            punct = token[-1] + punct
            token = token[:-1]
        if not token or token == _REDACTED or token.lower() in _PROSE_WORDS:
            return m.group(0)
        if prev_word in _DETERMINERS_BEFORE_BEARER and not _is_likely_token(token):
            return m.group(0)
        return f"{prefix} {_REDACTED}{punct}"

    text = _RAW_BEARER_PATTERN.sub(_sub_raw, text)
    return text


def _redact_url_userinfo(text):
    """Mask embedded URL credentials without changing the original value."""
    if not isinstance(text, str):
        return text
    return _URL_USERINFO.sub(lambda match: f"{match.group(1)}{_REDACTED}@", text)


def _redact_headers(headers: dict) -> dict:
    if not isinstance(headers, dict):
        return headers
    return {
        k: (_REDACTED if _is_sensitive_header(k) else _redact_text(v))
        for k, v in headers.items()
    }


# multipart の欄見出しと、その name 属性（``filename=`` は対象外）
_RE_PART_HEADER = re.compile(r"(?i)content-disposition:[^\r\n]*")
_RE_PART_NAME = re.compile(r'(?i)[;\s]name\s*=\s*(?:"([^"\r\n]*)"|([^;\r\n]*))')
_RE_BLANK_LINE = re.compile(r"\r?\n\r?\n")


def _redact_multipart(text: str) -> str:
    """multipart の秘密らしい ``name`` の欄の値を、次の区切り行まで伏せる。

    区切り行が分からない、または切り詰めで欠けた場合は末尾まで伏せる。
    """
    pieces, done = [], 0
    # 空行と区切り行は前に進みながら探す（見出しごとに全文を探し直すと 2 乗時間になる）
    blank, at, searched = None, 0, 0
    for header in _RE_PART_HEADER.finditer(text):
        if header.start() < done:
            continue
        name = _RE_PART_NAME.search(header.group(0))
        if not name or not url_scope.is_sensitive_query_key(name.group(1) or name.group(2)):
            continue
        if blank is None or blank.start() < header.end():
            blank = _RE_BLANK_LINE.search(text, header.end())
            if blank is None:
                break
        # 区切り行は見出しより前で最後の ``--`` で始まる行
        found = text.rfind("\n--", searched, header.start())
        if found >= 0:
            at = found + 1
        searched = header.start()
        delimiter = text[at:text.find("\n", at)].rstrip("\r") if text.startswith("--", at) else ""
        start = blank.end()
        end = text.find("\n" + delimiter, start - 1) if delimiter else -1
        if end < 0:
            end = len(text)
        elif text[end - 1] == "\r":
            end -= 1
        if end <= start:   # 値が空
            continue
        pieces.extend((text[done:start], _REDACTED))
        done = end
    pieces.append(text[done:])
    return "".join(pieces)


# HTML の input・textarea の属性を 1 つずつ読む。引用符の中は ``>`` を含んでよい（JSON 等の ``\"``・``\n`` も含む）。
_RE_INPUT_TAG = re.compile(r"(?i)<(input|textarea)(?=[\s/>]|\\[nrt])")
_RE_TEXTAREA_END = re.compile(r"(?i)<\\?/textarea(?=[\s\\/>])")
_RE_ATTRIBUTE = re.compile(
    r"""(?:[\s/"']|\\[nrt])*+((?:[^\s=<>/"'\\]++|\\(?![nrt]))++)(?:(?:\s|\\[nrt])*+=(?:\s|\\[nrt])*+("""
    r"""\\"(?:[^"\\]++|\\[^"])*+(?:\\")?|"""
    r"""\\'(?:[^'\\]++|\\[^'])*+(?:\\')?|"""
    r""""[^"]*+"?|'[^']*+'?|[^\s<>"']++))?""")
_RE_TAG_END = re.compile(r"""(?:[\s/"']|\\[nrt])*+>""")
# 読む総量の上限（本文の長さの倍数）。普通の HTML は 1 回ずつしか読まない
_TAG_SCAN_FACTOR = 4


def _unwrap_attr_span(text: str, start: int, end: int) -> tuple[int, int]:
    """属性値スパンから外側の引用符（``"``・``'``・エスケープの ``\"``・``\'``）を外す。"""
    for quote in ('\\"', "\\'", '"', "'"):
        if text.startswith(quote, start):
            step = len(quote)
            closed = end - start >= 2 * step and text.startswith(quote, end - step)
            return start + step, end - (step if closed else 0)
    return start, end


def _redact_html_inputs(text: str) -> str:
    """秘密らしい名前の input の value と textarea の中身を、属性の順に依らず伏せる。

    textarea は閉じタグまで（切り詰めで欠けたら末尾まで）。``>`` まで読めない input は、切り詰めで
    名前が欠けた可能性があるので名前に依らず伏せる。
    重なり合う要素ばかりで読む量が上限を超えたら、残りは読まずに伏せる。
    """
    pieces, done, budget = [], 0, _TAG_SCAN_FACTOR * len(text)
    for tag in _RE_INPUT_TAG.finditer(text):
        if tag.start() < done:
            continue
        if budget <= 0:
            pieces.extend((text[done:tag.start()], _REDACTED))
            done = len(text)
            break
        position = tag.end()
        sensitive, value = False, None
        while attribute := _RE_ATTRIBUTE.match(text, position):
            position = attribute.end()
            key = attribute.group(1).lower()
            if key in ("name", "id") and attribute.group(2):
                s, e = _unwrap_attr_span(text, *attribute.span(2))
                sensitive = sensitive or url_scope.is_sensitive_query_key(text[s:e])
            elif key == "value" and attribute.group(2):
                value = attribute.span(2)
        budget -= position - tag.start()
        if tag.group(1).lower() == "textarea":
            if sensitive:
                opened = _RE_TAG_END.match(text, position)
                start = opened.end() if opened else position
                closing = _RE_TEXTAREA_END.search(text, start)
                end = closing.start() if closing else len(text)
                if end > start:
                    pieces.extend((text[done:start], _REDACTED))
                    done = end
        elif value and (sensitive or not _RE_TAG_END.match(text, position)):
            start, end = _unwrap_attr_span(text, *value)
            if end > start:
                pieces.extend((text[done:start], _REDACTED))
                done = end
    pieces.append(text[done:])
    return "".join(pieces)


# 秘密らしいキーの値がオブジェクト・配列のもの（``{"token": {"value": ...}}``）
_RE_JSON_CONTAINER = re.compile(
    rf'(?i)"(?=[^"\\]*?(?:{_KEYS_ALT}))[^"\\]*+"\s*+:\s*+(?=[\[{{])')
_RE_JSON_PART = re.compile(r'("(?:\\.|[^"\\])*+\\?"?)(\s*+:)?|[\[\]{}]')


def _redact_json_containers(text: str) -> str:
    """秘密らしいキーの下にある文字列値を伏せる。キー・数値・外側の欄は残す。"""
    pieces, done, scanned = [], 0, 0
    for found in _RE_JSON_CONTAINER.finditer(text):
        if found.start() < scanned:
            continue
        depth = 0
        for part in _RE_JSON_PART.finditer(text, found.end()):
            string = part.group(1)
            if string is None:
                depth += 1 if part.group(0) in "[{" else -1
            elif part.group(2) is None and string not in ('""', f'"{_REDACTED}"'):
                pieces.extend((text[done:part.start()], f'"{_REDACTED}"'))
                done = part.end()
            scanned = part.end()
            if depth <= 0:
                break
    pieces.append(text[done:])
    return "".join(pieces)


def _redact_structured_body(text: str) -> str:
    """キー名と値が離れて書かれる形（multipart・HTML の input・入れ子の JSON）を伏せる。"""
    low = text.lower()
    if "content-disposition" in low:
        text = _redact_multipart(text)
    if "<input" in low or "<textarea" in low:
        text = _redact_html_inputs(text)
    if '"' in text:
        text = _redact_json_containers(text)
    return text


def _redact_text(text):
    """自由文内の Authorization / Bearer、Cookie header、および機微値を伏せる。"""
    if not isinstance(text, str):
        return text
    safe = _redact_structured_body(_redact_url_userinfo(text))
    safe = _redact_auth_text(safe)
    safe = url_scope.redact_kv_values(safe)

    def redact_cookie_header(match):
        header = match.group(1)
        masked_value = _redact_headers({header: match.group(3)})[header]
        return f"{header}{match.group(2)}{masked_value}"

    safe = _FREEFORM_COOKIE_HEADER.sub(redact_cookie_header, safe)
    return _redact_additional_auth_text(safe)


def _redact_url(url):
    """URL の機微値をマスクする（クエリ・フラグメント・userinfo）。

    OAuth implicit 等はトークンを **fragment**（`#access_token=...`）に載せ、`user:pass@host` の
    **userinfo** も資格情報。クエリだけでなくこれらも永続化前に伏せる。判定は url_scope が正典。"""
    return url_scope.redact_url(url)


def redact_text(text):
    """機微ボディ値（urlencoded / JSON）をマスクする正典の公開 API（共有点）。

    probe 証跡台帳など他モジュールが独自 redaction を持たずにここへ委譲するための公開入口。"""
    return _redact_text(text)


def redact_url(url):
    """URL クエリの機微パラメータ値をマスクする正典の公開 API（redact_text と同じ意図）。"""
    return _redact_url(url)


def _redact_sent(text):
    """送受信の値を伏せる。登録済みの値は URL エンコード形（二重まで）も対象にする。"""
    if isinstance(text, str):
        text = url_scope.redact_secret_values(text, encoded_layers=2)
    return _redact_text(text)


def _redact_sent_headers(headers):
    safe = _redact_headers(headers)
    if not isinstance(safe, dict):
        return safe
    return {k: _redact_sent(v) for k, v in safe.items()}


def _redact_clipped(text, limit):
    """伏せてから limit 字へ切る。先に切ると閉じ引用符などが落ちて秘密の先頭が残る。

    順序の条件は 1 つ: 結果を切る前に、すべての伏せ処理（登録値・キー名・設定 URL）を掛ける。
    キー名の正規表現は長さの 2 乗になり得るので、対象は先頭の limit＋余白 字まで。そこで原文を
    切った場合、分断されて規則に当たらない値は伏せた結果の末尾にしか残らないので、余白分を
    末尾から捨てる（手前が伏せられて縮んでも末尾からの距離は変わらない）。切れ目で閉じていない
    機微な JSON 値は、キーから後ろを伏せる。登録値と設定 URL の置換は長さに比例するので全文に掛ける。
    """
    if not isinstance(text, str):
        return _redact_sent(text)
    text = output_masks.mask(url_scope.redact_secret_values(text, encoded_layers=2))
    window = limit + _CUT_MARGIN
    safe = _redact_text(text[:window])
    if len(text) > window:
        safe = safe[:-_CUT_MARGIN]
    safe = safe[:limit]
    return _RE_JSON_TAIL.sub(lambda m: m.group(1) + '"<redacted>', safe)


def _redacted_request(req: dict) -> dict:
    """送信内容のうち保存・配信してよい項目だけを、伏せて返す（監査ログと画面の共通規則）。

    捕捉した request には検査内部のオブジェクト（ロガーや Playwright の request）も載るので、
    項目はここで選ぶ。
    """
    post_data = req.get("post_data")
    safe_post = _redact_clipped(post_data, _MAX_POST_DATA)
    if isinstance(post_data, str) and len(post_data) > _MAX_POST_DATA:
        safe_post += "...<truncated>"
    return {
        "method": req.get("method", ""),
        "url": _redact_sent(_redact_url(req.get("url", ""))),
        "headers": _redact_sent_headers(req.get("headers", {})),
        "post_data": safe_post,
    }


def screen_exchange(pair: dict) -> tuple[dict, dict]:
    """画面の通信欄へ配る ``(request, response)``。画面が使う項目だけを持つ。"""
    resp = pair.get("response", {}) or {}
    body = resp.get("body") or ""
    return _redacted_request(pair.get("request", {}) or {}), {
        "url": _redact_sent(_redact_url(resp.get("url", ""))),
        "status": resp.get("status"),
        "headers": _redact_sent_headers(resp.get("headers", {})),
        "body": _redact_clipped(body, _MAX_SCREEN_BODY),
    }


class RequestLogger:
    """リクエスト/ペイロードを JSONL ファイルへ追記するロガー。"""

    def __init__(self, output_dir, *, enabled: bool = True, configured_proxy: str = ""):
        self.output_dir = Path(output_dir)
        self.enabled = enabled
        self._configured_proxy: str = ""
        self.configured_proxy = configured_proxy
        self.http_path = self.output_dir / "http_requests.jsonl"
        self.payload_path = self.output_dir / "payloads.jsonl"
        self.llm_path = self.output_dir / "llm_calls.jsonl"
        # NetworkCapture（同期）と Monitor（async）双方から呼ばれうるので
        # ファイル追記をロックで直列化する。
        self._lock = threading.Lock()
        # 末尾改行を確認済みの path（再利用ファイルの最初の追記時に 1 度だけ検査する）。
        self._tail_checked: set = set()
        # 既存 output dir（resume で --output=--resume 同一等）を append で再利用すると、
        # ファイルには前回行が残るのにカウンタを 0 開始すると evidence/HTML が今回分しか数えず
        # JSONL 実数と食い違う。既存 JSONL の有効行数からカウンタを初期化する。
        self.http_count = _count_existing_records(self.http_path)
        self.payload_count = _count_existing_records(self.payload_path)
        self.llm_call_count = _count_existing_records(self.llm_path)
        # Import lazily: the ledger schema shares this module's redaction helpers.
        from wscan.probe_recorder import ProbeLedger
        self.probe_ledger = ProbeLedger(self.output_dir, self.output_dir.name, enabled=enabled)

    @property
    def configured_proxy(self) -> str:
        return self._configured_proxy

    @configured_proxy.setter
    def configured_proxy(self, val: str) -> None:
        from .url_normalize import split_proxy_credentials
        if val:
            stripped, _, _ = split_proxy_credentials(val)
            self._configured_proxy = stripped or ""
        else:
            self._configured_proxy = ""

    def log_probe(self, *, role, pair=None, transport=None, check="", field="",
                  payload=None, url="", sent=False, actor="", rationale="",
                  parent_id="", outcome=None, decision_rule="", decision_version="",
                  record_kind="legacy", request_attempt_id="", completion_unit=None,
                  wave="", baseline_attempt_ids=(), control_attempt_ids=(), browser=None,
                  related_attempt_ids=(), decision_subject="",
                  payload_fingerprint: str = "") -> Optional[str]:
        """Append observation only; return its ID only after a successful write."""
        if not self.enabled:
            return
        try:
            related_attempt_ids = tuple(related_attempt_ids)
            if any(not isinstance(ref, str) or ref not in self.probe_ledger.events
                   for ref in related_attempt_ids):
                self.probe_ledger.manifest.note_gap("invalid_related_attempt_ids")
                return None
            from wscan.probe_ledger import (
                ProbeAttemptRecord, RequestRecord, ResponseRecord,
                body_length, redact_excerpt, sha256_hex, header_material,
            )
            req = (pair or {}).get("request") or {}
            resp = (pair or {}).get("response") or {}
            request = None
            if transport is not None:
                body = req.get("post_data")
                request = RequestRecord(
                    method=req.get("method", ""), url=req.get("url", url),
                    transport=transport, sent=sent,
                    headers_excerpt=redact_excerpt("\n".join(
                        f"{k}: {v}" for k, v in (req.get("headers") or {}).items())),
                    # Hash metadata avoids retaining arbitrary captured body secrets.
                    body_hash=sha256_hex(body), body_length=body_length(body),
                )
            response = None
            if resp:
                body = resp.get("body")
                material = header_material(resp["headers"]) if isinstance(resp.get("headers"), dict) else None
                response = ResponseRecord(
                    headers_hash=sha256_hex(material), headers_length=body_length(material),
                    status=resp.get("status"), final_url=resp.get("url", ""),
                    headers_excerpt=redact_excerpt("\n".join(
                        f"{k}: {v}" for k, v in (resp.get("headers") or {}).items())),
                    body_hash=sha256_hex(body), body_length=body_length(body),
                    elapsed_ms=((resp["timestamp"] - req["timestamp"]) * 1000
                                if resp.get("timestamp") and req.get("timestamp") else None),
                    dialog=bool(resp.get("dialog")),
                    oob=bool(resp.get("oob")),
                )
            # Submission payloads have no known carrier or sent request yet.
            if payload is not None:
                rationale = f"payload_sha256={sha256_hex(payload)}; bytes={body_length(payload)}; {rationale}"
            attempt_id = self.probe_ledger.next_attempt_id()
            if not request_attempt_id and record_kind == "request":
                request_attempt_id = attempt_id
            record = ProbeAttemptRecord(
                scan_id=self.probe_ledger.scan_id,
                attempt_id=attempt_id, role=role, parent_id=parent_id,
                check=check, injection_key=redact_excerpt(field), actor=actor,
                started_at=req.get("timestamp") or time.time(),
                ended_at=resp.get("timestamp"), request=request, response=response,
                outcome=outcome, decision_rule=decision_rule, decision_version=decision_version,
                completion_unit=self.probe_ledger.current_unit() if completion_unit is None else completion_unit,
                record_kind=record_kind, request_attempt_id=request_attempt_id, wave=wave,
                baseline_attempt_ids=tuple(baseline_attempt_ids), control_attempt_ids=tuple(control_attempt_ids),
                rationale=redact_excerpt(rationale), browser=browser,
                related_attempt_ids=tuple(related_attempt_ids),
                decision_subject=decision_subject,
                payload_fingerprint=payload_fingerprint,
            )
            if record_kind == "graphql_decision":
                from .graphql_evidence import valid_shape
                import dataclasses
                if not valid_shape(dataclasses.asdict(record)):
                    self.probe_ledger.manifest.note_gap("invalid_graphql_decision")
                    return None
            if str(record_kind).startswith("websocket_"):
                from .websocket_evidence import valid_shape
                import dataclasses
                if not valid_shape(dataclasses.asdict(record)):
                    self.probe_ledger.manifest.note_gap("invalid_websocket_record")
                    return None
            if record_kind == "oob_decision":
                from .oob_evidence import valid_shape
                import dataclasses
                if not valid_shape(dataclasses.asdict(record)):
                    self.probe_ledger.manifest.note_gap("invalid_oob_decision")
                    return None
            if self.probe_ledger.append(record):
                return record.attempt_id
        except Exception as exc:
            self.probe_ledger.manifest.note_gap(f"probe_observation_error:{type(exc).__name__}")

    def browser_event(self, kind, *, parent_id="", check="", role="discover",
                      outcome=None, rule="", context=None, request_attempt_id="", **data):
        from .probe_ledger import BrowserEvidence
        identity = {k: v for k, v in (context or {}).items() if k in
                    {"page_id", "frame_id", "generation", "operation_id", "snapshot_id"}}
        identity.update(data)
        return self.log_probe(role=role, check=check, parent_id=parent_id or "",
                              outcome=outcome, decision_rule=rule, decision_version="1",
                              record_kind="browser", request_attempt_id=request_attempt_id,
                              browser=BrowserEvidence(kind, **identity))

    @contextmanager
    def probe_scope(self, ip, check, *, role="attack", wave="standard",
                    baseline_attempt_ids=(), control_attempt_ids=(), parent_id="", transport=None,
                    payload_fingerprint: str = ""):
        from wscan.probe_ledger import sha256_hex
        probe_attempt_id = uuid.uuid4().hex
        context = dict(logger=self, requests=[], role=role, check=check, wave=wave, parent_id=parent_id,
                       transport=transport,
                       field=sha256_hex(json.dumps([ip.stable_key_parts(), ip.parameter_id,
                                                   ip.operation_id, ip.template_digest])) if ip is not None else "",
                       completion_unit=self.probe_ledger.current_unit(),
                       baseline_attempt_ids=tuple(baseline_attempt_ids),
                       control_attempt_ids=tuple(control_attempt_ids),
                       payload_fingerprint=payload_fingerprint,
                       probe_attempt_id=probe_attempt_id,
                       initial_request_id=None,
                       last_request_id=None)
        token = _CURRENT_PROBE.set(context)
        try:
            yield context
        finally:
            _CURRENT_PROBE.reset(token)

    def scoped_probe(self, context, **kwargs):
        metadata = {key: context[key] for key in (
            "role", "check", "field", "wave", "completion_unit",
            "baseline_attempt_ids", "control_attempt_ids")}
        if "payload_fingerprint" in context:
            metadata["payload_fingerprint"] = context["payload_fingerprint"]
        try:
            kwargs.setdefault("actor", "scanner_transport")
            return self.log_probe(**metadata, **kwargs)
        except Exception as exc:
            self.probe_ledger.manifest.note_gap(f"probe_observation_error:{type(exc).__name__}")

    def begin_request(self, context, request, transport, *, is_redirect_hop=False, parent_id=""):
        req_attempt_id = context.get("initial_request_id") or ""
        rationale = f"redirect_hop_from:{parent_id}" if is_redirect_hop and parent_id else ""
        related = (parent_id,) if is_redirect_hop and parent_id else ()
        attempt = self.scoped_probe(
            context,
            pair={"request": request},
            transport=transport,
            record_kind="request",
            parent_id=parent_id if is_redirect_hop else context.get("parent_id", ""),
            request_attempt_id=req_attempt_id,
            rationale=rationale,
            related_attempt_ids=related,
        )
        if attempt:
            context["requests"].append(attempt)
            context["last_request_id"] = attempt
            if context.get("initial_request_id") is None and not is_redirect_hop:
                context["initial_request_id"] = attempt
        return attempt

    def observe_request(self, context, attempt, pair, transport):
        req_attempt_id = context.get("initial_request_id") or attempt or ""
        return self.scoped_probe(context, pair=pair, transport=transport, sent=True,
                                 parent_id=attempt or "", request_attempt_id=req_attempt_id,
                                 record_kind="observation")

    async def log_httpx_submission(self, request) -> None:
        """HTTPX event hook; never consume a streaming request body."""
        from wscan.probe_ledger import ProbeRole, Transport
        try:
            if self.configured_proxy and request.extensions.get("vulix_proxy_applied") is False:
                self.probe_ledger.manifest.note_gap("proxy_configured_but_bypassed")

            if (request.extensions.get("vulix_probe_request_identity") == (self, id(request))
                    and request.extensions.get("vulix_probe_request_open")):
                return
            request.extensions["vulix_probe_request_identity"] = (self, id(request))
            request.extensions["vulix_probe_request_open"] = True
            context = current_probe(self)
            if context is not None:
                try:
                    body = request.content
                except httpx.RequestNotRead:
                    body = None
                req = {"method": request.method, "url": str(request.url),
                       "headers": dict(request.headers), "post_data": body, "timestamp": time.time()}

                # httpx は追従時に元 request の extensions を引き継ぐ。同じ probe の印が付いた
                # request だけを hop とし、URL・順序・先行 3xx からは推測しない。
                is_redirect_hop = (
                    request.extensions.get("vulix_probe_attempt_id") == context.get("probe_attempt_id")
                )
                parent_id = (context.get("last_request_id") or "") if is_redirect_hop else ""

                attempt_id = self.begin_request(
                    context, req, context.get("transport") or Transport.HTTPX,
                    is_redirect_hop=is_redirect_hop,
                    parent_id=parent_id,
                )
                request.extensions["vulix_probe_context"] = (context, req)
                request.extensions["vulix_probe_submission"] = (self, attempt_id)
                if not is_redirect_hop:
                    request.extensions["vulix_probe_attempt_id"] = context.get("probe_attempt_id")
                return
            request.extensions.pop("vulix_probe_context", None)
            attempt_id = self.log_probe(
                role=ProbeRole.DISCOVER, transport=Transport.HTTPX, actor="transport_capture",
                pair={"request": {"method": request.method, "url": str(request.url),
                                  "headers": dict(request.headers)}},
                rationale="transport submission; detector role and delivery unknown",
            )
            request.extensions["vulix_probe_submission"] = (self, attempt_id)
        except Exception as exc:
            self.probe_ledger.manifest.note_gap(f"probe_observation_error:{type(exc).__name__}")

    async def log_httpx_response(self, response) -> None:
        """Correlate headers to the actual request; leave streaming bodies untouched."""
        from wscan.probe_ledger import ProbeRole, Transport
        try:
            request = response.request
            owner, attempt_id = request.extensions.get("vulix_probe_submission", (None, None))
            request.extensions["vulix_probe_request_open"] = False
            if response.extensions.get("vulix_probe_observation", (None,))[0] is self:
                return
            bound = request.extensions.get("vulix_probe_context")
            if owner is self and bound is not None:
                context, req = bound
                observation_id = self.observe_request(context, attempt_id, {
                    "request": req, "response": {"status": response.status_code,
                    "url": str(response.url), "headers": dict(response.headers), "timestamp": time.time()}},
                    context.get("transport") or Transport.HTTPX)
                response.extensions["vulix_probe_observation"] = (self, observation_id)
            else:
                observation_id = self.log_probe(
                    role=ProbeRole.DISCOVER, transport=Transport.HTTPX, actor="transport_capture",
                    parent_id=attempt_id if owner is self and attempt_id else "", sent=True,
                    pair={"request": {"method": request.method, "url": str(request.url),
                                      "headers": dict(request.headers)},
                          "response": {"status": response.status_code, "url": str(response.url),
                                       "headers": dict(response.headers), "timestamp": time.time()}},
                    rationale="HTTP response observed; detector role and outcome unknown",
                )
                response.extensions["vulix_probe_observation"] = (self, observation_id)
            pipeline = getattr(self, "observation_pipeline", None)
            if pipeline is not None:
                try:
                    pipeline.ingest({
                        "capture_id": str(observation_id or attempt_id or ""),
                        "source": "httpx",
                        "actor": "scanner",
                        "event_kind": "http_exchange",
                        "method": request.method,
                        "url": str(request.url),
                        "request_headers": dict(request.headers),
                        "status": response.status_code,
                        "response_headers": dict(response.headers),
                        "captured_at": time.time(),
                    })
                except Exception as exc:
                    self.probe_ledger.manifest.note_gap(f"observation_ingest_error:{type(exc).__name__}")
        except Exception as exc:
            self.probe_ledger.manifest.note_gap(f"probe_observation_error:{type(exc).__name__}")

    def log_browser_submission(self, request: dict) -> Optional[str]:
        from wscan.probe_ledger import ProbeRole, Transport
        context = request.get("_probe_context")
        if context is not None and context["logger"] is self:
            is_redirect_hop = bool(request.get("_redirected_from_req_id"))
            parent_id = (context.get("last_request_id") or "") if is_redirect_hop else ""
            return self.begin_request(
                context, request, Transport.PLAYWRIGHT,
                is_redirect_hop=is_redirect_hop, parent_id=parent_id,
            )
        return self.log_probe(
            role=ProbeRole.DISCOVER, transport=Transport.PLAYWRIGHT, actor="transport_capture",
            pair={"request": request},
            rationale="browser submission; detector role and delivery unknown",
        )

    def _append(self, path: Path, record: dict) -> bool:
        """1 行追記する。実際に永続化できたら True（カウンタ整合の判定に使う）。"""
        if not self.enabled:
            return False
        try:
            line = output_masks.mask(json.dumps(record, ensure_ascii=False))
        except Exception:
            return False
        with self._lock:
            try:
                prefix = ""
                if path not in self._tail_checked:
                    # 再利用ファイルが改行無しで終わる（中断で途切れた行・完全な JSON でも改行欠落）と
                    # 追記行が `}{...}` と連結され無効行になる。最初の追記前に区切りを入れる。
                    try:
                        with open(path, "rb") as rf:
                            rf.seek(0, 2)
                            if rf.tell() > 0:
                                rf.seek(-1, 2)
                                if rf.read(1) != b"\n":
                                    prefix = "\n"
                    except FileNotFoundError:
                        pass
                with open(path, "a", encoding="utf-8") as fp:
                    fp.write(prefix + line + "\n")
                self._tail_checked.add(path)
                return True
            except Exception:
                # ログ保存はベストエフォート。失敗してもスキャンは継続する。
                return False

    def log_scope_block(self, *, destination: str, reason: str, source_action: str = "",
                        actor: str = "", transport: str = "", correlation_id: str = "") -> bool:
        """送信前に止めた宛先を ``scope_blocks.jsonl`` へ残す（URL は伏せ字化）。

        probe 実行中なら completion unit と直前 request id を添え、probe ledger と相関できる。
        """
        record = {
            "timestamp": time.time(),
            "destination": redact_url(str(destination or "")),
            "reason": str(reason or ""),
            "source_action": str(source_action or ""),
            "actor": str(actor or ""),
            "transport": str(transport or ""),
            "correlation_id": str(correlation_id or ""),
        }
        try:
            record["completion_unit"] = self.probe_ledger.current_unit()
            context = current_probe(self)
            if context is not None:
                record["related_request_id"] = context.get("last_request_id") or ""
        except Exception:
            pass
        return self._append(self.output_dir / "scope_blocks.jsonl", record)

    def log_observation(self, envelope: dict) -> bool:
        """共通 Observation Envelope を既存の http_requests.jsonl へ単一正本として記録する。

        二重正本や新規 DB を作らず、既存 Traffic Reader と後方互換な行フォーマットに
        ``observation`` メタデータを添えて追記する。
        """
        if not self.enabled or not isinstance(envelope, dict):
            return False
        from wscan.passive_observation import compact_envelope_for_audit_log
        http = envelope.get("http") or {}
        record = {
            "id": envelope.get("capture_id", ""),
            "ts": envelope.get("captured_at") or time.time(),
            "method": http.get("method", "GET"),
            "url": _redact_url(http.get("url", "")),
            "source": envelope.get("source", "unknown"),
            "actor": envelope.get("actor", "unknown"),
            "transport_route": "proxy" if envelope.get("source") == "proxy" or self.configured_proxy else "direct",
            "request_headers": _redact_sent_headers(http.get("request_headers", {})),
            "post_data": _redact_sent(http.get("request_body_preview")),
            "status": http.get("status"),
            "response_headers": _redact_sent_headers(http.get("response_headers", {})),
            "response_body": _redact_sent(http.get("response_body_preview")),
            "observation": compact_envelope_for_audit_log(envelope),
        }
        for key in ("session_id", "action_id"):
            value = str(envelope.get(key) or "")
            if value and (key != "action_id" or re.fullmatch(r"act_[0-9a-f]{32}", value)):
                record[key] = value
        if self._append(self.http_path, record):
            self.http_count += 1
            return True
        return False

    def log_http(self, pair: Optional[dict], *, record_probe=True, observation: Optional[dict] = None) -> None:
        """NetworkCapture が組み立てた request/response ペアを記録する。"""
        if not self.enabled or not pair:
            return
        req = pair.get("request", {}) or {}
        resp = pair.get("response", {}) or {}
        raw_post = req.get("post_data")
        post_truncated = isinstance(raw_post, str) and len(raw_post) > _MAX_POST_DATA
        sent = _redacted_request(req)
        # 認証情報（Cookie/Authorization ヘッダ・パスワード等のボディ/クエリ）を
        # マスクしてから保存する。output/ は閲覧者へ配信されうるため。
        record = {
            "ts": req.get("timestamp") or time.time(),
            "method": sent["method"],
            "url": sent["url"],
            "transport_route": req.get("transport_route") or ("proxy" if self.configured_proxy else "direct"),
            "request_headers": sent["headers"],
            "post_data": sent["post_data"],
            "status": resp.get("status"),
            "response_headers": _redact_sent_headers(resp.get("headers", {})),
        }
        for key in ("session_id", "actor", "action_id"):
            value = str(pair.get(key) or "")
            if value and (key != "action_id" or re.fullmatch(r"act_[0-9a-f]{32}", value)):
                record[key] = value
        if post_truncated:
            record["request_body_truncated"] = True
        if isinstance(observation, dict):
            record["observation"] = observation
        self._append(self.http_path, record)
        self.http_count += 1
        if not record_probe:
            return
        from wscan.probe_ledger import ProbeRole, Transport
        context = req.get("_probe_context")
        if context is not None and context["logger"] is self:
            if req.get("_req_id") == resp.get("_req_id"):
                self.observe_request(context, req.get("_probe_attempt_id"), pair, Transport.PLAYWRIGHT)
            return
        self.log_probe(role=ProbeRole.DISCOVER, pair=pair, transport=Transport.PLAYWRIGHT,
                       sent=True, actor="transport_capture",
                       parent_id=(req.get("_probe_attempt_id") or "")
                       if req.get("_req_id") is not None
                       and req.get("_req_id") == resp.get("_req_id") else "",
                       rationale="HTTP response observed; detector role and outcome unknown")

    def log_payload(self, field: str, payload: str, check_type: str, url: str = "",
                    payload_fingerprint: str = "") -> None:
        """フィールドへ投入したペイロードを記録する。"""
        if not self.enabled:
            return
        from wscan.probe_ledger import ProbeRole
        labels = check_type.split("_")
        role = next((role for token, role in (
            ("baseline", ProbeRole.BASELINE), ("control", ProbeRole.CONTROL),
            ("verify", ProbeRole.VERIFY), ("cleanup", ProbeRole.CLEANUP),
        ) if token in labels), ProbeRole.ATTACK)
        attempt_id = self.log_probe(
            role=role, check=check_type, field=field, payload=payload,
            url=url, actor="payload_submission",
            rationale=f"url={redact_url(url)}; payload prepared; transport, delivery and outcome unknown",
            record_kind="payload",
            payload_fingerprint=payload_fingerprint,
        )
        record = {
            "ts": time.time(),
            "url": _redact_url(url),
            "field": field,
            "check_type": check_type,
            "payload": url_scope.redact_secret_values(payload),
        }
        if attempt_id:
            record["probe_attempt_id"] = attempt_id
        self._append(self.payload_path, record)
        self.payload_count += 1

    def log_llm_call(
        self, *, provider: str = "", role: str = "", model: str = "",
        timeout_seconds=None, elapsed_seconds=None, status: str = "",
        retries=None, prompt_chars=None, response_chars=None,
        input_tokens=None, output_tokens=None, exception_type=None, caller: str = "",
        injection_signals=None, injection_signals_discarded_count=0,
        prompt_template_version: str = "", input_evidence_sha256: str = "",
        output_sha256: str = "",
        run_id: str = "", episode_id: str = "", correlation_id: str = "",
        destination: str = "", sent_categories=None, redaction_counts=None,
        privacy_decision: str = "", privacy_reason: str = "",
        connection_id: str = "", fallback_from: str = "", fallback_reason: str = "",
    ) -> None:
        """LLM 呼び出し1回のメタデータを記録する（観測性）。

        **本文（prompt/response）は保存しない**（文字数のみ）。例外は種別名のみ記録し
        `str(exc)` は保存しない：Gemini の URL には APIキーが平文で入り、httpx 例外文字列に
        URL が載りうるため（output/ は閲覧者へ配信されうる）。ベストエフォート（失敗しても継続）。
        """
        if not self.enabled:
            return
        from wscan.content_provenance import normalize_injection_signals
        from wscan.llm_privacy import sanitize_destination_for_audit

        normalized_signals, discarded_count = normalize_injection_signals(
            injection_signals,
            previously_discarded=injection_signals_discarded_count,
        )
        safe_dest = sanitize_destination_for_audit(destination) if destination else ""
        safe_cats = [
            str(c)[:40] for c in (sent_categories or ())
            if isinstance(c, str) and c.strip()
        ]
        safe_counts = {
            str(k)[:40]: int(v)
            for k, v in (redaction_counts or {}).items()
            if isinstance(k, str) and isinstance(v, int) and v >= 0
        }
        record = {
            "ts": time.time(),
            "provider": provider,
            "role": role,
            "model": model,
            "timeout_seconds": timeout_seconds,
            "elapsed_seconds": elapsed_seconds,
            "status": status,
            "retries": retries,
            "prompt_chars": prompt_chars,
            "response_chars": response_chars,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "exception_type": exception_type,
            "caller": caller,
            "injection_signals": sorted({item["pattern"] for item in normalized_signals}),
            # 監査: 版名と、入力証跡要約・出力の redact 後 sha256（本文は保存しない）。
            "prompt_template_version": prompt_template_version,
            "input_evidence_sha256": input_evidence_sha256,
            "output_sha256": output_sha256,
            "run_id": str(run_id or ""),
            "episode_id": str(episode_id or ""),
            "correlation_id": str(correlation_id or ""),
        }
        if safe_dest:
            record["destination"] = safe_dest
        if safe_cats:
            record["sent_categories"] = safe_cats
        if safe_counts:
            record["redaction_counts"] = safe_counts
        if privacy_decision:
            record["privacy_decision"] = str(privacy_decision)[:32]
        if privacy_reason:
            record["privacy_reason"] = str(privacy_reason)[:64]
        if discarded_count:
            record["injection_signals_discarded_count"] = discarded_count
        # 接続は ID だけを残す（URL・キーは残さない）。
        if connection_id:
            record["connection_id"] = str(connection_id)[:64]
        if fallback_from:
            record["fallback_from"] = str(fallback_from)[:64]
            record["fallback_reason"] = str(fallback_reason)[:64]
        # 実際に永続化できた行だけ数える。失敗時に加算すると evidence.json の総数が
        # llm_calls.jsonl の実行数と食い違う。
        if self._append(self.llm_path, record):
            self.llm_call_count += 1
