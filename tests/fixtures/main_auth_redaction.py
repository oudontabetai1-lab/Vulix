"""Frozen main authorization redaction for differential regression tests."""
import re
from wscan import url_scope
from wscan.request_logger import (
    _REDACTED, _is_sensitive_header, _is_likely_token, _PROSE_WORDS,
    _DETERMINERS_BEFORE_BEARER, _redact_url_userinfo, _FREEFORM_COOKIE_HEADER,
)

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

_RAW_BEARER_PATTERN = re.compile(
    r"""(?<![\w-])(bearer)\s+([A-Za-z0-9._~+/=-]+)""",
    re.IGNORECASE,
)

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

def _redact_headers(headers: dict) -> dict:
    if not isinstance(headers, dict):
        return headers
    return {
        k: (_REDACTED if _is_sensitive_header(k) else _redact_text(v))
        for k, v in headers.items()
    }

def _redact_text(text):
    """自由文内の Authorization / Bearer、Cookie header、および機微値を伏せる。"""
    if not isinstance(text, str):
        return text
    safe = _redact_url_userinfo(text)
    safe = _redact_auth_text(safe)
    safe = url_scope.redact_kv_values(safe)

    def redact_cookie_header(match):
        header = match.group(1)
        masked_value = _redact_headers({header: match.group(3)})[header]
        return f"{header}{match.group(2)}{masked_value}"

    return _FREEFORM_COOKIE_HEADER.sub(redact_cookie_header, safe)

def redact_text(text):
    """機微ボディ値（urlencoded / JSON）をマスクする正典の公開 API（共有点）。

    probe 証跡台帳など他モジュールが独自 redaction を持たずにここへ委譲するための公開入口。"""
    return _redact_text(text)
