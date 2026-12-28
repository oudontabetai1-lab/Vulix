"""browser-use 0.12 の実 Page / BrowserSession とテスト用 fake Page の境界補助。

- Page.evaluate() の JSON 文字列 / 生オブジェクトを単一境界でデコード・型検証する。
- 実物の browser_use.actor.page.Page（url/content/body/context が無い）と
  テスト用 fake Page の両方で一貫して URL・HTML・Cookie・storage_state を取得し、
  取得不能時は空文字を正常扱いにせず理由コードを返す。
- ストレージ取得結果を正規化し、名前か値の形がセッション秘密に当たる値だけを抽出する
 （dark / true 等の一般語を伏せ対象にしない）。
"""
from __future__ import annotations

import inspect
import json
import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import unquote, urlsplit

from . import url_scope


async def _maybe_await(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


def decode_evaluate_result(raw: Any, *, expected: str) -> tuple[Any, str]:
    """Page.evaluate() の戻り値を境界でデコードし、期待するコンテナ型を検証する。

    Parameters
    ----------
    raw : Any
        Page.evaluate() の生戻り値（実 browser-use 0.12 は JSON 文字列、fake は Python オブジェクト）。
    expected : str
        ``"list"`` または ``"dict"``。

    Returns
    -------
    tuple[Any, str]
        成功時は ``(parsed_value, "")``。
        空文字・壊れた JSON・null・期待型と異なる値は ``(None, reason_code)`` を返す。
    """
    if expected not in ("list", "dict"):
        raise ValueError(f"unsupported expected evaluate type: {expected!r}")
    if raw is None:
        return None, "null_evaluate_result"
    if isinstance(raw, str):
        if not raw.strip():
            return None, "empty_evaluate_result"
        try:
            parsed = json.loads(raw)
        except (json.JSONDecodeError, ValueError, TypeError):
            return None, "invalid_evaluate_json"
    else:
        parsed = raw

    if parsed is None:
        return None, "null_evaluate_result"
    if expected == "list":
        if not isinstance(parsed, list):
            return None, f"unexpected_evaluate_type:{type(parsed).__name__}"
        return parsed, ""
    if not isinstance(parsed, Mapping):
        return None, f"unexpected_evaluate_type:{type(parsed).__name__}"
    return dict(parsed), ""


def normalize_storage_tokens(raw_items: Any) -> tuple[list[dict[str, str]], list[str]]:
    """ストレージ項目一覧を正規化し、正しい形の辞書だけを残す。

    不正な要素（非辞書・キー欠落等）は捨て、理由コードを返す。
    """
    if not isinstance(raw_items, (list, tuple)):
        return [], [f"unexpected_token_container:{type(raw_items).__name__}"]
    normalized: list[dict[str, str]] = []
    issues: list[str] = []
    for item in raw_items:
        if not isinstance(item, Mapping):
            issues.append(f"invalid_token_entry:{type(item).__name__}")
            continue
        raw_key = item.get("key")
        if raw_key is None or str(raw_key).strip() == "":
            raw_key = item.get("name")
        key = str(raw_key).strip() if isinstance(raw_key, str) else ""
        if not key:
            issues.append("missing_token_key")
            continue
        raw_storage = item.get("storage")
        storage = (
            str(raw_storage).strip().lower()
            if isinstance(raw_storage, str) and raw_storage.strip()
            else "local"
        )
        raw_val = item.get("value")
        if raw_val is None:
            value = ""
        elif isinstance(raw_val, str):
            value = raw_val
        elif isinstance(raw_val, (int, float, bool)):
            value = str(raw_val)
        elif isinstance(raw_val, (dict, list)):
            try:
                value = json.dumps(raw_val, ensure_ascii=False, sort_keys=True)
            except (TypeError, ValueError):
                issues.append("unserializable_token_value")
                continue
        else:
            issues.append(f"invalid_token_value:{type(raw_val).__name__}")
            continue
        normalized.append({"storage": storage, "key": key, "value": value})
    return normalized, list(dict.fromkeys(issues))


_MIN_SESSION_TOKEN_LEN = 6
# Cookie や要求ヘッダで送れない長さは token ではない（伏せ込みの組み立ては長さに比例して遅くなる）。
_MAX_SESSION_TOKEN_LEN = 65536


def _is_candidate_secret_string(value: str, non_secret_values: frozenset[str]) -> bool:
    cleaned = value.strip()
    if not _MIN_SESSION_TOKEN_LEN <= len(cleaned) <= _MAX_SESSION_TOKEN_LEN:
        return False
    if cleaned.lower() in non_secret_values:
        return False
    try:
        cleaned.encode("utf-8")  # 単独サロゲートは伏せ込みの組み立てを壊すので登録しない
    except UnicodeEncodeError:
        return False
    return True


# token に普通は使わない文字（空白・引用符・山括弧など）。
_NOT_TOKEN_CHARS = re.compile(r"[\s\"'`<>(){}\\]")


def _public_urls(urls: Iterable[str]) -> list[str]:
    """userinfo・query・fragment を除いた対象／アクセス許可 URL（小文字）。"""
    out = []
    for url in urls:
        try:
            parts = urlsplit(str(url or ""))
        except ValueError:
            continue
        netloc = parts.netloc.rpartition("@")[2]
        if netloc:
            out.append(f"{parts.scheme}://{netloc}{parts.path}".lower())
    return out


def _secret_candidates(
    value: str, *, named: bool, urls: list[str], value_looks_secret_fn,
    non_secret_values: frozenset[str],
) -> list[str]:
    """値（と Bearer の後ろ）のうち伏せるものを返す。

    形が秘密なら登録する。名前（や HttpOnly）だけで当たった値は対象ページが自由に置けるので、
    対象 URL の一部や token らしくない文字列は登録しない。
    """
    from wscan.content_provenance import _JWT_VALUE_PATTERN

    texts = [value.strip()]
    if texts[0].lower().startswith("bearer "):
        texts.append(texts[0][7:].strip())
    return [
        text for text in texts
        if _is_candidate_secret_string(text, non_secret_values) and (
            value_looks_secret_fn(text)
            or _JWT_VALUE_PATTERN.fullmatch(text)
            or (named and not _NOT_TOKEN_CHARS.search(text)
                and not any(text.lower() in url for url in urls))
        )
    ]


def _extract_secret_strings_from_value(
    key: str,
    value: str,
    *,
    key_is_secret_fn,
    value_looks_secret_fn,
    non_secret_keys: frozenset[str],
    non_secret_values: frozenset[str],
    key_words_fn,
    urls: list[str],
) -> list[str]:
    """単一ストレージ値（平文 / Bearer / 入れ子を含む JSON）から伏せるべき秘密文字列だけを抽出する。"""
    found: list[str] = []
    # 対象ページ由来の深い入れ子で再帰上限に当たらないよう、明示的な stack で辿る。
    stack: list[tuple[str, Any]] = [(key, value)]
    while stack:
        name, node = stack.pop()
        if isinstance(node, str):
            stripped = node.strip()
            if stripped.startswith(("{", "[")):
                try:
                    parsed = json.loads(stripped)
                except (ValueError, RecursionError):
                    parsed = None
                if isinstance(parsed, (dict, list)):
                    stack.append((name, parsed))
                    continue
            found.extend(_secret_candidates(
                stripped, named=key_is_secret_fn(name), urls=urls,
                value_looks_secret_fn=value_looks_secret_fn,
                non_secret_values=non_secret_values,
            ))
        elif isinstance(node, Mapping):
            # 葉は自分のキー名で判定する（親の名前を引き継ぐと利用者情報の一般語まで伏せる）。
            stack.extend(
                (str(k), v) for k, v in node.items()
                if "_".join(key_words_fn(str(k))) not in non_secret_keys
            )
        elif isinstance(node, list):
            stack.extend((name, v) for v in node)
    return list(dict.fromkeys(found))


# session 検査の一覧のうち、値が利用者名などの普通の語になる名前（伏せ込みには使わない）。
_ORDINARY_COOKIE_NAMES = {"user", "user_id", "userid", "login"}


def _is_secret_name(name: str) -> bool:
    """storage のキー名・Cookie 名がセッション秘密らしいか。"""
    from wscan.agent_scanner_tools import _NON_SECRET_KEYS, _key_is_sensitive, _key_words
    from wscan.scanners.session import SESSION_COOKIE_HINTS
    from wscan.token_lifecycle import is_token_field_name
    from wscan.url_scope import is_sensitive_query_key

    if not name or "_".join(_key_words(name)) in _NON_SECRET_KEYS:
        return False
    return bool(
        _key_is_sensitive(name) or is_sensitive_query_key(name) or is_token_field_name(name)
        or name.lower() in SESSION_COOKIE_HINTS - _ORDINARY_COOKIE_NAMES
    )


def extract_session_secret_values(
    tokens: Iterable[Mapping[str, Any]], *, target_urls: Iterable[str] = (),
) -> tuple[str, ...]:
    """ストレージ token のうち、名前か値の形がセッション秘密に当たる値だけを返す。

    ログイン前後で変わっただけの値（画面名・言語・役割など）は登録しない。
    伏せ込みは全成果物に効くため、一般語を登録すると Finding が読めなくなる。
    """
    from wscan.agent_scanner_tools import (
        _KNOWN_NON_SECRET_VALUES,
        _NON_SECRET_KEYS,
        _key_words,
        _value_looks_like_secret,
    )

    urls = _public_urls(target_urls)
    normalized, _ = normalize_storage_tokens(list(tokens or ()))
    secret_values: list[str] = []
    for item in normalized:
        if "_".join(_key_words(item["key"])) in _NON_SECRET_KEYS:
            continue
        secret_values.extend(_extract_secret_strings_from_value(
            item["key"],
            item["value"],
            key_is_secret_fn=_is_secret_name,
            value_looks_secret_fn=_value_looks_like_secret,
            non_secret_keys=_NON_SECRET_KEYS,
            non_secret_values=_KNOWN_NON_SECRET_VALUES,
            key_words_fn=_key_words,
            urls=urls,
        ))
    return tuple(dict.fromkeys(secret_values))


def session_cookie_secrets(
    cookies: Iterable[Any], *, target_urls: Iterable[str] = (),
) -> list[str]:
    """伏せ込みに登録する Cookie の値を返す（名前が秘密らしい・値の形が秘密・HttpOnly）。

    HttpOnly の情報が無い Cookie は名前と値の形で判定する。
    """
    from wscan.agent_scanner_tools import _KNOWN_NON_SECRET_VALUES, _value_looks_like_secret

    urls = _public_urls(target_urls)
    out: list[str] = []
    for cookie in cookies or ():
        if not isinstance(cookie, Mapping):
            continue
        name = str(cookie.get("name") or "")
        value = str(cookie.get("value") or "")
        # 引用符で包んだ Cookie 値は中身で判定し、両方の形を登録する。
        inner = value[1:-1] if len(value) > 1 and value[0] == value[-1] == '"' else value
        named = cookie.get("httpOnly") is True or _is_secret_name(name)
        found = _secret_candidates(
            inner,
            named=named,
            urls=urls,
            value_looks_secret_fn=_value_looks_like_secret,
            non_secret_values=_KNOWN_NON_SECRET_VALUES,
        )
        # JSON の形（URL encoding 込み）は全体を 1 つの秘密にする。固有の長い文字列で普通の語は巻き込まない。
        if (named and unquote(inner).lstrip().startswith(("{", "["))
                and _is_candidate_secret_string(inner, _KNOWN_NON_SECRET_VALUES)):
            found.append(inner)
        if found and inner != value:
            found.append(value)
        out.extend(found)
    return out


def user_cookie_values(owner: Any) -> list[str]:
    """利用者が指定した Cookie の値（``owner`` の Cookie ヘッダと storage_state）。"""
    values: list[str] = []
    for name, header in (getattr(owner, "extra_headers", None) or {}).items():
        if str(name).lower() == "cookie":
            values += [part.partition("=")[2].strip() for part in str(header).split(";")]
    path = getattr(owner, "storage_state", "")
    if isinstance(path, str) and path:
        try:
            with open(path, encoding="utf-8") as fh:
                values += [str(c.get("value") or "") for c in json.load(fh)["cookies"]]
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            pass  # 読めない storage_state はブラウザ起動側が失敗として扱う
    return [v for v in values if len(v) >= url_scope.MIN_SECRET_LEN]


def form_data_error(forms: list) -> str:
    """observe_page の取得結果に必須の項目が欠けていれば理由コードを返す。"""
    for form in forms:
        if not (
            isinstance(form, Mapping)
            and type(form.get("i")) is int
            and all(isinstance(form.get(k), str) and form[k] for k in ("action", "method"))
            and isinstance(form.get("fields"), list)
        ):
            return "invalid_form_entry"
        if not all(
            isinstance(f, Mapping) and isinstance(f.get("name"), str) and f["name"]
            for f in form["fields"]
        ):
            return "invalid_form_fields"
    return ""


async def get_current_page(browser: Any) -> tuple[Any, str]:
    """BrowserSession / fake browser から現在の Page を取得する。"""
    if browser is None:
        return None, "missing_browser_session"
    last_error = ""
    get_page = getattr(browser, "get_current_page", None)
    if callable(get_page):
        try:
            page = await _maybe_await(get_page())
            if page is not None:
                return page, ""
            last_error = "missing_current_page"
        except Exception as exc:
            last_error = f"get_current_page_failed:{type(exc).__name__}"
    return None, last_error or "missing_current_page"


def _usable_url(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


async def get_current_page_url(browser: Any, *, page: Any = None) -> tuple[str, str]:
    """実物の BrowserSession/Page API と fake Page の両方で現在 URL を取得する。

    取得できない場合は ``("", reason)`` を返し、空文字を正常に見せない。
    """
    if browser is None and page is None:
        return "", "missing_browser_session"

    last_error = ""
    blank_fallback = ""

    # 1. BrowserSession.get_current_page_url()（browser-use 0.12 の実在 API）
    get_session_url = getattr(browser, "get_current_page_url", None) if browser is not None else None
    if callable(get_session_url):
        try:
            raw = await _maybe_await(get_session_url())
            url = _usable_url(raw)
            if url and url != "about:blank":
                return url, ""
            if url == "about:blank":
                blank_fallback = url
        except Exception as exc:
            last_error = f"session_url_failed:{type(exc).__name__}"

    if page is None and browser is not None:
        page, page_err = await get_current_page(browser)
        if page is None and not last_error:
            last_error = page_err

    # 2. fake Page の page.url 属性
    if page is not None:
        url = _usable_url(getattr(page, "url", None))
        if url and url != "about:blank":
            return url, ""
        if url == "about:blank" and not blank_fallback:
            blank_fallback = url

    # 3. fake browser.url
    if browser is not None:
        raw_browser_url = getattr(browser, "url", None)
        url = _usable_url(raw_browser_url)
        if url and url != "about:blank":
            return url, ""
        if url == "about:blank" and not blank_fallback:
            blank_fallback = url

    if blank_fallback:
        return blank_fallback, ""
    return "", last_error or "missing_current_url"


_HTML_CAPTURE_JS = (
    "() => ({ "
    "ok: Boolean(document && (document.documentElement || document.body)), "
    "html: document && document.documentElement ? document.documentElement.outerHTML "
    ": (document && document.body ? document.body.innerHTML : '') "
    "})"
)


async def get_page_html(browser: Any, *, page: Any = None) -> tuple[str, str]:
    """実物の Page.evaluate()（または fake browser.body）で HTML 本文を取得する。

    取得できない場合は ``("", reason)`` を返し、空文字を正常に見せない。
    """
    if browser is None and page is None:
        return "", "missing_browser_session"

    last_error = ""
    if page is None and browser is not None:
        page, page_err = await get_current_page(browser)
        if page is None:
            last_error = page_err

    if page is not None:
        # 実物の browser-use 0.12 Page.evaluate() で DOM HTML を取得
        evaluate = getattr(page, "evaluate", None)
        if callable(evaluate):
            try:
                raw_eval = await _maybe_await(evaluate(_HTML_CAPTURE_JS))
                parsed, err = decode_evaluate_result(raw_eval, expected="dict")
                if not err and isinstance(parsed, dict) and isinstance(parsed.get("ok"), bool):
                    html_val = parsed.get("html")
                    if parsed["ok"] and isinstance(html_val, str):
                        return html_val, ""
                    last_error = "dom_document_unavailable"
                else:
                    last_error = f"page_html_eval_failed:{err or 'invalid_shape'}"
            except Exception as exc:
                last_error = f"page_html_eval_failed:{type(exc).__name__}"

    # fake browser.body
    if browser is not None:
        raw_browser_body = getattr(browser, "body", None)
        if isinstance(raw_browser_body, str):
            return raw_browser_body, ""

    return "", last_error or "page_html_unavailable"


def _cookie_entries(raw: Any) -> tuple[list[dict], str]:
    """Cookie 一覧を検証する。空のリストは正常、null・別の型・壊れた要素は理由コード。"""
    if raw is None:
        return [], "cookies_result_null"
    if not isinstance(raw, (list, tuple)):
        return [], f"cookies_result_type:{type(raw).__name__}"
    bad = [type(c).__name__ for c in raw if not isinstance(c, dict)]
    return (
        [dict(c) for c in raw if isinstance(c, dict)],
        f"invalid_cookie_entry:{bad[0]}" if bad else "",
    )


async def capture_browser_cookies(browser: Any) -> tuple[list[dict], str]:
    """実物の BrowserSession.cookies()（fake は list 属性も可）で Cookie を取得する。"""
    if browser is None:
        return [], "missing_browser_session"
    cookies_attr = getattr(browser, "cookies", None)
    if isinstance(cookies_attr, (list, tuple)):
        return _cookie_entries(cookies_attr)
    if not callable(cookies_attr):
        return [], "cookies_api_unavailable"
    try:
        return _cookie_entries(await _maybe_await(cookies_attr()))
    except Exception as exc:
        return [], f"browser_cookies_failed:{type(exc).__name__}"


async def capture_browser_storage_state(browser: Any) -> tuple[dict, str]:
    """実物の BrowserSession.export_storage_state() で storage_state を取得する。"""
    if browser is None:
        return {}, "missing_browser_session"
    export_state = getattr(browser, "export_storage_state", None)
    if not callable(export_state):
        return {}, "storage_state_api_unavailable"
    try:
        raw_st = await _maybe_await(export_state())
    except Exception as exc:
        return {}, f"export_storage_state_failed:{type(exc).__name__}"
    if not isinstance(raw_st, Mapping):
        return {}, f"export_storage_state_type:{type(raw_st).__name__}"
    return dict(raw_st), ""
