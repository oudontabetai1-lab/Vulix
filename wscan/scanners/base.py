"""
Base Scanner Class
Provides common utilities for all vulnerability scanners.
"""
import asyncio
from contextvars import ContextVar
import functools
import json
import re
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional, TYPE_CHECKING

import httpx

from wscan import output_masks, payload_catalog, phase_gate
from wscan.intervention import PhaseInterrupted
from wscan.injection_point import (
    InjectionPoint,
    mutate_xml_payload,
    pointer_set_copy,
    redact_body_except,
    redact_known_secrets,
    sibling_string_values,
)
from wscan.verification_model import VerificationState

if TYPE_CHECKING:
    from wscan.engine import ScanEngine


class CandidateSnapshotError(RuntimeError):
    """Candidate state is corrupt or could not be durably saved."""


class BaselineRecoveryBlocked(RuntimeError):
    """送信履歴が完全と証明できず、baseline の再送を止めた。"""


_CURRENT_EVOLUTION_OBSERVATION: ContextVar[Optional[tuple[dict, set[str]]]] = ContextVar(
    "wscan_current_evolution_observation", default=None
)


# CVSS 3.1 base score lookup table: check_type → (vector_string, numeric_score)
# Vectors use worst-case assumptions for web scanner context.
_CVSS_TABLE: dict[str, tuple[str, float]] = {
    "sqli":              ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    "sqli_auth_bypass":  ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    "xss":               ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",  8.8),
    "dom_xss":           ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",  8.8),
    "os":                ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    "ssti":              ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    "path_traversal":    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",  7.5),
    "open_redirect":     ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",  6.1),
    "csrf":              ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",  6.5),
    "header_injection":  ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",  5.3),
    "mail_header":       ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",  5.3),
    "clickjacking":      ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",  4.3),
    "session":           ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",  7.4),
    "privesc_unauth":    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",  9.1),
    "privesc_vertical":  ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",  8.1),
    "privesc_horizontal":("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",  6.5),
    # V-1〜V-9 new scanners
    "stored_xss":        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",  9.6),
    "cors":              ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",  7.4),
    "directory_artifacts": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "info_disclosure":   ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",  7.5),
    "host_header":       ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",  5.4),
    "security_headers":  ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",  3.1),
    "outdated_components": ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",  4.8),
    "http_methods":      ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",  6.5),
    "tls_scan":          ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",  5.9),
    "transport_security": ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    "nosql":             ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",  9.1),
    "deserialization":   ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    "request_smuggling": ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N",  8.7),
    "ssrf":              ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",  9.8),
    # ② GraphQL scanner
    "graphql_introspection": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",  5.3),
    "graphql_injection":     ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    "graphql_batch":         ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",  5.3),
    "graphql_sensitive":     ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",  5.3),
    "graphql_dos":           ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",  7.5),
    # ④ JWT scanner
    "jwt_alg_none":      ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",  9.6),
    "jwt_weak_secret":   ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",  9.6),
    "jwt_kid_injection": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    "jwt_payload_tamper":("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",  9.6),
    "jwt_no_expiry":     ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",  5.3),
    "jwt_sensitive_data":("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",  5.3),
    # A: Additional privesc check types
    "privesc_param_idor":("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",  6.5),
    "privesc_cross_acct":("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",  8.1),
    "privesc_action":    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",  8.1),
    "privesc_bypass":    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",  8.1),
    # Phase-4 new scanners
    "xxe":               ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    "ldap":              ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",  9.6),
    "file_upload":       ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    "race_condition":    ("CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N",  6.8),
    "websocket":         ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",  9.6),
    # 静的 JS 監査（DOM XSS 前段階）。実行確証前のため XSS よりやや低め。
    "js_static":         ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",  8.8),
    "js_dangerous_sink": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",  8.8),
    # 新クラス
    "prototype_pollution":        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",  8.1),
    "prototype_pollution_dom":    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",  8.8),
    "prototype_pollution_server": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",  8.1),
    "cache_poisoning":   ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:H/A:N",  8.1),
    "cache_deception":   ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",  7.4),
    "mass_assignment":   ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",  8.1),
}


def _cvss_for(check_type: str) -> tuple[str, float]:
    """Return (vector, score) for a check type, or empty defaults."""
    base = check_type.split("_")[0] if "_" in check_type else check_type
    return _CVSS_TABLE.get(check_type) or _CVSS_TABLE.get(base, ("", 0.0))


# **2 つの別概念を分ける（-2）**:
#  (1) 資格情報ヘッダ = spec/観測テンプレで上書きしてはいけない認証系（利用者の実値が常に優先）。
#      merge_template_headers の「上書き禁止」判定に使う **静的な狭い集合**。runtime 登録ヘッダ
#      （engine が redaction 用に登録する X-API-Version/X-Tenant 等の非認証ヘッダ）は**含めない**
#      ―― 含めると operation 固有の必須ヘッダをテンプレで補完できず、誤 version/tenant で送信して
#      当該 operation を正しく検査できなくなる。
#  (2) 機密ヘッダ = Finding evidence で値を伏せる対象。redaction は広く倒すべきなので request_logger
#      の正典（静的 `_SENSITIVE_HEADERS` ＋ runtime 登録）へ委譲する（x-access-token/set-cookie/
#      カスタム認証ヘッダの同期漏れ防止）。
# 上書き禁止の認証情報ヘッダ（well-known・小文字完全一致）。**名前の部分一致はしない** ――
# "auth"/"token" 部分一致は X-Auth-Mode/X-Token-Bucket 等の routing を誤保護し、逆に
# Ocp-Apim-Subscription-Key 等の認証を取りこぼす。カスタム名の認証ヘッダを正確に
# 扱うには spec の securitySchemes で宣言された名前を明示的に渡す必要がある（現状は対象外）。
_CREDENTIAL_HEADERS = frozenset({
    "authorization", "x-api-key", "api-key", "apikey", "x-auth-token",
    "x-access-token", "proxy-authorization", "cookie", "authentication",
    "x-csrf-token", "x-xsrf-token", "x-amz-security-token",
})


def _is_credential_header(name) -> bool:
    """(1) 上書き禁止の認証情報ヘッダか（well-known 集合の case-insensitive 完全一致）。

    runtime redaction 集合には委譲しない ―― engine は非認証の --header（X-API-Version 等）も
    redaction 用に登録するため、それで上書き禁止を判定すると operation 固有ヘッダを潰す。
    """
    return str(name).lower() in _CREDENTIAL_HEADERS


def _is_sensitive_for_evidence(name) -> bool:
    """(2) evidence で伏せる機密ヘッダか（request_logger の正典＝静的＋runtime へ委譲）。"""
    from wscan.request_logger import is_sensitive_header
    return is_sensitive_header(name)


_IDEMPOTENCY_HEADER_NAMES = frozenset({
    "idempotency-key",
    "x-idempotency-key",
    "idempotency-token",
    "x-idempotency-token",
})

# page 観測系の直接 GET(replay) が返した際、「恒久的にこの document ではない」ではなく
# 一時障害＝resume で再試行すべき status。408/429/5xx を transient として扱う。
# 408/429 と 5xx 全域を一時失敗として扱う（501/507/520 等を列挙漏れで「検査成功の空」に
# しない＝resume で再試行させる）。
_TRANSIENT_REPLAY_STATUSES = frozenset({408, 429} | set(range(500, 600)))


def _body_looks_like_html(body: str, headers, *, is_2xx: bool) -> bool:
    """応答本文が「ブラウザが描画する HTML document」かを判定する（純粋）。

    Content-Type に html を含めば HTML。Content-Type 欠落時は 2xx crawl document を HTML とみなし、
    非 2xx では `<html`/`<!doctype html` の軽いスニッフィングに留める（error 応答の誤検知回避）。
    明示的な非 HTML（json/js/画像等）は False。
    """
    ctype = ""
    for k, v in (headers or {}).items():
        if str(k).lower() == "content-type":
            ctype = str(v).lower()
            break
    if "html" in ctype:
        return True
    if not ctype:
        blob = (body or "")[:4000].lower()
        return is_2xx or ("<html" in blob) or ("<!doctype html" in blob)
    return False


def refresh_idempotency_headers(headers: dict) -> dict:
    """replay 毎に idempotency キーの**値だけ**を新規 uuid へ置換する（純粋）。

    b1 が template に温存した捕捉キーをそのまま連投すると、冪等 API はブラウザ原本の
    キャッシュ応答を返す/変異 body を弾くため SQLi payload が実行されず偽陰性になる
    （B2-2）。ヘッダ名は温存（必須キー API を満たす）しつつ、present かつ unique にして
    dedup/required-key の双方を満たす。元ヘッダの表記(大文字小文字)は保つ。
    """
    if not headers:
        return headers
    result = dict(headers)
    for name in list(result.keys()):
        if str(name).lower() in _IDEMPOTENCY_HEADER_NAMES:
            result[name] = uuid.uuid4().hex
    return result


def merge_template_headers(base: dict, tmpl_headers: dict) -> dict:
    """auth_headers ベースに spec テンプレヘッダを重ねる（純粋）。

    認証情報ヘッダ（``request_logger`` の正典で判定）が ``base`` に既にあれば、テンプレの値
    （spec/Postman の Authorization/API-key の example・default）で上書きしない。
    利用者が ``--header`` で渡した実値や更新トークンを spec のプレースホルダで潰すと、
    保護 API への直接 httpx 検査（mass_assignment / server-side proto）が未認証になり
    脆弱性を取りこぼすため。認証情報以外（必須の X-API-Version/tenant 等）はテンプレ値
    で上書きしてよい（operation 固有の必須ヘッダを補完する）。
    """
    # base 自体に大小違いの同名キー（Authorization と authorization）があっても単一化する
    # （後勝ち）。小文字名 -> 実キーの map を作りながら重複を落とす。
    out: dict = {}
    lower_to_key: dict = {}
    for k, v in (base or {}).items():
        lk = str(k).lower()
        prev = lower_to_key.get(lk)
        if prev is not None and prev != k:
            out.pop(prev, None)
        out[k] = v
        lower_to_key[lk] = k
    for k, v in (tmpl_headers or {}).items():
        lk = str(k).lower()
        # 認証情報は base（利用者）の実値を維持。テンプレの placeholder で上書きしない。
        if _is_credential_header(k) and lk in lower_to_key:
            continue
        # 非認証はテンプレ値で上書き。既存の大小違いキーを消してから設定し、重複を残さない。
        existing_key = lower_to_key.get(lk)
        if existing_key is not None and existing_key != k:
            out.pop(existing_key, None)
        out[k] = v
        lower_to_key[lk] = k
    return out


def _redact_json_evidence_pair(pair: dict, injection_pointer: str) -> dict:
    """json_body Finding 用に証跡 pair を伏せた**コピー**を返す（純粋・検出には非使用）。

    検出は生 pair で既に完了している前提。ここでは永続/配信される Finding.request/response
    から、テンプレの兄弟秘匿(request body・エコーされた response 本文)と認証ヘッダ値を伏せる。
    注入 pointer の値は残す（再現時にどの pointer に何を入れたか読めるように）。
    - request.post_data: 兄弟をマスク、注入 pointer の値のみ残す。
    - request/response.headers: テンプレ由来やサーバ発行の X-Access-Token 等も伏せるため、
      双方のヘッダを request_logger の正典（静的＋runtime）で判定してマスク。
    - response.body: エコーされた既知の兄弟秘匿を符号化違いも含め伏せる。
    """
    req = dict(pair.get("request", {}) or {})
    resp = dict(pair.get("response", {}) or {})
    raw_post = req.get("post_data")
    parsed = None
    if isinstance(raw_post, str) and raw_post:
        try:
            parsed = json.loads(raw_post)
        except ValueError:
            parsed = None
    secrets: list[str] = []
    if isinstance(parsed, (dict, list)):
        secrets = sibling_string_values(parsed, injection_pointer)
        req["post_data"] = json.dumps(redact_body_except(parsed, injection_pointer))
    # reflected な認証ヘッダ値（Authorization/Cookie/API-token 等）が response body に
    # エコーされても evidence（checkpoint/report/monitor）へ残さないため、機密ヘッダの
    # **値**も伏字対象に含める。ヘッダ dict のマスク前の生値を使う。
    # request 側（reflect）と response 側（サーバ発行の X-Access-Token 等を body にも repeat）の
    # 双方を集める。ただし body への **無制限 substring 置換**は、broad な evidence
    # redaction 集合（X-Tenant/X-API-Version 等の通常設定ヘッダを含む）や短い値を対象にすると
    # `database payload`→`d***t***b***se...` のように evidence を破壊する。そこで
    # body 伏字に回す値は **実 credential ヘッダ（narrow 集合）**かつ **十分長い値（>=8）**に
    # 限定する。ヘッダ dict 自体の masking は従来どおり broad（表示だけ伏せるのは無害）。
    # 対象は **確実な credential ヘッダ**（narrow）に限定するが、`Set-Cookie`（レスポンス発行の
    # cookie）も確実な credential なので明示的に含める（narrow 集合は request 用の "cookie" のみで
    # "set-cookie" を欠くため）。
    _MIN_BODY_SECRET_LEN = 8

    def _add_secret(val):
        if isinstance(val, str) and len(val) >= _MIN_BODY_SECRET_LEN:
            secrets.append(val)

    for _side in ("request", "response"):
        side_headers = (pair.get(_side, {}) or {}).get("headers")
        if not isinstance(side_headers, dict):
            continue
        for hk, hv in side_headers.items():
            if not isinstance(hv, str):
                continue
            if str(hk).lower() == "set-cookie":
                # Set-Cookie は "name=value; Attr; ..." 形。body へ漏れるのは cookie 本体
                # （name=value / value 単体）なので属性を落として抽出する（全体値は body の
                # 部分エコーと一致しないため）。
                cookie_pair = hv.split(";", 1)[0].strip()
                _add_secret(cookie_pair)
                if "=" in cookie_pair:
                    _add_secret(cookie_pair.split("=", 1)[1])
            elif _is_credential_header(hk):
                _add_secret(hv)
    # request/response 双方の認証ヘッダ値をマスク（サーバが X-Access-Token 等を応答で
    # 返す場合も to_dict→checkpoint/report/monitor へ流さない）。
    if isinstance(req.get("headers"), dict):
        req["headers"] = _mask_credential_headers(req["headers"])
    if isinstance(resp.get("headers"), dict):
        resp["headers"] = _mask_credential_headers(resp["headers"])
    body = resp.get("body")
    if isinstance(body, str) and secrets:
        resp["body"] = redact_known_secrets(body, secrets)
    return {**pair, "request": req, "response": resp}


def _mask_credential_headers(headers: dict) -> dict:
    """機密ヘッダ値を伏せた新 dict を返す（純粋・evidence 用に broad な正典で判定）。"""
    return {
        k: ("***" if _is_sensitive_for_evidence(k) else v)
        for k, v in headers.items()
    }


def finding_dedup_key(
    check_type: str,
    url: str,
    field_name: str,
    evidence_type: str = "",
) -> tuple[str, str, str, str]:
    """
    Deduplicate exact evidence, not entire inputs.

    A single parameter can legitimately produce distinct vulnerability evidence
    (for example SQL error disclosure and authentication bypass).  Treating the
    whole (url, field, check) tuple as duplicate loses those findings.
    """
    if check_type == "transport_security" and evidence_type in {"http_trace_xst", "http_webdav_enabled"}:
        check_type = "http_methods"
        # Match the existing method scanner's origin-root identity without changing its keys.
        from urllib.parse import urlsplit
        parts = urlsplit(url)
        if parts.path == "/" and not parts.query:
            url = url[:-1]
    return (url, field_name, check_type, evidence_type or check_type)


def _augment_dedup_key(
    base: tuple,
    injection_location: str,
    injection_method: str,
    injection_pointer: str,
    injection_template_id: str = "",
) -> tuple:
    """JSON body 注入点の dedup identity を method+pointer+operation で拡張する（純粋）。

    同一 leaf 名(例 /profile/id と /billing/id が共に field_name="id")でも別入力
    なので取りこぼさない。さらに同一 (method,url,pointer) でも body 構造の異なる別
    operation(別 template)は別脆弱性なので、operation identity(`template_id`)も含めて
    2 件目が重複として捨てられるのを防ぐ(checkpoint キーの B2-1 と対で揃える)。
    form/url_param は base のまま(4-tuple)。record_finding・finding_dedup_key_for
    (engine の _record_finding/_init_checkpoint 経由)の**全 dedup 地点で同一キー**に
    なるよう、この 1 箇所に集約する。template_id 空なら従来どおり(後方互換)。
    """
    if injection_location == "json_body":
        return base + (injection_method, injection_pointer, injection_template_id)
    return base


def finding_dedup_key_for(finding: "Finding") -> tuple:
    return _augment_dedup_key(
        finding_dedup_key(
            finding.check_type,
            finding.url,
            finding.field_name,
            finding.evidence_type,
        ),
        getattr(finding, "injection_location", ""),
        getattr(finding, "injection_method", ""),
        getattr(finding, "injection_pointer", ""),
        getattr(finding, "injection_template_id", ""),
    )


def finding_dict_confirmed(d: dict) -> bool:
    """to_dict 由来 dict が確証(reproduced)か判定する。

    verified(bool) があればそれを正本にし、無ければ verification_state から派生
    （"reproduced" のみ True）。両方欠く旧 dict は従来の confirmed 既定(True)を保つ
    （後方互換＝古い dict を未確証へ格下げしない）。
    """
    # verification_state を先に見る（正本）。非空 state は state から判定し、
    # 旧 dict で state="assumed" と旧既定 verified=True が同居しても未確証に分類する
    # （Finding.from_dict/__post_init__ と整合）。state 欠落/空のときだけ legacy bool。
    state = d.get("verification_state")
    if state:
        return state == VerificationState.REPRODUCED
    v = d.get("verified")
    if isinstance(v, bool):
        return v
    # state も verified も無い dict。Agent 由来は本質的に未確証＝hypothesis 扱い
    # （legacy の confirmed 既定は旧スキャナ dict のためのもの）。現状 Agent finding は
    # _convert_agent_findings→Finding 経由で state を持つが、生 AgentFinding dict が
    # 将来 SARIF/件数へ渡っても誤って confirmed 化しないよう防御する。
    if d.get("source") == "agent":
        return False
    return True


@dataclass
class Finding:
    """A security vulnerability finding."""
    check_type: str          # sqli, xss, os, etc.
    severity: str            # critical, high, medium, low, info
    url: str
    field_name: str
    payload: str
    evidence: str            # Description of what triggered the finding
    request: dict = field(default_factory=dict)
    response: dict = field(default_factory=dict)
    screenshot_b64: str = ""
    dialog_confirmed: bool = False   # True when JS alert() was actually triggered
    dialog_message: str = ""         # The alert message that appeared
    timestamp: float = field(default_factory=time.time)
    _legacy_verified: bool = False   # 空 state の旧 Finding から復元した値のみ保持
    verification_note: str = ""      # Reason when verified=False
    confidence: str = "tentative"   # "confirmed" | "likely" | "tentative"
    evidence_type: str = ""          # Structured signal, e.g. xss_dialog, sqli_error
    evidence_details: dict = field(default_factory=dict)
    # check_type 由来の既定 CVSS を上書きする per-finding 値（同一 check_type でも issue ごとに
    # 深刻度が変わる scanner 用。None/"" のときは _cvss_for(check_type) を使う）。
    cvss_score_override: Optional[float] = None
    cvss_vector_override: str = ""
    reproduction_steps: list[str] = field(default_factory=list)
    source: str = "scanner"          # "scanner" | "agent"
    agent_verified: bool = False      # Agent 発見を決定論スキャナでも再現できたか
    injection_location: str = ""       # 空文字は旧来または不明の注入経路
    injection_pointer: str = ""        # JSON body 内の JSON Pointer
    injection_method: str = ""         # JSON body 送信時の HTTP メソッド
    injection_template_id: str = ""    # 秘匿値を持たないテンプレート識別子
    injection_form_index: int = 0       # form 注入点の index（段階5b で記録）
    injection_dom_index: int = -1       # DOM 上の実 form 位置。verify 再送の submit_index 復元用。-1=未指定→form_index にフォールバック
    injection_source: str = ""          # SPA XHR/fetch 由来 ("spa") 等の注入点出所
    # reproduced | assumed | unreproduced | skipped。既定は None sentinel で、__post_init__ が
    # 「新規 finding は必ず非空 state」を保証する（空文字は from_dict の旧 Finding 専用に予約）。
    verification_state: str = None

    def __post_init__(self):
        # 注入兆候はfindingを判定/格下げせず、本文を含まない位置メタデータだけ証跡へ追加。
        try:
            from wscan.content_provenance import (
                detect_injection_signal_details, normalize_injection_signals,
            )
            signal_text = str(self.evidence or "")
            detected = detect_injection_signal_details(signal_text)
            details = dict(self.evidence_details or {})
            if ("injection_signals" in details or detected
                    or "injection_signals_discarded_count" in details):
                existing = details.get("injection_signals", ())
                if not isinstance(existing, (list, tuple)):
                    existing = [existing]
                details["injection_signals"], discarded = normalize_injection_signals(
                    [*existing, *detected],
                    previously_discarded=details.get("injection_signals_discarded_count", 0),
                )
                if discarded:
                    details["injection_signals_discarded_count"] = discarded
                else:
                    details.pop("injection_signals_discarded_count", None)
                self.evidence_details = details
        except Exception:
            # 正規化に失敗した場合も、未検査の値を証跡へ残さない。
            try:
                details = dict(self.evidence_details or {})
                if "injection_signals" in details:
                    details["injection_signals"] = []
                    details["injection_signals_discarded_count"] = 1
                    self.evidence_details = details
            except Exception:
                self.evidence_details = {}
        # record_finding を通らない直接構築（ChainScanner/GraphQL/JWT/privesc/websocket 等）も
        # 含め、生成境界で一元的に既定 state を与える（whack-a-mole 防止）。dialog 発火=scan 時点で
        # 実行確証=reproduced。それ以外=assumed（_phase_verify を通る verifiable finding は後で
        # reproduced/unreproduced/skipped に上書き）。from_dict は空文字を明示的に渡すため（旧
        # Finding）ここで上書きされず、"" が旧 Finding 専用として保たれる。
        if self.verification_state is None:
            # dialog 発火＝実行確証、confidence=="confirmed"＝決定的証拠を持つ非 dialog
            # プロデューサ（例: mail_header の OOB 到達確証）は reproduced 扱い。
            # それ以外は assumed（verifiable check は _phase_verify が後で上書きする）。
            decisive = self.dialog_confirmed or self.confidence == "confirmed"
            self.verification_state = (
                VerificationState.REPRODUCED.value
                if decisive
                else VerificationState.ASSUMED.value
            )
        self._hold_unverified()

    def _hold_unverified(self) -> None:
        """互換性不明の検査値の印がある検出は確証にしない（観測した dialog 本文は残す）。"""
        if "payload_catalog" not in (self.evidence_details or {}):
            return
        self.dialog_confirmed = False
        if self.confidence == "confirmed":
            self.confidence = "tentative"
        if self.verification_state == VerificationState.REPRODUCED:
            self.verification_state = VerificationState.ASSUMED.value
            self.verification_note = "互換性不明の検査値による検出（未確証）"

    @property
    def verified(self) -> bool:
        """verification_state を正本とする read-only の派生値。"""
        if self.verification_state:
            return self.verification_state == VerificationState.REPRODUCED
        return self._legacy_verified

    def apply_verification(self, state: str, note: str = "") -> None:
        """検証結果を反映する。verification_state を正本とする。"""
        self.verification_state = state
        self.verification_note = note
        self._hold_unverified()

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        """``to_dict`` 由来の dict から Finding を復元する（再開スキャン用）。

        ``to_dict`` は ``cvss_*`` 等の算出値を足し、response.body を落とすため
        完全な往復ではない。レポート継続に必要なフィールドのみ復元する。
        """
        resp = dict(data.get("response", {}) or {})
        if data.get("response_body_excerpt") and "body" not in resp:
            resp["body"] = data.get("response_body_excerpt", "")
        verification_state = data.get("verification_state", "")
        # verified のみを持つ旧 Finding は state を空のまま保ち、確証済みへ昇格させない。
        if not verification_state and "verified" in data:
            verification_state = ""
        finding_data = dict(
            check_type=data.get("check_type", ""),
            severity=data.get("severity", "medium"),
            url=data.get("url", ""),
            field_name=data.get("field_name", ""),
            payload=data.get("payload", ""),
            evidence=data.get("evidence", ""),
            request=dict(data.get("request", {}) or {}),
            response=resp,
            screenshot_b64=data.get("screenshot_b64", ""),
            dialog_confirmed=bool(data.get("dialog_confirmed", False)),
            dialog_message=data.get("dialog_message", ""),
            timestamp=data.get("timestamp", time.time()),
            verification_note=data.get("verification_note", ""),
            verification_state=verification_state,
            confidence=data.get("confidence", "tentative"),
            evidence_type=data.get("evidence_type", ""),
            evidence_details=dict(data.get("evidence_details", {}) or {}),
            # 直列化された実効 CVSS を override として復元し、resume で issue 別 CVSS を保つ
            # （欠落した旧 checkpoint は None/"" で check_type 既定へフォールバック）。
            cvss_score_override=data.get("cvss_score"),
            cvss_vector_override=data.get("cvss_vector", "") or "",
            reproduction_steps=list(data.get("reproduction_steps", []) or []),
            source=data.get("source", "scanner"),
            agent_verified=bool(data.get("agent_verified", False)),
            injection_location=data.get("injection_location", ""),
            # 欠落キーは None(sentinel)にして「明示的な空文字ルート pointer」と区別する。
            # to_dict は常に書き出すので正規の checkpoint では常に存在するが、json_body を
            # 名乗りつつ pointer キーを欠く不完全 provenance（手編集/異版）は None のまま
            # resolver で unexecutable 扱いにし、whole-body 再送で誤って未確証化しない。
            injection_pointer=data.get("injection_pointer"),
            injection_method=data.get("injection_method", ""),
            injection_template_id=data.get("injection_template_id", ""),
            injection_form_index=int(data.get("injection_form_index", 0) or 0),
            injection_dom_index=int(data.get("injection_dom_index", -1)),
            injection_source=data.get("injection_source", ""),
        )
        if not verification_state:
            finding_data["_legacy_verified"] = bool(data.get("verified", True))
        return cls(**finding_data)

    @property
    def cvss_vector(self) -> str:
        return self.cvss_vector_override or _cvss_for(self.check_type)[0]

    @property
    def cvss_score(self) -> float:
        return self.cvss_score_override if self.cvss_score_override is not None \
            else _cvss_for(self.check_type)[1]

    def to_dict(self) -> dict:
        from wscan.compliance_map import get_refs
        from wscan.request_logger import _redact_headers
        from wscan.content_provenance import normalize_injection_signals

        request = dict(self.request)
        if "headers" in request:
            request["headers"] = _redact_headers(request["headers"])
        response = {k: v for k, v in self.response.items() if k != "body"}
        if "headers" in response:
            response["headers"] = _redact_headers(response["headers"])
        evidence_details = dict(self.evidence_details or {})
        if ("injection_signals" in evidence_details
                or "injection_signals_discarded_count" in evidence_details):
            evidence_details["injection_signals"], discarded = normalize_injection_signals(
                evidence_details.get("injection_signals", ()),
                previously_discarded=evidence_details.get("injection_signals_discarded_count", 0),
            )
            if discarded:
                evidence_details["injection_signals_discarded_count"] = discarded
            else:
                evidence_details.pop("injection_signals_discarded_count", None)

        return {
            "check_type": self.check_type,
            "severity": self.severity,
            "url": self.url,
            "field_name": self.field_name,
            "payload": self.payload,
            "evidence": self.evidence,
            "request": request,
            "response": response,
            "response_body_excerpt": output_masks.clip(self.response.get("body", "") or "", 500),
            "screenshot_b64": self.screenshot_b64,
            "dialog_confirmed": self.dialog_confirmed,
            "dialog_message": self.dialog_message,
            "timestamp": self.timestamp,
            "cvss_vector": self.cvss_vector,
            "cvss_score": self.cvss_score,
            "verified": self.verified,
            "verification_note": self.verification_note,
            "verification_state": self.verification_state,
            "confidence": self.confidence,
            "evidence_type": self.evidence_type,
            "evidence_details": evidence_details,
            "reproduction_steps": self.reproduction_steps,
            "source": self.source,
            "agent_verified": self.agent_verified,
            "injection_location": self.injection_location,
            "injection_pointer": self.injection_pointer,
            "injection_method": self.injection_method,
            "injection_template_id": self.injection_template_id,
            "injection_form_index": self.injection_form_index,
            "injection_dom_index": self.injection_dom_index,
            "injection_source": self.injection_source,
            "compliance_refs": get_refs(self.check_type),
        }


class ProvenanceError(ValueError):
    """Finding の非空 provenance が不正または不足している。"""


def injection_point_from_finding(finding: Finding) -> Optional[InjectionPoint]:
    """Finding の provenance から注入点を復元する。空 location は旧 Finding として扱う。"""
    location = finding.injection_location
    if location == "":
        return None
    if location == "form":
        return InjectionPoint.for_form(
            finding.url,
            finding.field_name,
            finding.injection_form_index,
            dom_index=getattr(finding, "injection_dom_index", -1),
        )
    if location == "url_param":
        return InjectionPoint.for_url_param(
            finding.url,
            finding.field_name,
            source=getattr(finding, "injection_source", "") or "crawl",
        )
    if location == "json_body":
        # 空文字は RFC 6901 の**ルート pointer**（ドキュメント全体への注入）で valid。
        # `parse_pointer("")` は [] を返し `pointer_set_copy(doc, "", payload)` は
        # body 全体を payload に置換する（whole-body JSON 注入）。空を一律 corrupt と
        # 誤判定すると verify で再送されず未検証のまま確証扱いになる。malformed は
        # 非空で '/' 始まりでない場合に parse_pointer が ValueError を投げる分だけ。
        # json_body の再送は HTTP replay なので **非空の method が必須**。欠落（from_dict が
        # "" に既定）・明示的 "" は `"".upper()` で例外にならず「実行可能」な IP に化けるが、
        # 実際には送信不能で空応答→未確証誤判定になる。executability の前提として method が
        # 非空 str であることを明示検査し、満たさなければ corrupt（unexecutable）へ倒す。
        # （null/非文字列 method は下の except でも捕えるが、"" は例外にならないためここで弾く。）
        if not isinstance(finding.injection_method, str) or not finding.injection_method:
            raise ProvenanceError(
                "json_body provenance の HTTP method が欠落/空です: "
                f"{finding.injection_method!r}"
            )
        # 上記以外の不完全 provenance（pointer が null・キー欠落=None sentinel・その他の
        # 非文字列）は for_json_body 内で parse_pointer(pointer) が ValueError/AttributeError/
        # TypeError を投げる。フィールド毎に型検査を積むと後追い（whack-a-mole）になるので、
        # **復元境界でまとめて捕え**「壊れた provenance = unexecutable」へ一本化する。これにより
        # 1 件の破損 entry が verify 経路へ非 ProvenanceError を漏らして _phase_verify 全体を
        # 止める事故を防ぐ。明示的に格納された "" ルート pointer は valid（欠落=None sentinel
        # とは区別して復元される）。
        try:
            return InjectionPoint.for_json_body(
                finding.injection_method,
                finding.url,
                finding.injection_pointer,
                display_name=finding.field_name,
                template_id=finding.injection_template_id,
            )
        except (ValueError, AttributeError, TypeError) as exc:
            raise ProvenanceError(
                f"json_body provenance を復元できません: {exc!r}"
            ) from exc
    raise ProvenanceError(f"未知の injection_location です: {location!r}")


class PageDocumentUnavailable(RuntimeError):
    """page 観測系スキャナが対象 document を取得できなかった（transport 失敗＋capture 無し）。

    header 観測系（clickjacking/security_headers）はこれを送出し、engine の page-level except に
    捕捉させて **checkpoint を完了扱いにしない**（[] を返すと tested/完了で恒久 skip となり resume が
    再試行できない）。3xx 等の legitimate NOT_REACHED では送出しない。

    後続 probe の失敗で送出する前に既に得た finding は ``findings`` に載せ、engine 側の except が
    それらへ ``_record_finding`` の副作用（通知/監視 emit 等）を回せるようにする（raise で partial
    finding の副作用が失われるのを防ぐ）。
    """

    def __init__(self, *args, findings=None):
        super().__init__(*args)
        self.findings = list(findings or [])


class ProxyRejectionError(RuntimeError):
    """forward proxy が対象へ中継せず自身で拒否応答（407 や proxy 固有印付き 403/502/503/504）を返した。"""

    def __init__(self, status_code: int, reason: str):
        self.status_code = int(status_code)
        self.reason = str(reason)
        super().__init__(f"Proxy rejected request ({self.status_code}, {self.reason})")


# proxy 自身が生成した応答にのみ付くヘッダ（Via は対象の応答を中継したときにも付くため含めない）。
_PROXY_REJECTION_SIMPLE_MARKER_HEADERS = frozenset({
    "proxy-authenticate",
    "x-proxy-error",
    "x-cache-error",
    "x-tinyproxy-error",
    "x-privoxy-error",
})
_PROXY_REJECTION_MARKED_STATUSES = frozenset({403, 502, 503, 504})
# RFC 9209 Proxy-Status は中継成功応答（例: "edge; received-status=403"）にも付くため、
# error パラメータ（; error=<token>）があるときのみ proxy 自身の拒否印として扱う。
_PROXY_STATUS_ERROR_RE = re.compile(r";\s*error\s*=\s*[^\s;,]+", re.IGNORECASE)

# _raw_document_cached の先頭 caller がキャンセルされたとき、待機側へ再試行を促す印。
_RAW_DOCUMENT_RETRY = object()

# 入力欄の種別制約（単一行 <input> が CR/LF を保持できない、file input 等）により
# 値を保てず送信不能な理由。一時的失敗（timeout / submit_exception 等）と区別して扱う。
_UNEXECUTABLE_INPUT_REASONS = frozenset({
    "target_value_not_successful",
    "target_is_file",
})


def _is_proxy_generated_rejection(status_code: int, headers: dict | None,
                                  *, url: str) -> tuple[bool, str]:
    """応答が forward proxy 自身による拒否か判定する（純粋関数）。

    *url* はその応答を返した hop の URL で、平文 ``http://`` のときだけ判定する。https の応答は
    CONNECT の内側から来るので、拒否の印（407 を含む）は対象が付けたものとして信用しない。
    TLS を中継して復号する proxy の拒否が対象の応答として検査されるのは許容する。http で対象が
    印を偽った場合、その検査は未完になる（完了とは記録しない）。

    - 407（Proxy Authentication Required）は常に proxy 拒否として扱う。
    - 403 / 502 / 503 / 504 は以下いずれかの proxy 固有エラー印があるときのみ proxy 拒否と判定する:
      - ``Proxy-Authenticate`` / ``X-Proxy-Error`` / ``X-Cache-Error`` / ``X-Tinyproxy-Error`` / ``X-Privoxy-Error``（非空値）
      - ``Proxy-Status`` に RFC 9209 の ``error=`` パラメータが含まれる場合（``edge; received-status=403`` 等の
        中継応答は対象外）
      - ``X-Squid-Error`` が非空かつ ``0`` で始まらないエラーコード（``0`` 始まりの「エラーなし」は対象外）
      ``Via`` 単独では判断しない（対象の応答を中継したときにも付く）。
    - 制限: 平文 HTTP の通常転送では、proxy 固有の印を一切付けない proxy 生成 403 と対象サーバが
      返した 403 を応答だけでは区別できない。印の無い 403 はブラウザが同じ proxy 経由で受け取る
      応答と同様に通常の応答として扱う。
    """
    if not str(url or "").lower().startswith("http://"):
        return False, ""
    try:
        code = int(status_code)
    except (TypeError, ValueError):
        return False, ""
    if code == 407:
        return True, "proxy_auth_required"
    if code not in _PROXY_REJECTION_MARKED_STATUSES:
        return False, ""
    lower_headers = {str(k).lower(): str(v or "").strip() for k, v in (headers or {}).items()}
    for hk in _PROXY_REJECTION_SIMPLE_MARKER_HEADERS:
        if lower_headers.get(hk):
            return True, f"proxy_rejected_{code}"
    proxy_status = lower_headers.get("proxy-status", "")
    if proxy_status and _PROXY_STATUS_ERROR_RE.search(proxy_status):
        return True, f"proxy_rejected_{code}"
    squid_err = lower_headers.get("x-squid-error", "")
    if squid_err and not squid_err.startswith("0"):
        return True, f"proxy_rejected_{code}"
    return False, ""



class _DirectResponse:
    """``BaseScanner._get`` が返す httpx.Response 互換の最小レスポンス。

    Playwright ``APIResponse`` を正規化し、観測系スキャナ/``_response_pair``/``verify_finding``
    が使う ``status_code`` / ``headers``（小文字キー dict）/ ``text``（取得済み str）/ ``url`` を提供する。
    """

    __slots__ = ("status_code", "headers", "text", "url", "body_unavailable", "probe_binding")

    def __init__(self, status_code: int, headers: dict, text: str, url: str,
                 body_unavailable: bool = False, probe_binding=None):
        self.status_code = status_code
        self.headers = headers
        self.text = text
        self.url = url
        # 本文の取得/復号が完全に失敗した（text() も body() も失敗）ことを示す。空本文の 200 を
        # 「本文なし」と取り違えないための信号（content 観測系が PageDocumentUnavailable を投げる）。
        self.body_unavailable = body_unavailable
        self.probe_binding = probe_binding


# 一時停止に当たった試行をやり直す単位。送信意図の記録と応答時間の計測はこの内側にある。
_REDOABLE = (
    "_send_probe", "_apply_payload", "_apply_payload_raw", "_apply_api_get_payload",
    "_apply_form_with_token_refresh", "_send_httpx_token_managed", "_refresh_httpx_token",
    "_evolution_probe", "_submit_payload", "_measure_normal",
)


def _redoable(method):
    @functools.wraps(method)
    async def wrapper(self, *args, **kwargs):
        owner = phase_gate.engine_owner(getattr(self, "engine", None))
        if owner is None:
            return await method(self, *args, **kwargs)
        return await phase_gate.redo(
            owner, lambda: method(self, *args, **kwargs), self._failure_snapshot, once=True)

    return wrapper


def _make_redoable(cls) -> None:
    for name in _REDOABLE:
        if name in cls.__dict__:
            setattr(cls, name, _redoable(cls.__dict__[name]))


class BaseScanner(ABC):
    """Base class for all vulnerability scanners."""

    HAS_PAGE_LEVEL: bool = False
    CHECK_TYPE = "base"
    # 適応段の payload 列（get_payloads）を送るか。送らない scanner の適応段は固定値の繰り返し。
    USES_PAYLOAD_QUEUE = False
    SEVERITY = "medium"
    SUPPORTS_JSON_BODY = False
    SUPPORTS_XML_BODY = False
    # 送信先の宣言メソッドに関わらず常に状態変更 HTTP（POST 等）を出すスキャナ。
    # 独自 transport（_test_raw_post/_test_json_body/graphql/mass_assignment 等）を持つため、
    # state profile gate は ip の宣言メソッドでなく POST として扱う（read-only で確実に skip）。
    ALWAYS_STATE_CHANGING = False
    # scan_injection_point の内部でフォーム送信し得る検査。engine の事前 gate 用。
    STATE_PROFILE_PREFLIGHT_CHECKS = frozenset({
        "sqli", "xss", "os", "nosql", "ssti", "deserialization", "ldap",
        "path_traversal", "ssrf", "open_redirect", "header_injection",
        "mail_header", "dom_xss", "stored_xss", "file_upload", "xxe",
        "race_condition",
    })

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        _make_redoable(cls)

    def _failure_snapshot(self):
        """やり直し時に、所属を証明できない共有の失敗を未完として残す。"""
        from wscan.engine import _FIELD_PROBE_FAILURES
        engine, failures = self.engine, _FIELD_PROBE_FAILURES.get()

        def restore():
            # 子 task と並列 worker も書く。差分から書いた試行を特定できないので消さない。
            if failures or any(getattr(engine, name, False) for name in (
                    "_probe_inconclusive", "_json_probe_failed", "_api_auth_failed")):
                phase_gate.mark_unit_incomplete(engine)

        return restore

    def __init__(self, engine: "ScanEngine"):
        self.engine = engine
        self._browser_override = ContextVar("scanner_browser_override", default=None)
        self._last_probe_execution: ContextVar[Optional[tuple[int, int]]] = ContextVar(
            "scanner_last_probe_execution", default=None
        )
        self.monitor = engine.monitor
        self.payload_gen = engine.payload_gen
        self.findings: list[Finding] = []

    def _reset_standard_probe_execution(self) -> None:
        if hasattr(self, "_last_probe_execution"):
            self._last_probe_execution.set(None)

    def _record_standard_probe_execution(self, sent: bool, unexecutable_reason: str = "") -> None:
        if not hasattr(self, "_last_probe_execution"):
            self._last_probe_execution = ContextVar("scanner_last_probe_execution", default=None)
        if sent:
            self._last_probe_execution.set((1, 0))
        elif unexecutable_reason:
            self._last_probe_execution.set((0, 1))
        else:
            self._last_probe_execution.set((0, 0))
            # 一時的な未送信は wave 終了の照合まで覚える（検出があっても未完）。
            logger = getattr(getattr(self, "engine", None), "request_logger", None)
            ledger = getattr(logger, "probe_ledger", None)
            marks = ledger.unit_marks() if ledger is not None else None
            if marks is not None:
                marks.add("standard")

    def _consume_standard_probe_execution(self) -> tuple[int, int]:
        """直前の standard attack probe の (executed_delta, unexecutable_delta) を返す。

        `_send_probe` が走っていない場合（`_apply_ip` をモックした単体テスト等）は従来互換の `(1, 0)`。
        """
        if not hasattr(self, "_last_probe_execution"):
            return (1, 0)
        val = self._last_probe_execution.get()
        self._last_probe_execution.set(None)
        return val if val is not None else (1, 0)

    @property
    def browser(self):
        # 操作先も evidence と同じ task-local worker から解決する。
        override = self._browser_override.get()
        return override if override is not None else self.engine.browser

    @browser.setter
    def browser(self, browser):
        if not hasattr(self, "_browser_override"):
            self._browser_override = ContextVar("scanner_browser_override", default=None)
        self._browser_override.set(browser)

    def _record_scan_note(self, note: str) -> None:
        """検出力に関わる出来事を ``engine.wave_errors`` に記録する（観測可能化）。

        monitor 非依存・テストで観測可能。記録のみで scan ループの挙動は変えない。
        wave 失敗（evolution/mutation/probe）や baseline 取得不能による finding 抑止
        など「黙って検出力が落ちる」事象を残し、誤検知ゼロ方針の副作用（見逃し）を
        後から追えるようにする。
        """
        errors = getattr(self.engine, "wave_errors", None)
        if errors is None:
            errors = []
            try:
                self.engine.wave_errors = errors
            except Exception:
                return
        errors.append(note)

    def _reconcile_probe_ledger_wave(
        self,
        ip: Optional["InjectionPoint"],
        wave: str = "standard",
        *,
        planned_count: int,
        executed_count: int,
        unexecutable_count: int = 0,
        findings_count: int,
        stopped_early: bool = False,
        role: str = "attack",
    ) -> None:
        """wave 終了時の probe ledger 整合性検証ヘルパ（通常層スキャナ共通）。

        台帳の書込み失敗（write_failed）や、planned/executed/manifest の件数不一致（count_mismatch）
        を検知して engine.wave_errors に記録する（observability に反映）。
        入力欄の種別制約（例: ``<input type="text">`` が改行を保持できない）で送信不能だった候補は
        ``unexecutable_count`` として送信件数から除き、一時的な送信失敗が 1 件でもあれば
        検出・早期終了があっても未完（``count_mismatch``）のまま残す。検出・打ち切りのため未着手の
        候補は従来どおり ``findings_count`` / ``stopped_early`` で除外する。攻撃挙動や checkpoint 判定には
        一切干渉しない（不変条件）。
        """
        logger = getattr(getattr(self, "engine", None), "request_logger", None)
        ledger = getattr(logger, "probe_ledger", None) if logger else None
        if ledger is None or not getattr(ledger, "enabled", False):
            return

        if ledger.quarantined or ledger.manifest.had_write_error:
            self._record_scan_note(f"probe_ledger_incomplete:{self.CHECK_TYPE}:{wave}:write_failed")

        from wscan.probe_ledger import sha256_hex
        unit = ledger.current_unit()
        field_key = (
            sha256_hex(json.dumps([ip.stable_key_parts(), ip.parameter_id, ip.operation_id, ip.template_digest]))
            if ip is not None else ""
        )
        manifest_requests = ledger.wave_records(
            check=self.CHECK_TYPE,
            wave=wave,
            role=role,
            unit=unit,
            record_kind="request",
            injection_key=field_key,
        )
        initial_count, has_duplicate = self._reconcile_manifest_requests(manifest_requests)

        marks = ledger.unit_marks()
        transient_unsent = marks is not None and wave in marks
        if transient_unsent:
            marks.discard(wave)

        if has_duplicate or initial_count != executed_count or transient_unsent:
            self._record_scan_note(f"probe_ledger_incomplete:{self.CHECK_TYPE}:{wave}:count_mismatch")
        elif (
            not findings_count
            and not stopped_early
            and (executed_count + unexecutable_count) != planned_count
        ):
            self._record_scan_note(f"probe_ledger_incomplete:{self.CHECK_TYPE}:{wave}:count_mismatch")

    @classmethod
    def _reconcile_manifest_requests(cls, manifest_requests: list[dict]) -> tuple[int, bool]:
        """manifest のリクエスト群から initial 送信件数と二重送信の有無を算出する。

        - 各送信（redirect の hop を含む）に記録された probe の identity（request_attempt_id）で相関する。
        - 照合は「1 つの attempt あたり、最初の送信は 1 件」で数える。
        - redirect の hop は、同じ attempt の後続として扱い、initial カウントから除外する。
        - 同じ attempt から最初の送信が 2 件以上出た場合は、二重送信（duplicate）として検知する。

        Returns:
            (initial_count, has_duplicate_send)
        """
        all_ids = {r.get("attempt_id") for r in manifest_requests if r.get("attempt_id")}

        def _is_hop(r: dict) -> bool:
            rationale = str(r.get("rationale") or "")
            if rationale.startswith("redirect_hop"):
                return True
            parent_id = r.get("parent_id") or ""
            return bool(parent_id and parent_id in all_ids)

        attempts: dict[str, list[dict]] = {}
        for r in manifest_requests:
            key = r.get("request_attempt_id") or r.get("attempt_id") or ""
            attempts.setdefault(key, []).append(r)

        initial_count = 0
        has_duplicate = False

        for key, reqs in attempts.items():
            initials = [r for r in reqs if not _is_hop(r)]
            if len(initials) > 1:
                # 同じ attempt から最初の送信が 2 件以上出た（同一 attempt での二重送信）
                has_duplicate = True
            initial_count += len(initials)

        return initial_count, has_duplicate

    def _payload_fingerprint(self, ip: Optional["InjectionPoint"], payload: Any) -> str:
        """InjectionPoint と payload から probe ledger / attempt ledger 用の指紋を算出する。"""
        if ip is None:
            return ""
        from wscan.attempt_ledger import payload_fingerprint
        from wscan.checkpoint import CheckpointState
        unit_key = CheckpointState._candidate_unit_key(ip, self.CHECK_TYPE)
        return payload_fingerprint(payload, unit_key, self.CHECK_TYPE) if unit_key else ""

    def _observe_token_lifecycle(
        self,
        ip: InjectionPoint,
        payload,
        pair: dict,
    ) -> None:
        """anti-CSRF / nonce トークン応答の非ブロッキング観測（加算的）。

        フォーム注入においてトークン失効・拒否が疑われる応答（STALE / BLOCKED / INCONCLUSIVE）
        を受信した場合、clean negative として黙殺されるのを防ぐため、
        波状エラー（wave_errors）へ scan note を記録する。
        脆弱性判定・チェックポイント完了判定・ペイロード生成には一切関与しない。
        """
        try:
            # フォーム送信（form carrier）以外は対象外
            if getattr(ip, "location", "") != "form" and getattr(ip, "carrier", None) != Carrier.FORM:
                if hasattr(ip, "legacy_is_url_param") and ip.legacy_is_url_param():
                    return
                if getattr(ip, "location", "") not in ("form", ""):
                    return

            field_name = getattr(ip, "parameter_id", "") or ""
            from wscan.token_lifecycle import (
                TokenOutcomeKind,
                classify_token_response,
                derive_token_ref_id,
                is_probe_conclusive,
                is_token_field_name,
            )

            if not is_token_field_name(field_name):
                return

            if not isinstance(pair, dict):
                return
            resp = pair.get("response")
            if not isinstance(resp, dict):
                return

            status_code = resp.get("status")
            if status_code is None:
                status_code = resp.get("status_code")
            if status_code is None:
                return

            headers = resp.get("headers")
            if not isinstance(headers, dict):
                headers = dict(headers) if headers else {}
            body = resp.get("body", "")

            outcome = classify_token_response(
                status_code=int(status_code),
                headers=headers,
                body=body,
            )

            # 正常受理（OK）または確定プローブは観測ノート不要
            if is_probe_conclusive(outcome) and outcome.outcome != TokenOutcomeKind.STALE:
                return

            # 生トークン値は一切含めず、不可逆な参照IDとメタデータのみ記録
            token_ref = derive_token_ref_id(str(payload)) if payload is not None else "tok_ref_empty"
            note = (
                f"token_lifecycle:{outcome.outcome.value}:{self.CHECK_TYPE}"
                f":{field_name}:{outcome.reason_code}:{token_ref}"
            )
            self._record_scan_note(note)
        except Exception:
            pass

    def _begin_evolution_observation(self):
        return _CURRENT_EVOLUTION_OBSERVATION.set(None)

    def _get_evolution_observation(self):
        return _CURRENT_EVOLUTION_OBSERVATION.get()

    def _restore_evolution_observation(self, token) -> None:
        _CURRENT_EVOLUTION_OBSERVATION.reset(token)

    def may_scan_injection_point(
        self,
        ip: InjectionPoint,
        *,
        record_skip: bool = True,
    ) -> bool:
        """注入点を state profile で判定し、除外を観測ログへ残す。"""
        from wscan.state_profile import may_submit

        if getattr(self, "ALWAYS_STATE_CHANGING", False):
            # 宣言メソッド不問で POST 相当として判定（url を破壊判定に含める）。
            method = "POST"
            action = f"{ip.action or ''} {ip.url or ''}".strip()
            labels = ip.labels
        elif ip.location == "url_param":
            method, action, labels = "GET", ip.url, ""
        else:
            # crawl metadata を取得できない旧経路は GET 相当として互換性を保つ。
            method = ip.method or "GET"
            # 送信先は form action だけでなく ip.url のこともある（例 XXE は _post_xml(url) で
            # ip.url へ POST する）。破壊判定は action と url の両方を見る（benign action・
            # destructive url のフォームを controlled-write が見逃さないため）。
            action = f"{ip.action or ''} {ip.url or ''}".strip()
            labels = ip.labels
        allowed = may_submit(
            getattr(getattr(self, "engine", None), "state_profile", "unrestricted"),
            method=method,
            action=action,
            labels=labels,
        )
        if not allowed and record_skip:
            self._record_scan_note(f"state_change_skipped:{self.CHECK_TYPE}")
        return allowed

    def requires_state_profile_preflight(self) -> bool:
        """共有 dispatcher を迂回する送信もある注入検査なら True。"""
        return self.CHECK_TYPE in self.STATE_PROFILE_PREFLIGHT_CHECKS

    def _write_skipped(self, url: str, method: str = "POST") -> bool:
        """利用者が欄をすべて飛ばした操作・フォームへの書き込みか（判定は engine）。"""
        skipped = getattr(getattr(self, "engine", None), "write_skipped", None)
        return callable(skipped) and skipped(url, method) is True

    def may_run_page_scanner(self, url: str, *, record_skip: bool = True) -> bool:
        """page-level scan（scan_page）を state profile で判定する。

        常時状態変更スキャナ（graphql/mass_assignment/prototype_pollution 等）は POST 相当で
        判定し、read-only では skip する。read-only な page scanner（header 等）は許可。
        """
        from wscan.state_profile import may_submit

        if not getattr(self, "ALWAYS_STATE_CHANGING", False):
            return True
        allowed = may_submit(
            getattr(getattr(self, "engine", None), "state_profile", "unrestricted"),
            method="POST",
            action=url,
        )
        if not allowed and record_skip:
            self._record_scan_note(f"state_change_skipped:{self.CHECK_TYPE}")
        return allowed

    def _record_probe_status(self, response) -> None:
        """受信済み httpx 応答の status をエンジンへ例外安全に渡す。"""
        try:
            record = getattr(self.engine, "record_probe_status", None)
            if callable(record):
                record(response.status_code, getattr(response, "url", None))
        except Exception:
            pass

    def _record_probe_evidence(self, **observation) -> Optional[str]:
        """Evidence failures must not change transport results or exception flow."""
        try:
            record = getattr(getattr(self.engine, "request_logger", None), "log_probe", None)
            if callable(record):
                return record(**observation)
        except Exception as exc:
            self._record_scan_note(f"probe_evidence_error:{type(exc).__name__}")
            ledger = getattr(getattr(self.engine, "request_logger", None), "probe_ledger", None)
            if ledger is not None:
                ledger.manifest.note_gap(f"probe_evidence_error:{type(exc).__name__}")

    def _note_wave_degradation(self, wave: str, exc: Exception) -> None:
        """payload 強化 wave（evolution/mutation）の失敗を *観測可能* にする。

        これらの wave は加算的・例外保護が設計上の不変条件で、失敗しても scan
        ループを壊してはならない。だが ``except: return []`` で握りつぶすと
        検出力の低下（blind/time 系の喪失など）に誰も気づけない。ここでエンジンに
        記録だけ残し（monitor 非依存・テストで観測可能）、従来どおり空 list へ
        フォールバックする。ループ挙動は一切変えない。
        """
        self._record_scan_note(f"{wave}:{self.CHECK_TYPE}: {type(exc).__name__}: {exc}")

    @abstractmethod
    async def scan_field(
        self,
        url: str,
        form_index: int,
        field: dict,
        is_url_param: bool = False,
    ) -> list[Finding]:
        """Scan a single input field for vulnerabilities."""
        ...

    async def scan_injection_point(
        self,
        ip: InjectionPoint,
        field: dict,
    ) -> list[Finding]:
        """段階5 の一時互換アダプタ。既存 scan_field へ委譲し挙動を変えない。

        段階5b で各スキャナが本メソッドを override し、ip 駆動 dispatch へ移行する。
        """
        return await self.scan_field(
            ip.url,
            ip.form_index,
            field,
            ip.legacy_is_url_param(),
        )

    def _field_budget_gate(self) -> bool:
        """フィールド単位 attack 時間ボックス超過なら True（呼び出し側は注入せず
        ``("", {})`` を返す）。超過時は観測ノートを (フィールド×check) 毎に 1 回だけ記録し、当該
        check を truncated 集合へ入れて engine._scan_field の checkpoint 完了化を抑止する（＝resume で
        再試行させ見逃しを防ぐ）。状態は task-local ContextVar（並行ワーカーで汚染しない）。deadline
        未設定/未超過や engine 参照不能なら False（従来どおり注入・verify 中は deadline=None で対象外）。
        base._apply_ip と SQLi baseline の独自 browser 送信分岐の双方から呼ぶ。"""
        try:
            from wscan.engine import (
                field_deadline,
                _FIELD_BUDGET_NOTES as _NOTES,
                _FIELD_BUDGET_TRUNCATED as _TRUNC,
                _FIELD_BUDGET_IDENT as _IDENT,
            )
            _deadline = field_deadline()
        except Exception:
            return False
        if _deadline is None or time.monotonic() <= _deadline:
            return False
        _notes = _NOTES.get()
        if _notes is not None and self.CHECK_TYPE not in _notes:
            self._record_scan_note(self._field_budget_note(_IDENT.get()))
            _notes.add(self.CHECK_TYPE)
        _trunc = _TRUNC.get()
        if _trunc is not None:
            _trunc.add(self.CHECK_TYPE)
        return True

    def _field_budget_note(self, ident) -> str:
        """time-box 打ち切りノートを ``field_budget_exceeded:<check>[:<path>|<field>]`` で作る。

        ident=(url, field) があれば injection point 情報を付し、benchmark が per-IP に degradation を
        絞れるようにする（同 check の別 field の完全実行行を巻き込まない）。ident が
        None/不正なら check だけの旧形式へフォールバック（観測系は先頭 `:` までしか見ないので不変）。"""
        base = f"field_budget_exceeded:{self.CHECK_TYPE}"
        try:
            url, field, *rest = ident
            from urllib.parse import urlparse
            note = f"{base}:{urlparse(url).path}|{field}"
            # carrier（form/URL param）を末尾に付す。同名 field の別 carrier を巻き込まないため。
            return f"{note}|{rest[0]}" if rest and rest[0] else note
        except Exception:
            return base

    def _probe_delivery_note(self, ip, reason: str = "probe_not_delivered") -> str:
        """Build transport error note with injection point identity when available."""
        base = f"transport_error:{self.CHECK_TYPE}:{reason}"
        if ip is None:
            return base
        try:
            from urllib.parse import urlparse
            path = urlparse(getattr(ip, "url", "") or "").path or getattr(ip, "url", "") or ""
            loc = getattr(ip, "location", "") or ""
            param = getattr(ip, "parameter_id", "") or ""
            note = f"{base}:{path}|{param}"
            return f"{note}|{loc}" if loc else note
        except Exception:
            return base

    def _record_delivery_outcome(self, ip, payloads=()) -> None:
        """非送達 probe の記録を 1 箇所に集約する。

        form carrier で JS 制御フォーム（preventDefault＋fetch JSON 送信）と判定できた場合は
        payload 毎の ``transport_error:...:probe_not_delivered`` を刻まず、1 form×check で
        1 回だけ ``js_handled_form:<check>:<path>`` を刻む（数百件のノイズ抑止）。検出は
        engine.observe_js_form_probe が行い、併せて呼び出し先 JSON エンドポイントが json
        注入点へ登録される。その際 ``payloads`` を渡し、観測 template body から投入値を
        除去する（payload 由来の誤検知抑止）。multi-param の結合送信では複数 payload を
        タプルで渡す。未検出・engine 不在・URL param などは従来どおりの note。
        観測系の例外は scan を止めない（加算的・安全側）。
        """
        engine = getattr(self, "engine", None)
        if engine is not None:
            observe = getattr(engine, "observe_js_form_probe", None)
            if callable(observe):
                if isinstance(payloads, str):
                    payloads = (payloads,)
                try:
                    observe(ip, probe_payloads=tuple(str(p) for p in payloads))
                except Exception:
                    pass
            if callable(getattr(engine, "is_js_handled_form", None)) and engine.is_js_handled_form(ip):
                noted = getattr(engine, "_js_form_noted", None)
                note_key = (
                    self.CHECK_TYPE,
                    getattr(ip, "url", ""),
                    getattr(ip, "submit_index", -1),
                )
                if noted is not None and note_key not in noted:
                    noted.add(note_key)
                    from urllib.parse import urlparse
                    path = urlparse(note_key[1]).path or note_key[1]
                    self._record_scan_note(f"js_handled_form:{self.CHECK_TYPE}:{path}")
                return
        self._probe_failure("unexecutable")
        from wscan.request_logger import current_probe
        probe_ctx = current_probe(getattr(getattr(self, "engine", None), "request_logger", None))
        if probe_ctx is not None and "form_delivery_reason" in probe_ctx:
            delivery_reason = str(probe_ctx.get("form_delivery_reason") or "")
        else:
            delivery_reason = str(
                getattr(getattr(self, "browser", None), "last_probe_delivery_reason", "") or ""
            )
        if delivery_reason in _UNEXECUTABLE_INPUT_REASONS:
            self._record_scan_note(
                self._probe_delivery_note(ip, delivery_reason).replace(
                    "transport_error:", "unexecutable_input:", 1
                )
            )
            return
        self._record_scan_note(self._probe_delivery_note(ip, "probe_not_delivered"))

    def _js_handled_form_gate(self, ip) -> bool:
        """JS 制御フォーム（検出済み）への残り probe を短絡する。

        検出済み (page_url, submit_index) の form carrier probe は送信せず ``("", {})`` を
        返す（判定ロジックには関与しない＝確実性の基準は変えない。未送達 probe は元々
        判定に使えない）。検出済みフォームへの初回 gate 該当時に 1 form×check 1 note を
        刻む。form 以外の location／engine 不在は False（従来どおり送信）。
        """
        engine = getattr(self, "engine", None)
        if engine is None or ip is None or getattr(ip, "location", "") != "form":
            return False
        handled = getattr(engine, "_js_form_handled", None)
        if not handled:
            return False
        key = (getattr(ip, "url", ""), getattr(ip, "submit_index", -1))
        if key not in handled:
            return False
        noted = getattr(engine, "_js_form_noted", None)
        note_key = (self.CHECK_TYPE, key[0], key[1])
        if noted is not None and note_key not in noted:
            noted.add(note_key)
            from urllib.parse import urlparse
            path = urlparse(key[0]).path or key[0]
            self._record_scan_note(f"js_handled_form:{self.CHECK_TYPE}:{path}")
        return True

    def _js_form_gate_for_probe(self, url: str, field_name: str, form_index: int,
                                is_url_param: bool, dom_index: int | None = None) -> bool:
        """直送 probe（等価性 / evolution 等）向けの JS 制御フォーム gate。

        これらの投入経路は ``_apply_ip`` を通らず ``_send_probe`` の gate に到達しないため、
        検出済み JS 制御フォームへの残り送信が続いてしまう（空振り＋safe 値としての
        認証情報を含む fetch の再送）。同一キー判定は ``_js_handled_form_gate`` に委譲する
        （note の重複抑止もそちらが持つ）。url_param は対象外（常に送信）。
        """
        if is_url_param:
            return False
        ip = InjectionPoint.for_form(
            url, field_name, form_index,
            dom_index=-1 if dom_index is None else dom_index,
        )
        return self._js_handled_form_gate(ip)

    async def _apply_ip(
        self, ip: InjectionPoint, payload, *, probe_role="attack", probe_wave="standard",
        baseline_attempt_ids=(), control_attempt_ids=(), parent_attempt_id="",
    ) -> tuple[str, dict]:
        # Persist the at-most-once marker before crossing the network boundary. If the
        # process dies after the server acts, resume must already know this probe may
        # have been delivered. Saving per dispatch is intentional: a later batch save
        # would leave the same crash window as the observational attempt ledger.
        checkpoint = getattr(getattr(self, "engine", None), "checkpoint", None)
        engine = getattr(self, "engine", None)
        from wscan.engine import _FIELD_PAYLOAD_STAGE
        route = _FIELD_PAYLOAD_STAGE.get() or "baseline"
        if checkpoint is not None and getattr(engine, "enable_checkpoint", True):
            try:
                if not checkpoint.record_payload_fingerprint_ip(ip, self.CHECK_TYPE, payload, route):
                    raise RuntimeError("payload fingerprint could not be recorded")
                if (getattr(engine, "_verifying", False) is not True
                        and not checkpoint.mark_payload_fingerprints_incomplete_ip(ip, self.CHECK_TYPE, route)):
                    raise RuntimeError("payload fingerprint state is invalid")
                save = getattr(engine, "_save_checkpoint", None)
                if not callable(save) or save() is not True:
                    raise RuntimeError("payload fingerprint checkpoint could not be saved")
            except Exception as exc:
                errors = getattr(engine, "wave_errors", None)
                if isinstance(errors, list):
                    errors.append(f"baseline_llm_recovery_blocked:{self.CHECK_TYPE}:fingerprint_write")
                raise BaselineRecoveryBlocked(
                    "probe blocked because its sent-payload fingerprint was not durable"
                ) from exc
        fp = self._payload_fingerprint(ip, payload)
        source, pair = await self._send_probe(
            ip, lambda: self._apply_ip_unrecorded(ip, payload), role=probe_role, wave=probe_wave,
            baseline_attempt_ids=baseline_attempt_ids, control_attempt_ids=control_attempt_ids,
            parent_id=parent_attempt_id, payload_fingerprint=fp)
        from wscan.auth_detect import url_looks_like_login
        login_target = (getattr(getattr(self, "engine", None), "_is_login_target_url", lambda url: False)(ip.url)
                        or url_looks_like_login(ip.url))
        if not login_target and (pair.get("response") or {}).get("status") == 401:
            valid = await self._probe_session_valid(pair)
            if valid is not True:
                pair["_authentication_lost"] = True
                reason = "authentication_lost" if valid is False else "authentication_unconfirmed"
                self._probe_failure(reason)
                prefix = "auth_lost:" if valid is False else "authentication_unverified:"
                self._record_scan_note(self._probe_delivery_note(ip, reason).replace("transport_error:", prefix, 1))
        return source, pair

    async def _probe_session_valid(self, pair) -> Optional[bool]:
        # transport 側が先に確認した場合も、同じ401で保護ページを二度取得しない。
        if "_session_valid" not in pair:
            confirm = getattr(getattr(self, "engine", None), "_check_authenticated_session", None)
            pair["_session_valid"] = await confirm(self.browser) if callable(confirm) else None
        return pair["_session_valid"]

    def _check_phase_action_fence(
        self,
        *,
        action_label: str = "send",
        url: str = "",
        side_effect_class: str = "non_destructive",
        requires_llm_generated_payload: bool = False,
        persist_intent: bool = False,
        logical_id: str = "",
    ):
        """Enforce active phase/controller send fence BEFORE any transport send.

        Returns `(phase_owner, logical_id)` when `persist_intent=True` and a
        `phase_owner` is attached, so the caller can settle the outcome after send.
        """
        from wscan.intervention import AbortScan
        engine = getattr(self, "engine", None)
        controller = getattr(engine, "controller", None)
        if controller is not None and callable(getattr(controller, "phase_fenced", None)) and controller.phase_fenced():
            reason = getattr(controller, "_phase_fence_reason", "") or "phase_fence_active"
            owner = phase_gate.engine_owner(engine)
            if owner is None or owner.sends_halted():
                raise AbortScan(f"Action fenced: {reason}")
        phase_owner = getattr(engine, "phase_owner", None)
        if phase_owner is None:
            return None, ""
        owner = phase_gate.engine_owner(engine)
        if owner is not None and owner.pause_pending():
            # 送るかどうかは送信口が決める。送信意図を持つ試行は、記録せずに捨ててやり直す。
            if persist_intent or phase_gate.in_attempt():
                raise PhaseInterrupted("operator_pause")
            return None, ""
        from wscan import phase_contract as pc
        sec_map = {
            "observation_only": pc.SideEffectClass.OBSERVATION_ONLY,
            "non_destructive": pc.SideEffectClass.NON_DESTRUCTIVE,
            "state_changing": pc.SideEffectClass.STATE_CHANGING,
            "unknown": pc.SideEffectClass.UNKNOWN,
        }
        sec = sec_map.get(str(side_effect_class), pc.SideEffectClass.UNKNOWN)
        lid = logical_id or f"scan:{self.CHECK_TYPE}:{action_label}:{uuid.uuid4().hex[:12]}"
        decision = phase_owner.evaluate_transport_fence(
            logical_id=lid,
            actor=pc.Actor.SCANNER,
            strategy_id=f"{self.CHECK_TYPE}:{action_label}",
            side_effect_class=sec,
            requires_llm_generated_payload=requires_llm_generated_payload,
            persist_intent=persist_intent,
        )
        if not decision.allowed:
            raise AbortScan(f"Action fenced: {decision.reason_code}")
        return phase_owner, lid

    async def _send_probe(self, ip, send, *, role="attack", wave="standard",
                          baseline_attempt_ids=(), control_attempt_ids=(), parent_id="",
                          payload_fingerprint: str = ""):
        from wscan.probe_ledger import Transport
        track_standard = role == "attack" and wave == "standard"
        # JS 制御フォーム（検出済み）への残り probe は送信せず短絡する。budget gate と同じく
        # 判定ではなく送信を止めるだけ（「送れなかった probe」を判定に使わない既存規約）。
        if self._js_handled_form_gate(ip):
            if track_standard:
                self._record_standard_probe_execution(False)
            return "", {}
        side_effect = (
            "observation_only"
            if role in ("discover", "baseline")
            else ("state_changing" if getattr(self, "ALWAYS_STATE_CHANGING", False) else "non_destructive")
        )
        req_llm = wave in ("adaptive", "evolution")
        probe_lid = f"probe:{self.CHECK_TYPE}:{wave}:{payload_fingerprint or uuid.uuid4().hex[:12]}"
        phase_owner, lid = self._check_phase_action_fence(
            action_label=f"probe:{role}:{wave}",
            url=getattr(ip, "url", "") if ip is not None else "",
            side_effect_class=side_effect,
            requires_llm_generated_payload=req_llm,
            persist_intent=True,
            logical_id=probe_lid,
        )

        async def _guarded_send():
            owner = phase_gate.engine_owner(engine)
            sent = owner.unsafe_dispatches if owner is not None else 0

            def unsent_pause(exc: BaseException | None = None) -> bool:
                """一時停止に当たり、状態を変える要求は出ていない。"""
                return owner is not None and owner.unsafe_dispatches == sent and (
                    isinstance(exc, PhaseInterrupted) or phase_gate.interrupted(owner))

            try:
                res = await send()
            except BaseException as exc:
                if phase_owner is not None:
                    from wscan import phase_contract as pc
                    # 一時停止で送る前に断った試行は、結果不明にせず未実行に戻す。
                    paused = unsent_pause(exc)
                    phase_owner.settle_action(
                        lid, outcome=pc.WorkState.PLANNED if paused else pc.WorkState.UNKNOWN,
                        reason_code="paused_before_send" if paused else "send_interrupted")
                raise
            if phase_owner is not None:
                from wscan import phase_contract as pc
                if unsent_pause():
                    phase_owner.settle_action(lid, outcome=pc.WorkState.PLANNED,
                                              reason_code="paused_before_send")
                    return res
                pair_obj = res[1] if isinstance(res, tuple) and len(res) > 1 and isinstance(res[1], dict) else {}
                has_resp = bool((pair_obj.get("response") or {}).get("status") is not None)
                phase_owner.settle_action(
                    lid,
                    outcome=pc.WorkState.COMPLETE if has_resp else pc.WorkState.UNKNOWN,
                    reason_code="response_observed" if has_resp else "no_correlated_response",
                )
            return res

        engine = getattr(self, "engine", None)
        logger = getattr(engine, "request_logger", None)
        if logger is None or not callable(getattr(logger, "probe_scope", None)):
            return await _guarded_send()
        with logger.probe_scope(ip, self.CHECK_TYPE, role=role, wave=wave,
                                baseline_attempt_ids=baseline_attempt_ids,
                                control_attempt_ids=control_attempt_ids, parent_id=parent_id,
                                payload_fingerprint=payload_fingerprint) as context:
            try:
                source, pair = await _guarded_send()
            except PhaseInterrupted:
                raise
            except BaseException as exc:
                if track_standard:
                    self._record_standard_probe_execution(bool(context["requests"]))
                outcome = self._probe_exception_outcome(exc)
                logger.scoped_probe(context, record_kind="decision", outcome=outcome,
                                    request_attempt_id=context["requests"][-1] if context["requests"] else "",
                                    rationale="request did not finish", decision_version="1")
                raise
            req = (pair or {}).get("request") or {}
            attempt = req.get("_probe_attempt_id")
            sent = bool(context["requests"])
            if context.get("form_delivery") is False:
                pair.pop("_probe_evidence", None)
                # 同一 probe の context に束縛された理由だけを使い、共有 browser の古い理由や
                # 他 worker の理由を拾わない（probe_scope 内で form_delivery_reason が記録される）。
                if "form_delivery_reason" in context:
                    delivery_reason = str(context.get("form_delivery_reason") or "")
                else:
                    delivery_reason = ""
                if not sent and delivery_reason in _UNEXECUTABLE_INPUT_REASONS:
                    logger.scoped_probe(
                        context, record_kind="decision", outcome="unexecutable",
                        rationale=f"input control cannot preserve payload value: {delivery_reason}",
                        decision_version="1",
                    )
                    if track_standard:
                        self._record_standard_probe_execution(False, unexecutable_reason=delivery_reason)
                else:
                    logger.scoped_probe(
                        context, record_kind="decision", outcome="unexecutable",
                        rationale=f"selected form value was not delivered ({delivery_reason or 'unknown'})",
                        decision_version="1",
                    )
                    if track_standard:
                        self._record_standard_probe_execution(sent)
            elif (attempt in context["requests"] and req.get("_probe_context") is context
                    and (pair.get("response") or {}).get("status") is not None):
                evidence_pair = {"request": req.get("_probe_request", req), "response": pair["response"]}
                observed = logger.observe_request(context, attempt, evidence_pair,
                    Transport.HTTPX if (ip.location == "json_body" or self._should_route_to_api_get(ip)) else Transport.PLAYWRIGHT)
                pair["_probe_evidence"] = (context, attempt, observed)
                if track_standard:
                    self._record_standard_probe_execution(True)
            else:
                logger.scoped_probe(context, record_kind="decision",
                                    outcome=context.get("failure", "verification_error" if context["requests"] else "unexecutable"),
                                    request_attempt_id=context["requests"][-1] if context["requests"] else "",
                                    rationale="no correlated outgoing response", decision_version="1")
                if track_standard:
                    self._record_standard_probe_execution(sent)
            return source, pair

    def _probe_failure(self, outcome):
        from wscan.engine import _FIELD_PROBE_FAILURES
        failures = _FIELD_PROBE_FAILURES.get()
        if failures is not None:
            failures.add(outcome)
        from wscan.request_logger import current_probe
        context = current_probe(getattr(getattr(self, "engine", None), "request_logger", None))
        if context is not None:
            context["failure"] = outcome

    def _unexecuted_probe(self, ip, outcome):
        logger = getattr(getattr(self, "engine", None), "request_logger", None)
        if logger is not None and callable(getattr(logger, "probe_scope", None)):
            with logger.probe_scope(ip, self.CHECK_TYPE) as context:
                logger.scoped_probe(context, record_kind="decision", outcome=outcome,
                                    rationale="dispatcher did not send this carrier")

    @staticmethod
    def _probe_exception_outcome(exc):
        if isinstance(exc, (TimeoutError, httpx.TimeoutException)) or type(exc).__name__ == "TimeoutError":
            return "timeout"
        if isinstance(exc, (httpx.TransportError, OSError, ProxyRejectionError)):
            return "transport_error"
        return "verification_error"

    def _probe_decision(self, pair, matched, rule, *, baseline_attempt_ids=(), control_attempt_ids=(),
                        outcome=None, rationale="deterministic scanner oracle"):
        logger = getattr(getattr(self, "engine", None), "request_logger", None)
        bound = (pair or {}).get("_probe_evidence")
        if logger is None or bound is None:
            return None
        context, attempt, observed = bound
        if context["logger"] is not logger or not observed:
            return None
        if not matched and pair.get("_authentication_lost"):
            outcome, rationale = "blocked", "authentication required; probe remains incomplete"
        context = dict(context, baseline_attempt_ids=tuple(baseline_attempt_ids),
                       control_attempt_ids=tuple(control_attempt_ids))
        return logger.scoped_probe(context, record_kind="decision", parent_id=observed,
                                   request_attempt_id=attempt, outcome=outcome or ("matched" if matched else "no_match"),
                                   decision_rule=rule, decision_version="1",
                                   rationale=rationale)

    def _passive_decision(self, pair, matched, rule, *, parent="", role="attack", outcome=None, source_rule="", field_name="(page)"):
        from wscan.probe_ledger import Transport, header_material, sha256_hex
        logger = getattr(self.engine, "request_logger", None)
        if logger is None:
            return None
        from wscan.checkpoint import unit_key
        from wscan.probe_recorder import completion_identity
        target = ((pair or {}).get("request") or {}).get("url", "")
        key = unit_key(target, field_name, 0, self.CHECK_TYPE)
        if role == "verify":
            key += "\x1everify:" + rule
        bound_unit = logger.probe_ledger.current_unit() == completion_identity(key)
        binding = (pair or {}).get("_passive_binding")
        response = (pair or {}).get("response") or {}
        valid = (bound_unit and binding and binding[0] is logger and binding[1] and binding[2]
                 and isinstance(response.get("headers"), dict)
                 and sha256_hex(header_material(response["headers"])) == binding[3])
        return self._record_probe_evidence(
            role=role, check=self.CHECK_TYPE, actor="passive_header_oracle",
            record_kind="passive_decision", transport=Transport.PLAYWRIGHT,
            pair=pair, sent=bool(valid), parent_id=binding[2] if valid else "",
            request_attempt_id=binding[1] if valid else "",
            field=sha256_hex(((pair or {}).get("request") or {}).get("url", "")),
            control_attempt_ids=(parent,) if parent else (), wave=source_rule,
            outcome=outcome or (("matched" if matched else "no_match") if valid else "unexecutable"),
            decision_rule=rule, decision_version="1", rationale="executed passive header predicate")

    @staticmethod
    def _probe_id(pair):
        return ((pair or {}).get("request") or {}).get("_probe_attempt_id", "")

    async def _collect_browser_cookies(self, target_url: str = "") -> httpx.Cookies:
        """ブラウザコンテキストおよび engine.cookies から cookie jar を集約する。"""
        jar = httpx.Cookies()
        try:
            if hasattr(self, "browser") and hasattr(self.browser, "context") and getattr(self.browser.context, "cookies", None):
                for c in await self.browser.context.cookies():
                    jar.set(c["name"], c["value"], domain=c.get("domain", ""), path=c.get("path", "/"))
        except Exception:
            pass
        try:
            if hasattr(self.engine, "cookies") and isinstance(getattr(self.engine, "cookies", None), dict):
                for k, v in self.engine.cookies.items():
                    if k not in jar:
                        jar.set(k, v)
        except Exception:
            pass
        return jar

    def _token_manager_enabled(self, carrier=None, transport=None) -> bool:
        """engine.token_lifecycle_manager（既定 off）かつ対象 carrier×transport が対応時のみ true。"""
        try:
            if getattr(getattr(self, "engine", None), "token_lifecycle_manager", False) is not True:
                return False
            from wscan.token_lifecycle import (
                TokenCarrier, TokenTransport, build_token_capability_matrix,
            )
            return build_token_capability_matrix().is_supported(
                carrier or TokenCarrier.FORM_URLENCODED, transport or TokenTransport.HTTPX)
        except Exception:
            return False

    async def _refresh_httpx_token(self, client, url, body, headers, carrier):
        """Return a request copy with only positively matched CSRF/nonce values refreshed."""
        import re
        from wscan.token_lifecycle import TOKEN_FIELD_NAMES, extract_form_details
        names = {n.replace("-", "_").lower() for n in TOKEN_FIELD_NAMES}
        body_names = set()
        if carrier in ("json", "xml"):
            def collect(value):
                if isinstance(value, dict):
                    for key, child in value.items():
                        if key.replace("-", "_").lower() in names:
                            body_names.add(key)
                        collect(child)
                elif isinstance(value, list):
                    for child in value:
                        collect(child)
            if carrier == "json":
                collect(body)
            else:
                try:
                    import xml.etree.ElementTree as ET
                    body_names.update(element.tag.rsplit("}", 1)[-1].replace("-", "_").lower()
                                      for element in ET.fromstring(body).iter())
                    body_names.intersection_update(names)
                except Exception:
                    pass
        header_names = [k for k in headers if k.lower() in {
            "x-csrf-token", "x-xsrf-token", "x-csrftoken", "x-xsrftoken",
            "csrf-token", "x-request-verification-token",
        }]
        if not body_names and not header_names:
            return body, headers, False
        if self._field_budget_gate():
            return body, headers, False
        if hasattr(self.engine, "_is_access_allowed_url") and not self.engine._is_access_allowed_url(url):
            return body, headers, False
        if hasattr(self.engine, "_is_url_excluded") and self.engine._is_url_excluded(url):
            return body, headers, False
        from wscan.state_profile import may_submit
        if not may_submit(getattr(self.engine, "state_profile", "unrestricted"), method="GET", action=url):
            return body, headers, False
        self._check_phase_action_fence(
            action_label="token_refresh_get",
            url=str(url or ""),
            side_effect_class="observation_only",
            persist_intent=False,
        )
        page = await client.get(url, follow_redirects=False)
        if page.is_redirect or page.status_code >= 400:
            return body, headers, False
        fresh = {}
        for name, value in re.findall(r'<meta[^>]+(?:name|property)=["\']([^"\']+)["\'][^>]+content=["\']([^"\']+)["\']', page.text, re.I):
            if name.replace("-", "_").lower() in names:
                normalized = name.replace("-", "_").lower()
                fresh[normalized] = value
                if normalized in {"csrf_token", "csrftoken", "csrf"}:
                    fresh.setdefault("x_csrf_token", value)
                elif normalized in {"xsrf_token", "xsrftoken", "xsrf"}:
                    fresh.setdefault("x_xsrf_token", value)
        for cookie in client.cookies.jar:
            cookie, value = cookie.name, cookie.value
            if cookie.replace("-", "_").lower() in names:
                fresh[cookie.replace("-", "_").lower()] = value
        for key, value in page.headers.items():
            normalized = key.replace("-", "_").lower()
            if normalized in names:
                fresh[normalized] = value
        for key, value in (extract_form_details(page.text) or {}).get("token_fields", {}).items():
            normalized = key.replace("-", "_").lower()
            fresh[normalized] = value
            if normalized in {"csrf_token", "csrftoken", "csrf"}:
                fresh.setdefault("x_csrf_token", value)
            elif normalized in {"xsrf_token", "xsrftoken", "xsrf"}:
                fresh.setdefault("x_xsrf_token", value)
        found = False
        new_body = body
        if carrier == "json" and body_names:
            def replace(value):
                nonlocal found
                if isinstance(value, dict):
                    return {k: (fresh[k.replace("-", "_").lower()] if k.replace("-", "_").lower() in body_names and k.replace("-", "_").lower() in fresh else replace(v)) for k, v in value.items()}
                if isinstance(value, list):
                    return [replace(v) for v in value]
                return value
            new_body = replace(body)
            found = new_body != body
        elif carrier == "xml":
            import xml.etree.ElementTree as ET
            try:
                root = ET.fromstring(body)
                for element in root.iter():
                    key = element.tag.rsplit("}", 1)[-1].replace("-", "_").lower()
                    if key in names and key in fresh:
                        element.text = fresh[key]
                        found = True
                if found:
                    new_body = ET.tostring(root, encoding="unicode")
            except Exception:
                pass
        new_headers = dict(headers)
        for key in header_names:
            token_name = key.replace("-", "_").lower()
            if token_name in fresh:
                new_headers[key] = fresh[token_name]
                found = True
        return new_body, new_headers, found

    async def _send_httpx_token_managed(self, client, method, url, body, headers, carrier):
        from wscan.test_values import reveal
        from wscan.token_lifecycle import TokenCarrier, TokenOutcomeKind, TokenTransport, classify_token_response
        carrier_enum = {"json": TokenCarrier.JSON, "xml": TokenCarrier.XML}.get(carrier, TokenCarrier.HTTP_HEADER)
        # Increment 4: gate SPA_API path with explicit transport; fall back to legacy when flag off
        transport = TokenTransport.SPA_API if carrier_enum in (TokenCarrier.JSON, TokenCarrier.HTTP_HEADER) else TokenTransport.HTTPX
        enabled = self._token_manager_enabled(carrier_enum, transport)
        if carrier_enum == TokenCarrier.JSON and any(
            key.lower() in {"x-csrf-token", "x-xsrf-token", "x-csrftoken", "x-xsrftoken", "csrf-token", "x-request-verification-token"}
            for key in headers
        ):
            header_enabled = self._token_manager_enabled(TokenCarrier.HTTP_HEADER, TokenTransport.SPA_API)
            enabled = enabled or header_enabled
        request_body, request_headers = body, headers
        refreshed = False
        if enabled:
            try:
                request_body, request_headers, refreshed = await self._refresh_httpx_token(
                    client, url, body, headers, carrier)
            except Exception:
                request_body, request_headers = body, headers
        if refreshed:
            try:
                from wscan.token_lifecycle import TOKEN_FIELD_NAMES, derive_token_ref_id
                names = {name.replace("-", "_").lower() for name in TOKEN_FIELD_NAMES}
                token_value = next((value for key, value in request_headers.items()
                                    if key.lower() in {"x-csrf-token", "x-xsrf-token", "x-csrftoken", "x-xsrftoken", "csrf-token", "x-request-verification-token"}
                                    and value != headers.get(key)), None)
                if token_value is None and isinstance(request_body, dict):
                    token_value = next((value for key, value in request_body.items()
                                        if key.replace("-", "_").lower() in names and value != body.get(key)), None)
                if token_value is not None:
                    self._record_scan_note(
                        f"token_lifecycle:refreshed:{self.CHECK_TYPE}:{derive_token_ref_id(str(token_value))}"
                    )
            except Exception:
                pass
        attempt_count = 1
        refresh_reason = None
        retry_transport_error_recorded = False
        _httpx_sec = "observation_only" if str(method or "").upper() in ("GET", "HEAD", "OPTIONS") else "non_destructive"
        self._check_phase_action_fence(
            action_label=f"httpx:{method}",
            url=str(url or ""),
            side_effect_class=_httpx_sec,
            persist_intent=False,
        )
        try:
            response = await client.request(method, url, content=(json.dumps(reveal(request_body)) if carrier == "json" else request_body), headers=request_headers)
        except Exception as request_error:
            if enabled and self.engine and hasattr(self.engine, "record_token_lifecycle_event"):
                try:
                    from wscan.token_lifecycle import TokenLifecycleEvent
                    self.engine.record_token_lifecycle_event(TokenLifecycleEvent(
                        probe_attempt_id=self._transport_error_attempt_id(
                            request_error, getattr(self.engine, "request_logger", None)), evidence_id=None, check=self.CHECK_TYPE,
                        carrier=carrier_enum, transport=transport, attempt_count=attempt_count,
                        refresh_reason="transport_error", final_status=None,
                        final_lifecycle_status="unknown"))
                except Exception as exc:
                    self._record_scan_note(f"token_lifecycle_event_error:{type(exc).__name__}")
            raise
        if enabled:
            outcome = None
            try:
                outcome = classify_token_response(status_code=response.status_code, headers=dict(response.headers), body=response.text)
                if outcome.outcome in (TokenOutcomeKind.AUTH_EXPIRED, "auth_expired"):
                    refresh_reason = "auth_expired"
                    self._record_scan_note(f"token_lifecycle:auth_expired:{self.CHECK_TYPE}")
                    self._record_scan_note(f"token_lifecycle:probe_inconclusive:{self.CHECK_TYPE}")
                    try:
                        self.engine._probe_inconclusive = True
                    except Exception:
                        pass
                    if hasattr(self.engine, "_api_auth_failed"):
                        self.engine._api_auth_failed = True
                elif outcome.outcome in (TokenOutcomeKind.RATE_LIMITED, "rate_limited"):
                    refresh_reason = "rate_limited"
                    self._record_scan_note(f"token_lifecycle:rate_limited:{self.CHECK_TYPE}")
                    self._record_scan_note(f"token_lifecycle:probe_inconclusive:{self.CHECK_TYPE}")
                    try:
                        self.engine._probe_inconclusive = True
                    except Exception:
                        pass
                elif outcome.outcome == TokenOutcomeKind.STALE:
                    from wscan.token_lifecycle import RefreshKind, RefreshStrategy, decide_token_retry
                    retry_dec = decide_token_retry(
                        outcome,
                        attempt_count=attempt_count,
                        max_retries=2,
                        method=method,
                        refresh_strategy=RefreshStrategy(strategy=RefreshKind.API_CALL),
                    )
                    if retry_dec.should_retry:
                        refresh_reason = "stale"
                        retry_body, retry_headers, refreshed = await self._refresh_httpx_token(client, url, body, headers, carrier)
                        if refreshed:
                            request_body, request_headers = retry_body, retry_headers
                            attempt_count += 1
                            self._check_phase_action_fence(
                                action_label=f"httpx_retry:{method}",
                                url=str(url or ""),
                                side_effect_class=_httpx_sec,
                                persist_intent=False,
                            )
                            try:
                                response = await client.request(method, url, content=(json.dumps(reveal(retry_body)) if carrier == "json" else retry_body), headers=retry_headers)
                            except Exception as retry_error:
                                if enabled and self.engine and hasattr(self.engine, "record_token_lifecycle_event"):
                                    try:
                                        from wscan.token_lifecycle import TokenLifecycleEvent
                                        self.engine.record_token_lifecycle_event(TokenLifecycleEvent(
                                            probe_attempt_id=self._transport_error_attempt_id(
                                                retry_error, getattr(self.engine, "request_logger", None)), evidence_id=None, check=self.CHECK_TYPE,
                                            carrier=carrier_enum, transport=transport, attempt_count=attempt_count,
                                            refresh_reason="transport_error", final_status=None,
                                            final_lifecycle_status="unknown"))
                                        retry_transport_error_recorded = True
                                    except Exception as exc:
                                        self._record_scan_note(f"token_lifecycle_event_error:{type(exc).__name__}")
                                raise
                        else:
                            refresh_reason = "refresh_failed"
                        final = classify_token_response(status_code=response.status_code, headers=dict(response.headers), body=response.text)
                        if final.outcome in (TokenOutcomeKind.STALE, TokenOutcomeKind.AUTH_EXPIRED, TokenOutcomeKind.RATE_LIMITED):
                            self._record_scan_note(f"token_lifecycle:probe_inconclusive:{self.CHECK_TYPE}")
                            try:
                                self.engine._probe_inconclusive = True
                            except Exception:
                                pass
                    else:
                        self._record_scan_note(f"token_lifecycle:probe_inconclusive:{self.CHECK_TYPE}")
                        try:
                            self.engine._probe_inconclusive = True
                        except Exception:
                            pass
            except Exception:
                if outcome is not None and outcome.outcome in (TokenOutcomeKind.STALE, TokenOutcomeKind.AUTH_EXPIRED, TokenOutcomeKind.RATE_LIMITED):
                    self._record_scan_note(f"token_lifecycle:probe_inconclusive:{self.CHECK_TYPE}")
                    try:
                        self.engine._probe_inconclusive = True
                    except Exception:
                        pass
        # Telemetry is deliberately last: classification and inconclusive handling own verdicts.
        if (enabled and not retry_transport_error_recorded and self.engine
                and hasattr(self.engine, "record_token_lifecycle_event")):
            try:
                from wscan.token_lifecycle import TokenLifecycleEvent, classify_token_response
                final_outcome = classify_token_response(
                    status_code=response.status_code, headers=dict(response.headers), body=response.text)
                logger = getattr(self.engine, "request_logger", None)
                request_owner, attempt_id = response.request.extensions.get("vulix_probe_submission", (None, None))
                evidence_owner, observation_id = response.extensions.get("vulix_probe_observation", (None, None))
                self.engine.record_token_lifecycle_event(TokenLifecycleEvent(
                    probe_attempt_id=attempt_id if request_owner is logger else None,
                    evidence_id=observation_id if evidence_owner is logger else None, check=self.CHECK_TYPE,
                    carrier=carrier_enum, transport=transport, attempt_count=attempt_count,
                    refresh_reason=refresh_reason, final_status=response.status_code,
                    final_lifecycle_status=final_outcome.outcome.value))
            except Exception as exc:
                self._record_scan_note(f"token_lifecycle_event_error:{type(exc).__name__}")
        return response, request_body, request_headers

    _send_httpx_request_with_token_refresh = _send_httpx_token_managed

    def is_probe_inconclusive(self) -> bool:
        """プローブがトークン失効・認証切れ・レート制限などにより判定不能（inconclusive）となったか。"""
        return bool(
            getattr(self, "_probe_inconclusive", False)
            or getattr(getattr(self, "engine", None), "_probe_inconclusive", False)
        )

    @staticmethod
    def _transport_error_attempt_id(exc, logger):
        try:
            request = exc.request
        except (RuntimeError, AttributeError):
            return None
        owner, attempt_id = getattr(request, "extensions", {}).get("vulix_probe_submission", (None, None))
        return attempt_id if owner is logger else None

    @staticmethod
    def _redact_managed_token_evidence(body, headers):
        from wscan.token_lifecycle import TOKEN_FIELD_NAMES, derive_token_ref_id
        names = {n.replace("-", "_").lower() for n in TOKEN_FIELD_NAMES}
        safe_headers = dict(headers)
        for key, value in safe_headers.items():
            if key.lower() in {"x-csrf-token", "x-xsrf-token", "x-csrftoken", "x-xsrftoken", "csrf-token", "x-request-verification-token"}:
                safe_headers[key] = derive_token_ref_id(str(value))
        if isinstance(body, (dict, list)):
            def clean(value):
                if isinstance(value, dict):
                    return {k: (derive_token_ref_id(str(v)) if k.replace("-", "_").lower() in names else clean(v)) for k, v in value.items()}
                if isinstance(value, list):
                    return [clean(v) for v in value]
                return value
            safe_body = json.dumps(clean(body))
        else:
            import re
            safe_body = str(body)
            for name in names:
                safe_body = re.sub(r"(<(?:(?:[\w.-]+):)?" + re.escape(name) + r"(?:\s[^>]*)?>)(.*?)(</(?:(?:[\w.-]+):)?" + re.escape(name) + r"\s*>)", lambda m: m.group(1) + derive_token_ref_id(m.group(2)) + m.group(3), safe_body, flags=re.I | re.S)
        return safe_body, safe_headers

    @staticmethod
    def _redact_refreshed_response_tokens(response_text, original_body, original_headers, managed_body, managed_headers):
        """Mask only newly refreshed token values in persisted response evidence."""
        import re
        from wscan.token_lifecycle import TOKEN_FIELD_NAMES, derive_token_ref_id
        names = {n.replace("-", "_").lower() for n in TOKEN_FIELD_NAMES}
        values = set()

        def collect(old, new):
            if isinstance(old, dict) and isinstance(new, dict):
                for key, value in new.items():
                    if key in old:
                        if key.replace("-", "_").lower() in names and old[key] != value:
                            values.add(str(value))
                        else:
                            collect(old[key], value)
            elif isinstance(old, list) and isinstance(new, list):
                for before, after in zip(old, new):
                    collect(before, after)
            elif isinstance(old, str) and isinstance(new, str) and old != new:
                try:
                    import xml.etree.ElementTree as ET
                    before, after = ET.fromstring(old), ET.fromstring(new)
                    for left, right in zip(before.iter(), after.iter()):
                        key = right.tag.rsplit("}", 1)[-1].replace("-", "_").lower()
                        if key in names and left.text != right.text and right.text:
                            values.add(right.text)
                except Exception:
                    pass

        collect(original_body, managed_body)
        token_headers = {"x-csrf-token", "x-xsrf-token", "x-csrftoken", "x-xsrftoken", "csrf-token", "x-request-verification-token"}
        for key, value in managed_headers.items():
            if key.lower() in token_headers and value != original_headers.get(key):
                values.add(str(value))
        for value in sorted((v for v in values if v), key=len, reverse=True):
            response_text = re.sub(re.escape(value), lambda _: derive_token_ref_id(value), response_text)
        return response_text

    async def _apply_form_with_token_refresh(
        self,
        ip: InjectionPoint,
        payload: str,
    ) -> Optional[tuple[str, dict]]:
        """共有 HTTPX フォーム送信パスにおける pre-send トークン再取得・置換と有界リトライ。

        1. 対象フォームがトークンフィールドを含む場合、送信直前に同一セッション/cookie jar で
           フォームページを再取得し、純粋関数で最新のトークン値を抽出して当該フィールドのみ置換する。
        2. レスポンスが STALE（トークン失効）と分類された場合、decide_token_retry に従い
           最大1回だけトークンを再取得して再送する（有界リトライ）。
        3. 再取得が不可能な場合（ページ不在、抽出失敗、スコープ外、リクエスト予算超過、
           state profile 拒否）、動作を変更せず None を返し、既存の送信経路へフォールバックする。
           その際、非ブロッキングな scan note `token_lifecycle:refresh_unavailable:<check>` を記録する。
        4. 生トークン値はノート、ログ、証拠、所見、チェックポイントに出現させず、
           derive_token_ref_id で秘匿する。
        """
        from urllib.parse import urlencode
        from wscan.token_lifecycle import (
            TokenOutcomeKind,
            classify_token_response,
            decide_token_retry,
            derive_token_ref_id,
            extract_form_details,
            RefreshStrategy,
            RefreshKind,
        )

        target_url = ip.url or ""
        form_index = ip.submit_index

        # ── 事前検証 1: スコープチェック ──
        in_scope = True
        if hasattr(self.engine, "_is_access_allowed_url"):
            try:
                if not self.engine._is_access_allowed_url(target_url):
                    in_scope = False
            except Exception:
                in_scope = False
        if hasattr(self.engine, "_is_url_excluded"):
            try:
                if self.engine._is_url_excluded(target_url):
                    in_scope = False
            except Exception:
                pass
        if not in_scope:
            self._record_scan_note(f"token_lifecycle:refresh_unavailable:{self.CHECK_TYPE}")
            return None

        # ── 事前検証 2: state profile チェック（GET は読み取り専用だが許可プロファイルを確認） ──
        try:
            from wscan.state_profile import may_submit
            profile = getattr(getattr(self, "engine", None), "state_profile", "unrestricted")
            if not may_submit(profile, method="GET", action=target_url):
                self._record_scan_note(f"token_lifecycle:refresh_unavailable:{self.CHECK_TYPE}")
                return None
        except Exception:
            pass

        # ── 事前検証 3: リクエスト予算チェック ──
        if self._field_budget_gate():
            self._record_scan_note(f"token_lifecycle:refresh_unavailable:{self.CHECK_TYPE}")
            return None

        # ── HTTP クライアント引数の構築 ──
        client_kwargs: dict = {
            "timeout": getattr(self.engine, "timeout", 15),
            "follow_redirects": True,
        }
        if hasattr(self.engine, "httpx_client_kwargs"):
            client_kwargs = self.engine.httpx_client_kwargs(**client_kwargs)
        elif getattr(self.engine, "proxy", ""):
            client_kwargs["proxy"] = self.engine.proxy

        if "transport" not in client_kwargs and getattr(self.engine, "transport", None) is not None:
            client_kwargs["transport"] = self.engine.transport
        if "base_url" not in client_kwargs and getattr(self.engine, "base_url", None):
            client_kwargs["base_url"] = self.engine.base_url

        cookies = await self._collect_browser_cookies(target_url)
        if "cookies" not in client_kwargs:
            client_kwargs["cookies"] = cookies

        # ── フォームページの事前取得 (GET) ──
        known_tokens = getattr(ip, "form_tokens", ())
        from urllib.parse import urljoin
        action = urljoin(target_url, ip.action or target_url)
        method = (ip.method or "POST").upper()
        original_fields = dict(getattr(ip, "form_fields", ()) or ())
        original_fields[ip.parameter_id] = payload
        sending_probe = False
        try:
            async with httpx.AsyncClient(**client_kwargs) as client:
                self._check_phase_action_fence(
                    action_label="token_form_prefetch_get",
                    url=str(target_url or ""),
                    side_effect_class="observation_only",
                    persist_intent=False,
                )
                get_resp = await client.get(target_url, follow_redirects=False)
                if get_resp.is_redirect or get_resp.status_code >= 400:
                    self._record_scan_note(f"token_lifecycle:refresh_unavailable:{self.CHECK_TYPE}")
                    return None

                # 取得ページから値だけを読む。action/method/他フィールドは初回収集値を保つ。
                form_info = extract_form_details(get_resp.text, form_index=form_index)
                if not form_info:
                    if known_tokens:
                        self._record_scan_note(f"token_lifecycle:refresh_unavailable:{self.CHECK_TYPE}")
                    return None

                # 当該フォームにトークンフィールドが存在するか確認（検査対象フィールドは除く）
                token_fields = {k: form_info.get("token_fields", {})[k]
                                for k in known_tokens
                                if k in form_info.get("token_fields", {}) and k != ip.parameter_id}
                if known_tokens and len(token_fields) != len([k for k in known_tokens if k != ip.parameter_id]):
                    self._record_scan_note(f"token_lifecycle:refresh_unavailable:{self.CHECK_TYPE}")
                    return None
                if not token_fields and not known_tokens:
                    # トークンフィールドを持たないフォームはリフレッシュ対象外（既存経路へ）
                    return None

                fields = dict(getattr(ip, "form_fields", ()) and original_fields or form_info.get("fields", {}))
                fields[ip.parameter_id] = payload
                fields.update(token_fields)

                # 送信実行 (初回試行)
                _form_sec = "observation_only" if method == "GET" else "non_destructive"
                _form_owner, _form_lid = self._check_phase_action_fence(
                    action_label=f"token_form_submit:{method}",
                    url=str(action or ""),
                    side_effect_class=_form_sec,
                    persist_intent=True,
                )
                req_time = time.time()
                sending_probe = True
                try:
                    if method == "GET":
                        resp = await client.get(action, params=fields)
                    else:
                        resp = await client.post(action, data=fields)
                except BaseException:
                    if _form_owner is not None:
                        from wscan import phase_contract as pc
                        _form_owner.settle_action(_form_lid, outcome=pc.WorkState.UNKNOWN, reason_code="form_submit_interrupted")
                    raise
                if _form_owner is not None:
                    from wscan import phase_contract as pc
                    _form_owner.settle_action(_form_lid, outcome=pc.WorkState.COMPLETE, reason_code="response_observed")
                resp_time = time.time()
                self._record_probe_status(resp)

                # レスポンス分類と有界リトライ判定 (最大1回)
                manager_enabled = self._token_manager_enabled()
                try:
                    if manager_enabled:
                        from wscan.token_lifecycle import refresh_form_tokens
                        outcome = refresh_form_tokens(
                            token_fields, provenance=action, status_code=resp.status_code,
                            headers=dict(resp.headers), body=resp.text, fields=fields,
                        ).outcome
                    else:
                        outcome = classify_token_response(
                            status_code=resp.status_code, headers=dict(resp.headers), body=resp.text,
                        )
                except Exception:
                    manager_enabled = False
                    outcome = classify_token_response(
                        status_code=resp.status_code, headers=dict(resp.headers), body=resp.text,
                    )
                if outcome.outcome in (TokenOutcomeKind.AUTH_EXPIRED, "auth_expired"):
                    self._record_scan_note(f"token_lifecycle:auth_expired:{self.CHECK_TYPE}")
                    self._record_scan_note(f"token_lifecycle:probe_inconclusive:{self.CHECK_TYPE}")
                    try:
                        self.engine._probe_inconclusive = True
                    except Exception:
                        pass
                    if hasattr(self.engine, "_api_auth_failed"):
                        self.engine._api_auth_failed = True
                elif outcome.outcome in (TokenOutcomeKind.RATE_LIMITED, "rate_limited"):
                    self._record_scan_note(f"token_lifecycle:rate_limited:{self.CHECK_TYPE}")
                    self._record_scan_note(f"token_lifecycle:probe_inconclusive:{self.CHECK_TYPE}")
                    try:
                        self.engine._probe_inconclusive = True
                    except Exception:
                        pass
                elif outcome.outcome == TokenOutcomeKind.STALE:
                    retry_dec = decide_token_retry(
                        outcome,
                        attempt_count=1,
                        max_retries=2,
                        method=method,
                        refresh_strategy=RefreshStrategy(strategy=RefreshKind.PAGE_RELOAD),
                    )
                    if retry_dec.should_retry:
                        self._check_phase_action_fence(
                            action_label="token_form_retry_get",
                            url=str(target_url or ""),
                            side_effect_class="observation_only",
                            persist_intent=False,
                        )
                        try:
                            # 1度だけ再取得し、既知のトークン名の値だけ採用する。
                            get_resp2 = await client.get(target_url, follow_redirects=False)
                        except Exception:
                            get_resp2 = None
                        if get_resp2 is None or get_resp2.is_redirect or get_resp2.status_code >= 400:
                            self._record_scan_note(f"token_lifecycle:refresh_unavailable:{self.CHECK_TYPE}")
                        else:
                            try:
                                form_info2 = extract_form_details(get_resp2.text, form_index=form_index)
                            except Exception:
                                form_info2 = None
                            fresh = (form_info2 or {}).get("token_fields", {})
                            if not form_info2 or any(k not in fresh for k in token_fields):
                                self._record_scan_note(f"token_lifecycle:refresh_unavailable:{self.CHECK_TYPE}")
                            else:
                                if manager_enabled:
                                    try:
                                        from wscan.token_lifecycle import refresh_form_tokens
                                        fields2 = refresh_form_tokens(
                                            {k: fresh[k] for k in token_fields}, provenance=action,
                                            status_code=200, fields=fields,
                                        ).fields
                                    except Exception:
                                        manager_enabled = False
                                        fields2 = dict(fields)
                                        fields2.update({k: fresh[k] for k in token_fields})
                                else:
                                    fields2 = dict(fields)
                                    fields2.update({k: fresh[k] for k in token_fields})
                                _retry_owner, _retry_lid = self._check_phase_action_fence(
                                    action_label=f"token_form_retry_submit:{method}",
                                    url=str(action or ""),
                                    side_effect_class=_form_sec,
                                    persist_intent=True,
                                )
                                req_time = time.time()
                                try:
                                    if method == "GET":
                                        resp = await client.get(action, params=fields2)
                                    else:
                                        resp = await client.post(action, data=fields2)
                                except BaseException:
                                    if _retry_owner is not None:
                                        from wscan import phase_contract as pc
                                        _retry_owner.settle_action(_retry_lid, outcome=pc.WorkState.UNKNOWN, reason_code="form_retry_interrupted")
                                    raise
                                if _retry_owner is not None:
                                    from wscan import phase_contract as pc
                                    _retry_owner.settle_action(_retry_lid, outcome=pc.WorkState.COMPLETE, reason_code="response_observed")
                                resp_time = time.time()
                                self._record_probe_status(resp)
                    else:
                        self._record_scan_note(f"token_lifecycle:probe_inconclusive:{self.CHECK_TYPE}")
                        try:
                            self.engine._probe_inconclusive = True
                        except Exception:
                            pass

                # token lifecycle: manager classifies the final retry response; flag-off remains legacy.
                if manager_enabled:
                    try:
                        from wscan.token_lifecycle import refresh_form_tokens
                        _fin = fields2 if "fields2" in locals() else fields
                        _res = refresh_form_tokens(
                            {k: _fin.get(k, "") for k in token_fields},
                            provenance=action,
                            status_code=resp.status_code,
                            headers=dict(resp.headers),
                            body=resp.text,
                            refreshed="fields2" in locals(),
                        )
                        if _res.residual_stale or _res.outcome.outcome in (TokenOutcomeKind.AUTH_EXPIRED, TokenOutcomeKind.RATE_LIMITED):
                            self._record_scan_note(f"token_lifecycle:probe_inconclusive:{self.CHECK_TYPE}")
                            try:
                                self.engine._probe_inconclusive = True
                            except Exception:
                                pass
                    except Exception:
                        # The legacy request has already completed; classification failure must not raise.
                        pass

                # 生トークン値を秘匿した安全な post_data を作成
                final_fields = fields2 if "fields2" in locals() else fields
                safe_fields = dict(final_fields)
                for tname in (token_fields or known_tokens):
                    raw_val = str(final_fields.get(tname, ""))
                    safe_fields[tname] = derive_token_ref_id(raw_val)

                req_headers = dict(resp.request.headers) if hasattr(resp, "request") else {}
                pair = {
                    "request": {
                        "url": action,
                        "method": method,
                        "headers": req_headers,
                        "post_data": urlencode(safe_fields),
                        "timestamp": req_time,
                    },
                    "response": {
                        "url": str(resp.url),
                        "status": resp.status_code,
                        "headers": dict(resp.headers),
                        "body": resp.text,
                        "timestamp": resp_time,
                    },
                }

                # セッション cookie を engine.cookies へ同期
                if hasattr(self.engine, "cookies") and isinstance(getattr(self.engine, "cookies", None), dict):
                    for k, v in client.cookies.items():
                        self.engine.cookies[k] = v

                return resp.text, pair
        except Exception:
            if sending_probe:
                raise
            if known_tokens:
                self._record_scan_note(f"token_lifecycle:refresh_unavailable:{self.CHECK_TYPE}")
            return None

    async def _apply_ip_unrecorded(
        self,
        ip: InjectionPoint,
        payload,
    ) -> tuple[str, dict]:
        """注入点の location に応じて既存 transport へ振り分ける。

        form/url_param は既存 ``_apply_payload`` へそのまま委譲し、json_body は
        capability を明示したスキャナだけ共有 transport を使う。未対応の JSON を
        form へ暗黙に落とさないことで tri-state を維持する。
        """
        # 注意: ここで transport 例外を握りつぶさない（挙動不変）。以前はここに try/except で
        # `("",{})` を返すラップを置いたが、それだと LDAP 等の baseline `except` へ**伝播すべき
        # 例外**を奪い、空 baseline と成功応答を比較して偽陽性（例: "welcome" を認証バイパス）を
        # 生む（は「記録を足すだけ・挙動不変」が不変条件。）。json transport の
        # 脱落記録は `_apply_json_payload` の**既存**の swallow 点（transport_error/unexecutable_template）
        # に限る。form/url の例外は従来どおりスキャナ側（baseline_unavailable 等）へ伝播させる。
        if not self.may_scan_injection_point(ip):
            self._probe_failure("skipped")
            return "", {}
        # フィールド単位 attack 時間ボックス。超過後は追加注入を止める（SQLi baseline の
        # 独自 browser 送信分岐も同じ gate を通すため共通ヘルパに切り出し）。
        if self._field_budget_gate():
            self._probe_failure("skipped")
            return "", {}
        if ip.location == "json_body":
            if not self.SUPPORTS_JSON_BODY:
                return "", {}
            source, pair = await self._apply_json_payload(ip, payload)
        elif ip.location == "xml_body":
            if not self.SUPPORTS_XML_BODY:
                return "", {}
            source, pair = await self._apply_xml_payload(ip, payload)
        elif self._should_route_to_api_get(ip):
            source, pair = await self._apply_api_get_payload(ip, payload)
        else:
            from wscan.token_lifecycle import is_token_field_name
            from wscan.scanner_contract import Carrier

            is_form = (
                getattr(ip, "location", "") == "form"
                or getattr(ip, "carrier", None) == Carrier.FORM
            ) and not (hasattr(ip, "legacy_is_url_param") and ip.legacy_is_url_param())
            field_name = getattr(ip, "parameter_id", "") or ""
            is_token_tested = is_token_field_name(field_name)

            has_form_tokens = any(
                is_token_field_name(t) and t != field_name
                for t in getattr(ip, "form_tokens", ())
            )

            refreshed_result = None
            if is_form and not is_token_tested and has_form_tokens:
                refreshed_result = await self._apply_form_with_token_refresh(ip, payload)

            from wscan.token_lifecycle import (
                    TokenCarrier,
                    TokenTransport,
                    TokenOutcomeKind,
                )

            # ── Increment 3: Playwright browser form probe token lifecycle ────────
            # When engine.token_lifecycle_manager is on and FORM×PLAYWRIGHT is SUPPORTED,
            # extract live DOM hidden token values and register snapshots via refresh_form_tokens,
            # then classify the response with bounded retry logic.
            if (
                is_form
                and not is_token_tested
                and refreshed_result is None
                and getattr(getattr(self, "engine", None), "token_lifecycle_manager", False) is True
                and self._token_manager_enabled(TokenCarrier.FORM_URLENCODED, TokenTransport.PLAYWRIGHT)
            ):
                from wscan.token_lifecycle import (
                    refresh_form_tokens,
                    classify_token_response,
                    decide_token_retry,
                    derive_token_ref_id,
                    RefreshStrategy,
                    RefreshKind,
                )
                attempt_count = 1
                refresh_reason = None
                # 1. 生 DOM からトークン値を抽出（テスト対象フィールドを除く）
                form_index = ip.submit_index
                try:
                    dom_token_values = await self.browser.page.evaluate(
                        """
                        (formIndex, testedField) => {
                            const forms = document.querySelectorAll('form');
                            if (formIndex >= forms.length) return {};
                            const form = forms[formIndex];
                            const result = {};
                            // hidden/input フィールドからトークン値を拾う
                            const inputs = form.querySelectorAll(
                                'input:not([type=submit]):not([type=button]):not([type=reset]):not([type=image]):not([type=file]), input[type=hidden]'
                            );
                            for (const el of inputs) {
                                const name = (el.name || el.id || '').trim();
                                if (!name || name === testedField) continue;
                                if (/\bcsrf\b/i.test(name) || /\btoken\b/i.test(name) ||
                                    name === 'form_token' || name === 'nonce' || name === '__RequestVerificationToken') {
                                    result[name] = (el.value || '').trim();
                                }
                            }
                            // metaタグからもトークンを拾う
                            const metas = form.querySelectorAll('meta');
                            for (const el of metas) {
                                const name = (el.name || el.property || '').trim().toLowerCase();
                                if (name.includes('csrf') || name.includes('token') || name.includes('nonce')) {
                                    const content = (el.content || '').trim();
                                    if (content) {
                                        // 既存の result にマージ（被れば上書き）
                                        const key = name.replace(/[-_]/g, '_');
                                        if (!result[key]) result[key] = content;
                                    }
                                }
                            }
                            return result;
                        }
                        """,
                        [form_index, ip.parameter_id],
                    )
                except Exception:
                    dom_token_values = {}

                # 2. スナップショット登録（生値は保持しない）
                token_fields_from_ip = getattr(ip, "form_tokens", ()) or ()
                fresh_values = {}
                for name, value in dom_token_values.items():
                    if is_token_field_name(name) and name != ip.parameter_id:
                        fresh_values[name] = value

                if fresh_values:
                    try:
                        refresh_result = refresh_form_tokens(
                            fresh_values,
                            provenance=f"form:DOM @ /action",
                            status_code=200,
                            fields=None,
                        )
                        # スナップショットは純粋関数で処理し、生値は保持しない
                    except Exception:
                        pass

                # 3. 既存の送信パスを決定（_apply_form_with_token_refresh の結果か _apply_payload か）
                if refreshed_result is not None:
                    source, pair = refreshed_result
                else:
                    source, pair = await self._apply_payload(
                        ip.url,
                        ip.submit_index,
                        ip.parameter_id,
                        payload,
                        ip.legacy_is_url_param(),
                    )

                # 4. レスポンス分類（refresh_attempted=False）
                resp = pair.get("response")
                if isinstance(resp, dict):
                    status_code = resp.get("status") or resp.get("status_code") or 200
                    headers = resp.get("headers") or {}
                    body = resp.get("body") or ""
                    outcome = classify_token_response(
                        status_code=int(status_code),
                        headers=headers,
                        body=body,
                        refresh_attempted=False,
                    )

                    # 5. 分類と有界リトライ判定
                    if outcome.outcome in (TokenOutcomeKind.AUTH_EXPIRED, "auth_expired"):
                        refresh_reason = "auth_expired"
                        self._record_scan_note(f"token_lifecycle:auth_expired:{self.CHECK_TYPE}")
                        self._record_scan_note(f"token_lifecycle:probe_inconclusive:{self.CHECK_TYPE}")
                        try:
                            self.engine._probe_inconclusive = True
                        except Exception:
                            pass
                        if hasattr(self.engine, "_api_auth_failed"):
                            self.engine._api_auth_failed = True
                        self._probe_failure("auth_expired")
                    elif outcome.outcome in (TokenOutcomeKind.RATE_LIMITED, "rate_limited"):
                        refresh_reason = "rate_limited"
                        self._record_scan_note(f"token_lifecycle:rate_limited:{self.CHECK_TYPE}")
                        self._record_scan_note(f"token_lifecycle:probe_inconclusive:{self.CHECK_TYPE}")
                        try:
                            self.engine._probe_inconclusive = True
                        except Exception:
                            pass
                        self._probe_failure("rate_limited")
                    elif outcome.outcome == TokenOutcomeKind.STALE:
                        refresh_reason = "stale"
                        retry_dec = decide_token_retry(
                            outcome,
                            attempt_count=1,
                            max_retries=2,
                            method=(ip.method or "POST"),
                            refresh_strategy=RefreshStrategy(strategy=RefreshKind.PAGE_RELOAD),
                        )
                        if retry_dec.should_retry:
                            # 1 回のみ再ナビゲーション + re-submit with fresh DOM tokens
                            try:
                                # ページ再取得して最新トークンを再抽出
                                dom_tokens2 = await self.browser.page.evaluate(
                                    """
                                    (formIndex, testedField) => {
                                        const forms = document.querySelectorAll('form');
                                        if (formIndex >= forms.length) return {};
                                        const form = forms[formIndex];
                                        const result = {};
                                        const inputs = form.querySelectorAll(
                                            'input:not([type=submit]):not([type=button]):not([type=reset]):not([type=image]):not([type=file]), input[type=hidden]'
                                        );
                                        for (const el of inputs) {
                                            const name = (el.name || el.id || '').trim();
                                            if (!name || name === testedField) continue;
                                            if (/\\bcsrf\\b/i.test(name) || /\\btoken\\b/i.test(name) ||
                                                name === 'form_token' || name === 'nonce' || name === '__RequestVerificationToken') {
                                                result[name] = (el.value || '').trim();
                                            }
                                        }
                                        const metas = form.querySelectorAll('meta');
                                        for (const el of metas) {
                                            const name = (el.name || el.property || '').trim().toLowerCase();
                                            if (name.includes('csrf') || name.includes('token') || name.includes('nonce')) {
                                                const content = (el.content || '').trim();
                                                if (content) {
                                                    const key = name.replace(/[-_]/g, '_');
                                                    if (!result[key]) result[key] = content;
                                                }
                                            }
                                        }
                                        return result;
                                    }
                                    """,
                                    [form_index, ip.parameter_id],
                                )
                                fresh_values2 = {}
                                for name, value in dom_tokens2.items():
                                    if is_token_field_name(name) and name != ip.parameter_id:
                                        fresh_values2[name] = value

                                if fresh_values2:
                                    # 再送信実行
                                    source2, pair2 = await self._apply_payload(
                                        ip.url,
                                        ip.submit_index,
                                        ip.parameter_id,
                                        payload,
                                        ip.legacy_is_url_param(),
                                    )
                                    # ペア更新
                                    pair = pair2
                                    source = source2
                                    attempt_count += 1

                                    # 最終分類（refresh_attempted=True）
                                    resp2 = pair.get("response")
                                    if isinstance(resp2, dict):
                                        status_code2 = resp2.get("status") or resp2.get("status_code") or 200
                                        headers2 = resp2.get("headers") or {}
                                        body2 = resp2.get("body") or ""
                                        final_outcome = classify_token_response(
                                            status_code=int(status_code2),
                                            headers=headers2,
                                            body=body2,
                                            refresh_attempted=True,
                                        )

                                        # 6. リトライ後も STALE あるいは BLOCKED の場合、
                                        #   probe_inconclusive ノート・フラグ・Failure
                                        if final_outcome.outcome in (
                                            TokenOutcomeKind.STALE,
                                            TokenOutcomeKind.BLOCKED,
                                            TokenOutcomeKind.AUTH_EXPIRED,
                                            TokenOutcomeKind.RATE_LIMITED,
                                        ):
                                            self._record_scan_note(
                                                f"token_lifecycle:probe_inconclusive:{self.CHECK_TYPE}"
                                            )
                                            try:
                                                self.engine._probe_inconclusive = True
                                            except Exception:
                                                pass
                                            self._probe_failure("token_stale")
                                    else:
                                        # ペアが dict でない場合のフォールバック
                                        pass
                            except Exception:
                                # 例外時は握りつぶし、既存の pair のまま継続
                                pass
                        else:
                            self._record_scan_note(
                                f"token_lifecycle:probe_inconclusive:{self.CHECK_TYPE}"
                            )
                            try:
                                self.engine._probe_inconclusive = True
                            except Exception:
                                pass
                            self._probe_failure("token_stale")

                # Record once after classification so telemetry cannot change the verdict.
                if (
                    self._token_manager_enabled(TokenCarrier.FORM_URLENCODED, TokenTransport.PLAYWRIGHT)
                    and self.engine and hasattr(self.engine, "record_token_lifecycle_event")
                ):
                    try:
                        from wscan.token_lifecycle import TokenLifecycleEvent
                        final_response = pair.get("response") if isinstance(pair, dict) else None
                        final_status = None
                        final_outcome = None
                        if isinstance(final_response, dict):
                            final_status = final_response.get("status") or final_response.get("status_code")
                            final_outcome = classify_token_response(
                                status_code=int(final_status or 200),
                                headers=final_response.get("headers") or {},
                                body=final_response.get("body") or "",
                            )
                        final_request = pair.get("request") if isinstance(pair, dict) else None
                        attempt_id = (final_request or {}).get("_probe_attempt_id") if isinstance(final_request, dict) else None
                        self.engine.record_token_lifecycle_event(TokenLifecycleEvent(
                            probe_attempt_id=attempt_id if isinstance(attempt_id, str) and attempt_id else None,
                            evidence_id=None, check=self.CHECK_TYPE,
                            carrier=TokenCarrier.FORM_URLENCODED, transport=TokenTransport.PLAYWRIGHT,
                            attempt_count=attempt_count, refresh_reason=refresh_reason,
                            final_status=final_status,
                            final_lifecycle_status=final_outcome.outcome.value if final_outcome else "unknown",
                        ))
                    except Exception as exc:
                        self._record_scan_note(f"token_lifecycle_event_error:{type(exc).__name__}")

                if not getattr(getattr(self, "browser", None), "last_probe_delivered", True):
                    self._record_delivery_outcome(ip, payload)
            else:
                # Always ensure pair is defined (covers the case when PLAYWRIGHT manager is OFF)
                if refreshed_result is not None:
                    source, pair = refreshed_result
                else:
                    source, pair = await self._apply_payload(
                        ip.url,
                        ip.submit_index,
                        ip.parameter_id,
                        payload,
                        ip.legacy_is_url_param(),
                    )
                    if not getattr(getattr(self, "browser", None), "last_probe_delivered", True):
                        self._record_delivery_outcome(ip, payload)

            self._observe_token_lifecycle(ip, payload, pair)
        # 波状層横断の試行台帳へ応答メタを記録する。判定には関与せず、観測の
        # 記録のみ（例外は絶対に scan を止めない＝加算的・安全側）。
        self._record_attempt(ip, payload, source, pair)
        return source, pair

    async def dispatch(
        self,
        ip: "InjectionPoint",
        payload,
        *,
        probe_role: str = "attack",
        probe_wave: str = "standard",
        baseline_attempt_ids: tuple = (),
        control_attempt_ids: tuple = (),
        parent_attempt_id: str = "",
    ) -> "DispatchResult":
        """既存 _apply_ip をラップし typed DispatchResult を返す facade（加算）。

        挙動は _apply_ip と同一（送信・例外伝播・attempt 記録は _apply_ip に委譲）。
        ここでは追加で結果を DispatchState へ分類し、carrier/transport/legacy pair を
        typed に載せるだけ。まだ誰も必須にしない（既存 scanner は _apply_ip を使い続ける）。
        """
        from wscan.dispatch_result import DispatchResult, DispatchState
        from wscan.scanner_contract import CapabilityState

        carrier = ip.carrier
        # この scanner の CONTRACT が当該 carrier を supported と宣言していなければ送信しない。
        # page scanner（clickjacking 等）は _apply_payload を持たず、SUPPORTS_JSON_BODY だけ見て
        # いた旧版は query/form で _apply_ip→AttributeError になった。capability を正本に判定する。
        cap = self.CONTRACT.capability(carrier)
        if cap is None or cap.state != CapabilityState.SUPPORTED:
            self._unexecuted_probe(ip, "unexecutable")
            reason = (cap.reason if cap and cap.reason else "carrier capability not supported")
            param = getattr(ip, "parameter_id", "") or "(none)"
            self._record_scan_note(f"carrier_unsupported:{self.CHECK_TYPE}:{carrier.value}:{param}:{reason}")
            # attempt_ledger にも試行台帳エントリを記録（best-effort）
            ledger = getattr(getattr(self, "engine", None), "attempt_ledger", None)
            if ledger is not None:
                try:
                    from wscan.attempt_ledger import Attempt
                    ledger.record(
                        ip.stable_key_parts(),
                        self.CHECK_TYPE,
                        Attempt(payload="[unsupported]", error=True),
                    )
                except Exception:
                    pass
            return DispatchResult(state=DispatchState.UNSUPPORTED, carrier=carrier, note=reason)
        # policy gate は driver 分類より **先** に置く。driver 不在でも policy が拒否するなら
        # BLOCKED（＋state_change_skipped 記録）を優先し、UNEXECUTABLE で観測ログを落とさない。
        # BLOCKED では即 return し _apply_ip を呼ばないため、ここで skip を1回記録する
        # （record_skip 既定=True）。pass 時は may_scan が True を返し記録しないので、後続
        # _apply_ip の再評価と合わせても二重記録は起きない。
        if not self.may_scan_injection_point(ip):
            self._unexecuted_probe(ip, "blocked")
            return DispatchResult(state=DispatchState.BLOCKED, carrier=carrier)
        # capability は supported でも、facade がこの scanner でこの carrier を送信できる
        # driver を持つとは限らない（例: race_condition/stored_xss は FORM supported だが
        # 標準 _apply_payload を持たず _apply_ip が AttributeError／nosql は JSON supported だが
        # SUPPORTS_JSON_BODY=False で base json 経路が無い）。crash させず UNEXECUTABLE で
        # 明示する（各 scanner の _dispatch_send adapter 追加＝driver 化は）。
        if not self._dispatch_driver_available(ip):
            self._unexecuted_probe(ip, "unexecutable")
            return DispatchResult(
                state=DispatchState.UNEXECUTABLE,
                carrier=carrier,
                note="facade に互換 driver 無し（独自 transport の _dispatch_send 化）",
            )

        # 送信・例外伝播・attempt 記録は _dispatch_send（既定は _apply_ip）へ委譲する。
        try:
            source, pair = await self._dispatch_send(
                ip,
                payload,
                probe_role=probe_role,
                probe_wave=probe_wave,
                baseline_attempt_ids=baseline_attempt_ids,
                control_attempt_ids=control_attempt_ids,
                parent_attempt_id=parent_attempt_id,
            )
        except TypeError:
            source, pair = await self._dispatch_send(ip, payload)
        return self._finalize_dispatch(carrier, source, pair)

    def _dispatch_driver_available(self, ip: "InjectionPoint") -> bool:
        """facade がこの scanner でこの carrier を送信できる driver を持つか（純粋判定）。

        - `_dispatch_send` を override していれば custom driver あり（DOMXSSScanner 等）。
        - json_body は base 経路が SUPPORTS_JSON_BODY に依存する。
        - form/url_param は標準 `_apply_payload` の実装が必要（page scanner は持たない）。
        """
        # 独自 _dispatch_send / 独自 _apply_ip を持つなら custom driver あり。
        if type(self)._dispatch_send is not BaseScanner._dispatch_send:
            return True
        if type(self)._apply_ip is not BaseScanner._apply_ip:
            return True
        # 標準 _apply_ip 経由: json は base 経路（SUPPORTS_JSON_BODY）、form/url_param は
        # 標準 _apply_payload の実装が必要。
        if ip.location == "json_body":
            return bool(self.SUPPORTS_JSON_BODY)
        if ip.location == "xml_body":
            return bool(self.SUPPORTS_XML_BODY)
        return callable(getattr(self, "_apply_payload", None))

    async def _dispatch_send(self, ip: "InjectionPoint", payload, **kwargs) -> tuple[str, dict]:
        """dispatch facade の送信プリミティブ（既定は標準 _apply_ip）。

        独自 transport の scanner（DOMXSSScanner 等・_apply_payload のシグネチャが標準と
        異なり _apply_ip を通らない）はこのメソッドだけ override すれば、gate/capability/
        分類は base の dispatch() を共有できる。
        """
        return await self._apply_ip(ip, payload, **kwargs)

    def _finalize_dispatch(self, carrier, source: str, pair: dict) -> "DispatchResult":
        """(source, pair) を DispatchResult へ分類する共通ヘルパ（純粋）。

        独自 transport を持つ scanner（DOMXSSScanner 等）の dispatch override も、送信後は
        これを使って分類を統一する。
        """
        from wscan.dispatch_result import (
            DispatchResult,
            DispatchState,
            transport_hint_for,
        )

        if pair:
            return DispatchResult(
                state=DispatchState.SENT,
                carrier=carrier,
                source=source,
                pair=pair,
                transport=transport_hint_for(carrier),
            )
        # 現状の legacy pair だけでは unexecutable と transport failure を区別できない。
        return DispatchResult(
            state=DispatchState.TRANSPORT_ERROR,
            carrier=carrier,
            source=source,
            pair=pair,
            transport=transport_hint_for(carrier),
            note="empty result after gates (json unexecutable/transport 未区別)",
        )

    def _record_attempt(self, ip: "InjectionPoint", payload, source: str, pair: dict) -> None:
        """送信指紋を保存し、観測用の応答メタを台帳へ蓄積する（best-effort）。"""
        engine = getattr(self, "engine", None)
        checkpoint = getattr(engine, "checkpoint", None)
        if checkpoint is not None and getattr(engine, "enable_checkpoint", True):
            try:
                from wscan.engine import _FIELD_PAYLOAD_STAGE
                route = _FIELD_PAYLOAD_STAGE.get() or "baseline"
                checkpoint.record_payload_fingerprint_ip(ip, self.CHECK_TYPE, payload, route)
            except Exception:
                # 指紋保存不能は complete 判定に反映され、後続 resume が fail closed になる。
                pass
        ledger = getattr(engine, "attempt_ledger", None)
        if ledger is None:
            return
        try:
            from wscan.attempt_ledger import attempt_from_pair
            ledger.record(
                ip.stable_key_parts(),
                self.CHECK_TYPE,
                attempt_from_pair(payload, source, pair),
            )
        except Exception:
            # 観測の記録失敗で本来のスキャンを壊さない。
            pass

    def _record_form_url_attempt(
        self,
        url: str,
        form_index: int,
        field_name: str,
        is_url_param: bool,
        payload,
        source: str,
        pair: dict,
    ) -> None:
        """`_apply_ip` を経由しない form/URL 直送（DOMXSS・equivalence probe 等）でも
        試行台帳へ記録するためのヘルパー。座標から注入点キーを組み立てて `_record_attempt`
        へ委譲し、adaptive が受け取る履歴の欠落を防ぐ（best-effort）。"""
        try:
            from wscan.injection_point import InjectionPoint
            ip = (
                InjectionPoint.for_url_param(url, field_name)
                if is_url_param
                else InjectionPoint.for_form(url, field_name, form_index)
            )
            self._record_attempt(ip, payload, source, pair)
        except Exception:
            pass

    def _verify_injection_point(
        self,
        finding: "Finding",
        is_url_param: bool,
    ) -> Optional[InjectionPoint]:
        """verify の再送に使う注入点を復元する。

        非空の provenance は全 location で優先し、壊れていれば再送不能として None を返す。
        location が空の旧 Finding だけ、従来の URL クエリ推測へ fallback する。
        """
        try:
            ip = injection_point_from_finding(finding)
        except ProvenanceError:
            return None
        if ip is not None and ip.location == "json_body":
            templates = getattr(self.engine, "injection_templates", {}) or {}
            if not ip.template_id or ip.template_id not in templates:
                # 登録テンプレ不在＝replay 不能（resume で nonce 変化/cap 到達により
                # 再生成されなかった等）。呼び出し側(_verify_one)が「検証リクエスト失敗」と
                # 同じく terminal な assumed へ倒せるよう probe 失敗を記録する（None のままだと
                # 汎用フォールバックへ落ち unreproduced に誤格下げされる。）。
                try:
                    self.engine._json_probe_failed = True
                except Exception:
                    pass
                return None
        if ip is not None:
            return ip
        if is_url_param:
            return InjectionPoint.for_url_param(finding.url, finding.field_name)
        return InjectionPoint.for_form(finding.url, finding.field_name, 0)

    async def scan_page(self, url: str) -> list[Finding]:
        """
        Optional page-level check called once per URL, before per-field scanning.
        Override in scanners that inspect HTTP headers, cookies, or page structure
        (e.g. Clickjacking, Session, CSRF) rather than injecting payloads into fields.
        Default: returns empty list (no-op).
        """
        return []

    async def verify_finding(self, finding: Finding) -> Optional[bool]:
        """
        Scanner-specific reproduction check.

        Return True/False when the scanner can verify the finding, or None to
        let the engine use its generic fallback.
        """
        return None

    @property
    def sleep_factor(self) -> float:
        """Scaling factor for sleep durations (0.5 in CTF mode, 1.0 otherwise)."""
        return getattr(self.engine, "sleep_factor", 1.0)

    def auth_headers_for_url(
        self,
        url: str,
        extra: Optional[dict] = None,
        *,
        include_cookie: bool = True,
    ) -> dict:
        """Return engine authentication headers scoped to a request URL.

        Lightweight scanner test doubles created before URL-scoped headers do
        not expose ``headers_for_url``.  Keep those compatible while ensuring
        the real ScanEngine always reaches its URL-aware helper.
        """
        auth_headers = getattr(self.engine, "auth_headers", None)
        if not callable(auth_headers):
            return dict(extra or {})
        if hasattr(self.engine, "headers_for_url"):
            return auth_headers(
                extra,
                include_cookie=include_cookie,
                url=url,
            )
        return auth_headers(extra, include_cookie=include_cookie)

    # ── 検査値カタログ ──────────────────────────────────────────────
    def _catalog(self) -> Optional[dict]:
        """開始時に固定した検査値の写し。選んでいなければ None。"""
        snapshot = getattr(getattr(self, "engine", None), "payload_catalog_snapshot", None)
        return snapshot if isinstance(snapshot, dict) else None

    def _catalog_mark(self, payload) -> Optional[dict]:
        return payload_catalog.provenance(self._catalog(), self.CHECK_TYPE, payload)

    def _stops_wave(self, payload, findings: list) -> bool:
        """この検出で列を打ち切ってよいか。利用者の値だけの検出では内蔵の後段を省かない。"""
        if self._catalog_mark(payload) is None:
            return True
        findings[:] = [f for f in findings if f is not None]  # 重複(None)も打ち切りの根拠にしない
        return False

    @staticmethod
    def _builtin_findings(findings: list) -> list:
        """後段を省く根拠になる検出（利用者の値による未確証を除く）。"""
        return [f for f in findings
                if "payload_catalog" not in (getattr(f, "evidence_details", None) or {})]

    async def log_payload_test(
        self, field_name: str, payload: str, check_type: str, url: str = "",
        payload_fingerprint: str = "",
    ) -> None:
        """Record a tested payload to the audit log and (if present) the dashboard.

        Monitor-independent: writes to ``engine.request_logger`` so
        ``payloads.jsonl`` is produced even in ``--no-monitor`` / batch runs
        (where ``monitor`` is ``None``), then emits the live dashboard event
        only when a monitor is attached. The file write happens here — not in
        ``MonitorServer.emit_payload_test`` — so it is never skipped just
        because the dashboard is absent, and not duplicated when present.
        """
        # operator が停止(abort)を要求していたら、次の payload 投入前にここで中断する。
        # 全注入系 scanner が payload 投入直前に必ずこの helper を通す不変条件を利用し、
        # 1 payload 単位で abort を反映する（フィールド完了まで待たない即時停止）。
        # controller は attack 実行中のみ True を返す（検証フェーズは stop() 済みで無効）。
        controller = getattr(getattr(self, "engine", None), "controller", None)
        if controller is not None and controller.abort_requested():
            from wscan.intervention import AbortScan
            raise AbortScan("Scan aborted by operator")
        self._check_phase_action_fence(
            action_label=f"payload:{check_type}",
            url=url,
            side_effect_class="non_destructive",
            persist_intent=False,
        )
        # engine/monitor が未配線でも壊れないようにする（baseline/verify などの再投入で
        # この helper を広く呼ぶため、stub 構築されたスキャナでも安全に no-op になる）。
        logger = getattr(getattr(self, "engine", None), "request_logger", None)
        if logger is not None:
            logger.log_payload(field_name, payload, check_type, url, payload_fingerprint=payload_fingerprint)
        monitor = getattr(self, "monitor", None)
        if monitor:
            await monitor.emit_payload_test(field_name, payload, check_type, url)

    def _candidate_snapshot(self, ip, phase: str) -> tuple[bool, list[str] | None]:
        engine = getattr(self, "engine", None)
        checkpoint = getattr(engine, "checkpoint", None)
        if ip is None or checkpoint is None or not getattr(engine, "enable_checkpoint", True):
            return False, None
        from wscan.engine import _FIELD_CANDIDATE_PHASES_SEEN
        try:
            exists, candidates = checkpoint.get_candidate_snapshot_ip(ip, self.CHECK_TYPE, phase)
        except Exception as exc:
            raise CandidateSnapshotError(str(exc)) from exc
        seen = _FIELD_CANDIDATE_PHASES_SEEN.get()
        if seen is not None:
            seen.add((checkpoint._candidate_unit_key(ip, self.CHECK_TYPE), phase))
        return exists, candidates

    def _save_candidate_snapshot(
        self, ip, phase: str, candidates: list[str], source: str,
    ) -> list[str]:
        engine = getattr(self, "engine", None)
        checkpoint = getattr(engine, "checkpoint", None)
        if ip is None or checkpoint is None or not getattr(engine, "enable_checkpoint", True):
            return candidates
        try:
            saved = checkpoint.save_candidate_snapshot_ip(
                ip, self.CHECK_TYPE, phase, candidates, source
            )
        except Exception as exc:
            raise CandidateSnapshotError(str(exc)) from exc
        save = getattr(engine, "_save_checkpoint", None)
        if not callable(save) or save() is not True:
            raise CandidateSnapshotError("checkpoint_candidate_snapshot_save_failed")
        from wscan.engine import _FIELD_CANDIDATE_PHASES_SEEN
        seen = _FIELD_CANDIDATE_PHASES_SEEN.get()
        if seen is not None:
            seen.add((checkpoint._candidate_unit_key(ip, self.CHECK_TYPE), phase))
        return saved

    # フォーム／URL パラメータの単位（engine._scan_field）で、何かを送る前に get_payloads を
    # 呼ぶ scanner は True。JSON / XML の単位はこの経路を通らないため対象外
    # （XSS の JSON 反射検査は get_payloads より前に基準値を送る）。
    GENERATES_BEFORE_SEND = False

    def _commit_send_marker(self, ip) -> None:
        """生成が終わり、これから送る時点で未完の送信記録を保存する。"""
        from wscan.engine import _DEFERRED_SEND_MARKER
        if ip is None or not _DEFERRED_SEND_MARKER.get():
            return
        controller = getattr(self.engine, "controller", None)
        if controller is not None and controller.stop_requested():
            from wscan.intervention import AbortScan
            raise AbortScan("scan stopping")
        if (self.engine.checkpoint.begin_payload_fingerprints_ip(ip, self.CHECK_TYPE)
                and self.engine._save_checkpoint()):
            return
        errors = getattr(self.engine, "wave_errors", None)
        if isinstance(errors, list):
            errors.append(f"baseline_llm_recovery_blocked:{self.CHECK_TYPE}:checkpoint_write")
        raise BaselineRecoveryBlocked("probe blocked because its send marker was not durable")

    async def get_payloads(
        self,
        field_name: str,
        url: str,
        ip: "Optional[InjectionPoint]" = None,
    ) -> list[str]:
        payloads = await self._build_payloads(field_name, url, ip)
        self._commit_send_marker(ip)
        return payloads

    async def _build_payloads(
        self,
        field_name: str,
        url: str,
        ip: "Optional[InjectionPoint]",
    ) -> list[str]:
        """Get payloads for this scanner's check type, sorted by learning data.

        ``ip`` を渡すと、その (注入点, check) の試行台帳（過去 payload→応答メタ）を
        baseline 生成プロンプトへ供給する。未指定なら従来どおり履歴なし。
        """
        # Check per-task ContextVar override first (set by engine for parallel isolation),
        # fall back to the engine-level custom_payloads dict.
        from wscan.engine import _FIELD_PAYLOAD_OVERRIDES
        _overrides = _FIELD_PAYLOAD_OVERRIDES.get()
        _custom = (
            _overrides.get(self.CHECK_TYPE)
            if _overrides
            else self.engine.custom_payloads.get(self.CHECK_TYPE)
        )
        from wscan.engine import _FIELD_PAYLOAD_STAGE, _PAYLOAD_CATALOG_OFF
        phase = _FIELD_PAYLOAD_STAGE.get() or "baseline"
        # 利用者が選んだ検査値は baseline の列だけに効かせる（適応段・手動送信は対象外）。
        snapshot = self._catalog()
        group = (snapshot["sets"].get(self.CHECK_TYPE)
                 if snapshot and phase == "baseline" and not _PAYLOAD_CATALOG_OFF.get() else None)
        replace = group is not None and group["mode"] == "replace"
        checkpoint = getattr(self.engine, "checkpoint", None)
        recovering_baseline = bool(
            ip is not None
            and checkpoint is not None
            and phase == "baseline"
            and checkpoint.is_baseline_unrecovered_ip(ip, self.CHECK_TYPE)
        )
        recovery_fingerprints: set[str] | None = None
        if recovering_baseline:
            complete, recovery_fingerprints, reason = checkpoint.get_payload_fingerprints_ip(
                ip, self.CHECK_TYPE
            )
            if not complete:
                from wscan.payload_gen import _baseline_completion_status
                _baseline_completion_status.set("transient")
                errors = getattr(self.engine, "wave_errors", None)
                if isinstance(errors, list):
                    errors.append(f"baseline_llm_recovery_blocked:{self.CHECK_TYPE}:{reason}")
                raise BaselineRecoveryBlocked(
                    "baseline recovery blocked: sent-payload history is incomplete"
                )

        def _exclude_payloads_sent_on_any_route(candidates: list[str]) -> list[str]:
            if phase != "adaptive" or ip is None or checkpoint is None:
                return candidates
            if not checkpoint.has_payload_fingerprint_record_ip(ip, self.CHECK_TYPE):
                return candidates
            complete, sent_fingerprints, reason = checkpoint.get_payload_fingerprints_ip(
                ip, self.CHECK_TYPE, "baseline"
            )
            if not complete:
                errors = getattr(self.engine, "wave_errors", None)
                if isinstance(errors, list):
                    errors.append(
                        f"baseline_llm_recovery_blocked:{self.CHECK_TYPE}:adaptive_dedup_{reason}"
                    )
                raise BaselineRecoveryBlocked(
                    "adaptive dispatch blocked because sent-payload history is incomplete"
                )
            from wscan.attempt_ledger import untried_payloads
            unit_key = checkpoint._candidate_unit_key(ip, self.CHECK_TYPE)
            return untried_payloads(candidates, sent_fingerprints, unit_key, self.CHECK_TYPE)

        found, saved = self._candidate_snapshot(ip, phase)
        if found and not recovering_baseline:
            return _exclude_payloads_sent_on_any_route(saved or [])
        # 試行台帳から当該注入点の履歴を取り出し、生成へ戻す（evaluator-optimizer）。
        attempt_history = None
        if ip is not None:
            ledger = getattr(getattr(self, "engine", None), "attempt_ledger", None)
            if ledger is not None:
                try:
                    attempt_history = ledger.history(ip.stable_key_parts(), self.CHECK_TYPE)
                except Exception:
                    attempt_history = None

        # 学習済み成功率サマリを生成プロンプトへ供給（既存 learning データの再利用）。
        # learner/domain は下の並べ替えでも使うため先に解決する。
        learner = getattr(self.engine, "payload_learner", None)
        _learning_on = bool(learner) and getattr(self.engine, "enable_payload_learning", True)
        _domain = None
        learning_summary_provider = None
        if _learning_on:
            from wscan.payload_learning import origin_key
            # 学習の鍵は **いま注入している url の origin（scheme://host[:port]）**（primary
            # target_url ではない）。マルチオリジンスキャン（engine.target_urls）では origin
            # ごとに分離しないと、origin B の payload（B 固有のトークン/コールバック含む）が
            # origin A のプロンプト＝クラウド LLM 送信へ混入し、統計も誤ターゲットを誘導する。
            # host だけだと同一ホスト別 scheme/port（http://a:3000 と :4000、http と https）を
            # 取り違える。origin_key は userinfo を除外し、記録側（engine._record_finding）と
            # 同一キーを使う。
            _domain = origin_key(url)

            # 要約構築は **LLM 生成パスに入った時だけ** generate 内で遅延実行する。
            # custom payloads 指定 / provider=none / template 無し / LLM 不在では generate は
            # サマリを使わず即 return するため、その場合に全 field で学習履歴を走査する無駄を避ける。
            def _build_learning_summary(_learner=learner, _check=self.CHECK_TYPE, _dom=_domain):
                from wscan.payload_learning import format_learning_for_prompt
                # このターゲット（_dom）の学習だけを使う（include_global=False）。理由は2つ:
                # (1) global 集計は「別ターゲットの成功 payload」も注入してしまう。target A の
                #     コールバック URL/トークンを含む payload が global に記録され、target B の
                #     プロンプト＝クラウド LLM 送信へ混入する情報漏洩になる（従来、学習は
                #     並べ替えのみで注入しなかった）。ドメイン限定なら他ターゲットへ漏れない。
                # (2) domain バケツ単体は record が各観測を書くので正確な per-target カウント
                #     （二重計上なし）。global を混ぜると加算で二重計上になる。
                # _dom が無い（hostname 無し）ときは domain バケツ空＝サマリ無し（安全側）。
                if not _dom:
                    return None
                rows = _learner.stats(_check, domain=_dom, include_global=False)
                return format_learning_for_prompt(rows) or None

            learning_summary_provider = _build_learning_summary

        # 置き換える列は作らない（使わない LLM 呼び出しをしない）。
        payloads = [] if replace else await self.payload_gen.generate(
            check_type=self.CHECK_TYPE,
            field_name=field_name,
            url=url,
            custom_payloads=_custom,
            attempt_history=attempt_history,
            learning_summary_provider=learning_summary_provider,
        )
        if recovering_baseline:
            assert recovery_fingerprints is not None
            from wscan.attempt_ledger import untried_payloads
            unit_key = checkpoint._candidate_unit_key(ip, self.CHECK_TYPE)
            payloads = untried_payloads(
                payloads, recovery_fingerprints, unit_key, self.CHECK_TYPE
            )
            if not checkpoint.mark_payload_fingerprints_incomplete_ip(ip, self.CHECK_TYPE):
                from wscan.payload_gen import _baseline_completion_status
                _baseline_completion_status.set("transient")
                errors = getattr(self.engine, "wave_errors", None)
                if isinstance(errors, list):
                    errors.append(f"baseline_llm_recovery_blocked:{self.CHECK_TYPE}:fingerprints_invalid")
                raise BaselineRecoveryBlocked("baseline recovery blocked: sent-payload history is invalid")
            save = getattr(self.engine, "_save_checkpoint", None)
            if not callable(save) or save() is not True:
                from wscan.payload_gen import _baseline_completion_status
                _baseline_completion_status.set("transient")
                errors = getattr(self.engine, "wave_errors", None)
                if isinstance(errors, list):
                    errors.append(f"baseline_llm_recovery_blocked:{self.CHECK_TYPE}:checkpoint_write")
                raise BaselineRecoveryBlocked("baseline recovery blocked: checkpoint could not be saved")
        # A-3 / ⑩: re-order by historical success rate (domain-aware)
        if _learning_on:
            payloads = learner.sort_payloads(self.CHECK_TYPE, payloads, domain=_domain)
        payloads = _exclude_payloads_sent_on_any_route(payloads)
        # Fast mode: cap payload count (highest-priority payloads are already first)
        cap = getattr(self.engine, "max_payloads", 0)
        if group is not None:
            def _unsent(values: list[str]) -> list[str]:
                if recovery_fingerprints is None:
                    return values
                from wscan.attempt_ledger import untried_payloads
                return untried_payloads(
                    values, recovery_fingerprints,
                    checkpoint._candidate_unit_key(ip, self.CHECK_TYPE), self.CHECK_TYPE)

            payloads, omitted = payload_catalog.merge_selection(
                payloads, group, point=ip, contract=type(self).CONTRACT, cap=cap, unsent=_unsent)
            for reason, count in omitted.items():
                self._record_scan_note(f"payload_catalog_omitted:{self.CHECK_TYPE}:{reason}:{count}")
            if replace and not payloads and not recovering_baseline:
                self._record_scan_note(f"payload_catalog_no_value:{self.CHECK_TYPE}")
        elif cap > 0:
            payloads = payloads[:cap]
        return self._save_candidate_snapshot(
            ip,
            phase,
            payloads,
            "payload_catalog" if group is not None
            else "plan_override" if _custom else "payload_generator",
        )

    def check_response_for_patterns(self, body: str, patterns: list[str]) -> Optional[str]:
        """Check response body for any of the given regex patterns."""
        for pattern in patterns:
            match = re.search(pattern, body, re.IGNORECASE | re.DOTALL)
            if match:
                return output_masks.clip(match.group(0), 200)
        return None

    def response_time_exceeded(self, pair: dict, threshold: float = 3.0) -> bool:
        """Check if response time suggests a time-based injection."""
        elapsed = self.response_elapsed(pair)
        return elapsed is not None and elapsed >= threshold

    def response_elapsed(self, pair: dict) -> Optional[float]:
        """応答の所要時間(秒)を返す。計測できなければ None。"""
        req = pair.get("request", {}) or {}
        resp = pair.get("response", {}) or {}
        req_ts = req.get("timestamp", 0)
        resp_ts = resp.get("timestamp", 0)
        if req_ts and resp_ts:
            return resp_ts - req_ts
        return None

    def _should_route_to_api_get(self, ip: Optional[InjectionPoint]) -> bool:
        """SPA 由来の same-origin API GET 注入点を HTTP 経路へルーティングすべきか判定する。"""
        if ip is None:
            return False
        engine = getattr(self, "engine", None)
        if engine is None:
            return False
        from wscan import session_guard
        from wscan.engine import _effective_synced_token
        synced_token = _effective_synced_token(engine)
        return session_guard.should_route_to_api_get(
            ip,
            synced_token=synced_token,
            engine=engine,
        )

    async def _apply_api_get_payload(
        self,
        ip: InjectionPoint,
        payload: Any,
    ) -> tuple[str, dict]:
        """SPA 由来の same-origin API GET 注入点へトークン認証ヘッダ付き HTTP リクエストを送信する。"""
        from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
        import httpx
        from wscan import session_guard

        try:
            parsed = urlparse(ip.url)
            params = parse_qs(parsed.query, keep_blank_values=True)
            params[ip.parameter_id] = [str(payload) if payload is not None else ""]
            new_query = urlencode({k: v[0] for k, v in params.items()})
            probe_url = urlunparse(parsed._replace(query=new_query))

            api_owner, api_lid = self._check_phase_action_fence(
                action_label="api_get",
                url=probe_url,
                side_effect_class="non_destructive",
                persist_intent=True,
            )

            headers = self.auth_headers_for_url(probe_url)
            kwargs = {
                "timeout": getattr(self.engine, "timeout", 15),
                "follow_redirects": True,
                "headers": headers,
            }
            if hasattr(self.engine, "httpx_client_kwargs"):
                kwargs = self.engine.httpx_client_kwargs(**kwargs)
            elif getattr(self.engine, "proxy", ""):
                kwargs["proxy"] = self.engine.proxy

            # Enforce active phase/controller fence on every wire hop (initial + redirects).
            async def _check_api_get_hop_fence(req) -> None:
                self._check_phase_action_fence(
                    action_label="api_get_hop",
                    url=str(getattr(req, "url", probe_url)),
                    side_effect_class="non_destructive",
                    persist_intent=False,
                )

            existing_hooks = dict(kwargs.get("event_hooks") or {})
            req_hooks = list(existing_hooks.get("request") or ())
            req_hooks.insert(0, _check_api_get_hop_fence)
            existing_hooks["request"] = req_hooks
            kwargs["event_hooks"] = existing_hooks

            request_timestamp = time.time()
            try:
                async with httpx.AsyncClient(**kwargs) as client:
                    response = await client.request("GET", probe_url, headers=headers)
                    self._record_probe_status(response)
            except BaseException:
                if api_owner is not None:
                    from wscan import phase_contract as pc
                    api_owner.settle_action(api_lid, outcome=pc.WorkState.UNKNOWN, reason_code="api_get_interrupted")
                raise
            if api_owner is not None:
                from wscan import phase_contract as pc
                api_owner.settle_action(api_lid, outcome=pc.WorkState.COMPLETE, reason_code="response_observed")
            response_timestamp = time.time()

            safe_headers = _mask_credential_headers(headers)
            resp_headers = _mask_credential_headers(dict(response.headers))
            pair = {
                "request": {
                    "url": probe_url,
                    "method": "GET",
                    "headers": safe_headers,
                    "timestamp": request_timestamp,
                },
                "response": {
                    "url": str(response.url),
                    "status": response.status_code,
                    "headers": resp_headers,
                    "body": response.text,
                    "timestamp": response_timestamp,
                },
            }
            owner, attempt = response.request.extensions.get("vulix_probe_submission", (None, None))
            bound = response.request.extensions.get("vulix_probe_context")
            if owner is getattr(self.engine, "request_logger", None) and bound is not None:
                pair["request"].update(
                    _probe_attempt_id=attempt,
                    _probe_context=bound[0],
                    _probe_request=bound[1],
                )
            if response.history:
                pair["response"]["redirect_status"] = response.history[0].status_code

            if session_guard.looks_logged_out(
                status=response.status_code,
                final_url=str(response.url),
                body=response.text,
                login_url=getattr(self.engine, "login_url", ""),
                logged_in_marker=getattr(self.engine, "logged_in_marker", ""),
            ) and (response.status_code != 401 or await self._probe_session_valid(pair) is not True):
                if hasattr(self.engine, "_api_auth_failed"):
                    self.engine._api_auth_failed = True
                if hasattr(self.engine, "clear_synced_token"):
                    self.engine.clear_synced_token()

            return response.text, pair
        except Exception as exc:
            self._probe_failure(self._probe_exception_outcome(exc))
            self._record_scan_note(
                f"transport_error:{self.CHECK_TYPE}:{type(exc).__name__}"
            )
            return "", {}

    async def _apply_json_payload(
        self,
        ip: InjectionPoint,
        payload,
    ) -> tuple[str, dict]:
        """JSON body 注入点へ payload を送信し、応答本文と通信記録を返す。"""
        template = (
            getattr(self.engine, "injection_templates", {}) or {}
        ).get(ip.template_id)
        if not isinstance(template, dict):
            # テンプレ不在＝送信不能。呼び出し側が「送れなかった」を陰性(完了/unreproduced)と
            # 誤記録しないよう probe 失敗を記録する（scan は既に template 実在も別途確認・
            # 冪等。verify の汎用フォールバックはこの flag で assumed に倒す。）。
            try:
                self.engine._json_probe_failed = True
            except Exception:
                pass
            self._record_scan_note(f"unexecutable_template:{self.CHECK_TYPE}")
            return "", {}

        try:
            url = template.get("url") or ip.url
            method = (template.get("method") or ip.method or "POST").upper()
            normal_body = template.get("json_body")
            if runtime := getattr(self.engine, "test_value_runtime", None):
                normal_body = runtime.json_body(normal_body, ip)
            body = pointer_set_copy(
                normal_body,
                ip.parameter_id,
                payload,
            )
            content_type = template.get("content_type") or "application/json"
            headers = self.auth_headers_for_url(
                url,
                {"Content-Type": content_type},
            )
            headers = merge_template_headers(
                headers,
                template.get("headers") or {},
            )
            # idempotency キーはプローブ毎に fresh 値へ（B2-2）。捕捉値を連投すると冪等
            # API がキャッシュ応答を返し SQLi payload が実行されず偽陰性になる。
            headers = refresh_idempotency_headers(headers)
            kwargs = {
                "timeout": getattr(self.engine, "timeout", 15),
                "follow_redirects": True,
                "headers": headers,
            }
            if hasattr(self.engine, "httpx_client_kwargs"):
                kwargs = self.engine.httpx_client_kwargs(**kwargs)
            elif getattr(self.engine, "proxy", ""):
                kwargs["proxy"] = self.engine.proxy
        except Exception as exc:
            self._probe_failure(self._probe_exception_outcome(exc))
            self._record_scan_note(
                f"transport_error:{self.CHECK_TYPE}:{type(exc).__name__}"
            )
            return "", {}

        # 監査ログ(payloads.jsonl / monitor)と abort 判定は**呼び出し側(scanner)が
        # _apply_ip の直前に log_payload_test で一元化**する（form/url_param の _apply_payload と同じ
        # 単層ログ）。ここで再度 log すると json 経路だけ二重記録・二重 dashboard イベントになり、
        # payloads.jsonl が送信リクエストと 1:1 対応しなくなるため、transport 側では log しない。
        # transport は**忠実**に振る舞う: source も pair も生応答を返す。検出（反射/エラー
        # 文字列/長さ差）は生本文で行う必要があり、兄弟値を先に伏せると短い共通値
        # （例 "a"/"admin"）が反射 payload やエラー文を壊して偽陰性を生む。秘匿の伏字は
        # 永続/配信の境界（record_finding=_redact_json_evidence_pair）に一元化する。
        request_timestamp = time.time()
        try:
            async with httpx.AsyncClient(**kwargs) as client:
                response, managed_body, managed_headers = await self._send_httpx_token_managed(
                    client, method, url, body, headers, "json")
                self._record_probe_status(response)
            response_timestamp = time.time()
            # 実応答を受信できた＝送信成功。呼び出し側ループはこの証拠が無いと「済み」に
            # しない（transport 失敗〈timeout/TLS/DNS/proxy〉で空振りした probe を resume
            # 恒久スキップする偽陰性を防ぐ）。ステータス不問（401/500 も送信自体は成立）。
            try:
                self.engine._json_probe_sent = True
            except Exception:
                pass
            safe_post_data, safe_headers = self._redact_managed_token_evidence(managed_body, managed_headers)
            pair = {
                "request": {
                    "url": url,
                    "method": method,
                    "headers": safe_headers,
                    "post_data": safe_post_data,
                    "timestamp": request_timestamp,
                },
                "response": {
                    "url": str(response.url),
                    "status": response.status_code,
                    "headers": {k: self._redact_refreshed_response_tokens(v, body, headers, managed_body, managed_headers) for k, v in response.headers.items()},
                    "body": self._redact_refreshed_response_tokens(
                        response.text, body, headers, managed_body, managed_headers),
                    "timestamp": response_timestamp,
                },
            }
            owner, attempt = response.request.extensions.get("vulix_probe_submission", (None, None))
            bound = response.request.extensions.get("vulix_probe_context")
            if owner is getattr(self.engine, "request_logger", None) and bound is not None:
                pair["request"].update(_probe_attempt_id=attempt, _probe_context=bound[0],
                                       _probe_request=bound[1])
            # follow_redirects=True の最終 status は redirect 先のもの。boolean-blind 判定が
            # 「redirect 経由の応答」を 2xx と誤認しないよう、最初の hop の status を残す。
            if response.history:
                pair["response"]["redirect_status"] = response.history[0].status_code
            # 実 POST の応答で認証失効を検知したらエンジンへ通知する。GET プレフライト
            # (_api_session_looks_expired) では検知できない「メソッド限定保護」エンドポイント
            # (GET=404/405, POST=401) の失効で、空 Finding を「済み」記録するのを防ぐ
            # (呼び出し側ループが未マークにして resume 対象に残す)。mass_assignment と同型。
            try:
                from wscan import session_guard
                if session_guard.looks_logged_out(
                    status=response.status_code,
                    final_url=str(response.url),
                    body=response.text,
                    login_url=getattr(self.engine, "login_url", ""),
                    logged_in_marker=getattr(self.engine, "logged_in_marker", ""),
                ) and (response.status_code != 401 or await self._probe_session_valid(pair) is not True):
                    self.engine._api_auth_failed = True
            except Exception:
                pass
            return response.text, pair
        except Exception as exc:
            self._probe_failure(self._probe_exception_outcome(exc))
            # 通信失敗（timeout/TLS/DNS/proxy 等）。baseline が通った後に個々の攻撃
            # payload が落ちたケースでも、呼び出し側が「済み」記録して attack 未実行の
            # 点を resume 恒久スキップしないよう、失敗を engine に記録する。
            try:
                self.engine._json_probe_failed = True
            except Exception:
                pass
            self._record_scan_note(
                f"transport_error:{self.CHECK_TYPE}:{type(exc).__name__}"
            )
            return "", {}

    async def _apply_xml_payload(
        self,
        ip: InjectionPoint,
        payload,
    ) -> tuple[str, dict]:
        """XML body 注入点へ payload を送信し、応答本文と通信記録を返す。"""
        template = (
            getattr(self.engine, "injection_templates", {}) or {}
        ).get(ip.template_id)
        if not isinstance(template, dict):
            try:
                self.engine._xml_probe_failed = True
            except Exception:
                pass
            self._record_scan_note(f"unexecutable_template:{self.CHECK_TYPE}")
            return "", {}

        try:
            url = template.get("url") or ip.url
            method = (template.get("method") or ip.method or "POST").upper()
            xml_raw = template.get("xml_body") or ""
            post_data = mutate_xml_payload(
                xml_raw,
                ip.parameter_id,
                payload,
            )
            content_type = template.get("content_type") or "application/xml"
            headers = self.auth_headers_for_url(
                url,
                {"Content-Type": content_type},
            )
            headers = merge_template_headers(
                headers,
                template.get("headers") or {},
            )
            headers = refresh_idempotency_headers(headers)
            kwargs = {
                "timeout": getattr(self.engine, "timeout", 15),
                "follow_redirects": True,
                "headers": headers,
            }
            if hasattr(self.engine, "httpx_client_kwargs"):
                kwargs = self.engine.httpx_client_kwargs(**kwargs)
            elif getattr(self.engine, "proxy", ""):
                kwargs["proxy"] = self.engine.proxy
        except Exception as exc:
            self._record_scan_note(
                f"transport_error:{self.CHECK_TYPE}:{type(exc).__name__}"
            )
            return "", {}

        request_timestamp = time.time()
        try:
            async with httpx.AsyncClient(**kwargs) as client:
                response, managed_body, managed_headers = await self._send_httpx_token_managed(
                    client, method, url, post_data, headers, "xml")
                self._record_probe_status(response)
            response_timestamp = time.time()
            try:
                self.engine._xml_probe_sent = True
            except Exception:
                pass
            safe_post_data, safe_headers = self._redact_managed_token_evidence(managed_body, managed_headers)
            pair = {
                "request": {
                    "url": url,
                    "method": method,
                    "headers": safe_headers,
                    "post_data": safe_post_data,
                    "timestamp": request_timestamp,
                },
                "response": {
                    "url": str(response.url),
                    "status": response.status_code,
                    "headers": {k: self._redact_refreshed_response_tokens(v, post_data, headers, managed_body, managed_headers) for k, v in response.headers.items()},
                    "body": self._redact_refreshed_response_tokens(
                        response.text, post_data, headers, managed_body, managed_headers),
                    "timestamp": response_timestamp,
                },
            }
            if response.history:
                pair["response"]["redirect_status"] = response.history[0].status_code
            try:
                from wscan import session_guard
                if session_guard.looks_logged_out(
                    status=response.status_code,
                    final_url=str(response.url),
                    body=response.text,
                    login_url=getattr(self.engine, "login_url", ""),
                    logged_in_marker=getattr(self.engine, "logged_in_marker", ""),
                ) and (response.status_code != 401 or await self._probe_session_valid(pair) is not True):
                    self.engine._api_auth_failed = True
            except Exception:
                pass
            return response.text, pair
        except Exception as exc:
            try:
                self.engine._xml_probe_failed = True
            except Exception:
                pass
            self._record_scan_note(
                f"transport_error:{self.CHECK_TYPE}:{type(exc).__name__}"
            )
            return "", {}

    async def run_equivalence_probe(
        self,
        url: str,
        form_index: int,
        field_name: str,
        is_url_param: bool,
        *,
        context: str = "sql",
        dom_index: int | None = None,
    ) -> "Optional[tuple]":
        """文字列結合の等価性プローブを 1 フィールドに対して実行する。

        ``context`` に応じたプローブ群を生成して順に投入し、応答本文から
        ``equivalence_probe.evaluate`` で注入可否を判定する。判定が陽性なら
        ``(ProbeVerdict, last_pair)`` を、そうでなければ ``None`` を返す。

        SQLi / XSS の両スキャナから再利用する共通ロジック。投入は各スキャナの
        ``_apply_payload`` に委譲するため、フォーム/URLパラメータ双方に対応する。
        """
        # 等価性 probe は _apply_ip を通らず _apply_payload へ直送するため、
        # フィールド時間ボックス超過後もそのままだと 6 発送信してしまう。gate で短絡し
        # 送信しない（truncated 記録は _field_budget_gate 内で行い当該 check の checkpoint
        # 完了化を抑止＝resume で再試行させる）。
        if self._field_budget_gate():
            return None
        # JS 制御フォーム（検出済み）への直送 probe も空振りするため短絡する
        # （_send_probe の gate に到達しない経路。note は 1 form×check 1 件のまま）。
        if self._js_form_gate_for_probe(url, field_name, form_index, is_url_param, dom_index):
            return None
        from wscan import equivalence_probe as eqp

        builders = {
            "sql": eqp.sql_probe_set,
            "html_attr": eqp.html_attr_probe_set,
            "js_string": eqp.js_string_probe_set,
        }
        builder = builders.get(context)
        if builder is None:
            return None

        unit_ip = (InjectionPoint.for_url_param(url, field_name) if is_url_param
                   else InjectionPoint.for_form(url, field_name, form_index))
        if self._step_done_on_resume(unit_ip, f"equivalence:{context}"):
            return None

        probe_set = builder()
        dom = form_index if dom_index is None else dom_index
        responses: dict[str, str] = {}
        pairs: dict[str, dict] = {}
        for probe in probe_set.probes:
            # 入口 1 回だけの gate では、最初の遅い probe 送信中に期限切れになっても
            # 残り最大 6 発を送ってしまう。各 request 送信前に再チェックし、超過後は残りを送らない
            # （送った分だけで evaluate する。判定ロジックは不変）。
            if self._field_budget_gate():
                break
            # Log probe payloads to the audit trail just like the normal scanner
            # loops, so payloads.jsonl can reproduce a verdict's matched payload.
            await self.log_payload_test(
                field_name, probe.value, f"{self.CHECK_TYPE}_equiv", url
            )
            try:
                ip_equiv = InjectionPoint.for_url_param(url, field_name) if is_url_param else None
                if is_url_param and self._should_route_to_api_get(ip_equiv):
                    source, pair = await self._apply_api_get_payload(ip_equiv, probe.value)
                else:
                    source, pair = await self._apply_payload(
                        url, dom, field_name, probe.value, is_url_param
                    )
            except Exception:
                continue
            # `_apply_ip` を通らない直送のため、ここで試行台帳へ記録する。
            self._record_form_url_attempt(
                url, form_index, field_name, is_url_param, probe.value, source, pair
            )
            pairs[probe.name] = pair or {}
            body = (pair.get("response", {}) or {}).get("body") or source or ""
            responses[probe.name] = body

        # broken-quote 対照 probe は probe 群の末尾にあり、時間ボックスで打ち切ると
        # 送信前に break しうる。対照応答が欠けたまま evaluate すると broken_collapsed=False と誤解して
        # 「対照でも弾かれる入力正規化」を脆弱と誤報（FP）する。対照が揃わなければ evaluate せず None
        # を返す（部分結果で判定しない＝当該 probe は truncated 扱いで finding を出さない）。
        if any(p.name not in responses for p in probe_set.by_role("broken")):
            return None

        verdict = eqp.evaluate(probe_set, responses)
        if verdict.injectable:
            # Attach the request/response pair of the probe that actually
            # triggered the verdict, not whichever probe happened to run last
            # (otherwise the recorded evidence points at a different payload).
            matched_pair = pairs.get(verdict.matched_probe, {})
            return verdict, matched_pair
        # 陰性のときだけ（陽性は Finding の保存前に落ちうる）
        if len(responses) == len(probe_set.probes):
            self._mark_step_done(unit_ip, f"equivalence:{context}")
        return None

    async def _evolution_probe(
        self,
        url: str,
        form_index: int,
        field_name: str,
        is_url_param: bool,
        *,
        dom_index: int | None = None,
    ) -> tuple[str, set[str], dict]:
        """文脈適応 payload 用の特殊文字生存 probe を投入する。

        個別 scanner の検知判定は呼ばず、marker 付き文字列の反射状態だけを
        観測する。失敗時は呼び出し側が従来挙動へ戻れるよう空値を返す。
        """
        # 生存 probe も browser を直叩きして _apply_ip の gate を通らないため、
        # フィールド時間ボックス超過後は送らず空観測を返す（従来の失敗時と同じ空値）。
        if self._field_budget_gate():
            return "", set(), {}
        try:
            from wscan import context_mutator

            dom = form_index if dom_index is None else dom_index
            marker = context_mutator.make_marker()
            probe = context_mutator.make_char_probe(marker)
            probe_check = f"{self.CHECK_TYPE}_evolution_probe"
            if is_url_param:
                await self.log_payload_test(field_name, probe, probe_check, url)
                ip = InjectionPoint.for_url_param(url, field_name)
                if self._should_route_to_api_get(ip):
                    source, pair = await self._apply_api_get_payload(ip, probe)
                else:
                    source, pair = await self.browser.test_url_param(url, field_name, probe)
            else:
                # navigate 失敗（timeout/HTTP エラー）時に前 scanner の残存ページへ
                # probe を送ると別フォーム/別 action へ注入し、観測を誤ったフィールドに
                # 帰属してしまう。復帰できなければ観測を諦めて空値を返す（安全側）。
                # log_payload_test は navigate 成功後・submit 直前に呼ぶ。失敗時に先に
                # 記録すると、未送信の payload が payloads.jsonl に残り監査の 1:1 対応が壊れる。
                if not await self.browser.navigate(url):
                    return "", set(), {}
                await self.log_payload_test(field_name, probe, probe_check, url)
                source, pair = await self.browser.fill_and_submit_form(
                    dom,
                    field_name,
                    probe,
                )
            response_source = (pair.get("response", {}) or {}).get("body") or source or ""
            surviving = context_mutator.surviving_chars(response_source, marker)
            context = context_mutator.detect_context(response_source, marker)
            context["marker"] = marker
            self._last_evolution_observation = (context, surviving)
            return response_source, surviving, context
        except Exception as exc:
            # probe 失敗（ナビゲーション不能・ブラウザ異常など）も観測可能にする。
            # 文脈適応は失われるが、呼び出し側は空 context で従来挙動へ戻る。
            self._note_wave_degradation("evolution_probe", exc)
            return "", set(), {}

    def _resumed_adaptive_unit(self, ip) -> bool:
        """前回すでに送信のあった単位を、再開した実行の適応段で扱っているか。"""
        from wscan.engine import _FIELD_PAYLOAD_STAGE
        engine = getattr(self, "engine", None)
        checkpoint = getattr(engine, "checkpoint", None)
        if ip is None or checkpoint is None or _FIELD_PAYLOAD_STAGE.get() != "adaptive":
            return False
        return (checkpoint._candidate_unit_key(ip, self.CHECK_TYPE)
                in getattr(engine, "_resumed_sent_units", ()))

    def has_unsent_on_resume(self, ip, queue: list) -> bool:
        """再開した単位に未送信の値が残るか（再開でなければ常に True）。

        False なら基準値も含めて何も送らない。queue は適応段の payload 列。
        """
        if not self._resumed_adaptive_unit(ip):
            return True
        if not self.USES_PAYLOAD_QUEUE:
            return False
        candidates = list(queue)
        for phase in ("evolution", "mutation"):
            candidates += self._candidate_snapshot(ip, phase)[1] or []
        return bool(self._drop_sent_on_resume(ip, candidates))

    def _drop_sent_on_resume(self, ip, payloads: list) -> list:
        """再開した単位の適応段では、この単位で送った値を送り直さない（判定は前回済み）。

        中断していない検査の送信内容は変えない。基準値は残りの判定に必要なので送る。
        """
        from wscan.attempt_ledger import untried_payloads
        if not self._resumed_adaptive_unit(ip):
            return payloads
        checkpoint = self.engine.checkpoint
        key = checkpoint._candidate_unit_key(ip, self.CHECK_TYPE)
        _, sent, _ = checkpoint.get_payload_fingerprints_ip(ip, self.CHECK_TYPE)
        return untried_payloads(payloads, sent, key, self.CHECK_TYPE)

    # 反射 probe・等価性 probe は印が毎回乱数で指紋が一致しないので、「実施した」こと自体を記録する。
    def _step_done_on_resume(self, ip, step: str) -> bool:
        return not self._drop_sent_on_resume(ip, [f"step-done:{step}"])

    def _mark_step_done(self, ip, step: str) -> None:
        """送信記録の無い単位には作らない（記録があるのに baseline が無い状態になる）。"""
        checkpoint = getattr(getattr(self, "engine", None), "checkpoint", None)
        if checkpoint is not None and checkpoint.has_payload_fingerprint_record_ip(ip, self.CHECK_TYPE):
            checkpoint.record_payload_fingerprint_ip(ip, self.CHECK_TYPE, f"step-done:{step}", "probe")

    async def evolved_payloads(
        self,
        url: str,
        form_index: int,
        field_name: str,
        is_url_param: bool,
        *,
        dom_index: int | None = None,
    ) -> list[str]:
        """追加 wave 用の決定論的 payload 候補を返す。

        ``enable_payload_evolution`` が無効、または probe/mutation が失敗した
        場合は空 list を返し、既存の検知ループを壊さない。
        """
        ip = (
            InjectionPoint.for_url_param(url, field_name)
            if is_url_param
            else InjectionPoint.for_form(
                url, field_name, form_index,
                dom_index=-1 if dom_index is None else dom_index,
            )
        )
        self._last_evolution_observation = None
        _CURRENT_EVOLUTION_OBSERVATION.set(None)
        found, saved = self._candidate_snapshot(ip, "evolution")
        if found:
            return self._drop_sent_on_resume(ip, saved or [])
        if not getattr(self.engine, "enable_payload_evolution", True):
            return []
        if self._step_done_on_resume(ip, "evolution"):
            return []
        # JS 制御フォーム（検出済み）への evolution probe（生存文字観測）も空振りする
        # ため短絡する（_send_probe の gate に到達しない直送経路）。
        if self._js_form_gate_for_probe(url, field_name, form_index, is_url_param, dom_index):
            return []
        try:
            from wscan import context_mutator

            _source, surviving, context = await self._evolution_probe(
                url,
                form_index,
                field_name,
                is_url_param,
                dom_index=dom_index,
            )
            observation = (context, surviving)
            self._last_evolution_observation = observation
            _CURRENT_EVOLUTION_OBSERVATION.set(observation)
            marker = context.get("marker") or context_mutator.make_marker()
            payloads = context_mutator.mutate(
                self.CHECK_TYPE,
                context=context,
                surviving=surviving,
                marker=marker,
            )
            cap = getattr(self.engine, "max_payloads", 0)
            if cap and cap > 0:
                payloads = payloads[:cap]
            saved = self._save_candidate_snapshot(ip, "evolution", payloads, "context_mutator")
            self._mark_step_done(ip, "evolution")
            return self._drop_sent_on_resume(ip, saved)
        except CandidateSnapshotError:
            raise
        except Exception as exc:
            self._note_wave_degradation("evolution", exc)
            return []

    async def mutated_payloads(
        self, field_name: str, url: str, seeds: list[str], *, ip=None,
    ) -> list[str]:
        """ペイロード変異（mutation）wave の候補を返す。

        標準掃射・evolution で未検出のとき、シード payload を起点にバイパス変種へ
        「変化」させた候補を投入するためのもの。LLM 非依存
        （:mod:`wscan.payload_mutator`）を常に、LLM 版
        （:meth:`wscan.adaptive_payload.AdaptivePayloadEngine.mutate_payload`）を
        adaptive 有効時に併用する。フラグ無効・失敗時は空 list（従来挙動）。

        max_payloads のキャップは「標準掃射」の絞り込み用なので、mutation wave には
        そのまま適用しない（blind 系がキャップ順で漏れるのを補うのが目的のため）。
        """
        found, saved = self._candidate_snapshot(ip, "mutation")
        if found:
            return self._drop_sent_on_resume(ip, saved or [])
        if not getattr(self.engine, "enable_payload_mutation", True):
            return []
        # 利用者の値から作る変種は印が付かず確証になるので、種にしない。
        seeds = [seed for seed in (seeds or []) if self._catalog_mark(seed) is None]
        out: list[str] = []
        # ① LLM 非依存の決定論的変異
        try:
            from wscan import payload_mutator
            out.extend(payload_mutator.mutation_payloads(self.CHECK_TYPE, seeds))
        except Exception as exc:
            out = []
            self._note_wave_degradation("mutation", exc)
        # ② LLM 変異（プロバイダ有効時のみ・任意）
        try:
            if getattr(self.engine, "adaptive_enabled", False):
                engine = getattr(self.engine, "adaptive_engine", None)
                if engine is not None:
                    llm_variants = await engine.mutate_payload(
                        self.CHECK_TYPE, list(seeds or []),
                        field_name=field_name, url=url,
                    )
                    out.extend(llm_variants or [])
        except Exception:
            pass
        # 重複除去（順序保持）
        seen: set[str] = set()
        deduped: list[str] = []
        for p in out:
            if p and p not in seen:
                seen.add(p)
                deduped.append(p)
        return self._drop_sent_on_resume(ip, self._save_candidate_snapshot(
            ip, "mutation", deduped, "payload_mutator"))

    def current_page_pair(self, url: str) -> dict:
        """
        Return the captured request/response for the page under test.

        Page-level scanners run after navigation, when the browser may already
        have loaded scripts, stylesheets, or images.  Falling back to the latest
        network pair can make header/cookie findings describe an asset instead
        of the document URL.

        ``--concurrency>1`` では各 worker が私的 ``NetworkCapture`` を持つため、__init__ 捕捉の
        メイン ``self.browser`` ではなく **呼び出し時の worker-aware** ``self.engine.browser`` から
        network を解決する。serial 時は engine.browser がメインを返すため挙動不変。
        """
        browser = getattr(self.engine, "browser", None) or getattr(self, "browser", None)
        network = getattr(browser, "network", None)
        if not network:
            return {}
        latest_for_url = getattr(network, "latest_for_url", None)
        if latest_for_url:
            return latest_for_url(url, match_query=False) or {}
        return network.latest() or {}

    @staticmethod
    def _followable_redirect(src_url: str, dst_url: str) -> bool:
        """redirect を追従してよいか（same-host のみ・http→https の canonical upgrade は許可）。

        別ホストへの redirect は追従しない（初期 URL にしかスコープされない認証ヘッダ/Cookie が
        別 origin へ漏れる）。同一ホストなら:
          - 同一スキーム: 既定ポート（80/443）と明示ポートを同一視して追従（P2d：http://h →
            http://h:80 の canonical redirect を cross-origin 誤判定しない）。
          - スキーム差: http→https の **canonical upgrade（既定ポート 80→443）のみ**許可（攻撃対象が
            canonical HTTPS へ 301 する通常ケース）。非既定ポート（http://h:8080 → https://h:8443）は
            同一ホストでも別サービスの可能性があり、scoped auth を別 origin へ晒しうるため追従しない。
            https→http のダウングレードも追従しない。
        """
        from urllib.parse import urlparse
        s, d = urlparse(src_url), urlparse(dst_url)
        s_host = (s.hostname or "").lower()
        d_host = (d.hostname or "").lower()
        if not d_host or s_host != d_host:
            return False
        s_scheme = (s.scheme or "").lower()
        d_scheme = (d.scheme or "").lower()
        default = {"http": 80, "https": 443}
        if s_scheme == d_scheme:
            s_port = s.port if s.port is not None else default.get(s_scheme)
            d_port = d.port if d.port is not None else default.get(d_scheme)
            return s_port == d_port
        if s_scheme == "http" and d_scheme == "https":
            # 既定ポート同士（http:80 → https:443）の canonical upgrade のみ。非既定ポートの
            # upgrade は別サービスへの credential 露出になりうるため承認しない。
            s_port = s.port if s.port is not None else 80
            d_port = d.port if d.port is not None else 443
            return s_port == 80 and d_port == 443
        return False

    async def _get(self, url: str):
        """対象 URL の GET レスポンスを直接取得する（page 観測系スキャナ共有）。

        ブラウザの network capture（current_page_pair）は latest() フォールバックで別リクエスト
        （asset/別ページ）の pair を返し、ヘッダ観測系（clickjacking/security_headers 等）が誤った
        ヘッダを見て FP/FN を出しうる。対象を直接 GET することで実ヘッダ/本文を確実に得る。

        取得は **Playwright browser context の APIRequestContext（``context.request``）** で行う。
        これは browser context と同じ Cookie jar を使い、リクエスト Cookie の送出と応答 ``Set-Cookie``
        の反映（session rotation・削除・httpOnly/sameSite 保持）を native に処理する。そのため httpx
        の別クライアントで Cookie を再現していた処理（jar 構築・scoping・単一ラベル/IPv6・書き戻し）が
        一切不要になり、監査 GET が session を rotation させても browser と desync しない
        （従来の httpx 実装では Cookie 忠実性の問題が続いていた）。

        redirect は ``max_redirects=0`` で自動追従を無効化し、**same-host のみ手動追従**する（別ホスト/
        ダウングレードへ認証ヘッダを漏らさない）。認証ヘッダは in-scope の元 url から一度だけ算出して
        全 hop で再利用し（承認 upgrade でも scoped auth を落とさない）、Chromium と同じ document
        request ヘッダ（UA/Accept/Sec-Fetch）を付与する（UA/Accept/Fetch-Metadata で応答を出し分ける
        origin/WAF の変種掴みを防ぐ）。追従しきれずなお 3xx なら _response_pair 側で document 扱いしない。

        APIRequestContext が使えない（テストダブル等）ときは例外を投げ、_response_pair を network
        fallback へ倒す。
        """
        from urllib.parse import urljoin, urlparse

        browser = getattr(self.engine, "browser", None) or getattr(self, "browser", None)
        ctx = getattr(browser, "_context", None)
        request_ctx = getattr(ctx, "request", None)
        if request_ctx is None or not hasattr(request_ctx, "get"):
            raise RuntimeError("browser APIRequestContext unavailable")

        _has_auth = hasattr(self.engine, "auth_headers")
        # 認証ヘッダは in-scope の元 url から算出し全 same-host hop で再利用（承認 upgrade でも
        # scoped credential を落とさない）。include_cookie=False で global engine.cookies を生 Cookie
        # ヘッダとして載せない（Cookie は APIRequestContext の共有 jar が native に扱う）。
        base_auth = (
            dict(self.auth_headers_for_url(url, include_cookie=False))
            if _has_auth
            else None
        )
        # Chromium navigation と同じ document request ヘッダ（UA/Accept/Fetch Metadata）を再現。
        browser_headers: dict = {}
        _ua = getattr(browser, "DEFAULT_USER_AGENT", "") or ""
        if _ua:
            browser_headers["User-Agent"] = _ua
            browser_headers["Accept"] = (
                "text/html,application/xhtml+xml,application/xml;q=0.9,"
                "image/avif,image/webp,*/*;q=0.8"
            )
            browser_headers["Accept-Language"] = "en-US,en;q=0.9"
            browser_headers["Sec-Fetch-Site"] = "none"
            browser_headers["Sec-Fetch-Mode"] = "navigate"
            browser_headers["Sec-Fetch-User"] = "?1"
            browser_headers["Sec-Fetch-Dest"] = "document"

        origin_host = (urlparse(url).hostname or "").lower()

        def _headers_for(hop_url: str) -> dict:
            # 認証ヘッダは same-host hop（承認 upgrade 含む）では in-scope 元 url の scoped auth を
            # 再利用（upgrade 先が header-scope 外でも同一 host なら落とさない）。scope 承認の
            # **別ホスト** hop（bare→www 双方 target 等）では、その host の scoped headers を再計算する
            # （元 host のヘッダを別 host へ送らない）。生成ヘッダは case-insensitive
            # に auth で置換する。
            headers = dict(browser_headers)
            if not _has_auth:
                return headers
            hop_host = (urlparse(hop_url).hostname or "").lower()
            auth = base_auth if hop_host == origin_host else dict(
                self.auth_headers_for_url(hop_url, include_cookie=False)
            )
            if auth:
                _bl = {k.lower() for k in auth}
                headers = {k: v for k, v in headers.items() if k.lower() not in _bl}
                headers.update(auth)
            return headers

        # --timeout（秒）を Playwright の ms へ渡す。未設定/0 は Playwright 既定に委ねる。
        # 従来は set_default_timeout が page にしか効かず context.request は 30s 固定だった
        # （低 timeout でも page 毎に 2 回 stall、30s 超では正当な遅延応答が失敗）。
        get_kwargs: dict = {"max_redirects": 0}
        try:
            _t = float(getattr(self.engine, "timeout", 0) or 0)
            if _t > 0:
                get_kwargs["timeout"] = _t * 1000.0
        except Exception:
            pass

        current = url
        response = None
        from wscan.probe_ledger import ProbeRole, Transport, sha256_hex, header_material

        async def get_hop(hop_url):
            self._check_phase_action_fence(
                action_label="direct_get",
                url=hop_url,
                side_effect_class="observation_only",
                persist_intent=False,
            )
            headers = _headers_for(hop_url) or None
            request = {"method": "GET", "url": hop_url, "headers": headers}
            attempt_id = self._record_probe_evidence(
                role=ProbeRole.DISCOVER, transport=Transport.PLAYWRIGHT,
                actor="api_get_capture", check="", completion_unit="",
                record_kind="request", field=sha256_hex(url), pair={"request": request},
                rationale="API GET submission; delivery and outcome unknown",
            )
            try:
                owner = phase_gate.engine_owner(self.engine)
                if owner is not None:
                    result = await phase_gate.api_request(
                        owner, hop_url,
                        lambda timeout: request_ctx.get(hop_url, headers=headers, **{**get_kwargs, "timeout": timeout}),
                        timeout=get_kwargs.get("timeout", 30000) / 1000)
                else:
                    result = await request_ctx.get(hop_url, headers=headers, **get_kwargs)
            except BaseException as exc:
                self._record_probe_evidence(
                    role=ProbeRole.DISCOVER, transport=Transport.PLAYWRIGHT,
                    actor="api_get_capture", check="", completion_unit="",
                    record_kind="decision", request_attempt_id=attempt_id or "",
                    parent_id=attempt_id or "", pair={"request": request},
                    outcome=self._probe_exception_outcome(exc),
                    decision_rule="passive_document_fetch", decision_version="1",
                    rationale="shared document GET did not finish")
                raise

            # proxy 経由時は、proxy 自身が返した拒否応答（407 や Proxy-Status / Proxy-Authenticate /
            # X-Squid-Error 等の印付き 403/502/503/504）を対象の応答として扱わず例外化する。
            # Via 単独では判定せず、印の無い 403 はブラウザと同じ扱いで検査へ渡す。
            if getattr(self.engine, "proxy", ""):
                is_proxy_rej, rej_reason = _is_proxy_generated_rejection(
                    int(result.status), dict(result.headers), url=hop_url)
                if is_proxy_rej:
                    await self._dispose_response(result)
                    self._record_probe_evidence(
                        role=ProbeRole.DISCOVER, transport=Transport.PLAYWRIGHT,
                        actor="api_get_capture", check="", completion_unit="",
                        record_kind="decision", request_attempt_id=attempt_id or "",
                        parent_id=attempt_id or "", pair={"request": request},
                        outcome="transport_error",
                        decision_rule="passive_document_fetch", decision_version="1",
                        rationale=f"proxy rejected document GET ({rej_reason})")
                    raise ProxyRejectionError(int(result.status), rej_reason)

            observed = self._record_probe_evidence(
                role=ProbeRole.DISCOVER, transport=Transport.PLAYWRIGHT,
                actor="api_get_capture", check="", completion_unit="", field=sha256_hex(url),
                record_kind="observation", request_attempt_id=attempt_id or "",
                sent=True, parent_id=attempt_id or "",
                pair={"request": request, "response": {
                    "status": result.status, "url": str(getattr(result, "url", hop_url)),
                    "headers": dict(result.headers), "timestamp": time.time()}},
                rationale="API GET response observed; detector role and outcome unknown",
            )
            return result, (getattr(self.engine, "request_logger", None), attempt_id, observed,
                            sha256_hex(header_material(dict(result.headers))))

        try:
            # 最初の GET も try 内に入れ、cookie を変異させ得る送信は必ず finally の再同期に載せる。
            response, binding = await get_hop(current)
            hops = 0
            max_hops = 0 if phase_gate.finite_depth(self.engine) else 5
            while response.status in (301, 302, 303, 307, 308) and hops < max_hops:
                loc = response.headers.get("location")
                if not loc:
                    break
                target = urljoin(current, loc)
                if not (
                    self._followable_redirect(current, target)
                    or self._redirect_target_in_scope(target)
                ):
                    break  # same-host/承認 upgrade/明示 scope 以外は追従しない（認証情報の漏洩防止）
                await self._dispose_response(response)  # 中間 response の body を解放
                hops += 1
                current = target
                response, binding = await get_hop(current)
            body_unavailable = False
            try:
                text = await response.text()
            except Exception:
                # 非 UTF-8 の HTML/JS 本文で response.text() が失敗しても本文を捨てない
                # （SRI/secret_leak が非 UTF-8 バンドルの秘密/外部 script を見逃す FN になる）。
                # network-capture 経路（browser.py）と同じく body() バイト列を safe_decode する。
                text = ""
                try:
                    from wscan.textio import safe_decode
                    text = safe_decode(await response.body(), limit=50000)
                except Exception:
                    # text() も body() も失敗＝本文を得られない。body_unavailable を立てて content
                    # 観測系（_document_body 呼び出し側）に PageDocumentUnavailable を投げさせる。
                    # ここでは note を刻まない: この共有 GET は header 監査(clickjacking/security_headers)が
                    # 先に呼ぶことがあり、本文失敗を header-only check の degradation として誤計上すると
                    # _degraded_checks がその check の tested(TN)行まで NOT_REACHED 化する。note は本文を
                    # 実際に要求する _document_body 側で content scanner 名義で刻む。
                    text = ""
                    body_unavailable = True
            direct = _DirectResponse(
                status_code=int(response.status),
                headers=dict(response.headers),  # Playwright は小文字キーの dict を返す
                text=text[:50000],
                url=str(getattr(response, "url", current) or current),
                body_unavailable=body_unavailable, probe_binding=binding,
            )
            self._record_probe_status(direct)
            return direct
        finally:
            # 監査 GET が Playwright context の Cookie を rotation/削除させた可能性があるため、
            # engine.cookies を browser context（source of truth）から再同期する。後続の httpx ベース
            # 直接呼び出し（CORSScanner._get_with_origin 等が使う engine.cookies）が stale セッションを
            # 送らないようにする。**成功・失敗どちらでも** finally で行うのが要点で、
            # 中間 redirect hop が cookie を変異させた後に次 hop が例外（timeout 等）を投げると、成功パス
            # だけの同期では engine.cookies に無効トークンが残り CORS 等が未認証応答に走る。
            # engine の既存同期機構を使う（自作しない）。並列(--concurrency>1)でも安全：
            # engine 側の _sync_cookies_from_browser は worker task 内では task-local な
            # ContextVar へ書き（共有 engine.cookies を汚染しない）、直列時は従来どおり
            # engine.cookies を更新する（旧: 直列時のみ実行の制限を解除）。
            _sync = getattr(self.engine, "_sync_cookies_from_browser", None)
            if callable(_sync):
                try:
                    await _sync(browser, url)
                except Exception:
                    pass
            # APIResponse は dispose するまで body を保持する。証拠を _DirectResponse へ複写後に
            # 最終 response を必ず解放し、多ページ/大 document でのメモリ蓄積を防ぐ。
            if response is not None:
                await self._dispose_response(response)

    def _redirect_target_in_scope(self, target: str) -> bool:
        """redirect 先が engine の明示 scope（配置済み attack/access target 由来の origin）か。"""
        try:
            origins = getattr(self.engine, "_header_scope_origins", None)
            if not origins:
                return False
            from wscan.header_scope import headers_allowed_for_url
            return headers_allowed_for_url(target, origins)
        except Exception:
            return False

    @staticmethod
    async def _dispose_response(response) -> None:
        """APIResponse の body を解放する（メモリ蓄積防止）。例外は無視。"""
        try:
            disp = getattr(response, "dispose", None)
            if callable(disp):
                await disp()
        except Exception:
            pass

    @staticmethod
    def _reject_redirect_pair(pair: dict, url: str) -> dict:
        """captured pair が 3xx redirect なら document 扱いせず status なし pair を返す。

        直接 GET が例外を投げ network fallback（current_page_pair）へ倒れたとき、captured pair が
        3xx（別リクエストの redirect 等）だと観測系が「document のヘッダ欠落」と誤監査して FP を
        出す。直接 GET 経路と同じ 3xx ガードを fallback にも適用する。
        """
        resp = (pair or {}).get("response") or {}
        status = resp.get("status")
        try:
            is_redirect = status is not None and 300 <= int(status) < 400
        except (TypeError, ValueError):
            is_redirect = False
        if not is_redirect:
            return pair
        return {
            "request": (pair or {}).get("request") or {"url": url, "method": "GET"},
            "response": {"url": resp.get("url", url), "headers": {}, "body": ""},
        }

    async def _response_pair(self, url: str) -> dict:
        """対象ページの request/response pair を返す（page 観測系スキャナ共有・per-URL replay 1 回）。

        clickjacking / security_headers / sri / secret_leak は同一ページのヘッダを各自監査するため、
        素朴には 1 ページに複数回 GET(replay) してしまう。副作用のある GET（logout/action リンク・
        token 消費など 2xx を返すもの）を read-only のはずのヘッダ検査で二重に叩かないよう、engine 単位の
        per-URL キャッシュで **1 ページ 1 replay** を共有する。同一ページを続けて
        走る page 観測系スキャナ群がこのキャッシュを共有する。cookie 再同期も 1 回に減る。
        （replay を完全に無くす＝ブラウザ navigation 応答の per-URL 保存は別タスク＝verify 側の共有も含む。）
        """
        raw = await self._raw_document_cached(url)
        if not raw:
            return {}  # 完全な取得失敗（transient/total failure）→ scanner が PageDocumentUnavailable
        status = raw.get("status")
        # header 監査は「2xx の描画された document」だけを対象にする。直接 GET は replay であり、
        # one-time link / nonce 消費 URL では 2 回目の GET が 3xx や 401/404/410 等を返し得る。その
        # 非 2xx 応答の欠落ヘッダ（XFO/CSP 等）を監査すると FP になるため status を落として NOT_REACHED。
        # transient（408/429/5xx）は {} で PageDocumentUnavailable→resume 再試行。
        if status is None or not (200 <= int(status) < 300):
            try:
                if status is not None and int(status) in _TRANSIENT_REPLAY_STATUSES:
                    return {}
            except (TypeError, ValueError):
                pass
            return {
                "request": {"url": url, "method": "GET"},
                "response": {"url": raw.get("url", url), "headers": {}, "body": ""},
            }
        return {
            "_passive_binding": raw.get("_passive_binding"),
            "request": {"url": url, "method": "GET"},
            "response": {
                "url": raw.get("url", url),
                "status": int(status),
                "headers": raw.get("headers", {}),
                "body": raw.get("body", ""),
            },
        }

    async def _document_body(self, url: str, *, allow_non_2xx: bool = True,
                             html_only: bool = False) -> str:
        """content 観測系スキャナ（sri/secret_leak）用に対象応答の**本文**を返す。

        `_response_pair`（header 監査用）は非 2xx を本文空の statusless に潰すが、secret_leak は
        401/403/404/500 等の error/auth 応答本文に漏れた秘密も走査する必要がある（`allow_non_2xx=True`）。
        一方 **SRI は「ブラウザが実際に描画した document」= 2xx のみを監査すべき**で、恒久非 2xx の
        error テンプレート本文（integrity 無しの外部 script を含み得る）を監査すると元 URL に対する
        FP になる。そこで `allow_non_2xx=False` のときは恒久非 2xx を NOT_REACHED（本文 ""）にする。
        transient（408/429/5xx）は、**本文があり allow_non_2xx=True（secret_leak）なら本文を返して
        走査する**（500 のスタックトレース等に漏れた秘密を取りこぼさない）。本文が空なら
        走査対象が無いので `PageDocumentUnavailable` を送出して resume 再試行へ回す。本文の取得自体に
        失敗した（body_unavailable）場合も空本文と取り違えず必ず送出する。取得は header 監査と同じ
        per-URL raw キャッシュを共有し 1 ページ 1 replay を保つ。
        """
        raw = await self._raw_document_cached(url)
        if not raw:
            self._record_scan_note(f"transport_error:{self.CHECK_TYPE}:no_response")
            raise PageDocumentUnavailable(
                f"{self.CHECK_TYPE}: 対象 document を取得できませんでした: {url}"
            )
        body = raw.get("body", "") or ""
        # 本文の取得/復号が完全に失敗＝空本文と取り違えない（FN 防止）。必ず resume へ回す。
        if raw.get("body_unavailable"):
            self._record_scan_note(f"transport_error:{self.CHECK_TYPE}:body_unavailable")
            raise PageDocumentUnavailable(
                f"{self.CHECK_TYPE}: 本文を取得できませんでした: {url}"
            )
        status = raw.get("status")
        try:
            if status is not None and int(status) in _TRANSIENT_REPLAY_STATUSES:
                # transient でも、走査対象の本文があり content 監査（allow_non_2xx=True）なら走査する。
                if allow_non_2xx and body:
                    return body
                # SRI 等(html_only): ブラウザは 5xx/429 でも HTML を描画し integrity 無しの外部 script を
                # 読み込むため、監査可能な HTML 本文があれば 2xx 同様に監査する。これを resume 用に
                # 投げ続けると、恒久的に失敗する endpoint は毎回再試行されるだけで一度も監査されない。
                # body が無い/非 HTML のときだけ resume へ回す。
                if html_only and body and _body_looks_like_html(
                        body, raw.get("headers"), is_2xx=False):
                    return body
                self._record_scan_note(f"transport_error:{self.CHECK_TYPE}:transient")
                raise PageDocumentUnavailable(
                    f"{self.CHECK_TYPE}: 一時的な取得失敗（{status}）: {url}"
                )
        except (TypeError, ValueError):
            pass
        if html_only:
            # SRI 等: ステータスではなく「ブラウザが描画する HTML document か」で判定する。
            # 2xx に限ると、ブラウザが描画し外部 script を読み込む custom 401/404 HTML を見逃す
            # （status だけでは本文が描画されないとは限らない）。HTML 以外（JSON API の
            # error・生 asset 等）は NOT_REACHED（本文なし）として誤検知を避ける。
            is_2xx = False
            try:
                is_2xx = status is not None and (200 <= int(status) < 300)
            except (TypeError, ValueError):
                is_2xx = False
            return body if _body_looks_like_html(
                body, raw.get("headers"), is_2xx=is_2xx) else ""
        return body

    async def _raw_document_cached(self, url: str) -> Optional[dict]:
        """対象 URL の生取得結果 ``{"status","headers","body","url"}`` を per-URL キャッシュ付きで返す。

        header 観測系（clickjacking/security_headers）と content 観測系（sri/secret_leak）が
        **同一ページの取得を 1 回だけ共有**するためのチョークポイント（副作用 GET を read-only ヘッダ
        検査で二重に叩かない）。ポリシー（2xx 限定/本文保持）は各呼び出し側が
        被せる。完全な取得失敗は ``None``。（replay 完全廃止＝ブラウザ navigation 応答の保存は別タスク。）
        """
        if phase_gate.finite_depth(self.engine):
            url = url.split("#", 1)[0]
        cache = getattr(self.engine, "_page_obs_raw_cache", None)
        if cache is None:
            try:
                cache = {}
                self.engine._page_obs_raw_cache = cache
            except Exception:
                cache = None
        if cache is None:
            return await self._compute_raw_document(url)
        while True:
            if url in cache:
                entry = cache[url]
                # in-flight（別コルーチンが取得中）なら同じ Future を待って GET を共有する
                # （並列 page 観測系スキャナが同一 URL を二重 GET しない）。値なら即返す。
                if isinstance(entry, asyncio.Future):
                    # shield: 自分がキャンセルされても先頭 caller の取得は道連れにしない。
                    # 先頭がキャンセルした場合は再試行の印が返るので、新しい先頭として取り直す。
                    result = await asyncio.shield(entry)
                    if result is _RAW_DOCUMENT_RETRY:
                        continue
                    return result
                return entry
            # ページ数に比例した無制限成長を防ぐ簡易上限（並列 worker の in-flight を十分に覆う）。
            if len(cache) > 64:
                cache.clear()
            fut: asyncio.Future = asyncio.get_event_loop().create_future()
            cache[url] = fut  # in-flight マーカー（後続の同一 URL はこれを await）
            try:
                raw = await self._compute_raw_document(url)
            except Exception as exc:
                if cache.get(url) is fut:
                    cache.pop(url, None)  # 失敗は毒キャッシュにしない
                if not fut.done():
                    fut.set_exception(exc)
                raise
            except BaseException:
                # キャンセル等（Exception 以外）でも Future を宙に浮かせない。待機側は
                # 再試行の印を受けて取得し直す（未完了 Future が残って永久待機するのを防ぐ）。
                if cache.get(url) is fut:
                    cache.pop(url, None)
                if not fut.done():
                    fut.set_result(_RAW_DOCUMENT_RETRY)
                raise
            cache[url] = raw  # Future を結果（dict/None）へ置換
            if not fut.done():
                fut.set_result(raw)
            return raw

    async def _compute_raw_document(self, url: str) -> Optional[dict]:
        """直接 GET を優先し、失敗時のみ network capture へ fallback して生の応答を正規化する。

        戻り値は ``{"status": int|None, "headers": dict, "body": str, "url": str}``、完全な取得失敗は
        ``None``。status/本文の解釈（2xx 限定・非2xx 本文保持・transient）は呼び出し側のポリシーに委ねる。
        """
        try:
            if phase_gate.finite_depth(self.engine):
                raise RuntimeError("captured response required")
            response = await self._get(url)
            return {
                "status": response.status_code,
                "headers": dict(response.headers),
                "body": (response.text or "")[:50000],
                "url": str(getattr(response, "url", url) or url),
                "body_unavailable": bool(getattr(response, "body_unavailable", False)),
                "_passive_binding": getattr(response, "probe_binding", None),
            }
        except ProxyRejectionError as exc:
            # proxy 自身が拒否した応答は対象の応答ではない。network.pairs へも落とさず未完にする。
            if not getattr(exc, "noted", False):
                self._record_scan_note(f"transport_error:{self.CHECK_TYPE}:{exc.reason}")
            return None
        except Exception:
            # latest/current_page_pair は query・method・document を保証しない。
            # native request identity の一致した exact GET document だけを採用する。
            from urllib.parse import urljoin
            browser = getattr(self.engine, "browser", None) or getattr(self, "browser", None)
            network = getattr(browser, "network", None)
            target = url.split("#", 1)[0]
            pairs = list(getattr(network, "pairs", None) or [])
            pairs.extend({"request": req} for req in (getattr(network, "_pending", None) or {}).values())
            candidates = []
            for pair in pairs:
                req = pair.get("request") or {}
                candidate = pair.get("response") or {}
                if req.get("resource_type") not in (None, "", "document"):
                    continue  # known XHR/assets do not replace the document
                if target not in ((req.get("url") or "").split("#", 1)[0],
                                  (candidate.get("url") or "").split("#", 1)[0]):
                    continue
                if not isinstance(req.get("_capture_sequence"), int):
                    return None  # unmatched/old capture cannot prove freshness
                candidates.append(pair)
            if not candidates:
                return None

            def _proven_status(pair: dict, expected: str) -> Optional[int]:
                # GET document・request/response の native identity・exact URL(query 含む)を全て要求する。
                req, resp = pair.get("request") or {}, pair.get("response") or {}
                if (req.get("method") != "GET" or req.get("resource_type") != "document"
                        or req.get("_req_id") is None or req["_req_id"] != resp.get("_req_id")
                        or (req.get("url") or "").split("#", 1)[0] != expected
                        or (resp.get("url") or "").split("#", 1)[0] != expected):
                    return None
                try:
                    return int(resp["status"])
                except (KeyError, TypeError, ValueError):
                    return None

            pair = max(candidates, key=lambda p: p["request"]["_capture_sequence"])
            current = target
            status = _proven_status(pair, current)
            hops = 0
            # redirect は browser の native redirected_from 連鎖で証明でき、かつ _get と同じ
            # 追従規則（same-host/承認 upgrade/明示 scope）を満たす hop だけ辿る。証明できない
            # redirect 本文を最終 document と推定しない（→ None＝unavailable）。
            while status is not None and 300 <= status < 400:
                loc = ((pair["response"].get("headers") or {}).get("location") or "")
                nxt = next((p for p in pairs if p.get("response")
                            and p["request"].get("_redirected_from_req_id") == pair["request"]["_req_id"]
                            and isinstance(p["request"].get("_capture_sequence"), int)
                            and p["request"]["_capture_sequence"] > pair["request"]["_capture_sequence"]),
                           None)
                if hops >= 5 or not loc or nxt is None:
                    return None
                dst = urljoin(current, loc).split("#", 1)[0]
                if not (self._followable_redirect(current, dst) or self._redirect_target_in_scope(dst)):
                    return None
                pair, current, hops = nxt, dst, hops + 1
                status = _proven_status(pair, current)
            if status is None:
                return None
            resp = pair["response"]
            if getattr(self.engine, "proxy", ""):
                is_proxy_rej, rej_reason = _is_proxy_generated_rejection(
                    status, resp.get("headers"), url=current)
                if is_proxy_rej:
                    self._record_scan_note(f"transport_error:{self.CHECK_TYPE}:{rej_reason}")
                    return None
            # capture 側（NetworkCapture.enrich_response）は本文を読めなかったとき body キー自体を
            # 欠落させる。これを空本文と取り違えず body_unavailable として伝播し、content 観測系に
            # PageDocumentUnavailable を投げさせる（direct GET 失敗と同じ扱い）。
            body_missing = "body" not in resp
            return {
                "status": resp.get("status"),
                "headers": resp.get("headers", {}) or {},
                "body": resp.get("body", "") or "",
                "url": resp.get("url", url),
                "body_unavailable": body_missing,
            }

    @staticmethod
    def _apply_capture_status_policy(pair: dict, url: str) -> dict:
        """captured pair の status に direct-GET と同じ document 判定を適用する。

        2xx=そのまま監査、transient(408/429/5xx)=空 ``{}``（→ scanner が PageDocumentUnavailable→
        resume 再試行）、その他の非 2xx（3xx・恒久 4xx）=status なし pair（NOT_REACHED）、status 無し=
        そのまま（既存の観測失敗判定に委ねる）。``_reject_redirect_pair`` の 3xx 限定ガードを一般化したもの。
        """
        resp = (pair or {}).get("response") or {}
        status = resp.get("status")
        if status is None:
            return pair
        try:
            s = int(status)
        except (TypeError, ValueError):
            return pair
        if 200 <= s < 300:
            return pair
        if s in _TRANSIENT_REPLAY_STATUSES:
            return {}
        return {
            "request": (pair or {}).get("request") or {"url": url, "method": "GET"},
            "response": {"url": resp.get("url", url), "headers": {}, "body": ""},
        }

    async def record_finding(
        self,
        url: str,
        field_name: str,
        payload: str,
        evidence: str,
        pair: dict,
        severity: Optional[str] = None,
        screenshot_b64: Optional[str] = None,
        dialog_confirmed: bool = False,
        dialog_message: str = "",
        confidence: Optional[str] = None,
        evidence_type: str = "",
        evidence_details: Optional[dict] = None,
        reproduction_steps: Optional[list[str]] = None,
        injection_point: Optional[InjectionPoint] = None,
        cvss_score: Optional[float] = None,
        cvss_vector: str = "",
        verification_url: str = "",
    ) -> Finding:
        """Create and record a finding."""
        if screenshot_b64 is None:
            # When an alert dialog fired, the browser already captured a
            # screenshot at that exact instant -- prefer it so the evidence
            # image actually corresponds to the payload that triggered it.
            dlg_shot = getattr(self.browser, "dialog_screenshot_b64", "") or ""
            if dialog_confirmed and dlg_shot:
                screenshot_b64 = dlg_shot
                if self.monitor:
                    await self.monitor.emit_screenshot(
                        dlg_shot,
                        label=f"[FINDING] {self.CHECK_TYPE} on {field_name}",
                    )
            else:
                screenshot_b64 = await self.browser.screenshot_b64(
                    label=f"[FINDING] {self.CHECK_TYPE} on {field_name}"
                )
        # Dedup: skip exact evidence repeats while preserving distinct signals
        # on the same input。JSON body 注入点は leaf 名が同じでも別入力になり得る
        # (例 /profile/id と /billing/id は共に field_name="id")。_augment_dedup_key に
        # 集約し、engine の _record_finding/_init_checkpoint(finding_dedup_key_for 経由)と
        # **完全に同一キー**にする(記録時のみ 6-tuple で resume 復元が 4-tuple、という
        # 食い違いを防ぐ)。form/url_param は base(4-tuple)のままで回帰ゼロ。
        dedup_key = _augment_dedup_key(
            finding_dedup_key(self.CHECK_TYPE, url, field_name, evidence_type),
            injection_point.location if injection_point is not None else "",
            injection_point.method if injection_point is not None else "",
            injection_point.parameter_id if injection_point is not None else "",
            injection_point.template_id if injection_point is not None else "",
        )
        mark = self._catalog_mark(payload)
        superseded = None
        if dedup_key in self.engine._finding_dedup:
            # 利用者の値の未確証が先にあり、同じ欄を内蔵の値でも検出したら、後者へ置き換える。
            if mark is None and self._catalog() is not None:
                superseded = next(
                    (old for old in self.engine.all_findings
                     if "payload_catalog" in old.evidence_details
                     and finding_dedup_key_for(old) == dedup_key), None)
            if superseded is None:
                return None  # duplicate
        self.engine._finding_dedup.add(dedup_key)

        # Auto-assign confidence level
        if confidence is None and dialog_confirmed:
            confidence = "confirmed"
        elif confidence is None:
            # "baseline_response" is never populated in the pair dict by any scanner,
            # so the comparison len(resp_body) - len(base_body) was always equal to
            # len(resp_body), making nearly every finding "likely" regardless of
            # whether the response actually changed.  Default to "tentative" so
            # scanners that care about confidence set it explicitly.
            confidence = "tentative"

        # json_body 注入点の証跡は、永続/配信の**この境界**で伏せる（transport は検出用に
        # 生 pair を返す）。テンプレの兄弟秘匿(body・エコー応答)と認証ヘッダ値を to_dict へ
        # 流す前にマスクする。検出は record_finding 呼び出し前に生 pair で済んでいる。
        if injection_point is not None and (
            injection_point.location == "json_body" or self._should_route_to_api_get(injection_point)
        ):
            pair = _redact_json_evidence_pair(pair, injection_point.parameter_id if injection_point.location == "json_body" else "")

        finding = Finding(
            check_type=self.CHECK_TYPE,
            severity=severity or self.SEVERITY,
            url=url,
            field_name=field_name,
            payload=payload,
            evidence=evidence,
            request={k: v for k, v in pair.get("request", {}).items() if not k.startswith("_")},
            response=pair.get("response", {}),
            screenshot_b64=screenshot_b64,
            dialog_confirmed=dialog_confirmed,
            dialog_message=dialog_message,
            # verification_state は Finding.__post_init__ が dialog_confirmed から既定を付与する
            # （新規 finding は必ず非空。_phase_verify を通る verifiable finding は後で上書き）。
            confidence=confidence,
            evidence_type=evidence_type or self.CHECK_TYPE,
            evidence_details=({**(evidence_details or {}), "payload_catalog": mark}
                              if mark else evidence_details or {}),
            cvss_score_override=cvss_score,
            cvss_vector_override=cvss_vector or "",
            reproduction_steps=reproduction_steps or self._default_reproduction_steps(
                url, field_name, payload
            ),
            injection_location=(injection_point.location if injection_point else ""),
            injection_pointer=(
                injection_point.parameter_id
                if injection_point and injection_point.location == "json_body"
                else ""
            ),
            injection_method=(
                injection_point.method
                if injection_point and injection_point.location == "json_body"
                else ""
            ),
            injection_template_id=(
                injection_point.template_id if injection_point else ""
            ),
            injection_form_index=(
                injection_point.form_index
                if injection_point and injection_point.location == "form"
                else 0
            ),
            injection_dom_index=(
                injection_point.dom_index
                if injection_point and injection_point.location == "form"
                else -1
            ),
            injection_source=(injection_point.source if injection_point else ""),
        )
        if verification_url:
            # 保存しない実行時の値。置き換え（下）で戻り値が None になる場合もあるので、ここで付ける。
            finding.verification_url = finding._verification_url = verification_url
        if superseded is not None:
            for held in (self.findings, self.engine.all_findings):
                held[:] = [finding if old is superseded else old for old in held]
            if self.monitor:
                await self.monitor.emit_finding_update(finding.to_dict())
            return finding
        if output_masks.replace_restored(self.engine.all_findings, finding, finding_dedup_key_for):
            return None  # 読み戻した finding を見つけ直した（件数も通知も増やさない）
        self.findings.append(finding)
        self.engine.all_findings.append(finding)
        if self.monitor:
            await self.monitor.emit_finding(finding.to_dict())
        return finding

    def _default_reproduction_steps(self, url: str, field_name: str, payload: str) -> list[str]:
        return [
            f"Open {url}",
            f"Submit payload to field or parameter '{field_name}'",
            "Compare the resulting response and browser behavior with the baseline.",
        ]


_make_redoable(BaseScanner)
