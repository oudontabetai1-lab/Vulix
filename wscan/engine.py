"""
WScan Scan Engine — 4-Phase Pipeline
=====================================
Phase 1: Crawl    — BFS crawl, collect page info. No payload injection.
Phase 2: Plan     — Build per-page attack plans (LLM or heuristic).
                    Cross-page XSS/stored-injection awareness.
                    User confirms before attack begins.
Phase 3: Attack   — Execute attacks guided by the plan.
  Phase 3a:         Standard payload sweep (default list + plan extras).
                    LLM adaptively re-ranks remaining pages on new findings.
  Phase 3b:         Adaptive AI round — after each field, LLM observes the
                    application's filtering behavior in the page HTML and
                    generates creative bypass payloads (encoding tricks,
                    WAF evasion, context-aware injection, polyglots).
  Phase 3c:         Chain detection — inject distinctive probes into content
                    fields, then check ALL pages for stored/second-order
                    execution (Stored XSS, HTML injection → XSS, SSTI chain).
  Phase 3d:         Multi-parameter simultaneous injection — fill all form
                    fields with their respective payloads at once to catch
                    cross-parameter interactions and WAF bypasses.
Phase 4: Report   — Save evidence JSON and generate HTML report.
"""
import asyncio
import contextlib
import datetime
import fnmatch
import functools
import hashlib
import json
import math
import os
import re
import time
import warnings
import xml.etree.ElementTree as _ET
from collections import Counter, deque
from contextvars import ContextVar
from dataclasses import dataclass, field as dc_field
from pathlib import Path
from types import SimpleNamespace
from typing import Optional
from urllib.parse import urlparse, urljoin, parse_qs, parse_qsl, urlsplit, unquote

from wscan import output_masks, url_scope
from wscan.i18n import observability_caveat
from wscan import js_form_detect
from wscan.state_profile import VALID_PROFILES

# ---------------------------------------------------------------------------
# Per-worker browser context variable
# ---------------------------------------------------------------------------
# When concurrent scanning is enabled, each asyncio Task that handles a page
# sets this variable to its dedicated WorkerBrowser instance.  The engine's
# ``browser`` property reads it so that scanners transparently use the
# worker's isolated page without any code changes.
_CURRENT_WORKER: ContextVar = ContextVar("wscan_worker", default=None)
# Per-task payload override: maps check_type → list[str].  Set for the duration
# of a single scan_field call so parallel workers never clobber each other.
_FIELD_PAYLOAD_OVERRIDES: ContextVar = ContextVar("wscan_payload_overrides", default=None)
_FIELD_PAYLOAD_STAGE: ContextVar = ContextVar("wscan_payload_stage", default="baseline")
# 利用者が画面から指定した 1 件を送る task では、検査値カタログを列に混ぜない。
_PAYLOAD_CATALOG_OFF: ContextVar = ContextVar("wscan_payload_catalog_off", default=False)
# 未完の送信記録を、scanner が payload を生成した後（最初の送信の直前）に保存する単位の中か。
_DEFERRED_SEND_MARKER: ContextVar = ContextVar("wscan_deferred_send_marker", default=False)
# 適応検査の生成が、LLM 枯渇の判断待ちになったか（なった単位は完了にしない）。
_LLM_HELD: ContextVar = ContextVar("wscan_llm_held", default=False)
# 直前の scan_page が、利用者の飛ばした操作への書き込みを止めたか（止めた単位は完了にしない）
_WRITE_SKIPPED: ContextVar = ContextVar("wscan_write_skipped", default=False)
_FIELD_CANDIDATE_PHASES_SEEN: ContextVar = ContextVar("wscan_candidate_phases_seen", default=None)
# フィールド単位 attack 時間ボックスの task-local 状態。engine 属性だと
# --concurrency>1 の並行ワーカー（各 _scan_field は別タスク）が共有 deadline を上書きし合い、
# 遅い stored-sink の deadline が前進し続けて budget が効かなくなる。payload override と同じく
# ContextVar でタスクローカル化する。base._apply_ip が遅延 import で参照する。
#  - _FIELD_ATTACK_DEADLINE: monotonic 締切（None=無効）
#  - _FIELD_WAITED: 締切に数えない待ち時間。可変オブジェクトなので子タスクの延長も親へ届く
#  - _FIELD_BUDGET_NOTES: 観測ノート重複抑止用の check 集合（フィールド毎に新規）
#  - _FIELD_BUDGET_TRUNCATED: budget 超過で注入を打ち切った check 集合（checkpoint 完了抑止に使用）
#  - _FIELD_BUDGET_IDENT: 現フィールドの (url, field_name)。time-box 打ち切りノートに injection point
#    情報を載せ、benchmark が「同 check の別 field の完全実行行」を巻き込まず per-IP に degradation を
#    絞れるようにする。
_FIELD_ATTACK_DEADLINE: ContextVar = ContextVar("wscan_field_deadline", default=None)
# 締切に数えない待ち時間（欄ごとの _WaitedTime）。
_FIELD_WAITED: ContextVar = ContextVar("wscan_field_waited", default=None)
_FIELD_BUDGET_NOTES: ContextVar = ContextVar("wscan_field_budget_notes", default=None)
_FIELD_BUDGET_TRUNCATED: ContextVar = ContextVar("wscan_field_budget_truncated", default=None)
_FIELD_BUDGET_IDENT: ContextVar = ContextVar("wscan_field_budget_ident", default=None)


class _WaitedTime:
    """欄の締切に数えない待ち時間。子タスク（gather / create_task / to_thread）と同じ実体を
    共有して親の締切へ届ける。同時の待ちは重なりを 1 回だけ数える。"""

    def __init__(self) -> None:
        self._spans: list[tuple[float, float]] = []  # 互いに重ならない区間

    @property
    def total(self) -> float:
        return sum(end - start for start, end in self._spans)

    def add(self, start: float, end: float) -> None:
        apart = []
        for lo, hi in self._spans:
            if hi < start or end < lo:
                apart.append((lo, hi))
            else:
                start, end = min(start, lo), max(end, hi)
        self._spans = [*apart, (start, end)]


def field_deadline() -> Optional[float]:
    """今の欄の締切（待った時間を足した値）。無効なら None。"""
    deadline = _FIELD_ATTACK_DEADLINE.get()
    waited = _FIELD_WAITED.get()
    return deadline if deadline is None or waited is None else deadline + waited.total


def _exclude_from_field_deadline(start: float, end: float) -> None:
    deadline = _FIELD_ATTACK_DEADLINE.get()
    if deadline is None:
        return
    waited = _FIELD_WAITED.get()
    if waited is None:
        _FIELD_ATTACK_DEADLINE.set(deadline + end - start)
    else:
        waited.add(start, end)
_FIELD_PROBE_FAILURES: ContextVar = ContextVar("wscan_field_probe_failures", default=None)
# Per-worker Cookie 状態。直列時は _UNSET のままで Cookie は共有 self.cookies に載る。
# 並列時は worker_loop が各 task の ContextVar を self.cookies のスナップショットで種付けし、
# pre-attack flow 後や per-page 再スコープで同期した Cookie が worker task 内に閉じる
# （共有 self.cookies を書き換えて別 worker を汚染しない）。
_COOKIES_UNSET = object()
_WORKER_COOKIES: ContextVar = ContextVar("wscan_worker_cookies", default=_COOKIES_UNSET)


def _register_session_cookie_values(engine, value: str) -> None:
    """Cookie 文字列のうちセッション Cookie 名の値だけを redaction 登録する。

    対象サイトが発行する Cookie（反射した攻撃ペイロードや一般的な語）まで伏せると
    証跡が壊れるため、利用者が指定した名前とログイン時に採用した名前だけを対象にする。
    """
    names = getattr(engine, "session_cookie_names", set())
    url_scope.register_secret_values(
        ("cookie", part.partition("=")[2].strip())
        for part in str(value or "").split(";")
        if part.partition("=")[0].strip() in names
    )


def _store_synced_cookies(engine, value: str) -> None:
    """同期した Cookie 文字列を保存する（純粋な振り分け）。

    並列 worker task 内（``_WORKER_COOKIES`` が種付け済み）なら task-local な ContextVar へ、
    直列時は共有 ``engine.cookies`` へ書く。これにより worker 間の Cookie 汚染を防ぎつつ、
    直列の挙動を完全に不変に保つ。
    """
    if _WORKER_COOKIES.get(_COOKIES_UNSET) is not _COOKIES_UNSET:
        _register_session_cookie_values(engine, value)
        _WORKER_COOKIES.set(value)
    else:
        engine.cookies = value


def _effective_cookies_of(engine) -> str:
    override = _WORKER_COOKIES.get(_COOKIES_UNSET)
    return engine._cookies if override is _COOKIES_UNSET else override


def _effective_cookies(engine) -> str:
    """auth_headers が使う実効 Cookie 文字列を返す（worker 内なら task-local を優先）。"""
    override = _WORKER_COOKIES.get(_COOKIES_UNSET)
    return engine.cookies if override is _COOKIES_UNSET else override


# Per-worker 認証トークン状態。SPA の Bearer/API-key をブラウザから httpx auth_headers へ橋渡しする。
_AUTH_TOKEN_UNSET = object()
_WORKER_AUTH_TOKEN: ContextVar = ContextVar("wscan_worker_auth_token", default=_AUTH_TOKEN_UNSET)


def _store_synced_token(engine, origin_url: str, headers: dict) -> None:
    """セッションとして採用した認証トークンを登録・保存する。

    並列 worker task 内なら task-local な ContextVar へ、直列時は共有 engine へ書く。
    """
    data = (
        {"origin": url_scope.origin_string(origin_url), "headers": dict(headers)}
        if headers and origin_url
        else {}
    )
    # 観測だけでは攻撃用の偽造トークンも含むため、セッション採用時だけ登録する。
    if data:
        for value in headers.values():
            value = str(value or "")
            url_scope.register_secret_values([
                ("auth_token", value), ("auth_token", value.rpartition(" ")[2])])
    if _WORKER_AUTH_TOKEN.get(_AUTH_TOKEN_UNSET) is not _AUTH_TOKEN_UNSET:
        _WORKER_AUTH_TOKEN.set(data)
    else:
        engine._synced_token = data


def _effective_synced_token(engine) -> dict:
    """auth_headers が使う実効認証トークン情報を返す（worker 内なら task-local を優先）。"""
    override = _WORKER_AUTH_TOKEN.get(_AUTH_TOKEN_UNSET)
    return getattr(engine, "_synced_token", {}) if override is _AUTH_TOKEN_UNSET else override


def _clear_synced_token(engine, origin: str = "") -> None:
    """同期済み認証トークン（worker-local ContextVar および shared）をクリアする。"""
    if _WORKER_AUTH_TOKEN.get(_AUTH_TOKEN_UNSET) is not _AUTH_TOKEN_UNSET:
        if origin:
            curr = _WORKER_AUTH_TOKEN.get()
            if isinstance(curr, dict) and curr.get("origin") == origin:
                _WORKER_AUTH_TOKEN.set({})
        else:
            _WORKER_AUTH_TOKEN.set({})
    if origin:
        curr = getattr(engine, "_synced_token", {})
        if isinstance(curr, dict) and curr.get("origin") == origin:
            engine._synced_token = {}
    else:
        engine._synced_token = {}

    browser = getattr(engine, "browser", None)
    capture = getattr(browser, "network", None)
    slot = getattr(capture, "_observed_auth_headers", None)
    if isinstance(slot, dict):
        if origin:
            slot.pop(origin, None)
        else:
            slot.clear()




class _FlowGate:
    """pre-attack flow 付きページを排他実行する読み書きゲート。

    worker は同一 BrowserContext（= cookie jar）を共有するため、flow が jar を書き換える間に
    他 worker が動くと別 flow の Cookie を拾う。flow を持つページ（exclusive）は他ページが
    全て退出するのを待って単独で走り、それ以外（shared）は同時実行する。
    """

    def __init__(self) -> None:
        self._cond = asyncio.Condition()
        self._readers = 0
        self._writer = False
        self._waiting_writers = 0

    async def acquire(self, exclusive: bool) -> None:
        async with self._cond:
            if exclusive:
                self._waiting_writers += 1
                try:
                    await self._cond.wait_for(lambda: not self._writer and self._readers == 0)
                finally:
                    self._waiting_writers -= 1
                    # writer が待機中に cancel されても、_waiting_writers==0 待ちの reader を必ず起こす。
                    self._cond.notify_all()
                self._writer = True
            else:
                await self._cond.wait_for(
                    lambda: not self._writer and self._waiting_writers == 0
                )
                self._readers += 1

    async def release(self, exclusive: bool) -> None:
        async with self._cond:
            if exclusive:
                self._writer = False
            else:
                self._readers -= 1
            self._cond.notify_all()


def _observability_warning_text(summary: dict, findings_count: int = 0) -> str:
    """観測性サマリから console 警告文を組み立てる（表示判断を含む純粋関数）。"""
    total = int(summary.get("total", 0) or 0)
    if total <= 0:
        return ""
    categories = summary.get("by_category", {}) or {}
    breakdown = ", ".join(
        f"{category}={count}"
        for category, count in sorted(categories.items())
    )
    detail = f"（{breakdown}）" if breakdown else ""
    return (
        f"⚠ 観測性: {total} 件の probe/wave が劣化・脱落{detail}。"
        + observability_caveat(findings_count, "ja")
    )


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _top_severity(findings) -> str:
    """findings の最重 severity を明示順序で返す（純粋）。空なら空文字。

    severity 文字列の max() は辞書順比較になり critical+medium を medium と誤評価する
    ため、_SEVERITY_RANK（0=critical が最重）で最小ランクの severity を選ぶ。
    """
    best = None
    best_rank = None
    for f in findings or []:
        sev = getattr(f, "severity", "") or ""
        rank = _SEVERITY_RANK.get(sev, 99)
        if best_rank is None or rank < best_rank:
            best, best_rank = sev, rank
    return best or ""


_SCRIPT_SUBRESOURCE_PAGE_CHECKS = frozenset({"secret_leak", "sri", "js_static"})


def _finding_matches_script(finding, script_url: str) -> bool:
    """Return True if finding belongs to the script subresource."""
    if getattr(finding, "url", None) == script_url:
        return True
    ed = getattr(finding, "evidence_details", None)
    if ed is not None:
        if isinstance(ed, dict):
            if ed.get("resource_url") == script_url or ed.get("src") == script_url:
                return True
        else:
            if getattr(ed, "script", None) == script_url:
                return True
    field_name = getattr(finding, "field_name", "") or ""
    if script_url in field_name:
        return True
    return False


def _coverage_summary_text(coverage: dict) -> str:
    """到達性カバレッジの console 1行要約を組み立てる純粋関数。"""
    text = (
        "Coverage: "
        f"reached URLs={int(coverage.get('reached_count', 0) or 0)} / "
        f"attempts={int(coverage.get('attempts', 0) or 0)} / "
        f"blocked={int((coverage.get('http_status', {}) or {}).get('blocked', 0) or 0)}"
    )
    # check レベル coverage があれば「36 中 N 実行（STATUS）」を併記し、
    # 「既定 scan は少数 check だけ＝残りは未検査」を末尾要約でも見えるようにする。
    cc = coverage.get("check_coverage") or {}
    if cc:
        # 「in-scope（実行対象）」であって「実行済み」ではない（到達不能でも scope には入る）。
        text += (
            f" / checks {int(cc.get('selected_count', 0) or 0)}/"
            f"{int(cc.get('registry_total', 0) or 0)} in-scope "
            f"({cc.get('coverage_status', '')})"
        )
    # 前提会計: 選択されても前提不足/state profile skip で実質検査できない check 数を
    # 併記する。--no-monitor/バッチ/CI では HTML を見ないため console 行が唯一のシグナル
    # （monitor 非依存の観測性）。警告があるときだけ出して常態の noise を避ける。
    pc = coverage.get("prerequisite_coverage") or {}
    unmet = int(pc.get("prerequisite_missing_count", 0) or 0)
    skipped = int(pc.get("state_profile_skipped_count", 0) or 0)
    if unmet:
        text += f" / unmet-prereq {unmet}"
    if skipped:
        text += f" / profile-skipped {skipped}"
    if coverage.get("user_skipped_count"):
        text += f" / user-skipped {coverage['user_skipped_count']}"
    return text


def _coverage_allowed_hosts(
    target_urls: list[str],
    access_urls: list[str],
) -> set[str]:
    """Return canonical target/access hosts used by HTTP coverage counters."""
    hosts: set[str] = set()
    for url in [*target_urls, *access_urls]:
        if host := canonical_host(url):
            hosts.add(host)
    return hosts


def _configure_network_coverage_hosts(browser, hosts: set[str]) -> None:
    """Apply canonical coverage hosts to a browser network capture."""
    network = getattr(browser, "network", None)
    if network is not None:
        network.allowed_hosts = set(hosts) if hosts else None


def _coerce_header_scope_enforce(value, default: bool = True) -> bool:
    """設定値/env を bool 化する。明示的な false 値だけが逃げ道を有効にする。"""
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    normalized = str(value).strip().lower()
    if normalized in {"0", "false", "no", "off"}:
        return False
    if normalized in {"1", "true", "yes", "on"}:
        return True
    return default


def env_locked_settings() -> dict:
    """画面・API の値より強い環境変数の指定。``{設定キー: {"env": 名前, "value": 値}}``。"""
    from .llm_privacy import SEND_POLICY_ENV, env_send_policy

    locks = {}
    value = _coerce_header_scope_enforce(os.environ.get("WSCAN_HEADER_SCOPE_ENFORCE"), default=None)
    if value is not None:
        locks["header_scope_enforce"] = {"env": "WSCAN_HEADER_SCOPE_ENFORCE", "value": value}
    policy = env_send_policy()
    if policy is not None:
        locks["llm_send_policy"] = {"env": SEND_POLICY_ENV, "value": policy}
    return locks


def env_overridden_settings(request: dict) -> list:
    """要求の指定が環境変数に負ける項目の一覧（黙って無視せず示すため）。"""
    overridden = []
    for key, lock in env_locked_settings().items():
        value = request.get(key)
        if isinstance(lock["value"], bool):
            value = _coerce_header_scope_enforce(value, lock["value"])
        if value not in (None, "", lock["value"]):
            overridden.append({"key": key, **lock})
    return overridden


def _coerce_popup_header_intercept(value, default: bool = False) -> bool:
    """DevTools ポートを開く明示 opt-in 値だけを bool 化する。"""
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    normalized = str(value).strip().lower()
    if normalized in {"1", "true"}:
        return True
    if normalized in {"0", "false"}:
        return False
    return default


# 検査名と一致／前置しない別 check_type を出すスキャナのエイリアス。
# resume 時の Finding 絞り込み（_check_type_in_scope）で使う。
# 例: cache_poisoning スキャナは cache_deception も出す。
_CHECK_EXTRA_TYPES: dict[str, tuple[str, ...]] = {
    "cache_poisoning": ("cache_deception",),
}

# crawl 中／構築時に条件付きで自動有効化されるスキャナ（cms は CMS 検出時、privesc は
# Cookie 認証時）。resume の Finding 復元（_init_checkpoint）は crawl の cms 自動追加より
# 前に走るため、これらを常に in-scope 扱いにしないと既出 cms Finding を取りこぼす。
_AUTO_ENABLED_CHECKS: frozenset[str] = frozenset({"cms", "privesc"})

# API スペック由来テンプレート（api_seed_requests）でのみ動くスキャナ。通常の
# page-level ループからは除外し、checkpoint を刻む _run_api_template_checks に一本化
# する（状態変更系プローブの二重送信・resume 重複を防ぐ）。
_API_TEMPLATE_ONLY_CHECKS: frozenset[str] = frozenset({"mass_assignment"})
# ページ単位の検査のうち、再現確認がフォーム / API 操作への再送になる check_type の接頭辞
_PAGE_WRITE_CHECK_PREFIXES = (
    "mass_assignment", "prototype_pollution", "graphql", "race_condition", "request_smuggling",
    "privesc_action")

# 1 件の finding 検証（_verify_one）の上限秒。正常な verify_finding は実測で ~50-115s に収まるため
# 十分な余裕を取りつつ、内部 await が返らない病的ケースが verify フェーズ全体（＝スキャン）を
# 止めるのを防ぐ（超過は "skipped"＝未検証/要手動確認へ）。
_VERIFY_ONE_TIMEOUT_S = 180.0

# SPA 収穫の JSON body を実攻撃するチェック。capability 判定に加えて明示的な
# ホワイトリストを置き、将来の対応拡大が意図せず攻撃範囲を広げるのを防ぐ。
_JSON_INJECTION_CHECKS = ("sqli", "os", "nosql", "xss")
_XML_INJECTION_CHECKS = ("sqli", "xss", "xxe")


def _api_plan_field_name(method: str, url: str, pointer: str) -> str:
    """URL plan内でJSON fieldをmethod/path/pointer単位に識別する。"""
    path = urlparse(url).path or "/"
    return f"API {str(method or 'GET').upper()} {path} {pointer or '(root)'}"


def _skip_url_key(url: str) -> str:
    """飛ばした欄の照合・保存に使う URL キー（次の実行でも一致するもの）。

    出力で伏せる値もここで伏せる（保存後の行と一致させる。区別できない URL は飛ばす側へ倒す）。
    """
    return output_masks.mask_identity(_live_url_key(url))


def _live_url_key(url: str) -> str:
    """実行中の送り先を見分けるキー（出力で伏せる値は残すので、保存しない）。

    ``key_url`` は登録済みの値しか伏せないので、秘密らしい名前の引数と userinfo は先に落とす。
    ``key_url`` の伏せ字には実行ごとに変わる印があり、そのままだと再開で指定が外れて黙って
    検査する。印の中身だけ落とす（秘密の値だけが違う URL は同じページとして扱う）。
    """
    safe = url_scope.redact_url(url, drop_userinfo=True)
    return re.sub("\x1e[^\x1e]*\x1e", "\x1e\x1e", key_url(safe))


# 保存した指定の伏せ字。旧版が伏せ字の中を伏せ直した形も、内側の 1 つを任意の文字列と読めば当たる。
_HIDDEN = re.compile(rf"{re.escape(output_masks.MARK)}|\[REDACTED:[^\]]*\]")


def _covers(saved, current, url: bool) -> bool:
    """伏せた所を任意の文字列と読んで当たるか。URL では区切り（/ ? # &）をまたがない。"""
    parts = _HIDDEN.split(saved) if isinstance(saved, str) else []
    hole = "[^/?#&]+" if url else ".+"
    return saved == current or (len(parts) > 1 and re.fullmatch(hole.join(map(re.escape, parts)), current, re.S) is not None)


def _skip_listed(skips, ref: tuple, loaded=()) -> bool:
    """page・url_param・api の指定にあるか。*loaded* だけは伏せた所を任意の文字列と読む。"""
    return ref in skips or any(
        len(row) == len(ref) and all(_covers(saved, now, url=i == 1) for i, (saved, now) in enumerate(zip(row, ref)))
        for row in loaded)


def _masked_skip(row: tuple) -> bool:
    """伏せ字を含む指定。値だけ違う別の欄と同じ形になるので、相手を見分けられない。"""
    return any(isinstance(part, str) and (output_masks.MARK in part or url_scope.has_secret_marker(part))
               for part in row)


def _form_skip_ref(page_url: str, form: dict, name: str) -> tuple:
    """フォームの欄を指す識別子（利用者が飛ばした欄の照合・保存用）。並び順は使わない。

    送り先（クエリを含む）と、欄名・種類・hidden の要約・ボタン文言の要約で区別する。
    中身が同じフォームは同じ識別子になる（片方だけを検査しない）。
    """
    content = json.dumps([
        [(inp.get("name"), inp.get("type")) for inp in form.get("inputs", [])],
        form.get("hidden_digest", ""), form.get("labels", ""),
    ])
    return ("form", _skip_url_key(page_url), (form.get("method") or "GET").upper(),
            _skip_url_key(urljoin(page_url, form.get("action") or page_url)),
            hashlib.sha256(content.encode("utf-8", "surrogatepass")).hexdigest()[:16],
            output_masks.mask_identity(name))


def _digits_only_differ(a: str, b: str) -> bool:
    """2 つの送り先が、path とクエリの値の数字だけ違うか（``/items/0`` と ``/items/1``、``?i=0`` と ``?i=1``）。"""
    def digitless(text):
        return re.sub(r"\d+", "0", text)

    a, b = urlsplit(a), urlsplit(b)
    qa, qb = (parse_qsl(url.query, keep_blank_values=True) for url in (a, b))
    return ((a.path, qa) != (b.path, qb) and a[:2] == b[:2] and digitless(a.path) == digitless(b.path)
            and [(k, digitless(v)) for k, v in qa] == [(k, digitless(v)) for k, v in qb])


def _match_form_skips(skips, page_url: str, forms: list, form: dict, name: str, loaded=()) -> list[tuple]:
    """この欄に当たる保存済みの指定を ``(指定, 理由)`` で返す（純粋）。理由は 1 対 1 なら ""。

    送り先と中身の両方が同じものがあればそれ。無ければ、送り先か中身の片方が同じものすべて
    （古い送り先を別のフォームが使い始めても、移った先を外さない）。送り先だけが同じで中身が
    ページのどこにも無ければ、数字だけ違う送り先も加える（位置で番号が付く場合）。元の path の
    ものが無ければ、元の path のフォームも加える。どれも無ければこの欄を持つ同じ method のフォームすべて
    （止めたフォームへ送らないことを優先する）。利用者が「検査してよい」とした欄には、完全に一致する
    指定だけを当てる。指定の送り先が伏せ字を含むときは送り先と中身から推測せず、この欄を持つ同じ method の
    フォームすべて。*loaded*（checkpoint から読んだ伏せ字入りの指定）は、ページと欄名の伏せた所を任意の文字列と読む。
    """
    ref = _form_skip_ref(page_url, form, name)
    pairs = [(peer, other) for other in forms if any(inp.get("name") == name for inp in other.get("inputs", []))
             if (peer := _form_skip_ref(page_url, other, name))[2] == ref[2]]
    peers = [peer for peer, _ in pairs]

    def path(url):
        return urlsplit(url)[:3]

    matches = []
    for saved in skips:
        if len(saved) != 6 or saved[0] != "form" or saved[2] != ref[2]:
            continue
        wild = saved in loaded

        def same(i):
            return saved[i] == ref[i] or (wild and _covers(saved[i], ref[i], url=i == 1))

        if not (same(1) and same(5)):
            continue
        masked = _masked_skip((saved[3],))
        # 伏せた送り先は別のフォームと見分けられない
        hit = peers if masked else [p for p in peers if p[3:5] == saved[3:5]]
        if not hit:
            hit = [p for p in peers if p[3] == saved[3] or p[4] == saved[4]]
            if hit and not any(p[4] == saved[4] for p in peers):
                # 今の送り先が伏せられると番号が消えるので、伏せる前の形でも比べる
                hit += [p for p, other in pairs if any(_digits_only_differ(url, saved[3]) for url in (
                    p[3], _live_url_key(urljoin(page_url, other.get("action") or page_url))))]
            near = [p for p in peers if path(p[3]) == path(saved[3])]
            if not any(p in near for p in hit):
                hit += near
            hit = hit or peers
        allow = ("allow", *ref, saved[3], saved[4])
        if ref in hit and (saved == ref or allow not in skips or _masked_skip(saved) or _masked_skip(allow)):
            reason = "ambiguous" if masked or len(hit) > 1 else "" if hit[0] == saved else "changed"
            matches.append((saved, reason))
    return matches


_SKIP_REASONS = {
    "ambiguous": "指定先を見分けられないため、同じ形のフォームをすべて飛ばしました",
    "changed": "指定したときとフォームが変わっているため、該当しうるフォームを飛ばしました",
}


def _prioritized_checks(checks, plan, field_names=()) -> list[str]:
    """既存check集合を維持し、対応するplanの優先順だけを反映する。"""
    names = set(field_names)
    preferred = []
    for field_plan in getattr(plan, "fields", ()) or ():
        if field_plan.name in names:
            preferred.extend(field_plan.priority_checks or ())
    ordered = [check for check in preferred if check in checks]
    return list(dict.fromkeys(ordered + list(checks)))


def _stable_json_template_id(dedup_key: tuple) -> str:
    """JSON 注入テンプレートの**決定論的**な識別子を dedup_key から生成する。

    `jb-{len(injection_templates)}` のような観測順依存の連番は、同一 run 内でも
    観測順で変わり、resume でも再生成順に依存する。テンプレート dict のキーと verify の
    executable 判定（`ip.template_id in injection_templates`）が同一 operation で一貫する
    よう、dedup_key（method, observed_url, body_signature, content_type）の hash で決定論化
    する（衝突は sha1 先頭で実質無視できる）。
    ※ この ID は harvest identity と 1:1（値に敏感）なので、URL/body の nonce 等で run 跨ぎ
    に変わりうる。よって**永続 checkpoint キー（stable_key_parts）には含めない**
    （resume 安定性のため。injection_point.stable_key_parts 参照）。用途は template dict と
    同一 run 内の verify 突合に限る。
    """
    raw = repr(dedup_key).encode("utf-8", "replace")
    return "jb-" + hashlib.sha1(raw).hexdigest()[:12]


def _page_check_cp_url(check_name: str, url: str) -> str:
    """page-level チェックポイントの url 成分を返す（exact URL）。

    以前は graphql を origin スコープで刻んでいたが、それだと API スペック等が
    同一オリジンの **別 URL**（例: 先に ``/users``、後に非標準の ``/gql``）を持つとき、
    先行 URL で origin を「済み」にした時点で後続の ``/gql`` が丸ごと飛ばされ、
    ``GraphQLScanner.scan_page`` の exact-URL プローブが走らなくなる。チェック
    ポイントは exact URL で刻む。標準パスの origin 単位掃引は scanner 内部の
    ``_tested_endpoints``/``_tested_urls`` ガードが run 内で重複を防ぐため、
    intrusive な再送は起きない（resume 跨ぎの標準パス再掃引は冪等な introspection）。
    """
    return url


def _reset_scanner_url_guard(scanner, url: str) -> None:
    """scanner の per-URL/per-origin 重複ガードから ``url`` を外す（純粋・副作用最小）。

    再ログイン後の再試行で scan_page(url) を確実に再実行させるため、各スキャナが
    使う既知のガード集合（``_checked_urls`` / ``_tested_urls`` / ``_tested_endpoints``）
    から該当エントリを取り除く。
    """
    for attr in ("_checked_urls", "_tested_urls"):
        s = getattr(scanner, attr, None)
        if isinstance(s, set):
            s.discard(url)
    origins = getattr(scanner, "_tested_endpoints", None)
    if isinstance(origins, set):
        try:
            from urllib.parse import urlparse as _up
            p = _up(url)
            origins.discard(f"{p.scheme}://{p.netloc}")
        except Exception:
            pass


def _cookie_path_matches(request_path: str, cookie_path: str) -> bool:
    """RFC 6265 の path-match（純粋関数・``url_scope.path_within`` へ委譲）。

    Cookie の ``Path`` 属性が要求パスにマッチするか。``cookie_path`` が要求パスの
    プレフィックス（境界はスラッシュ）であれば送出してよい（/admin が /administrator に
    誤マッチしない）。
    """
    return url_scope.path_within(request_path or "/", cookie_path or "/")


def _idna_host(host: str) -> str:
    """ホスト名を小文字＋IDNA（Punycode）へ正規化する（純粋・``url_scope.idna_host``）。"""
    return url_scope.idna_host(host)


def _redirect_scope_to_add(effective_origin: str, target_url: str) -> str:
    """手動巡回の実効 URL が target と異なる同一ホストなら、追加すべき scope を返す（純粋）。
    該当しなければ ""。

    別ホストや同一 origin では "" を返し、scheme・ポート変更だけを反映する。
    設定 scope のパス・query 限定（例 ``http://host/app`` / ``http://host/action?op=save``）は昇格後
    scope にも引き継ぐ。origin 全体へ広げると未許可パスへ能動 probe が及び、query を落とすと query 限定
    target が access-only 扱いになって検査されない。ホスト/ポートの正規化は
    ``url_scope.origin_tuple``（IDNA・既定ポート補完）が正典（Unicode 設定と Punycode 保存の
    不一致で昇格を落とさない）。
    """
    if not effective_origin:
        return ""
    from urllib.parse import urlparse as _up
    ep, tp = _up(effective_origin), _up(target_url or "")
    e_scheme, e_host, e_port = url_scope.origin_tuple(effective_origin)
    t_scheme, t_host, t_port = url_scope.origin_tuple(target_url or "")
    if (e_host and t_host
            and e_scheme in url_scope.DEFAULT_PORTS and t_scheme in url_scope.DEFAULT_PORTS
            and e_host == t_host
            and (e_scheme, e_port) != (t_scheme, t_port)):
        _path = tp.path.rstrip("/")
        _query = f"?{tp.query}" if tp.query else ""
        return f"{ep.scheme}://{ep.netloc}{_path}{_query}"
    return ""


def _scope_path_contains(effective_url: str, scope_url: str) -> int:
    """scope のパスが実効 URL のパスを含めばパス長（具体度）、含まなければ -1（純粋）。"""
    from urllib.parse import urlparse as _up
    sp = _up(scope_url or "").path.rstrip("/")
    ep = _up(effective_url or "").path or "/"
    if not sp:
        return 0
    return len(sp) if url_scope.path_within(ep, sp) else -1



def _promote_redirect_scope(
    effective_origin: str,
    target_url: str,
    target_urls: list,
    access_urls: list,
) -> tuple[str, bool]:
    """手動巡回の実効 URL を昇格すべき scope と、その役割を返す（純粋）。

    戻り値 ``(scope, is_attack)``。攻撃対象 scope（target_url/target_urls）由来なら ``True``、
    access-only scope 由来なら ``False``（access-only の IdP/支援 origin を攻撃対象へ昇格させない）。
    同一ホストに攻撃・access の scope が別パスで並ぶ場合は、実効 URL のパスを**実際に含む**最も具体的な
    設定 scope を選び、その役割を保つ（/login の access seed を /app の攻撃 scope に誤帰属させない）。
    どのパスにも含まれない場合だけ従来どおり設定順（攻撃→access）の最初の同一ホスト scope を採る。
    該当なしは ``("", False)``。
    """
    # primary の攻撃 scope は init で origin（scheme://netloc）へ正規化されている。生の target_url の
    # パスを引き継ぐと https 昇格後の scope が縮みカバレッジが減るため origin で評価する。
    from urllib.parse import urlparse as _up
    _pp = _up(target_url or "")
    primary = f"{_pp.scheme}://{_pp.netloc}" if _pp.scheme and _pp.netloc else target_url
    candidates = []  # (具体度, 設定順, scope, is_attack)
    for order, (cfg, is_attack) in enumerate(
        [(primary, True)] + [(u, True) for u in target_urls] + [(u, False) for u in access_urls]
    ):
        scope = _redirect_scope_to_add(effective_origin, cfg)
        if not scope or scope in (target_urls if is_attack else access_urls):
            continue
        candidates.append((_scope_path_contains(effective_origin, cfg), order, scope, is_attack))
    if not candidates:
        return "", False
    contained = [c for c in candidates if c[0] >= 0]
    pool = contained or candidates
    best = sorted(pool, key=lambda c: (-c[0], c[1]))[0] if contained else min(pool, key=lambda c: c[1])
    return best[2], best[3]

def _scoped_cookie_header(cookies: list | None, url: str) -> str | None:
    """ブラウザ jar の cookie 群から、``url`` のホスト/パスへ送られる Cookie ヘッダを作る（純粋・RFC6265）。

    domain（host-only は完全一致のみ・domain-scoped は suffix 可。``url_scope.host_matches``）と
    path（``_cookie_path_matches``）で絞り、Path の長い順（§5.4）に並べる。空なら ""。同一ホストでも
    origin ルート(/) と page(/admin)で送るべき Cookie が変わる（Path=/admin は / に送らない）ため、
    URL 単位でスコープした文字列を返す。
    """
    if cookies is None:
        return None  # 取得失敗と正当な空 jar を区別する。
    from urllib.parse import urlparse as _up
    parsed = _up(url or "")
    target_host = url_scope.idna_host(parsed.hostname or "")
    # cookie path-match は URI の path 成分だけで行う（``;params`` は含めない。RFC6265 §5.1.4 の
    # 既定 path 算出と同様に、``/dav;jsessionid=1`` へ Path=/dav の Cookie を送る従来挙動を保つ）。
    req_path = parsed.path or "/"
    is_https = (parsed.scheme or "").lower() == "https"
    matched: list[tuple[str, str]] = []
    for c in (cookies or []):
        name = c.get("name")
        if not name:
            continue
        # Secure Cookie は HTTPS 宛以外に送らない（ブラウザの Secure 強制と同じ）。手組み Cookie を
        # 平文 HTTP へ送ると TRACE 反射等で秘匿値が漏れる。
        if c.get("secure") and not is_https:
            continue
        raw_dom = str(c.get("domain", ""))
        is_domain_cookie = raw_dom.startswith(".")
        if raw_dom.lstrip(".") and target_host and not url_scope.host_matches(
            target_host, raw_dom, allow_subdomain=is_domain_cookie
        ):
            continue
        cpath = str(c.get("path", "/") or "/")
        if not _cookie_path_matches(req_path, cpath):
            continue
        # CHIPS（partitioned）Cookie は partitionKey の top-level site でだけ送られる。直接 probe の
        # top-level は宛先自身なので、宛先の schemeful site に一致しない partition の Cookie は送らない
        # （別 partition の資格情報で認証・TRACE で露出しない）。
        pkey = c.get("partitionKey")
        if pkey:
            kp = _up(pkey if "://" in str(pkey) else f"https://{pkey}")
            khost = url_scope.idna_host(kp.hostname or "")
            if not (khost and (kp.scheme or "").lower() == (parsed.scheme or "").lower()
                    and url_scope.host_matches(target_host, khost)):
                continue
        matched.append((cpath, f"{name}={c.get('value', '')}"))
    matched.sort(key=lambda pv: len(pv[0]), reverse=True)
    return "; ".join(pv[1] for pv in matched)

import yaml
from rich.console import Console
from rich.rule import Rule
from rich.markup import escape
from rich.table import Table
from rich import box as rbox

from .attack_planner import AttackPlanner, FieldAttackPlan, PageAttackPlan
from .adaptive_payload import AdaptivePayloadEngine
from .browser import BrowserManager, bucketize_status_counts, canonical_host
from .header_scope import allowed_header_origins, headers_allowed_for_url
from .url_normalize import key_url, normalize_proxy_server
from .tls_config import TLSConfig
from .chain_scanner import ChainScanner, ChainFinding
from .ctf_flag_finder import FlagFinder
from . import llm_budget, llm_gate, phase_gate
from .intervention import (
    ScanController, AbortScan, PhaseInterrupted, SkipField, SkipPage, finishing_unit, in_finishing_unit,
)
from .monitor import MonitorServer
from .payload_gen import PayloadGenerator
from .injection_point import InjectionPoint
from .scanners.base import (
    Finding,
    ProvenanceError,
    finding_dedup_key_for,
    injection_point_from_finding,
)
from .scanners.sqli import SQLiScanner, SQL_ERROR_PATTERNS
from .scanners.xss import XSSScanner
from .scanners.os_injection import OSInjectionScanner
from .scanners.ssti import SSTIScanner
from .scanners.path_traversal import PathTraversalScanner
from .scanners.csrf import CSRFScanner
from .scanners.header_injection import HeaderInjectionScanner
from .scanners.mail_header import MailHeaderInjectionScanner
from .scanners.open_redirect import OpenRedirectScanner
from .scanners.clickjacking import ClickjackingScanner
from .scanners.session import SessionScanner
from .scanners.privesc import PrivEscScanner
from .scanners.dom_xss import DOMXSSScanner
from .scanners.stored_xss import StoredXSSScanner
from .scanners.cors import CORSScanner
from .scanners.info_disclosure import InfoDisclosureScanner
from .scanners.host_header import HostHeaderScanner
from .scanners.security_headers import SecurityHeadersScanner
from .scanners.nosql_injection import NoSQLInjectionScanner
from .scanners.deserialization import DeserializationScanner
from .scanners.request_smuggling import RequestSmugglingScanner
from .scanners.ssrf import SSRFScanner
from .scanners.graphql import GraphQLScanner
from .scanners.jwt_scanner import JWTScanner
from .scanners.cms import CmsScanner
from .waf_detector import WAFDetector
from .payload_learning import PayloadLearner, origin_key
from .flow_runner import ScanFlow, FlowRunner
from .oob_email import OOBEmailConfig, EmailSink, make_oob_token, oob_address, resolve_oob_config

console = Console()

CONFIG_DIR = Path(__file__).parent.parent / "config"
from wscan.state_paths import catalog_source_files, readable_state_file  # noqa: E402
OUTPUT_BASE = Path.cwd() / "output"


def _interleave_payloads(
    primary: list, secondary: list, *, primary_run: int = 2
) -> list:
    """primary を primary_run 個ごとに secondary を1個挟んで連結する。

    curated(既定) を優先しつつ community を分散配置することで、下流の件数 cap
    （`payload_gen` の no-LLM 経路は `max_total` で先頭のみ展開）を越えても
    community ペイロードが必ず代表される。各列内の相対順序は保つ。
    """
    out: list = []
    i = j = 0
    while i < len(primary) or j < len(secondary):
        for _ in range(primary_run):
            if i < len(primary):
                out.append(primary[i])
                i += 1
        if j < len(secondary):
            out.append(secondary[j])
            j += 1
    return out


def merge_community_payloads(default_payloads: dict, community_payloads: dict) -> dict:
    """既定(curated)を優先しつつ、未収録の community を 2:1 でインターリーブする。

    単純な末尾追記だと、curated だけで `payload_gen` の no-LLM 件数 cap を
    使い切る check_type（xss/sqli/os 等）で community が一切使われない。
    インターリーブにより cap 内にも community を行き渡らせる。
    """
    merged: dict = {
        key: list(value) if isinstance(value, list) else value
        for key, value in (default_payloads or {}).items()
    }
    for check_type, payloads in (community_payloads or {}).items():
        if not isinstance(payloads, list):
            continue
        community_items = [p for p in payloads if isinstance(p, str)]
        if not community_items:
            continue
        if check_type in merged and not isinstance(merged.get(check_type), list):
            continue
        curated = merged.get(check_type, [])
        seen = set(curated)
        new_items = []
        new_seen = set()
        for payload in community_items:
            if payload in seen or payload in new_seen:
                continue
            new_seen.add(payload)
            new_items.append(payload)
        merged[check_type] = _interleave_payloads(curated, new_items, primary_run=2)
    return merged


def _community_payloads_enabled_by_config(path: Path | None = None) -> bool:
    """config/wscan.yaml の features.community_payloads を読む。"""
    config_path = path or (CONFIG_DIR / "wscan.yaml")
    try:
        with open(config_path, encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        features = raw.get("features", {}) or {}
        return bool(features.get("community_payloads", True))
    except Exception:
        return True


def _component_intel_config(path: Path | None = None) -> dict:
    """config/wscan.yaml の features.component_intel と component_intel ブロックを読む。

    ``{"enabled": bool, "eol_base_url": str, "timeout": float}`` を返す。既定 off。
    外部 API 情報（base URL・timeout）を設定で管理するためのチョークポイント。
    """
    config_path = path or (CONFIG_DIR / "wscan.yaml")
    result = {"enabled": False, "eol_base_url": "https://endoflife.date",
              "osv_base_url": "https://api.osv.dev", "nvd_enabled": False,
              "nvd_base_url": "https://services.nvd.nist.gov", "timeout": 8.0}
    try:
        with open(config_path, encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        result["enabled"] = bool((raw.get("features", {}) or {}).get("component_intel", False))
        block = raw.get("component_intel", {}) or {}
        if block.get("eol_base_url"):
            result["eol_base_url"] = str(block["eol_base_url"])
        if block.get("osv_base_url"):
            result["osv_base_url"] = str(block["osv_base_url"])
        result["nvd_enabled"] = bool(block.get("nvd_enabled", False))
        if block.get("nvd_base_url"):
            result["nvd_base_url"] = str(block["nvd_base_url"])
        if block.get("timeout") is not None:
            result["timeout"] = float(block["timeout"])
    except Exception:
        pass
    return result


def _tls_scan_enabled_by_config(path: Path | None = None) -> bool:
    """config/wscan.yaml の features.tls_scan を読む（既定 off）。"""
    config_path = path or (CONFIG_DIR / "wscan.yaml")
    try:
        with open(config_path, encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        return bool((raw.get("features", {}) or {}).get("tls_scan", False))
    except Exception:
        return False


def _token_lifecycle_manager_enabled_by_config(path: Path | None = None) -> bool:
    """config/wscan.yaml の features.token_lifecycle_manager を読む（既定 off、token lifecycle Increment 1）。"""
    config_path = path or (CONFIG_DIR / "wscan.yaml")
    try:
        with open(config_path, encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        return bool((raw.get("features", {}) or {}).get("token_lifecycle_manager", False))
    except Exception:
        return False


def _payload_evolution_enabled_by_config(path: Path | None = None) -> bool:
    """config/wscan.yaml の features.payload_evolution を読む。"""
    config_path = path or (CONFIG_DIR / "wscan.yaml")
    try:
        with open(config_path, encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        features = raw.get("features", {}) or {}
        return bool(features.get("payload_evolution", True))
    except Exception:
        return True


def _payload_mutation_enabled_by_config(path: Path | None = None) -> bool:
    """config/wscan.yaml の features.payload_mutation を読む。"""
    config_path = path or (CONFIG_DIR / "wscan.yaml")
    try:
        with open(config_path, encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        features = raw.get("features", {}) or {}
        return bool(features.get("payload_mutation", True))
    except Exception:
        return True


# ---------------------------------------------------------------------------
# Registration page / form detection
# ---------------------------------------------------------------------------

# URL path patterns that strongly suggest a new-account registration page
_REGISTRATION_URL_RE = re.compile(
    r"/(register|signup|sign[_-]up|new[_-]?account|create[_-]?account|join|enroll"
    r"|account/new|user/new|users/new|member/new|members/new"
    r"|新規登録|会員登録|ユーザー登録|アカウント登録|メンバー登録)",
    re.IGNORECASE,
)

# Field name / id patterns that only appear in registration (confirm-password) forms
_REGISTRATION_FIELD_RE = re.compile(
    r"^(confirm[_-]?pass(word)?|pass(word)?[_-]?confirm"
    r"|pass(word)?[_-]?(2|two|again|repeat|retry|check|verify|verification)"
    r"|re[_-]?pass(word)?|re[_-]?enter[_-]?pass(word)?"
    r"|password_?confirmation|passwordConfirmation"
    r"|repeat_?password|new_?password_?confirm"
    r"|パスワード確認|確認用パスワード)$",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Data class for crawled pages
# ---------------------------------------------------------------------------

@dataclass
class CrawledPage:
    """Page data collected during Phase 1 crawl (no payload injection)."""
    url: str
    html: str
    forms: list
    url_params: list
    depth: int
    # クロール時点で捕捉した外部スクリプト本文 {絶対URL: body}。
    # 攻撃フェーズでは navigate() が network 捕捉をクリアするため、ここに
    # スナップショットしておくと js_static が別ページに遷移後でも外部 JS を
    # 正しく解析できる。
    external_scripts: dict = dc_field(default_factory=dict)
    source: str = "crawl"



def _crawl_review_wants_recrawl(command: str) -> bool:
    """検査前レビューの応答が「再巡回」要求かを判定する純粋関数。

    「検査開始(continue)」では再巡回しない＝レビューを再表示するループを防ぐ。
    追加URL/手動巡回JSONはユーザーが明示的に「再巡回」を選んだときだけ反映する
    （以前は continue でも追加URL/手動ファイルがあると再巡回に入り、設定の手動巡回
    ファイルが自動補完されると無限にレビューが出続けてしまっていた）。
    """
    return (command or "").strip().lower() == "recrawl"


_ADAPTIVE_PAGE_LEVEL_CHECKS = frozenset({"csrf", "session", "clickjacking"})
# js_analysis の DOM sink 観測（ページ全体）を付与する check。DOM XSS 系のみ。
# SQLi/OS 等の無関係 check に DOM XSS flow を grounded 証拠として渡さない。
_DOM_OBS_CHECKS = frozenset({"xss", "dom_xss"})


# 反射/生存文字 probe を動かしてよい check。evolution wave（evolved_payloads）が
# 配線され、かつ **任意のテキストフィールドを一律に攻撃する** generic 注入系のみ。
# ここに:
#  - 受動スキャナ（js_static/security_headers 等）を入れない＝受動監査を能動化しない。
#  - field-selective な注入系（ssrf/open_redirect＝URL/redirect っぽい field 以外は無送信）も
#    入れない＝username/password 等の無関係 field へ marker を注入しない。
# default-safe（未収録/未知 check では probe しない）。CLAUDE.md の evolution 配線と一致。



# LLM 枯渇の一時停止中に全画面が切断した場合、再接続を待つ秒数。
OPERATOR_RECONNECT_GRACE_SECONDS = 60.0


def _stop_for_llm(engine) -> None:
    engine._llm_stop = True
    engine.scan_aborted = True
    engine.controller.request_abort(finish_units=True)


async def _stop_when_operator_leaves(engine, role: str, reason: str) -> None:
    """LLM 枯渇の一時停止中に操作者がいなくなったら、猶予の後に stop にする。"""
    gone_since = None
    while engine.controller.system_paused():
        if engine.monitor.has_operator():
            gone_since = None
        else:
            gone_since = time.monotonic() if gone_since is None else gone_since
            if time.monotonic() - gone_since >= OPERATOR_RECONNECT_GRACE_SECONDS:
                engine.wave_errors.append(f"llm_exhausted:stop:{role or 'default'}:{reason}")
                console.print("[yellow]操作画面が切断されたままのため、スキャンを中断します[/yellow]")
                _stop_for_llm(engine)
                return
        await asyncio.sleep(min(1.0, OPERATOR_RECONNECT_GRACE_SECONDS / 4))


def _raise_if_stopping(engine) -> None:
    """中断が決まった後は、次の単位を始めない。"""
    controller = getattr(engine, "controller", None)
    if controller is not None and controller.stop_requested():
        raise AbortScan("scan stopping")


def _adaptive_llm_fixable(pg) -> bool:
    """適応の LLM が使えないのが、接続の設定を直せば解けるものか（利用者が切った場合は含まない）。"""
    snapshot = getattr(pg, "config_snapshot", None)
    if snapshot is None:
        return False
    if hasattr(snapshot, "is_role_disabled") and snapshot.is_role_disabled("adaptive"):
        return False
    if snapshot.corrupt_blocked or snapshot.role_error("adaptive"):
        return True
    from . import llm_privacy

    with pg.use_role("adaptive"):
        conn = pg.active_connection()
    return bool(conn is not None and conn.saved and llm_privacy.policy_from_pg(pg).send_policy != "disabled")


def _adaptive_checkpoint_check(check_name: str) -> str:
    """adaptive の完了単位を check_type ごとに生成する。"""
    return f"(adaptive:{check_name})"


def _dialog_flooded(fired: int, dismiss_failed: bool) -> bool:
    """区間内の dialog 発火数と dismiss 失敗フラグから flood/wedge を判定する（純粋）。"""
    return fired > 3 or bool(dismiss_failed)


def _field_check_checkpointable(errored: bool, truncated: bool, wedged: bool) -> bool:
    """field×check 単位を完了として checkpoint してよいか（純粋）。

    例外・time-box 打切り・dialog flood/wedge 中の実行は「健全 page で probe が走った」陽性証拠が
    無いため完了化しない（resume で再試行。finding は dedup 済みなので再実行で重複しない）。"""
    return not (errored or truncated or wedged)


# ---------------------------------------------------------------------------
# Scan Engine
# ---------------------------------------------------------------------------

def _default_llm_concurrency(provider: str) -> int:
    """LLM 並列度の既定（純粋）。ローカル（ollama）や none は 1、cloud は 3 から。

    planner はページ単位 LLM call を asyncio.gather で一括するため、ローカルモデルでは
    同時多発で 75s timeout を繰り返す（LLM-005）。ブラウザ worker 数と LLM 並列度を分離する。
    """
    prov = (provider or "").strip().lower()
    if prov in ("ollama", "none", ""):
        return 1
    return 3


def is_url_excluded(url: str, exclude_urls) -> bool:
    """Return True if *url* matches any entry in the exclude_urls set.

    Matching rules:
      - Full URL exact match
      - Full URL prefix match (e.g. 'https://host/admin' excludes /admin/*)
      - Path-only patterns starting with '/' (e.g. '/logout', '/admin/')
        match against the URL's path on any host. Useful for excluding
        destructive endpoints regardless of scheme/host normalisation.
      - Wildcard patterns using '*' (full-width '＊' is also accepted),
        e.g. '/dontScan/*' excludes the path and everything beneath it,
        'https://host/admin/*' excludes that whole sub-tree, and
        '*/preview' matches any path ending in '/preview'. Matching is
        glob-style via fnmatch.
      - Patterns are matched case-insensitively for paths so that
        '/Logout' and '/logout' are treated the same.
    """
    if not url or not exclude_urls:
        return False
    try:
        parsed = urlparse(url)
    except Exception:
        parsed = None
    url_path = (parsed.path or "") if parsed else ""
    url_lower = url.lower()
    path_lower = url_path.lower()
    for pattern in exclude_urls:
        if not pattern:
            continue
        # Normalise the full-width asterisk that Japanese input often
        # produces ('＊' -> '*') and lower-case for case-insensitivity.
        p = pattern.strip().replace("＊", "*")
        if not p:
            continue
        pl = p.lower()
        is_full_url = pl.startswith(("http://", "https://"))
        target = url_lower if is_full_url else path_lower

        # Wildcard pattern: glob-style match.
        if "*" in pl:
            if fnmatch.fnmatch(target, pl):
                return True
            # Treat a trailing '/*' as also matching the base path itself
            # so that '/dontScan/*' excludes '/dontScan' (no trailing slash).
            if pl.endswith("/*") and target == pl[:-2]:
                return True
            continue

        # Full-URL match (exact or prefix), case-insensitive
        if is_full_url:
            if url_lower == pl or url_lower.startswith(pl):
                return True
            continue
        # Path-only pattern: match against the URL path
        if pl.startswith("/"):
            if path_lower == pl or path_lower.startswith(pl):
                return True
            continue
        # Bare token: substring match on the path (defensive, lower-cased)
        if pl in path_lower:
            return True
    return False


def resolve_engine_checks(
    checks, *, ctf_mode: bool = False,
    component_intel: Optional[bool] = None, tls_scan: Optional[bool] = None,
) -> list[str]:
    """engine が実際に使う検査の集合。serve の再開の受付も同じものを checkpoint と比べる。

    ``component_intel`` / ``tls_scan`` の ``None`` は指定なし（checks の明示か設定ファイルに従う）。
    ここで足さない ``cms`` / ``privesc`` は実行中の scanner だけに加わり、checks には入らない。
    """
    from wscan.capability_manifest import get_default_checks
    out = list(checks) if checks else get_default_checks()
    if component_intel is None:
        component_intel = "outdated_components" in out or _component_intel_config()["enabled"]
    if tls_scan is None:
        tls_scan = "tls_scan" in out or _tls_scan_enabled_by_config()
    for name, wanted in (("ssti", ctf_mode), ("outdated_components", component_intel), ("tls_scan", tls_scan)):
        if wanted and name not in out:
            out.append(name)
    return out


class ScanEngine:
    """Main scanning engine — 4-phase pipeline."""

    def __init__(
        self,
        url: str,
        monitor: Optional[MonitorServer] = None,
        payloads_file: Optional[str] = None,
        depth: int = 2,
        headless: bool = False,
        llm_provider: str = "ollama",
        ollama_model: str = "llama3",
        ollama_url: str = "http://localhost:11434",
        openai_model: str = "gpt-4o-mini",
        gemini_model: str = "gemini-2.0-flash",
        claude_model: str = "claude-haiku-4-5-20251001",
        openai_base_url: str = "",
        role_models: Optional[dict] = None,
        llm_connections: Optional[list] = None,
        role_connections: Optional[dict] = None,
        llm_fallback: Optional[dict] = None,
        llm_timeout_seconds: float = 30.0,
        llm_stream_timeout_seconds: float = 90.0,
        llm_max_retries: int = 2,
        llm_send_policy: Optional[str] = None,
        allow_external_llm: Optional[bool] = None,
        allowed_llm_endpoints: Optional[list] = None,
        checks: Optional[list] = None,
        output_dir: Optional[str] = None,
        timeout: int = 30,
        max_forms: int = 50,
        exclude_fields: Optional[list] = None,
        exclude_urls: Optional[list] = None,
        ctf_mode: bool = False,
        ctf_flag_pattern: str = "",
        cookies: str = "",
        cookie_list: Optional[list] = None,
        low_priv_cookies: str = "",
        low_priv_cookie_list: Optional[list] = None,
        auth_user: str = "",
        auth_pass: str = "",
        use_planner: bool = True,
        interactive_plan: bool = False,
        interactive_crawl_review: bool = False,
        skip_registration: bool = True,
        open_report: bool = True,
        proxy: str = "",
        login_url: str = "",
        login_user_field: str = "username",
        login_pass_field: str = "password",
        login_success_indicator: str = "",
        mfa_type: Optional[str] = None,
        mfa_field: str = "",
        mfa_selector: str = "",
        mfa_totp_secret: str = "",
        mfa_totp_uri: str = "",
        mfa_totp_qr: str = "",
        mfa_totp_digits: int = 0,
        mfa_totp_period: int = 0,
        mfa_totp_algorithm: str = "",
        mfa_email_account: str = "",
        mfa_email_imap: Optional[dict] = None,
        learning_file: Optional[str] = None,
        # Feature flags (from config/wscan.yaml via main.py)
        enable_ai_analysis: bool = True,
        enable_waf_detection: bool = True,
        enable_payload_learning: bool = True,
        enable_community_payloads: Optional[bool] = None,
        enable_component_intel: Optional[bool] = None,
        component_intel_server: Optional[dict] = None,  # serve の画面で保存した値
        mfa_defaults: Optional[dict] = None,  # 同じく WSCAN_MFA_* の形。環境変数が勝つ
        enable_tls_scan: Optional[bool] = None,
        enable_payload_evolution: Optional[bool] = None,
        enable_payload_mutation: Optional[bool] = None,
        enable_adaptive_payloads: bool = True,
        token_lifecycle_manager: Optional[bool] = None,
        enable_sitemap_crawl: bool = True,
        enable_llm_web_browsing: bool = False,
        # Concurrent scanning
        concurrency: int = 1,
        # Multi-step attack flows
        flows: Optional[list] = None,
        # Fast mode
        max_payloads: int = 0,   # 0 = no limit; fast mode default: 12
        fast_mode: bool = False,  # sets sleep_factor=0
        # A: Multi-account privilege escalation
        accounts: Optional[list] = None,      # list of {"username":, "password":, "role":}
        auto_register: bool = False,          # auto-create accounts via registration forms
        auto_register_count: int = 2,         # how many accounts to auto-register
        # Opt-in for intrusive, potentially state-changing probes (e.g. privesc
        # verb tampering with POST/PUT/PATCH). Off by default for safety.
        allow_state_changing_probes: bool = False,
        # 注入リクエストの状態変更プロファイル。既定は従来挙動を維持する。
        state_profile: str = "unrestricted",
        # LLM 並列度の上限（0=provider から自動: ollama/none=1, cloud=3）。planner の
        # ページ単位 LLM call を semaphore で絞り、ローカルモデルの timeout 連発を防ぐ（LLM-005）。
        llm_concurrency: int = 0,
        llm_connection: str = "",
        saved_llm=None,  # llm_profiles.SavedLLM（保存接続がある実行だけ）
        llm_budget_tokens=None,  # 要求 / CLI の検査の予算（env・YAML・保存より優先）
        llm_budget_cost_usd=None,
        llm_budget_yaml: Optional[dict] = None,  # llm.budget
        # ①: SPA crawl enhancement
        spa_crawl: bool = False,
        auto_spa_crawl: bool = True,
        # OWASP Sasori Provider（既定 off・Phase 2 は loopback 限定）
        sasori_crawl: bool = False,
        sasori_required: bool = False,
        sasori_dir: str = "",
        # 常時受動観測（既定 false / fail closed）
        passive_observation: bool | dict = False,
        # ハイブリッドモード: Agent偵察で発見したURLをクロールのシードに使う
        seed_urls: Optional[list] = None,
        handoff_cookies: Optional[list] = None,
        # Scope: URLs that are attacked vs. URLs that may be visited only
        target_urls: Optional[list] = None,
        access_urls: Optional[list] = None,
        # I: 差分スキャン — 前回出力ディレクトリのパス
        previous_scan_dir: Optional[str] = None,
        # N: リクエスト間の待機秒数 (0 = 無制限)
        request_delay: float = 0.5,
        navigation_retries: int = 2,
        # K: SARIF 出力を有効にするか
        sarif: bool = True,
        # L: Webhook/Slack 通知
        webhook_url: str = "",
        notify_min_severity: str = "high",
        # O: HAR ファイルインポート
        har_path: str = "",
        # 手動巡回ファイルインポート
        manual_crawl_path: str = "",
        # Custom HTTP headers + periodic refresh (Authorization rotation, etc.)
        headers: Optional[dict] = None,
        header_refresh_cmd: str = "",
        header_refresh_interval: float = 0.0,
        header_scope_enforce: bool = True,
        popup_header_intercept: Optional[bool] = None,
        tls_client_cert: str = "",
        tls_client_key: str = "",
        tls_client_pfx: str = "",
        tls_client_cert_password: str = "",
        tls_ca_cert: str = "",
        tls_verify: bool = False,
        # API ファースト検査: OpenAPI/Swagger/Postman スペックのパス
        api_spec_path: str = "",
        # Proxy エクスポート: OWASP ZAP(JSON)/Burp Suite(XML) のパス
        proxy_export_path: str = "",
        # 再開可能スキャン: 直前スキャンの出力ディレクトリ（checkpoint.json を読む）
        resume_dir: str = "",
        enable_checkpoint: bool = True,
        # 検査時間帯ゲート（"09:00-18:00" / "Mon-Fri 22:00-06:00" 等のリスト）
        allowed_hours: Optional[list] = None,
        forbidden_hours: Optional[list] = None,
        # セッション失効時の自動再ログイン
        relogin_on_expiry: bool = True,
        logged_in_marker: str = "",
        # Hybrid の Agent Finding。決定論検証の完了後、レポート直前に併記する
        additional_report_findings: Optional[list[Finding]] = None,
        report_lang: str = "ja",
        test_values: Optional[dict] = None,
        test_value_profile: str = "",
        test_value: Optional[list] = None,
        test_value_runtime: Optional[object] = None,
        # 検査値カタログの明示の選択 {"current": カタログ, "revision": int, "selection": {check: set_id}}。
        # 再開では使わず checkpoint の写しだけを使う。
        payload_catalog: Optional[dict] = None,
        phase_owner: Optional[object] = None,
        record_phase_execution: bool = False,
    ):
        # ユーザーが指定した URL は末尾スラッシュも含めてそのまま保持する。
        # 以前は url.rstrip("/") で末尾の "/" を一律に除去していたが、
        # http://example.com/app/ と /app は別リソースになりうるため、
        # 指定どおりにリクエストする。スコープ判定側 (_normalize_scope_urls /
        # _url_matches_scope など) は両辺を rstrip("/") して比較するので、
        # 末尾スラッシュを保持しても突合は崩れない。
        self.target_url = url.strip()
        self.monitor = monitor
        self.depth = depth
        self.checks = resolve_engine_checks(
            checks, ctf_mode=ctf_mode, component_intel=enable_component_intel, tls_scan=enable_tls_scan)
        self.timeout = timeout
        self.max_forms = max_forms
        self.headless = bool(headless)
        self.ctf_mode = ctf_mode
        self.max_payloads = max_payloads
        self.fast_mode = fast_mode
        # sleep_factor: fast=0.0 (no delays), ctf=0.5, normal=1.0
        if fast_mode:
            self.sleep_factor = 0.0
        elif ctf_mode:
            self.sleep_factor = 0.5
        else:
            self.sleep_factor = 1.0
        # N: effective delay = request_delay * sleep_factor
        # fast_mode forces 0; ctf_mode halves the delay
        self._effective_delay: float = request_delay * self.sleep_factor
        self.navigation_retries: int = max(0, int(navigation_retries))
        self.scan_aborted: bool = False
        self._cookies: str = cookies
        self._synced_token: dict = {}
        self._spa_harvested_urls: set[str] = set()
        self.cookie_list: list = list(cookie_list or [])
        # Normalise low-privilege cookies: prefer list form when both are given
        self.low_priv_cookies: str = low_priv_cookies
        self.low_priv_cookie_list: list = list(low_priv_cookie_list or [])
        # Convert low_priv_cookie_list → cookie-string for httpx usage
        if self.low_priv_cookie_list and not self.low_priv_cookies:
            self.low_priv_cookies = "; ".join(
                f"{c['name']}={c['value']}"
                for c in self.low_priv_cookie_list
                if c.get("name") and c.get("value") is not None
            )
        # A: Multi-account settings
        self.accounts: list = list(accounts or [])
        self.auto_register = auto_register
        self.auto_register_count = auto_register_count
        self.allow_state_changing_probes = allow_state_changing_probes
        canonical_state_profile = str(state_profile or "").strip().lower()
        if canonical_state_profile not in VALID_PROFILES:
            warnings.warn(
                f"Unknown state_profile {state_profile!r}; falling back to 'unrestricted'.",
                RuntimeWarning,
                stacklevel=2,
            )
            canonical_state_profile = "unrestricted"
        self.state_profile = canonical_state_profile
        # token lifecycle Increment 1: httpx FORM トークン lifecycle マネージャ（既定 off。ダッシュボード露出は後続）
        self.token_lifecycle_manager = (
            _token_lifecycle_manager_enabled_by_config()
            if token_lifecycle_manager is None else bool(token_lifecycle_manager)
        )
        # account_sessions: resolved at run time — list of {"username":, "cookies":, "role":}
        self.account_sessions: list = []
        self.account_auth_outcomes: list[dict] = []
        # ①: SPA crawl
        self.spa_crawl = spa_crawl
        self.auto_spa_crawl = auto_spa_crawl
        self.sasori_crawl = bool(sasori_crawl)
        self.sasori_required = bool(sasori_required)
        self.sasori_dir = str(sasori_dir or "").strip()
        self.sasori_last_result = None
        self.passive_observation = passive_observation
        self.observation_pipeline = None
        self.detected_spa = None
        # 自動検出で spa_crawl を有効化したか（明示 --spa-crawl と区別）。
        # 自動有効化時はクリック探索を read-only 運用にし、状態変更しうる操作は
        # allow_state_changing_probes の opt-in を要求する。
        self._spa_auto_enabled = False
        # SPA harvest のページ跨ぎ大域 dedup キー集合 (endpoint, param集合)。
        self._spa_harvest_seen: set = set()
        # JSON body harvest の大域 dedup（dedup_key→template_id・再観測で template を最新化）と、
        # PR-b2 で消費する非永続キュー。
        self._spa_json_harvest_seen: dict = {}
        self.json_injection_points: list[InjectionPoint] = []
        self.xml_injection_points: list[InjectionPoint] = []
        # JS 制御フォーム（submit が preventDefault され fetch JSON で送る SPA ログイン等）の
        # 検出状態。form 送達相関はネイティブ送信を前提とするため JS 制御フォームでは常に
        # 非送達になり、payload 毎の transport_error が数百件に膨らむ。検出済みフォームは
        # (1) 残り probe を短絡し (2) 呼び出し先 JSON エンドポイントを json 注入点へ登録する。
        # key: (page_url, submit_index)／note 済: (check, page_url, submit_index)／
        # 登録済みエンドポイント: (method, endpoint)。
        self._js_form_handled: set = set()
        self._js_form_noted: set = set()
        self._js_form_json_seen: set = set()
        # ハイブリッドモード用シード URL (Agent偵察で発見したURL)
        self.seed_urls: list = list(seed_urls or [])
        self.handoff_cookies: list = list(handoff_cookies or [])
        self.additional_report_findings: list[Finding] = list(
            additional_report_findings or []
        )
        primary_origin = self._origin_for(self.target_url)
        self.additional_target_urls: list[str] = self._normalize_scope_urls(list(target_urls or []))
        self.target_urls: list[str] = self._normalize_scope_urls(
            [primary_origin] + self.additional_target_urls
        )
        self.access_urls: list[str] = self._normalize_scope_urls(
            list(access_urls or []) + ([login_url] if login_url else [])
        )
        self._coverage_hosts: set[str] = _coverage_allowed_hosts(
            self.target_urls,
            self.access_urls,
        )
        # Concurrent attack workers exist only for the duration of that phase.
        # Keep the live instances here so a newly observed canonical landing
        # origin can be applied consistently to every active network capture.
        self._coverage_workers: list = []
        # I: 差分スキャン
        self.previous_scan_dir: Optional[str] = previous_scan_dir
        # K: SARIF 出力フラグ
        self.sarif: bool = sarif
        from .i18n import normalize_lang
        self.report_lang = normalize_lang(report_lang)
        # O: HAR インポートパス
        self.har_path: str = har_path
        # 手動巡回インポートパス
        self.manual_crawl_path: str = manual_crawl_path
        # API ファースト検査: スペック取り込みパスと、取り込んだ JSON 操作群
        # （mass_assignment 等が利用する RequestTemplate のリスト）
        self.api_spec_path: str = api_spec_path
        self.proxy_export_path: str = proxy_export_path
        self.api_seed_requests: list = []
        # JSON body の実値を含み得るため、永続化しないメモリ内レジストリ。
        self.injection_templates: dict[str, dict] = {}
        # API スペック由来 URL の集合（GraphQL の具体 URL probe を API/GraphQL 系のみへ
        # 限定するために参照。全クロールページへ probe を撒かないためのゲート）。
        self.api_seed_urls: set = set()
        # API テンプレート検査中に認証失効（401/login）を観測したときに立つフラグ。
        # mass_assignment 等がベースライン応答で検知し、_run_api_template_checks が
        # 「済み」記録を抑止して resume での恒久スキップを防ぐ。
        self._api_auth_failed: bool = False
        # JSON body 注入 transport(_apply_json_payload)が実応答を 1 度でも受信したら立つ。
        # _run_json_injection_checks が「送信成功の証拠」として mark 前に確認し、transport
        # 失敗(timeout/TLS/DNS/proxy)で空振りした probe の恒久スキップ(偽陰性)を防ぐ。
        self._json_probe_sent: bool = False
        # JSON body 注入 probe が**有効な結果を出せなかった**ら立つ：通信失敗（timeout/TLS/
        # DNS/proxy 等の例外）または replay 不能（テンプレ不在＝resume で nonce 変化/cap 到達に
        # より再生成されなかった等）。scan は「済み」記録を抑止し、verify は terminal な assumed
        # へ倒すのに使う（_json_probe_sent だけでは baseline 成功で誤 mark／None だけでは verify が
        # 汎用フォールバックへ落ち unreproduced 誤格下げ、を防ぐ）。
        self._json_probe_failed: bool = False
        self._xml_probe_sent: bool = False
        self._xml_probe_failed: bool = False
        # 再開可能スキャン
        self.resume_dir: str = resume_dir
        self.enable_checkpoint: bool = enable_checkpoint
        self.checkpoint = None  # CheckpointState（run() で初期化）
        # セッション失効時の自動再ログイン
        self.relogin_on_expiry: bool = relogin_on_expiry
        # 認証済みの目印（指定が無ければログイン成功判定文字列を流用）
        self._explicit_logged_in_marker: str = logged_in_marker
        self.logged_in_marker: str = logged_in_marker or login_success_indicator
        self._relogin_count: int = 0
        self._relogin_failed: bool = False
        # L: Webhook/Slack 通知マネージャー
        if webhook_url:
            from wscan.notification import NotificationManager
            self._notifier = NotificationManager(
                webhook_url=webhook_url,
                min_severity=notify_min_severity,
            )
        else:
            self._notifier = None
        # 保留中の per-finding 通知タスク（shutdown 前に並行 drain する）
        self._notify_tasks: list = []
        # C: CMS 検出結果 (crawl時に設定)
        self.detected_cms = None
        self._cms_origin: str = ""
        # ページ単位の js_analysis risk キャッシュ（url -> list[JsRisk]）。
        self._js_risks_cache: dict = {}
        # origin(scheme://netloc) → 主要応答ヘッダ dict。multi-origin(--target-url)で
        # planner fingerprint を origin 別に出すため origin キーで保持する。
        self.detected_tech_headers: dict = {}

        self.use_planner = use_planner
        self.interactive_plan = interactive_plan
        self.interactive_crawl_review = interactive_crawl_review
        self.skip_registration = skip_registration
        self.open_report = open_report
        # 空白のみ/scheme 欠落/不正値を正規化（BrowserManager と httpx で共有）。
        # 不正値は Playwright launch 前に明示エラーへ倒す（"Invalid URL" 回避）。
        self.proxy = proxy = normalize_proxy_server(proxy)
        self.tls_config = TLSConfig.from_values(
            client_cert=tls_client_cert,
            client_key=tls_client_key,
            client_pfx=tls_client_pfx,
            client_cert_password=tls_client_cert_password,
            ca_cert=tls_ca_cert,
            verify_tls=tls_verify,
        )
        tls_errors = self.tls_config.validate_paths()
        if tls_errors:
            raise ValueError("; ".join(tls_errors))
        self.login_url = login_url
        self.login_user_field = login_user_field
        self.login_pass_field = login_pass_field
        self.login_success_indicator = login_success_indicator
        # Feature on/off
        self.enable_ai_analysis = enable_ai_analysis
        self.enable_waf_detection = enable_waf_detection
        self.enable_payload_learning = enable_payload_learning
        # 明示指定(True/False)を最優先し、None のときだけ config を既定として読む
        # （CLI/API の明示値が config:false で握り潰されないようにする）。
        self.enable_payload_mutation = (
            _payload_mutation_enabled_by_config()
            if enable_payload_mutation is None
            else enable_payload_mutation
        )
        self.enable_payload_evolution = (
            _payload_evolution_enabled_by_config()
            if enable_payload_evolution is None
            else enable_payload_evolution
        )
        self.enable_evolution_observation_reuse = self.enable_payload_evolution
        self.enable_community_payloads = (
            _community_payloads_enabled_by_config()
            if enable_community_payloads is None
            else enable_community_payloads
        )
        self.enable_adaptive_payloads = enable_adaptive_payloads
        self.enable_sitemap_crawl = enable_sitemap_crawl
        self.enable_llm_web_browsing = enable_llm_web_browsing
        self.concurrency = max(1, concurrency)
        # Multi-step attack flows (list[ScanFlow])
        self.flows: list[ScanFlow] = ScanFlow.list_from_dicts(flows or [])
        # EOL コンポーネント検査（opt-in）。有効時のみ endoflife.date への照会設定を
        # self.component_intel に持ち、outdated_components を checks に追加する（既定 off＝スキャンの
        # ネット非依存を維持）。有効/無効は enable_component_intel（ダッシュボード/CLI 上書き）優先、
        # 未指定なら config/wscan.yaml の features.component_intel。base URL/timeout は常に config から。
        _ci_cfg = {**_component_intel_config(), **(component_intel_server or {})}
        # enable 未指定なら、checks に outdated_components が明示されていれば有効化し、無ければ config。
        # これで CLI/ダッシュボード経由でなく checks を直接渡す BatchRunner 等でも、明示指定した
        # 検査が config off のまま黙って no-op にならない（TLS 隣接ロジックと対称）。
        _ci_enabled = (
            ("outdated_components" in self.checks or _ci_cfg["enabled"])
            if enable_component_intel is None
            else bool(enable_component_intel)
        )
        self.component_intel: dict = {
            "enabled": _ci_enabled,
            "eol_base_url": _ci_cfg["eol_base_url"],
            "osv_base_url": _ci_cfg.get("osv_base_url", "https://api.osv.dev"),
            "nvd_enabled": _ci_cfg.get("nvd_enabled", False),
            "nvd_base_url": _ci_cfg.get("nvd_base_url", "https://services.nvd.nist.gov"),
            "timeout": _ci_cfg["timeout"],
            "nvd_api_key": _ci_cfg.get("nvd_api_key", os.environ.get("WSCAN_NVD_API_KEY", "")),
        }
        # TLS 設定不備検査（opt-in）。features.tls_scan=true で tls_scan を checks に追加。
        # 有効/無効は enable_tls_scan（ダッシュボード/CLI 上書き）優先。未指定なら、checks に
        # tls_scan が明示されていれば有効化し、無ければ config に従う。これで CLI/ダッシュボード
        # 経由でなく checks を直接渡す呼び出し（batch_runner 等）でも、明示指定した TLS 検査が
        # 無効のまま黙って no-op にならない。
        if enable_tls_scan is None:
            self.tls_scan_enabled = ("tls_scan" in self.checks) or _tls_scan_enabled_by_config()
        else:
            self.tls_scan_enabled = bool(enable_tls_scan)

        # CTF flag finder
        self.flag_finder: Optional[FlagFinder] = FlagFinder(ctf_flag_pattern) if ctf_mode else None
        self.ctf_found_flags: list = []   # [(flag_str, source_url)]

        # Output directory
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        self.output_dir = Path(output_dir) if output_dir else OUTPUT_BASE / ts
        self.output_dir.mkdir(parents=True, exist_ok=True)
        (self.output_dir / "screenshots").mkdir(exist_ok=True)
        # リクエスト/ペイロードの監査ログ。送信した全 HTTP リクエスト
        # (http_requests.jsonl) と投入ペイロード (payloads.jsonl) を保存する。
        from .request_logger import (
            RequestLogger,
            clear_sensitive_headers,
            register_sensitive_headers,
        )
        from .url_normalize import split_proxy_credentials
        self.request_logger = RequestLogger(
            self.output_dir,
            configured_proxy=split_proxy_credentials(self.proxy)[0] if self.proxy else "",
        )
        if self.monitor is not None:
            self.monitor.request_logger = self.request_logger
        # Let the monitor/portal map the running scan to its artifact folder.
        # Only when the output folder is under OUTPUT_BASE (the portal serves
        # reports from there); a custom output_dir elsewhere is not listed.
        if self.monitor is not None:
            try:
                self.output_dir.resolve().relative_to(OUTPUT_BASE.resolve())
                self.monitor.bind_scan_dir(self.output_dir.name)
            except (ValueError, OSError):
                self.monitor.bind_scan_dir("")
            except Exception as exc:
                self.wave_errors.append(f"monitor_scan_id: {type(exc).__name__}: {exc}")
                console.print(f"[yellow]Warning: Could not bind monitor scan id: {exc}[/yellow]")

        # Payloads
        default_payloads_path = CONFIG_DIR / "default_payloads.yaml"
        payloads_data = self._load_yaml(payloads_file or str(default_payloads_path))
        using_default_payloads = not payloads_file or payloads_file == str(default_payloads_path)
        if using_default_payloads and self.enable_community_payloads:
            community_payloads_path = readable_state_file("community_payloads.yaml")
            if community_payloads_path.exists():
                community_payloads = self._load_yaml(str(community_payloads_path))
                payloads_data = merge_community_payloads(payloads_data, community_payloads)
        self.default_payloads = payloads_data
        self.custom_payloads: dict = {}
        self.payload_catalog_request = payload_catalog
        self.payload_catalog_snapshot: Optional[dict] = None
        if payloads_file and payloads_file != str(default_payloads_path):
            custom = self._load_yaml(payloads_file)
            for ct in ["sqli", "xss", "os", "ssti", "path_traversal", "header_injection", "open_redirect"]:
                if ct in custom:
                    self.custom_payloads[ct] = custom[ct]

        prompt_templates = payloads_data.get("llm_prompts", {})

        # Header manager — single source of truth for custom HTTP headers
        # (Authorization, X-API-Key, etc.). Browser context AND every httpx call
        # site pull from here so rotating tokens take effect immediately.
        from .header_manager import HeaderManager
        self.header_manager = HeaderManager(
            headers=headers or {},
            refresh_cmd=header_refresh_cmd or "",
            refresh_interval=float(header_refresh_interval or 0.0),
        )
        # Runtime redaction names are process-global, so reset them at each scan
        # boundary. serve runs only one scan at a time; concurrent scans would
        # require context-local redaction state instead of this simple reset.
        clear_sensitive_headers()
        register_sensitive_headers(self.header_manager.current().keys())
        self._register_configured_secret_values(auth_user, auth_pass)
        # MFA（2FA）ソルバ: ネイティブ TOTP または外部 MCP からコードを取得。
        # 種別/欄は env（WSCAN_MFA_*）が既定。UI/CLI/config が明示的に値を渡した
        # ときはそれを優先する。mfa_type=None は「未指定→env に委ねる」、空文字 ""
        # は「明示的に無効」を意味し、env に WSCAN_MFA_TYPE があっても上書き無効化する。
        from .mfa import MFAConfig, MFASolver
        _mfa_overrides: dict = {}
        if mfa_type is not None:
            _mfa_overrides["type"] = mfa_type or "none"
        if mfa_selector:
            _mfa_overrides["selector"] = mfa_selector
        if mfa_field:
            _mfa_overrides["field"] = mfa_field
        if mfa_totp_secret:
            _mfa_overrides["totp_secret"] = mfa_totp_secret
        if mfa_totp_uri:
            _mfa_overrides["totp_uri"] = mfa_totp_uri
        if mfa_totp_qr:
            _mfa_overrides["totp_qr"] = mfa_totp_qr
        if mfa_totp_digits:
            _mfa_overrides["totp_digits"] = mfa_totp_digits
        if mfa_totp_period:
            _mfa_overrides["totp_period"] = mfa_totp_period
        if mfa_totp_algorithm:
            _mfa_overrides["totp_algorithm"] = mfa_totp_algorithm
        # MFA メールのアカウント名（通常はメールアドレス）。CLI/UI/config で
        # 自由に指定でき、空なら WSCAN_MFA_EMAIL_ACCOUNT env にフォールバック
        # （既存設定をそのまま利用可能）。
        if mfa_email_account:
            _mfa_overrides["email_account"] = mfa_email_account
        # 動的 IMAP 認証情報（ツールから直接渡す）。host を含めると、サーバ側に
        # 事前登録の無い任意アドレスでも mcp-email-server へ env 注入して受信する。
        _imap = mfa_email_imap or {}
        for _src, _dst in (
            ("address", "email_address"),
            ("user", "email_user"),
            ("password", "email_password"),
            ("host", "email_imap_host"),
            ("port", "email_imap_port"),
        ):
            _v = _imap.get(_src)
            if _v:
                _mfa_overrides[_dst] = _v
        if _imap.get("ssl") is not None:
            _mfa_overrides["email_imap_ssl"] = _imap["ssl"]
        if _imap.get("server_env"):
            _mfa_overrides["email_server_env"] = _imap["server_env"]
        if _imap.get("own"):  # 利用者のメール（serve の判定）。env のメール指定を使わない
            _mfa_overrides["email_own"] = True
        _mfa_env = {**mfa_defaults, **{k: v for k, v in os.environ.items() if v}} if mfa_defaults else None
        self._mfa_config = MFAConfig.from_env(_mfa_env, overrides=_mfa_overrides)
        self._mfa_solver = MFASolver(self._mfa_config) if self._mfa_config.enabled else None

        configured_header_scope = _coerce_header_scope_enforce(
            header_scope_enforce
        )
        env_header_scope = os.environ.get("WSCAN_HEADER_SCOPE_ENFORCE")
        self.header_scope_enforce = _coerce_header_scope_enforce(
            env_header_scope,
            default=configured_header_scope,
        )
        if popup_header_intercept is None:
            self.popup_header_intercept = _coerce_popup_header_intercept(
                os.environ.get("WSCAN_POPUP_HEADER_INTERCEPT"),
                default=False,
            )
        else:
            # main.py 側で CLI > env > config を解決済み。明示値を env で
            # 上書きせず、そのまま BrowserManager へ渡す。
            self.popup_header_intercept = _coerce_popup_header_intercept(
                popup_header_intercept,
                default=False,
            )
        self._header_scope_origins = allowed_header_origins(
            self.target_url,
            self.target_urls,
            self.access_urls,
            self.login_url,
        )

        # Components
        self._browser = BrowserManager(
            headless=headless, timeout=timeout, monitor=monitor,
            auth_user=auth_user, auth_pass=auth_pass,
            proxy=proxy,
            sleep_factor=self.sleep_factor,
            extra_headers=self.header_manager.current(),
            tls_config=self.tls_config,
            target_url=self.target_url,
            header_scope_origins=self._header_scope_origins,
            header_scope_enforce=self.header_scope_enforce,
            expect_late_headers=bool(header_refresh_cmd),
            popup_header_intercept=self.popup_header_intercept,
            request_logger=self.request_logger,
            mfa_solver=self._mfa_solver,
        )
        # ブラウザ初期化が成功したかを追跡する。init() 失敗（Chromium 不在等）でも finally で
        # partial report を出すため、browser 前提の scanner（csrf/session 等）を「実行できた」と
        # 誤分類しないよう coverage 会計で参照する（前提会計）。
        self._browser_ready = False
        # SPA モード時は navigate() 成功後に描画確定待ち(settle_spa)を行う。crawl だけ
        # でなく attack フェーズの navigate でも待つことで、非同期描画フォームの取りこぼしを防ぐ。
        self._browser.spa_settle = bool(self.spa_crawl)
        self.exclude_fields: set = {f.lower() for f in (exclude_fields or [])}
        self.exclude_urls: set = set(exclude_urls or [])
        # 常時受動観測の配線（既定 off / fail closed）。有効時は明示スコープのみ受動記録し、
        # 通信処理から分離された非同期パイプラインへ投入する（再送なし）。
        if self.passive_observation:
            from .passive_observation import ObservationConfig, PassiveObservationPipeline
            if isinstance(self.passive_observation, dict):
                obs_raw = dict(self.passive_observation)
                obs_raw.setdefault("enabled", True)
            else:
                obs_raw = {"enabled": bool(self.passive_observation)}
            obs_raw.setdefault("target_urls", list(self.target_urls or ([self.target_url] if self.target_url else [])))
            obs_raw.setdefault("access_urls", list(self.access_urls or []))
            obs_raw.setdefault("exclude_urls", list(self.exclude_urls or []))
            obs_raw.setdefault("scan_id", str(self.output_dir.name if self.output_dir else ""))
            obs_cfg = ObservationConfig.from_mapping(obs_raw)
            self.observation_pipeline = PassiveObservationPipeline(
                obs_cfg, tls_config=self.tls_config, audit_logger=self.request_logger,
            )
            if self.monitor is not None:
                self.monitor.scan_observation_pipelines[self.output_dir.name] = self.observation_pipeline
            self._browser.network.observation_pipeline = self.observation_pipeline
            if self.request_logger is not None:
                self.request_logger.observation_pipeline = self.observation_pipeline
        # When the refresh task fetches a new token, push it into the browser
        # context so crawled pages immediately use the rotated header.
        async def _propagate_headers(new_headers: dict):
            register_sensitive_headers(new_headers.keys())
            try:
                await self._browser.update_extra_headers(new_headers)
            except Exception:
                pass
            # If the refresh command emitted a fresh ``Cookie:`` header, treat it
            # as a session refresh: update the engine cookie string AND the
            # browser cookie jar so subsequent navigations carry it.
            cookie_value = ""
            for k, v in new_headers.items():
                if k.lower() == "cookie":
                    cookie_value = v
                    break
            if cookie_value and cookie_value != self.cookies:
                self.cookies = cookie_value
                try:
                    await self._browser.set_cookies(cookie_value, self.target_url)
                except Exception:
                    pass
        self.header_manager._on_change = _propagate_headers
        self.llm_connection = str(llm_connection or "").strip()
        self.payload_gen = PayloadGenerator(
            provider=llm_provider,
            ollama_model=ollama_model,
            ollama_url=ollama_url,
            openai_model=openai_model,
            gemini_model=gemini_model,
            claude_model=claude_model,
            openai_base_url=openai_base_url,
            role_models=role_models,
            llm_connections=llm_connections,
            role_connections=role_connections,
            llm_fallback=llm_fallback,
            llm_timeout_seconds=llm_timeout_seconds,
            llm_stream_timeout_seconds=llm_stream_timeout_seconds,
            llm_max_retries=llm_max_retries,
            llm_send_policy=llm_send_policy,
            allow_external_llm=allow_external_llm,
            allowed_llm_endpoints=allowed_llm_endpoints,
            scan_id=self.output_dir.name,
            default_payloads=payloads_data,
            prompt_templates=prompt_templates,
            enable_web_browsing=enable_llm_web_browsing,
            saved_llm=saved_llm,
        )
        self.wave_errors: list = []                  # 検出力低下事象の観測ログ（base から共有）
        from wscan.test_values_runtime import ValueRuntime
        from wscan.checkpoint import load_checkpoint
        _persist_engine_values = (
            lambda: self._save_checkpoint() if self.enable_checkpoint and self.checkpoint is not None else True
        )
        _note_engine_values = (
            lambda reason: self.wave_errors.append(reason) if reason not in self.wave_errors else None
        )
        if test_value_runtime is not None:
            # Hybrid 等で開始時に確定した同一 ValueRuntime を引き継ぎ、再読込や別種生成を行わない。
            self.test_value_runtime = test_value_runtime
            prev_persist = getattr(self.test_value_runtime, "persist", None)
            def _chained_persist(_prev=prev_persist):
                ok_prev = True if _prev is None else (_prev() is True)
                ok_cp = _persist_engine_values() is True
                return ok_prev and ok_cp
            self.test_value_runtime.persist = _chained_persist
            self.test_value_runtime.note = _note_engine_values
        else:
            _value_checkpoint = load_checkpoint(self.resume_dir) if self.resume_dir else None
            _value_snapshot = (_value_checkpoint.test_values if _value_checkpoint is not None
                               and _value_checkpoint.is_compatible_with(self.target_url, self.checks) else None)
            self.test_value_runtime = ValueRuntime(
                test_values, profile=test_value_profile, overrides=test_value,
                snapshot=_value_snapshot,
                legacy_resume=bool(self.resume_dir and _value_snapshot is None),
                persist=_persist_engine_values,
                note=_note_engine_values)
        self._browser._test_values = self.test_value_runtime
        if getattr(self.payload_gen.config_snapshot, "corrupt_blocked", False):
            _cr = (self.payload_gen.config_snapshot.unusable_reasons or ("settings_corrupt",))[0]
            self.wave_errors.append(f"llm_corrupt_settings:{_cr}")
            console.print(f"[yellow]{_cr}[/yellow]")
        for _r_name, _r_err in getattr(self.payload_gen.config_snapshot, "role_errors", ()):
            if _r_err not in self.wave_errors:
                self.wave_errors.append(_r_err)
        self.wave_errors.extend(getattr(self.payload_gen.config_snapshot, "fallback_errors", ()))
        # console と成果物から伏せる、設定・入力された URL（run の間だけ有効）。
        self._mask_urls = output_masks.config_urls(
            targets=[self.target_url, self.target_urls], access=self.access_urls,
            exclude=self.exclude_urls, proxy=self.proxy, login_url=self.login_url, flows=flows,
            llm_base_urls=[self.payload_gen.openai_base_url, self.payload_gen.ollama_url],
            llm_connections=llm_connections, allowed_llm_endpoints=allowed_llm_endpoints,
            webhook_url=webhook_url,
        )
        # LLM 呼び出し観測性：complete_text がここから logger を getattr で拾う。
        self.payload_gen.request_logger = self.request_logger
        self.payload_gen.engine = self
        self.payload_gen.on_llm_exhausted_hook = self._on_llm_exhausted
        self._init_llm_budget(
            {"tokens": llm_budget_tokens, "cost_usd": llm_budget_cost_usd}, llm_budget_yaml, saved_llm)
        for warning in self.payload_gen.config_snapshot.warnings:
            if warning.startswith(("llm.fallback", "llm.role_fallbacks", "llm.on_llm_exhausted")):
                console.print(f"[yellow]{warning}[/yellow]", highlight=False)

        # Central registry lives in wscan/scanners/__init__.py
        from .scanners import SCANNERS as _SCANNERS
        self.scanners = {n: cls(self) for n, cls in _SCANNERS.items() if n in self.checks}

        # Always enable privilege-escalation scanner when auth cookies are provided,
        # even if the user didn't explicitly list "privesc" in --checks.
        if "privesc" not in self.scanners and (self.cookies or self.cookie_list or self.low_priv_cookies):
            self.scanners["privesc"] = PrivEscScanner(self)

        self.attack_planner = AttackPlanner(
            payload_gen=self.payload_gen,
            enabled_checks=self.checks,
        )

        # A-2: WAF detection — feed custom headers through so authenticated
        # endpoints respond honestly during the probe.
        self.waf_detector = WAFDetector(
            payload_gen=self.payload_gen,
            proxy=proxy,
            headers_provider=lambda url="": self.auth_headers(url=url),
            tls_options_provider=lambda: self.tls_config.httpx_options(),
            record_status=self.record_probe_status,
            client_kwargs_provider=self.httpx_client_kwargs,
        )
        # A-3: Payload continuous learning
        self.payload_learner = PayloadLearner(learning_file=learning_file)

        # 波状層を横断する試行台帳（(注入点, check) 単位で payload→応答メタを一次データ化）。
        # baseline LLM 生成へ履歴を戻し、層間の重複再送を観測可能にする。
        from wscan.attempt_ledger import AttemptLedger
        self.attempt_ledger = AttemptLedger()

        # Adaptive AI payload refinement — runs a second pass per field
        # using LLM analysis of the page's filtering behavior
        self.adaptive_engine = AdaptivePayloadEngine(self.payload_gen)
        # 保存接続や llm_connection が実際に選ばれていなければ、指定した provider のまま判定する。
        self.adaptive_enabled = enable_adaptive_payloads and (
            self.payload_gen.provider if saved_llm is not None
            and self.payload_gen.config_snapshot.default_chosen else llm_provider) != "none"
        # provider の恒久的な不達は scan 中に一度だけ判定する。並列 field が
        # 同時に初回 adaptive へ到達しても probe を重複させない。
        self._adaptive_llm_available: Optional[bool] = None
        # LLM-005: LLM 並列度上限（0=auto）と遅延生成する semaphore。
        self.llm_concurrency = int(llm_concurrency or 0)
        self._llm_semaphore = None
        self._adaptive_llm_availability_lock = asyncio.Lock()

        # OOB（帯域外）メール受信シンク。
        # 優先順位: 環境変数（WSCAN_OOB_*）> ダッシュボード保存設定（wscan_settings.json）> 未設定。
        # 環境変数が設定されていない場合のみ、ダッシュボードから保存された設定を採用する。
        # 設定が揃っているときだけ EmailSink を有効化する（未設定なら None）。
        # メールヘッダインジェクション等「アプリがメールを送って初めて確証できる」
        # 検査が、注入した一意 Bcc 宛にメールが届いたかをポーリングするために使う。
        self.oob_config, self.oob_source = resolve_oob_config(
            settings_path=OUTPUT_BASE / "wscan_settings.json"
        )
        self.oob_sink: Optional[EmailSink] = (
            EmailSink(self.oob_config) if self.oob_config.configured else None
        )

        # Chain / stored vulnerability scanner (Phase 3c)
        self.chain_scanner = ChainScanner(
            browser=self._browser,
            sleep_factor=self.sleep_factor,
            exclude_fields=self.exclude_fields,
            enabled_checks=self.checks,
            state_profile=self.state_profile,
            js_form_gate=self._js_form_gate_for_chain,
        )

        # State
        self.all_findings: list = []
        if self._redaction_skipped:  # 4 文字未満の資格情報値は値ベース redaction の対象外（限界の記録）
            self.wave_errors.append("redaction_skipped_short_secret:" + ",".join(self._redaction_skipped))
        self.payload_gen.wave_errors = self.wave_errors
        self._browser.on_proxy_error = self._record_scan_note
        # フィールド単位の attack 時間ボックス。stored sink（コメント欄等）で反射
        # スキャナ＋evolution/mutation wave が alert flood を積み、単一フィールドが数千秒を消費して
        # 以降のフィールドを SCAN_TIMEOUT で starve させる回帰を防ぐ（実測: comment 1 件で 2587s）。
        # deadline/notes/truncated 状態は task-local な ContextVar（_FIELD_ATTACK_DEADLINE 等）に持ち、
        # _scan_field が張り直す（並行ワーカーで汚染しない）。deadline 超過後は base._apply_ip が
        # 追加注入を止め、当該 check を truncated に記録して checkpoint 完了化を防ぐ（baseline は先に
        # 実行済み・stored_xss は独自送信で不影響・verify は対象外）。既定 120s は実測の最遅正常
        # フィールド(~45s)の 2.6 倍。WSCAN_FIELD_BUDGET=0 で無効化。
        try:
            self._field_attack_budget_s = float(os.environ.get("WSCAN_FIELD_BUDGET", "120") or "120")
        except (TypeError, ValueError):
            self._field_attack_budget_s = 120.0
        # nan は `> 0` が偽で保護を黙って無効化、inf は失効しない deadline になる。非有限は既定へ。
        if not math.isfinite(self._field_attack_budget_s):
            self._field_attack_budget_s = 120.0
        # 同じ deterministic check が field budget を使い切ると、未完のまま resume しても
        # 常に先頭で deadline に達して後続 check を starve させる。2 回は再試行して一時的な
        # 劣化を回収し、なお打切りなら「未完だが前進させる」checkpoint 状態へ移す。
        self._field_budget_retry_limit = 2
        self._finding_dedup: set[tuple] = set()     # (url, field_name, check_type) — prevent duplicates
        self.attack_plans: list = []
        self.visited_urls: set = set()
        self.reached_urls: set = set()
        self._worker_status_counts = Counter()
        self._restored_status_counts = Counter()
        self._probe_status_counts = Counter()
        self.scanned_forms: set = set()
        # 利用者が「飛ばす」と決めた欄・ページ（checkpoint へ保存）と、今回実際に飛ばした欄
        self._user_skips: set[tuple] = set()
        self._skipped_targets: set[tuple] = set()
        self._scanned_forms_lock = asyncio.Lock()   # guards scanned_forms in concurrent mode
        self.completed_fields: int = 0
        self.total_fields: int = 0
        self.scan_matrix: list[dict] = []
        # page_graph: {url: {"parent": parent_url|None, "screenshot_b64": str, "depth": int}}
        self.page_graph: dict = {}
        # transition_via: {child_url: {"text","selector","rect","viewport"}} — records
        # which element on the parent page led to each discovered URL (for the diagram).
        self._transition_via: dict = {}
        # Scan controller (intervention system)
        self.controller = ScanController()
        self.phase_owner = phase_owner
        self.record_phase_execution = record_phase_execution
        self._phase_recording_unavailable = None
        if self.phase_owner is not None:
            self._bind_phase_owner(self.phase_owner)
        # 検査時間帯ゲートをコントローラへ設定（空なら常時許可）
        self.allowed_hours: list = list(allowed_hours or [])
        self.forbidden_hours: list = list(forbidden_hours or [])
        if self.allowed_hours or self.forbidden_hours:
            self.controller.set_time_windows(self.allowed_hours, self.forbidden_hours)
        # SQLi auth-bypass signal: set by signal_auth_bypass() when a scanner detects bypass
        self.auth_bypass_detected: bool = False
        self.auth_bypass_login_url: str = ""
        self.auth_bypass_post_url: str = ""
        # Auto-login landing page. Seeded into the normal crawl so authenticated
        # pages are not missed when the scan target itself is the login URL.
        self.auth_landing_url: str = ""

    def _record_scan_note(self, note: str) -> None:
        """検出力に関わる出来事を ``wave_errors`` に記録する。"""
        if not hasattr(self, "wave_errors") or self.wave_errors is None:
            self.wave_errors = []
        self.wave_errors.append(note)

    def observability_summary(self) -> dict:
        """``wave_errors`` をカテゴリ別に集計して返す（純粋・レポート/サマリ用）。"""
        by_category: dict[str, int] = {}
        for raw_note in self.wave_errors:
            note = str(raw_note)
            category = note.split(":", 1)[0].strip() if ":" in note else "other"
            category = category or "other"
            by_category[category] = by_category.get(category, 0) + 1
        # LLM 呼び出し総数を併記（llm_calls.jsonl の件数）。詳細な role/status/latency 集計は
        # RequestLogger に構造化カウンタを足す follow-up で。ここは可視化の第一歩の count のみ。
        rl = getattr(self, "request_logger", None)
        summary = {
            "total": len(self.wave_errors),
            "by_category": by_category,
            "llm_calls": getattr(rl, "llm_call_count", 0) if rl is not None else 0,
        }
        skipped = [str(n).partition(":")[2] for n in self.wave_errors if str(n).startswith("llm_budget:")]
        if skipped:  # 上限を設定していなければキーを足さない
            summary["budget_skipped"] = sorted(set(skipped))
        return summary

    @property
    def _user_skips(self) -> set:
        """利用者が飛ばす指定。保存した後で伏せる値が増えても外れないよう、読むたびに今の形へそろえる。"""
        # ponytail: 読むたびに全指定を伏せ直す。指定が数百を超えて遅ければ、規則ごとに覚える。
        return {output_masks.mask_skip_row(row) for row in self.__dict__.get("_saved_skips", ())}

    @_user_skips.setter
    def _user_skips(self, rows) -> None:
        self.__dict__["_saved_skips"] = rows

    @property
    def _wild_skips(self) -> set:
        """checkpoint から読んだ伏せ字入りの指定。再開で登録が変わると値がそのまま見えるので、緩く照合する。"""
        return {output_masks.mask_skip_row(row) for row in self.__dict__.get("_loaded_skips", ()) if _masked_skip(row)}

    def _is_user_skipped(self, ref: tuple) -> bool:
        """利用者が飛ばした欄か。ページごと飛ばした場合はその URL の全欄。"""
        skips = getattr(self, "_user_skips", None)
        ref = (*ref[:-1], output_masks.mask_identity(ref[-1]))
        wild = getattr(self, "_wild_skips", ())
        return bool(skips) and (_skip_listed(skips, ref, wild) or _skip_listed(skips, ("page", ref[1]), wild))

    def _note_user_skip(self, url: str, name: str, location: str, dom_index: int = -1) -> None:
        """飛ばした欄を数える（checkpoint は完了にしない。レポート・coverage・console へ出す）。"""
        if not hasattr(self, "_skipped_targets"):
            self._skipped_targets = set()
        target = (_skip_url_key(url), location, dom_index, name)
        if target in self._skipped_targets:
            return
        self._skipped_targets.add(target)
        name_key = output_masks.mask_identity(name)   # 伏せた指定に当たった欄は、相手を見分けられない
        if _masked_skip((target[0], name_key)) or any(
                _covers(row[1], target[0], url=True) for row in getattr(self, "_wild_skips", ())):
            self.__dict__.setdefault("_skip_reasons", {})[(target[0], dom_index, name)] = "ambiguous"
        reason = getattr(self, "_skip_reasons", {}).get((target[0], dom_index, name))
        console.print(f"  [yellow]利用者が飛ばした欄:[/yellow] {name} @ {url}"
                      + (f"（{_SKIP_REASONS[reason]}）" if reason else ""))

    def _form_field_skipped(self, page_url: str, forms: list, form: dict, name: str) -> bool:
        """フォームの欄を利用者が飛ばしたか。1 対 1 で当てられなかった理由を覚える。"""
        skips = getattr(self, "_user_skips", None)
        if not skips:
            return False
        key = _skip_url_key(page_url)
        wild = getattr(self, "_wild_skips", ())
        if _skip_listed(skips, ("page", key), wild):
            return True
        matches = _match_form_skips(skips, page_url, forms, form, name, wild)
        reason = next((r for _, r in matches if r), "")
        if any(_masked_skip(row) for saved, _ in matches for row in (saved, _form_skip_ref(page_url, form, name))):
            reason = "ambiguous"
        if reason:
            if not hasattr(self, "_skip_reasons"):
                self._skip_reasons = {}
            dom = form.get("index", next(i for i, other in enumerate(forms) if other is form))
            self._skip_reasons[(key, dom, name)] = reason
        return bool(matches)

    def write_skipped(self, url: str, method: str = "POST") -> bool:
        """url への書き込み先の欄を利用者がすべて飛ばしたか（ページ単位の検査が送る前に呼ぶ）。

        書き込み先は、その method と URL の API 操作。無ければそこへ送るフォーム、それも無ければ
        ページごとの指定。欄が 1 つでも残れば False（飛ばした欄には普通の値が入る）。
        止めた欄は「利用者が飛ばした」に数える。
        """
        if not getattr(self, "_user_skips", None):
            return False
        from wscan.attack_planner import _json_leaf_pointers
        key, live, method = _skip_url_key(url), _live_url_key(url), (method or "POST").upper()

        def same(other_url, other_method) -> bool:
            return _live_url_key(other_url) == live and (other_method or "GET").upper() == method

        def api_row(op_url, op_method, pointer):
            name = _api_plan_field_name(op_method, op_url, pointer)
            return (ScanEngine._is_user_skipped(self, ("api", _skip_url_key(op_url), name)),
                    op_url, pointer, "json_body", -1)

        rows = [
            api_row(t.url, t.method, pointer)
            for t in getattr(self, "api_seed_requests", [])
            if same(t.url, t.method) and isinstance(t.json_body, (dict, list))
            for pointer in (_json_leaf_pointers(t.json_body) or [""])
        ] + [
            api_row(ip.url, ip.method, ip.parameter_id)
            for ip in getattr(self, "json_injection_points", [])
            if same(ip.url, ip.method)
        ]
        if not rows:
            rows = [
                (ScanEngine._form_field_skipped(self, page.url, page.forms, form, inp["name"]),
                 page.url, inp["name"], "form", form.get("index", index))
                for page in getattr(self, "_skip_pages", [])
                for index, form in enumerate(page.forms)
                if same(urljoin(page.url, form.get("action") or page.url), form.get("method"))
                for inp in form.get("inputs", []) if inp.get("name")
            ]
        if rows:
            skipped = all(row[0] for row in rows)
        else:
            skipped = _skip_listed(self._user_skips, ("page", key), getattr(self, "_wild_skips", ()))
        if not skipped:
            return False
        for _skipped, row_url, name, location, dom in rows:
            ScanEngine._note_user_skip(self, row_url, name, location, dom)
        _WRITE_SKIPPED.set(True)
        return True

    def _finding_user_skipped(self, f: "Finding") -> bool:
        """再現確認が、今回飛ばした欄への再送になるか。"""
        # ページ単位で書き込む検査の再現確認は、操作への再送になる
        if f.check_type.startswith(_PAGE_WRITE_CHECK_PREFIXES):
            request = f.request or {}
            # privesc_action の url は画面のページ。送り直す先はフォームの送り先
            target = request.get("url") if f.check_type == "privesc_action" else f.url
            if ScanEngine.write_skipped(self, target or f.url, request.get("method") or "POST"):
                return True
        targets = getattr(self, "_skipped_targets", None)
        if not targets:
            return False
        url, name, location = f.url, f.field_name, f.injection_location
        if f.check_type == "stored_xss":   # 再現確認は投入元へ送る
            details = f.evidence_details or {}
            url = details.get("injection_url") or details.get("source_url") or url
            name = details.get("source_field") or name
        if location in ("json_body", "xml_body"):
            name = f.injection_pointer
        key, name = _skip_url_key(url), output_masks.mask_identity(name)
        return any(
            output_masks.mask_identity(t_url) == key and output_masks.mask_identity(t_name) == name and (not location or t_location == location)
            and (location != "form" or f.injection_dom_index < 0 or t_dom == f.injection_dom_index)
            for t_url, t_location, t_dom, t_name in targets
        )

    def coverage_summary(self) -> dict:
        """到達 URL・試行結果・HTTP status を副作用なしで集計する。"""
        rows = getattr(self, "scan_matrix", None) or []
        reached_url_set = output_masks.drop_reseen(getattr(self, "reached_urls", None) or set())
        # SPA の hash route は fragment 付きで reached に載る一方、queue/visited_urls は
        # fragment を剥いた base を持つ（explore_spa_interactions は spa_link を queue に、
        # split("#")[0] を visited_urls に入れる）。unreached 判定は fragment を無視して
        # 比較し、到達済み base（例 /app）を「未試行」と誤計上しない（
        # 純粋集計のみ・巡回挙動は不変）。
        reached_url_nofrag = {str(u).split("#", 1)[0] for u in reached_url_set}
        attack_rows = [
            row for row in rows
            if (
                isinstance(row, dict)
                and row.get("check") != "access"
                and row.get("status") != "skipped"
                and ScanEngine._check_type_in_scope(
                    self, row.get("check")
                )
            )
        ]
        by_status = Counter(row.get("status", "") for row in attack_rows)
        # Finding の権威ソースは all_findings。scan_matrix に行を持たない chain /
        # multi-parameter Finding もここでは数える一方、attempts は field/page/API の
        # 実行台帳だけを対象にして過剰な推測計上をしない。
        findings_total = sum(
            1
            for finding in (getattr(self, "all_findings", None) or [])
            if ScanEngine._check_type_in_scope(
                self, getattr(finding, "check_type", "")
            )
        )

        unreached_by_url: dict[str, dict] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            if row.get("check") != "access" or row.get("status") != "error":
                continue
            url = str(row.get("url", "") or "")
            if url in reached_url_set or url.split("#", 1)[0] in reached_url_nofrag:
                continue
            if url not in unreached_by_url:
                unreached_by_url[url] = {
                    "url": url,
                    "reason": str(row.get("note", "") or ""),
                }
        # abort/incomplete: queued(visited_urls)だが reached でも access/error 行でもない URL は
        # 「未試行」として unreached に含める（reached/unreached のどちらにも出ない穴を防ぐ）。
        for vurl in (getattr(self, "visited_urls", None) or set()):
            u = str(vurl or "")
            if (
                not u
                or u in reached_url_set
                or u.split("#", 1)[0] in reached_url_nofrag
                or u in unreached_by_url
            ):
                continue
            unreached_by_url[u] = {
                "url": u,
                "reason": "not attempted (scan ended before navigation)",
            }
        unreached = [unreached_by_url[url] for url in sorted(unreached_by_url)]

        http_status = {
            "total": 0,
            "blocked": 0,
            "client_error": 0,
            "server_error": 0,
        }
        browser = getattr(self, "_browser", None)
        if browser is None:
            browser = getattr(self, "browser", None)
        network = getattr(browser, "network", None) if browser is not None else None
        merged_status_counts = Counter()
        try:
            merged_status_counts.update(getattr(network, "status_counts", {}) or {})
        except Exception:
            pass
        try:
            merged_status_counts.update(
                getattr(self, "_worker_status_counts", {}) or {}
            )
        except Exception:
            pass
            # cleanup 前の per-page 保存でも live worker のカウンタを含める（クラッシュで
        # 失われないため）。cleanup は accumulator へ transfer 後に _coverage_workers から
        # 除くので二重計上しない。
        for _cw in (getattr(self, "_coverage_workers", ()) or ()):
            try:
                merged_status_counts.update(
                    getattr(_cw.network, "status_counts", {}) or {}
                )
            except Exception:
                pass
        try:
            merged_status_counts.update(
                getattr(self, "_restored_status_counts", {}) or {}
            )
        except Exception:
            pass
        try:
            merged_status_counts.update(
                getattr(self, "_probe_status_counts", {}) or {}
            )
        except Exception:
            pass
        try:
            http_status = bucketize_status_counts(merged_status_counts)
        except Exception:
            pass

        reached_urls = sorted(str(url) for url in reached_url_set)
        # check レベル coverage: registry の全 scanner のうち何が選択され、何が
        # 未実行か。「既定 scan は少数 check だけ＝残りは未検査」を可視化し「0件＝安全」の
        # 誤解を防ぐ（純粋集計・巡回挙動は不変）。
        try:
            from .scanners import SCANNERS as _all_scanners
            from .check_coverage import compute_check_coverage
            # 診断入力は self.checks（設定スコープ）と self.scanners（実 instantiate）の **union**。
            # scanners だけだと config の誤記 check（例 [xss, xs] の xs）が instantiate されず
            # unknown_selected に出ないため誤設定が隠れる。checks だけだと Cookie 認証で
            # auto-enable される cms/privesc（checks に無く scanners にだけ現れる）を取りこぼす。
            # union なら auto-enable も unknown 誤記も両方 compute_check_coverage へ渡る。
            in_scope = sorted(
                set(getattr(self, "checks", []) or [])
                | set((getattr(self, "scanners", None) or {}).keys())
            )
            check_coverage = compute_check_coverage(
                _all_scanners.keys(),
                in_scope,
                contracts={
                    name: getattr(cls, "CONTRACT", None)
                    for name, cls in _all_scanners.items()
                },
                scanners=_all_scanners,
            )
        except Exception:
            check_coverage = {}
        # prerequisite 会計: in-scope でも前提（OOB/API仕様/認証/複数account）が
        # 無ければ実質検査できない。理由付きで残し 0 findings=安全 の誤解を防ぐ（選択会計とは別軸）。
        try:
            from .check_coverage import compute_prerequisite_coverage
            # second_request はブラウザ非依存で常に満たせる。browser は init 成功時のみ充足と
            # みなす（init 失敗でも finally で partial report を出すため、csrf/session 等を
            # 「実行できた」と誤分類しない）。
            available_prereqs = {"second_request"}
            if getattr(self, "_browser_ready", False):
                available_prereqs.add("browser")
            if getattr(self, "oob_sink", None):
                available_prereqs.add("oob_sink")
            # api_spec は「テンプレートが存在する」ではなく「scanner が実際に消費できる
            # mutation テンプレート（POST/PUT/PATCH）が1つ以上ある」ことを条件にする。
            # GET/DELETE のみの seed では mass_assignment.scan_page が probe を送らないため、
            # runnable と偽らない。
            if any(
                (getattr(t, "method", "") or "").upper() in ("POST", "PUT", "PATCH")
                for t in (getattr(self, "api_seed_requests", []) or [])
            ):
                available_prereqs.add("api_spec")
            if getattr(self, "authentication_state", {}).get("protected_access") == "verified":
                available_prereqs.add("auth_session")
            if len(getattr(self, "accounts", []) or []) >= 2:
                available_prereqs.add("multi_account")
            prerequisite_coverage = compute_prerequisite_coverage(
                (check_coverage or {}).get("selected", []) or in_scope,
                {
                    name: getattr(cls, "CONTRACT", None)
                    for name, cls in _all_scanners.items()
                },
                available_prereqs,
                state_profile=getattr(self, "state_profile", "unrestricted"),
            )
        except Exception:
            prerequisite_coverage = {}
        # capability matrix: in-scope の scanner × carrier を report へ供給する。
        # check_coverage と同じ in_scope に限定＝「今回動かした検査」の carrier 射程だけ出す
        # （全 36 を毎回出すと noise）。CONTRACT 未宣言 scanner は除外（build 側が要求）。
        try:
            from .scanner_contract import build_capability_matrix as _build_cap_matrix
            _scoped_contracts = {
                name: getattr(_all_scanners[name], "CONTRACT")
                for name in in_scope
                if name in _all_scanners
                and getattr(_all_scanners[name], "CONTRACT", None) is not None
            }
            capability_matrix = (
                _build_cap_matrix(_scoped_contracts) if _scoped_contracts else {}
            )
        except Exception:
            capability_matrix = {}
        return {
            "reached_urls": reached_urls,
            "reached_count": len(reached_url_set),
            "attempts": len(attack_rows),
            "by_status": dict(by_status),
            "findings_total": findings_total,
            "unreached": unreached,
            "unreached_count": len(unreached),
            "http_status": http_status,
            "check_coverage": check_coverage,
            "prerequisite_coverage": prerequisite_coverage,
            # 利用者が飛ばした欄は「検査して 0 件」と区別して出す（無ければキーを足さない）
            **({"user_skipped_count": len(self._skipped_targets),
                "user_skipped": [
                    {"url": url_scope.redact_url(url), "field": name, "location": location,
                     **({"reason": reason} if (reason := getattr(self, "_skip_reasons", {}).get(
                         (url, dom, name))) else {})}
                    for url, location, dom, name in sorted(self._skipped_targets)
                ]} if getattr(self, "_skipped_targets", None) else {}),
            **({"authentication": getattr(self, "authentication_state", {"state": "unknown", "protected_access": "unknown",
                "configured": bool(getattr(self, "login_url", "") or getattr(self, "cookies", "")
                                   or getattr(self, "cookie_list", []))})}
               if hasattr(self, "login_url") or hasattr(self, "authentication_state") else {}),
            "capability_matrix": capability_matrix,
            **({"evidence_completion": self.evidence_completion()}
               if getattr(getattr(self, "request_logger", None), "probe_ledger", None) is not None else {}),
            **({"transport_security": list(getattr(
                self.scanners["transport_security"], "coverage", []))}
               if "transport_security" in (getattr(self, "scanners", None) or {}) else {}),
        }

    def evidence_completion(self) -> dict:
        ledger = self.request_logger.probe_ledger
        selected = set(getattr(self, "checks", [])) | set(getattr(self, "scanners", {}))
        return ledger.completion_summary(
            selected, execution_success=not (getattr(self, "scan_aborted", False)
                or getattr(self, "_execution_failed", False) or getattr(self, "wave_errors", [])),
        )

    def _evidence_url_excluded(self, url: str) -> bool:
        """実際の除外判定（生の URL）をそのまま使う。台帳の期待と検査の除外を一致させる。"""
        if not url:
            return False
        checker = getattr(self, "_is_url_excluded", None)
        if callable(checker):
            return bool(checker(url))
        return bool(is_url_excluded(url, getattr(self, "exclude_urls", None)))

    def _evidence_expectation(self, field_name: str, check: str,
                              *, rules=(), role: str = "attack",
                              excluded: bool = False) -> tuple[tuple[str, ...], str]:
        """計画時（_plan_evidence）と実行時（_evidence_scope）で共有する期待 (rules, reason) の単一正本。

        除外の判定は呼び出し側が生の URL を ``_evidence_url_excluded``（＝実際の
        ``_is_url_excluded``）で評価した結果を ``excluded`` で渡す。整形済みキー URL
        （``key_url``）からは判定しない（揮発 query を落とした結果、除外と食い違うのを防ぐ）。
        """
        resolved_rules = tuple(rules)
        if role != "attack":
            return resolved_rules, ("" if resolved_rules else "uninstrumented_detector_contract")

        exclude_fields = getattr(self, "exclude_fields", None) or ()
        page_excluded = bool(excluded)
        if field_name == "(api)":
            return resolved_rules, ("" if resolved_rules else "uninstrumented_api_template_path")
        if field_name == "(unreached)":
            return (), "unreached_surface_unknown"
        if field_name == "(page)":
            reason = (
                "excluded_by_configuration" if page_excluded
                else ("" if resolved_rules else "uninstrumented_detector_contract")
            )
            return resolved_rules, reason
        if field_name:
            if check in {"sqli", "xss", "dom_xss"}:
                if not resolved_rules:
                    resolved_rules = (f"{check}_payload_oracle",)
                reason = ""
            elif check == "mail_header":
                from wscan.scanners.mail_header import _field_name_suggests_mail
                if _field_name_suggests_mail(field_name):
                    if not resolved_rules:
                        resolved_rules = ("mail_header_oob",)
                    reason = ""
                else:
                    reason = "field_not_targeted"
            else:
                reason = "" if resolved_rules else "uninstrumented_detector_contract"
            if page_excluded or field_name.lower() in exclude_fields:
                reason = "excluded_by_configuration"
            return resolved_rules, reason
        return resolved_rules, ("" if resolved_rules else "uninstrumented_detector_contract")

    def _evidence_scope(self, key, check, *, rules=(), role="attack", url: str | None = None):
        from contextlib import nullcontext
        ledger = getattr(getattr(self, "request_logger", None), "probe_ledger", None)
        if ledger is None:
            return nullcontext()
        field_name = ""
        if isinstance(key, str) and "\x1f" in key and "\x1everify:" not in key:
            parts = key.split("\x1f")
            field_name = parts[1] if len(parts) > 1 else ""
        # 除外は実際の要求と同じ生 URL で判定する（呼び出し元が検査対象 URL を渡す）。
        excluded = ScanEngine._evidence_url_excluded(self, url) if url else False
        resolved_rules, resolved_reason = ScanEngine._evidence_expectation(
            self, field_name, check, rules=rules, role=role, excluded=excluded
        )
        unit = ledger.expect(key, check, rules=resolved_rules, role=role, reason=resolved_reason)
        return ledger.unit_scope(unit)

    def _plan_evidence(self, pages) -> None:
        """Persist expectations for the whole queue before any attack can be skipped."""
        from .checkpoint import unit_key
        ledger = getattr(getattr(self, "request_logger", None), "probe_ledger", None)
        if ledger is None:
            return
        for check in set(getattr(self, "checks", [])) | set(self.scanners):
            if check != "cors":
                ledger.expect(f"unknown_paths:{check}", check,
                              reason="uninstrumented_detector_api_chain_adaptive_multi_parameter_paths")
            for template in getattr(self, "api_seed_requests", []):
                base_rules = getattr(self.scanners.get(check), "PASSIVE_RULES", ()) if check == "graphql" else ()
                uk = unit_key(template.url, "(api)", 0, check)
                rules, reason = ScanEngine._evidence_expectation(
                    self, "(api)", check, rules=base_rules
                )
                ledger.expect(uk, check, rules=rules, reason=reason)
            # A queued URL can fail during crawl and never become a CrawledPage.
            for url in getattr(self, "visited_urls", []):
                if url not in {page.url for page in pages} and url not in getattr(self, "reached_urls", set()):
                    uk = unit_key(url, "(unreached)", 0, check)
                    rules, reason = ScanEngine._evidence_expectation(
                        self, "(unreached)", check
                    )
                    ledger.expect(uk, check, rules=rules, reason=reason)
        # 正規化 URL が同じで片方だけ除外されるページがあり得る。除外側の計画が先に来ても、
        # 実際に検査される非除外側の期待（rules/reason）を残すため、ページ単位・フィールド
        # 単位の計画を集約してから台帳へ渡す（ledger.expect は既存計画との差を gap にする）。
        page_plans: dict[str, tuple[str, tuple[str, ...], str, bool]] = {}

        def _collect_page_plan(uk: str, check: str, rules: tuple[str, ...], reason: str,
                               excluded: bool) -> None:
            prior = page_plans.get(uk)
            if prior is None:
                page_plans[uk] = (check, rules, reason, excluded)
                return
            if prior[3] and not excluded:
                # 先に積んだのが除外ページ側なら、検査する側の期待で置き換える。
                page_plans[uk] = (check, rules, reason, excluded)

        for page in pages:
            page_excluded = ScanEngine._evidence_url_excluded(self, page.url)
            for check, scanner in self.scanners.items():
                if getattr(scanner, "HAS_PAGE_LEVEL", False) or hasattr(scanner, "scan_page_context"):
                    base_rules = (("cors_wildcard_credentials", "cors_origin_reflection") if check == "cors"
                                  else ("js_static_snapshot",) if check == "js_static"
                                  else getattr(scanner, "PASSIVE_RULES", ()))
                    uk = unit_key(_page_check_cp_url(check, page.url), "(page)", 0, check)
                    rules, reason = ScanEngine._evidence_expectation(
                        self, "(page)", check, rules=base_rules,
                        excluded=page_excluded,
                    )
                    _collect_page_plan(uk, check, rules, reason, page_excluded)
                fields = [(fi, inp.get("name", "unknown"), False)
                          for fi, form in enumerate(page.forms[:self.max_forms])
                          for inp in form.get("inputs", [])]
                fields += [(0, name, True) for name in page.url_params]
                for fi, name, is_url in fields:
                    uk = unit_key(page.url, name, fi, check, is_url)
                    rules, reason = ScanEngine._evidence_expectation(
                        self, name, check, excluded=page_excluded,
                    )
                    _collect_page_plan(uk, check, rules, reason, page_excluded)
        for uk, (check, rules, reason, _excluded) in page_plans.items():
            ledger.expect(uk, check, rules=rules, reason=reason)
        ledger.write_manifest()

    def _scan_matrix_for_display(self) -> list[dict]:
        """Return the current-scope view without mutating durable matrix rows."""
        return [
            row
            for row in (getattr(self, "scan_matrix", None) or [])
            if (
                isinstance(row, dict)
                # resume-only の skip 行は実行ではないので表示/evidence から除く。
                and row.get("status") != "skipped"
                and (
                    row.get("check") == "access"
                    or ScanEngine._check_type_in_scope(
                        self, row.get("check")
                    )
                )
            )
        ]

    def record_probe_status(self, status, url=None) -> None:
        """非ブラウザプローブの HTTP status を scan 単位で安全に記録する。"""
        try:
            hosts = getattr(self, "_coverage_hosts", set()) or set()
            if url is not None and hosts:
                if canonical_host(url) not in hosts:
                    return
            value = int(status)
            if not 100 <= value < 600:
                return
            counts = getattr(self, "_probe_status_counts", None)
            if counts is None:
                counts = Counter()
                self._probe_status_counts = counts
            counts[value] += 1
        except Exception:
            pass

    def _note_coverage_origin(self, url) -> None:
        """Admit an in-scope canonical landing host and refresh live filters."""
        try:
            landing_host = canonical_host(url)
            if not landing_host:
                return
            hosts = getattr(self, "_coverage_hosts", None)
            if hosts is None:
                hosts = set()
                self._coverage_hosts = hosts
            if landing_host not in hosts:
                return
        except Exception:
            return

        browsers = [getattr(self, "_browser", None)]
        browsers.extend(list(getattr(self, "_coverage_workers", ()) or ()))
        for browser in browsers:
            if browser is None:
                continue
            try:
                _configure_network_coverage_hosts(browser, hosts)
            except Exception:
                continue

    def _observability_report_data(self, sample_limit: int = 5) -> dict:
        """レポート用に集計と代表サンプルを同じデータ源から返す。"""
        from .url_scope import redact_event_data
        from .terminal_outcome import terminal_outcome
        safe_reasons = redact_event_data({"reasons": list(self.wave_errors)})["reasons"]
        status = self._terminal_status()
        data = {
            **self.observability_summary(),
            "samples": [str(note) for note in self.wave_errors[:sample_limit]],
            "scan_status": status,
            "terminal_outcome": terminal_outcome(status, "; ".join(safe_reasons)),
            "completion_reasons": safe_reasons,
        }
        if getattr(self, "token_lifecycle_manager", False) is True:
            events = getattr(self, "_token_lifecycle_events", [])
            data["token_lifecycle"] = {
                "total": len(events),
                "events": [event.to_dict() for event in events[:100]],
            }
        return data

    def record_token_lifecycle_event(self, event) -> None:
        """Collect validated lifecycle events only when the feature is enabled."""
        if getattr(self, "token_lifecycle_manager", False) is not True:
            return
        try:
            from wscan.token_lifecycle import TokenLifecycleEvent
            if not isinstance(event, TokenLifecycleEvent):
                raise TypeError("event must be TokenLifecycleEvent")
            if not hasattr(self, "_token_lifecycle_events"):
                self._token_lifecycle_events = []
            self._token_lifecycle_events.append(event)
        except Exception as exc:
            notes = getattr(self, "wave_errors", None)
            if isinstance(notes, list):
                try:
                    notes.append(f"token_lifecycle_event_error:{type(exc).__name__}")
                except Exception as note_exc:
                    self._token_lifecycle_note_error_type = type(note_exc).__name__

    def new_oob_address(self) -> Optional[tuple[str, str]]:
        """OOB 受信用の一意トークンとメールアドレスを返す。

        OOB シンクが未設定、または catch-all ドメイン未設定なら ``None``。
        戻り値は ``(token, address)`` で、address を Cc/Bcc に注入し、token で
        受信箱を検索する。スキャン ID（出力ディレクトリ名）をトークンに含め、
        並行スキャン間の取り違えを避ける。
        """
        if not self.oob_sink or not self.oob_config.domain:
            return None
        scan_id = getattr(self, "output_dir", None)
        token = make_oob_token(scan_id.name if scan_id else "")
        return token, oob_address(token, self.oob_config.domain)

    def httpx_client_kwargs(self, **overrides) -> dict:
        """Return httpx kwargs with scanner-wide proxy/TLS settings applied."""
        kwargs = self.tls_config.httpx_options()
        if self.proxy and "proxy" not in overrides:
            kwargs["proxy"] = self.proxy
        if self.proxy:
            kwargs.setdefault("trust_env", False)
        kwargs.update(overrides)
        logger = getattr(self, "request_logger", None)
        if logger is not None and self.proxy and not getattr(logger, "configured_proxy", ""):
            from .url_normalize import split_proxy_credentials
            logger.configured_proxy = split_proxy_credentials(self.proxy)[0]

        hooks = dict(kwargs.get("event_hooks") or {})
        request_hooks = list(hooks.get("request") or [])

        if self.proxy:
            import httpx
            from .preflight import _extract_url_scheme_host_port
            from .url_normalize import normalize_proxy_server
            configured_proxy = self.proxy
            effective_proxy = kwargs.get("proxy")
            transport_override = kwargs.get("transport")
            mounts_override = kwargs.get("mounts")
            trust_env = kwargs.get("trust_env", False)

            def _is_matching_proxy(actual_proxy) -> bool:
                try:
                    norm_cfg = normalize_proxy_server(configured_proxy) if configured_proxy else ""
                    if not norm_cfg:
                        return False
                    cfg_url = httpx.URL(norm_cfg).copy_with(username="", password="")
                    if hasattr(actual_proxy, "url"):
                        actual_url = actual_proxy.url
                    else:
                        actual_url = actual_proxy
                    extracted = _extract_url_scheme_host_port(actual_url)
                    if extracted is None:
                        return False
                    return (extracted.scheme, extracted.host, extracted.port) == (cfg_url.scheme, cfg_url.host, cfg_url.port)
                except Exception:
                    return False

            class _ProxyTagHook:
                def __call__(self, request: httpx.Request):
                    self._tag(request)
                    return self

                def __await__(self):
                    async def _noop():
                        pass
                    return _noop().__await__()

                def _tag(self, request: httpx.Request) -> None:
                    if "vulix_proxy_applied" in request.extensions:
                        applied = request.extensions["vulix_proxy_applied"]
                    else:
                        applied = True
                        target = httpx.URL(str(request.url))
                        if mounts_override:
                            from httpx._utils import URLPattern
                            matches = [
                                (pattern if isinstance(pattern, URLPattern) else URLPattern(pattern), t)
                                for pattern, t in mounts_override.items()
                            ]
                            matched = [t for p, t in matches if p.matches(target)]
                            if matched:
                                t = matched[-1]
                                pool = getattr(t, "_pool", None)
                                proxy_url = getattr(pool, "_proxy_url", None)
                                if proxy_url is None:
                                    applied = False
                                else:
                                    applied = _is_matching_proxy(proxy_url)
                        if applied and transport_override is not None:
                            pool = getattr(transport_override, "_pool", None)
                            proxy_url = getattr(pool, "_proxy_url", None)
                            if proxy_url is None:
                                applied = False
                            else:
                                applied = _is_matching_proxy(proxy_url)
                        if applied and not effective_proxy and not transport_override and not mounts_override:
                            applied = False
                        if applied and effective_proxy:
                            applied = _is_matching_proxy(effective_proxy)
                        if applied and trust_env:
                            import urllib.request
                            if urllib.request.proxy_bypass(target.host):
                                applied = False

                    request.extensions["vulix_proxy_applied"] = applied
                    request.extensions["vulix_transport_route"] = "proxy" if applied else "direct"

            request_hooks.append(_ProxyTagHook())

        hook = getattr(logger, "log_httpx_submission", None)
        if callable(hook):
            request_hooks.append(hook)
            response_hook = getattr(logger, "log_httpx_response", None)
            if callable(response_hook):
                hooks["response"] = [*(hooks.get("response") or []), response_hook]

        # Scope Guard Hook: pre-send destination check for direct and redirect hops
        # preflight は SimpleNamespace を self に渡すためクラス経由で呼ぶ。
        scope_hook = ScanEngine.runtime_scope_request_hook(self, **overrides)
        if scope_hook is not None:
            request_hooks.insert(0, scope_hook)
            hooks["response"] = [scope_hook.on_response, *(hooks.get("response") or [])]

        # Remove Scope-guard-only overrides before passing to httpx.Client/AsyncClient
        for key in (
            "allow_external",
            "scope_policy",
            "target_urls",
            "access_urls",
            "exclude_urls",
            "allowed_external_origins",
            "target_only",
        ):
            kwargs.pop(key, None)

        if request_hooks:
            hooks["request"] = request_hooks
            kwargs["event_hooks"] = hooks
        return phase_gate.client_kwargs(self, kwargs)

    def runtime_scope_request_hook(self, **overrides):
        """送信直前に宛先を判定する httpx request hook を返す（scope 未設定なら None）。

        ``httpx_client_kwargs`` を通らない httpx 生成箇所もこれを request hook に足す。
        """
        from .runtime_scope_guard import ScopePolicy, RuntimeScopeGuardHook
        scope_policy = ScopePolicy.from_engine(self, **overrides)
        if not scope_policy.is_configured:
            return None
        target_only = bool(overrides.get("target_only", getattr(self, "target_only", False)))
        hook = RuntimeScopeGuardHook(scope_policy, target_only=target_only)

        def _on_scope_block(request, decision):
            block = hook.last_block
            ScanEngine.record_runtime_scope_block(
                self, str(request.url), decision.reason,
                source_action=getattr(block, "source_action", "http"),
                actor="httpx", transport="httpx",
                correlation_id=getattr(block, "correlation_id", ""),
            )

        hook.on_block = _on_scope_block
        return hook

    def record_runtime_scope_block(self, url: str, reason: str, *, source_action: str = "",
                                   actor: str = "", transport: str = "", correlation_id: str = "",
                                   evidence_gap: bool = True) -> None:
        """送信前に止めた宛先を観測可能にする（wave_errors・監査ログ、必要なら probe ledger）。

        ``evidence_gap`` は「意図した probe/検査が実行されなかった」ときだけ True にする
        （httpx は Vulix 自身が組み立てた送信）。ページ由来のスコープ外通信（ビーコン・CDN 等）
        の遮断は境界の正常動作なので、証跡の完了ゲートを倒さない。記録だけで挙動は変えない。
        """
        dest = url_scope.redact_url(str(url or ""), drop_userinfo=True)
        if hasattr(self, "wave_errors") and isinstance(self.wave_errors, list):
            try:
                self.wave_errors.append(f"scope_guard_blocked:{dest}:{reason}")
            except Exception:
                pass
        logger = getattr(self, "request_logger", None)
        if logger is not None:
            ledger = getattr(logger, "probe_ledger", None) if evidence_gap else None
            if ledger is not None:
                try:
                    ledger.manifest.note_gap(f"scope_blocked:{dest}")
                except Exception:
                    pass
            log_block = getattr(logger, "log_scope_block", None)
            if callable(log_block):
                try:
                    log_block(destination=dest, reason=reason, source_action=source_action,
                              actor=actor, transport=transport, correlation_id=correlation_id)
                except Exception:
                    pass
        cb = getattr(self, "_runtime_scope_block_callback", None)
        if callable(cb):
            try:
                cb(dest, reason)
            except Exception:
                pass

    @staticmethod
    def _origin_for(url: str) -> str:
        parsed = urlparse(url)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"
        return url.rstrip("/")

    @classmethod
    def _normalize_scope_urls(cls, urls: list[str]) -> list[str]:
        normalized: list[str] = []
        seen: set[str] = set()
        for raw in urls:
            value = str(raw or "").strip().rstrip("/")
            if not value:
                continue
            if value not in seen:
                seen.add(value)
                normalized.append(value)
        return normalized

    def _url_matches_scope(self, url: str, scopes: list[str]) -> bool:
        """URL がいずれかの scope に含まれるか（``url_scope.url_matches_any_scope`` へ委譲）。

        scope が full URL なら URL 全体の前方一致（境界は ``/``）、そうでなければパス境界一致。
        manual_crawl と違いホスト系 scope（``auth.example.com``）はパスとして扱う（``host_scope``
        を立てない）: scope は init で origin 正規化済みなので、裸ホスト文字列を許すと意図しない
        別ホスト許可になりうるための意図的な差。
        """
        return url_scope.url_matches_any_scope(url, scopes)

    def _is_attack_target_url(self, url: str) -> bool:
        return self._url_matches_scope(url, self.target_urls)

    def _json_target_in_scope(self, url: str) -> bool:
        """JSON 注入ターゲットのスコープ判定（harvest 用の述語）。

        - **exclusion は observed 原文（query 込み）** で判定（exclude_urls の query 固有 full URL /
          full-URL ワイルドカードを尊重。query を落とすと明示除外が効かない。 P1）。
        - **scope は原文→query 除去の順で試す**。原文一致は query 付きで設定された attack scope
          （例 --target-url .../action?op=save）を拾い、query 除去は path-scoped target と
          observed?query 付きを一致させる（JSON 注入は body 対象で query は注入対象でない）。
        """
        if self._is_url_excluded(url):
            return False
        if self._is_attack_target_url(url):
            return True
        clean = url_scope.without_query(url)
        return clean != url and self._is_attack_target_url(clean)

    # =========================================================================
    # JS 制御フォーム（fetch JSON 送信）の検出と JSON 注入点登録
    # =========================================================================

    def is_js_handled_form(self, ip) -> bool:
        """注入点の form が JS 制御（fetch JSON 送信）として検出済みか。"""
        return (getattr(ip, "location", "") == "form" and
                (getattr(ip, "url", ""), getattr(ip, "submit_index", -1)) in self._js_form_handled)

    def _js_form_gate_for_chain(self, page_url: str, field_name: str, form_index: int,
                                dom_index: int = -1) -> bool:
        """ChainScanner（格納 probe・_send_probe を通らない）向けの JS 制御フォーム gate。

        JS 制御フォームは格納もネイティブ遷移も発生しないため、probe 送信自体を
        短絡する（note は出さない＝js_handled_form note は sqli/xss 検査側が 1 件ずつ持つ）。
        """
        try:
            return self.is_js_handled_form(
                InjectionPoint.for_form(page_url, field_name, form_index, dom_index=dom_index)
            )
        except Exception:
            return False

    def observe_js_form_probe(self, ip, probe_payloads=()) -> Optional[dict]:
        """非送達 form probe の直後に JS 制御フォームを観測する（scanner から呼ばれる）。

        判定は純粋関数 :mod:`js_form_detect` へ委譲し、ここでは状態更新（mark・JSON 注入点
        登録）だけを行う。検出時は観測テンプレートを返す（既知/未検出は None）。

        認証フローで捕捉した request（``authentication_active`` 中の赤字化済み capture）は
        post_data が parse 不成立のため自然に除外される＝**赤字化済みログイン POST を
        実認証情報のまま再生することはない**。登録するテンプレートの値は probe で投入した
        値（payload＋safe 値）で、認証情報と probe で投入した payload に一致する値は
        :func:`sanitize_credential_values` で空文字へ置換する。
        """
        if ip is None or getattr(ip, "location", "") != "form":
            return None
        key = (getattr(ip, "url", ""), getattr(ip, "submit_index", -1))
        if key in self._js_form_handled:
            return None
        capture = getattr(getattr(self, "browser", None), "network", None)
        if capture is None or not hasattr(capture, "probe_window_requests"):
            return None
        try:
            target = js_form_detect.js_form_json_target(
                capture.probe_window_requests(),
                key[0],
                [name for name, _v in (getattr(ip, "form_fields", ()) or ())],
                target_field=getattr(ip, "parameter_id", ""),
            )
        except Exception:
            return None
        if target is None:
            return None
        self._js_form_handled.add(key)
        self._register_js_form_json_point(target, extra_blank=probe_payloads)
        return target

    def _register_js_form_json_point(self, target: dict, extra_blank=()) -> None:
        """JS 制御フォームの呼び出し先 JSON エンドポイントを json 注入点へ登録する。

        template は観測リクエスト形状（フィールド名＋probe 値）から組み立てる。エンドポイント
        は同一オリジン（detector 条件）かつ明示 exclusion に掛からないものだけ受け入れる。
        probe 対象のフォームページは既に攻撃スコープ内（pre-auth ログイン検査／クロール攻撃対象）
        であり、その送信先も既存の form probe と同等の状態変更（例: ログイン試行）を伴うため、
        state-changing probe の opt-in 追加は行わない（既存契約の内側）。
        """
        method = target.get("method", "POST")
        endpoint = target.get("endpoint", "")
        url = target.get("url", "")
        if not endpoint or not url:
            return
        dedup = (method, endpoint)
        if dedup in self._js_form_json_seen:
            return
        # 他の JSON 注入経路と同じ攻撃スコープ判定（access-only / スコープ外は攻撃しない）。
        if not self._json_target_in_scope(url):
            return
        self._js_form_json_seen.add(dedup)
        body = js_form_detect.sanitize_credential_values(
            target.get("json_body"),
            (
                getattr(getattr(self, "browser", None), "auth_user", ""),
                getattr(getattr(self, "browser", None), "auth_pass", ""),
                *(str(p) for p in (extra_blank or ())),
            ),
        )
        template_id = _stable_json_template_id(dedup + ("js-form", target.get("content_type", "")))
        self.injection_templates[template_id] = {
            "method": method,
            "url": url,
            "endpoint": endpoint,
            "json_body": body,
            "content_type": target.get("content_type") or "application/json",
            "headers": target.get("headers") or {},
        }
        added = 0
        # 観測 shape の top-level キー毎に注入点を作る（login body 等の小さい shape 前提）。
        for key_name in (body or {}).keys() if isinstance(body, dict) else []:
            if added >= 12:
                break
            self.json_injection_points.append(
                InjectionPoint.for_json_body(
                    method,
                    url,
                    f"/{key_name}",
                    display_name=str(key_name),
                    template_id=template_id,
                    source="js-form",
                )
            )
            added += 1
        console.print(
            f"  [cyan][js-form][/cyan] JS 制御フォームの送信先 {method} {endpoint} を"
            f" JSON 注入点へ登録（{added} point）"
        )

    def _is_access_allowed_url(self, url: str) -> bool:
        if self._is_attack_target_url(url) or self._url_matches_scope(url, self.access_urls):
            return True
        # fragment はサーバに送られないので常に除いて再判定する。これで query 付きで
        # 明示スコープした target（例 .../action?op=save）の fragment 付き変種
        # （.../action?op=save#details）も許可される（設定 query は保持）。
        no_frag = url_scope.without_fragment(url)
        if no_frag != url and (
            self._is_attack_target_url(no_frag)
            or self._url_matches_scope(no_frag, self.access_urls)
        ):
            return True
        # path-scoped target（query 無しで設定）向けに query も除いて再判定し、
        # ?page=2 のような同一パス URL を許可する（_json_target_in_scope と同じ許容）。
        clean = url_scope.without_query(url)
        if clean != url and (
            self._is_attack_target_url(clean)
            or self._url_matches_scope(clean, self.access_urls)
        ):
            return True
        return False

    def _is_login_target_url(self, url: str) -> bool:
        """Return True when *url* itself is the configured login page.

        Used to distinguish a *deliberate* visit to the login page (so the login
        form can be crawled and attacked) from an *unexpected* redirect to it
        (genuine session expiry). Without this, ``is_on_login_page`` would treat
        every login-page visit as expiry, re-authenticate, and navigate away —
        leaving the login form itself never inspected.
        """
        if not url:
            return False
        if not self.login_url:
            # login_url 未設定時は heuristic で「login ページへの意図的訪問」を認識する。
            # is_on_login_page の空 login_url 分岐（/login 等のパス語で判定）と対称にし、
            # 正規に /login を巡回する際に「セッション失効」と誤判定して post-auth crawl
            # から落とすのを防ぐ（FLOW-001）。redirect（intended≠login）は依然 expiry 判定される。
            from wscan import auth_detect
            # 全 URL heuristic（fragment 含む）で判定し、SPA の hash ルート（/#/login）も
            # login target として認識する。browser.is_on_login_page と対称（path だけ見る
            # on_login_page では hash ルートを取りこぼす）。
            return auth_detect.url_looks_like_login(url)
        current = urlparse(url.rstrip("/").lower())
        target = urlparse(self.login_url.rstrip("/").lower())
        # The host AND path must match: a different origin that merely shares the
        # /login path (e.g. an external IdP) is not our target login page.
        if (current.netloc, current.path) != (target.netloc, target.path):
            return False
        # When the login route is encoded in the query string
        # (e.g. /index.php?route=account/login), that query is significant — a
        # protected page like /index.php?route=checkout shares the path but is
        # NOT the login page, so require the configured query params to match.
        # When the login URL has no query, ignore the candidate's query so
        # redirect params such as ?next=… still match.
        if not target.query:
            return True
        target_params = parse_qs(target.query)
        current_params = parse_qs(current.query)
        return all(current_params.get(k) == v for k, v in target_params.items())

    def _record_scan_matrix(
        self,
        url: str,
        field_name: str,
        check_name: str,
        status: str,
        location: str = "",
        severity: str = "",
        finding_count: int = 0,
        note: str = "",
    ) -> None:
        """Record per-target scan execution for checklist-style reports."""
        self.scan_matrix.append({
            "url": url,
            "field_name": field_name,
            "check": check_name,
            "status": status,
            "location": location,
            "severity": severity,
            "finding_count": finding_count,
            "note": note,
        })

    def _mark_scan_matrix_budget_partial(
        self, ip, check_name: str, note: str = ""
    ) -> None:
        """時間枠で打ち切られた check の実行行を ``partial`` にする。

        adaptive パス中の打ち切りは baseline の行（既に tested）を書き換える必要がある。
        finding 行は陽性証拠なので status を変えず note だけ残す。対象行が無ければ何もしない
        （checkpoint/resume の truncated 記録には触れない＝再試行挙動は不変）。
        """
        location = {"form": "form field", "url_param": "URL param"}.get(
            getattr(ip, "location", ""), getattr(ip, "location", "")
        )
        for row in reversed(getattr(self, "scan_matrix", None) or []):
            if not isinstance(row, dict):
                continue
            if (
                row.get("check") != check_name
                or row.get("url") != getattr(ip, "url", None)
                or row.get("field_name") != getattr(ip, "parameter_id", None)
                or row.get("location") != location
            ):
                continue
            if row.get("status") != "finding":
                row["status"] = "partial"
            if note:
                existing = row.get("note", "") or ""
                row["note"] = f"{existing}; {note}" if existing else note
            return

    def _record_external_script_scan_matrix(
        self,
        page,
        check_name: str,
        page_findings: list,
        page_wedged: bool = False,
        error_note: Optional[str] = None,
    ) -> None:
        """Record scan_matrix rows for external scripts scanned by page-level checks."""
        if check_name not in _SCRIPT_SUBRESOURCE_PAGE_CHECKS:
            return
        scripts = getattr(page, "external_scripts", None) or {}
        if not isinstance(scripts, dict) or not scripts:
            return
        matrix = getattr(self, "scan_matrix", None) or []
        recorded_urls = {
            r.get("url")
            for r in matrix
            if r.get("check") == check_name
        }
        for script_url, script_body in scripts.items():
            if not (isinstance(script_body, str) and script_body.strip()):
                continue
            if script_url in recorded_urls:
                continue
            recorded_urls.add(script_url)
            if error_note:
                self._record_scan_matrix(
                    url=script_url,
                    field_name="(page)",
                    check_name=check_name,
                    status="error",
                    location="page-level",
                    note=error_note,
                )
            else:
                script_findings = [
                    f for f in (page_findings or [])
                    if _finding_matches_script(f, script_url)
                ]
                self._record_scan_matrix(
                    url=script_url,
                    field_name="(page)",
                    check_name=check_name,
                    status=(
                        "finding" if script_findings
                        else "error" if page_wedged else "tested"
                    ),
                    location="page-level",
                    severity=_top_severity(script_findings),
                    finding_count=len(script_findings),
                    note="page-level scan ran on a dialog-wedged page" if page_wedged else "",
                )

    def _navigation_failure_note(self) -> str:
        """Return the most recent browser navigation failure in report-friendly form."""
        br = self.browser
        status = getattr(br, "last_navigation_status", None)
        error = getattr(br, "last_navigation_error", "") or ""
        if status is not None and error:
            return f"Navigation failed after retries ({error}, last status HTTP {status})."
        if status is not None:
            return f"Navigation failed after retries (last status HTTP {status})."
        if error:
            return f"Navigation failed after retries ({error})."
        return "Navigation failed after retries."

    def _record_unscannable_url(self, url: str, *, field_name: str = "(page)", note: str = "") -> None:
        """Record a URL/input that could not be tested so reports show scan gaps."""
        note = note or self._navigation_failure_note()
        self._record_scan_matrix(
            url=url,
            field_name=field_name,
            check_name="access",
            status="error",
            location="navigation",
            note=note,
        )
        if self.monitor:
            try:
                asyncio.get_running_loop().create_task(
                    self.monitor.emit_scan_gap(
                        url=url,
                        field_name=field_name,
                        check="access",
                        location="navigation",
                        note=note,
                    )
                )
            except RuntimeError:
                pass

    # =========================================================================
    # browser property — transparently returns the current worker's browser
    # =========================================================================

    def headers_for_url(self, url: str) -> dict:
        """Return current custom headers only when ``url`` is in header scope.

        An explicitly disabled scope, an unknown scope, and headerless scans
        preserve the legacy behavior.  The returned snapshot can be safely
        merged underneath scanner defaults without removing headers such as
        User-Agent or Content-Type.
        """
        headers = self.header_manager.current()
        if (
            not self.header_scope_enforce
            or not headers
            or not self._header_scope_origins
        ):
            return headers
        if headers_allowed_for_url(url, self._header_scope_origins):
            return headers
        return {}

    @property
    def cookies(self) -> str:
        """実効 Cookie 文字列。並列 worker task 内なら task-local 値を返す。

        auth_headers だけでなく ``engine.cookies`` を直読みする全 consumer（cms/jwt/graphql/
        privesc 等）が worker-local 値を見るよう、アクセサ自体を worker-aware にする。
        """
        return _effective_cookies_of(self)

    @cookies.setter
    def cookies(self, value: str) -> None:
        _register_session_cookie_values(self, value)
        if _WORKER_COOKIES.get(_COOKIES_UNSET) is not _COOKIES_UNSET:
            _WORKER_COOKIES.set(value)
        else:
            self._cookies = value

    def auth_headers(
        self,
        extra: Optional[dict] = None,
        *,
        include_cookie: bool = True,
        url: str = "",
    ) -> dict:
        """
        Central source of HTTP headers for direct httpx calls.

        Merges (in order, later overrides earlier):
          * Custom headers from --header / --header-file / refresh command
          * The current Cookie string (engine.cookies) unless ``include_cookie=False``
            and the user hasn't already supplied a Cookie header
          * Caller-supplied ``extra``

        When ``url`` is supplied, custom HeaderManager keys are included only
        for an allowed origin.  An omitted URL intentionally preserves legacy
        behavior for callers whose destination is not yet known.
        """
        headers: dict = (
            self.headers_for_url(url)
            if url
            else self.header_manager.current()
        )
        # 並列 worker 内では task-local な Cookie（pre-attack flow 後に同期したセッション）を
        # 優先する。直列時は共有 self.cookies をそのまま使う（挙動不変）。
        cookie = _effective_cookies(self)
        if include_cookie and cookie:
            # Don't clobber an explicit Cookie header from --header.
            if not any(k.lower() == "cookie" for k in headers):
                headers["Cookie"] = cookie

        # Token bridge: capture 由来の Authorization / token ヘッダを同 origin 宛のみ付与する。
        # 利用者が --header / refresh で同名ヘッダを明示している場合はそれを最優先（上書きしない）。
        synced_token = _effective_synced_token(self)
        if url and synced_token:
            captured_origin = synced_token.get("origin", "")
            if captured_origin and url_scope.same_origin(url, captured_origin):
                token_headers = synced_token.get("headers", {})
                for k, v in token_headers.items():
                    if not any(ek.lower() == k.lower() for ek in headers):
                        headers[k] = v

        if extra:
            for k, v in extra.items():
                if v is None:
                    continue
                headers[k] = v
        return headers

    def clear_synced_token(self, origin: str = "") -> None:
        """同期済み認証トークン（worker-local および shared）をクリアする。"""
        _clear_synced_token(self, origin)

    def _clear_synced_token(self, origin: str = "") -> None:
        """同期済み認証トークンをクリアする内部 alias。"""
        _clear_synced_token(self, origin)

    @property
    def browser(self):
        """
        Returns the current concurrent worker's WorkerBrowser when called from
        inside a worker task, otherwise returns the main BrowserManager.
        This makes all scanners work correctly in both serial and concurrent modes
        without any changes to scanner code.
        """
        worker = _CURRENT_WORKER.get(None)
        return worker if worker is not None else self._browser

    phase_owner = None

    def _bind_phase_owner(self, owner) -> None:
        """開始と canonical 再開で、同じ controller・送信 fence・LLM 台帳を接続する。"""
        self.phase_owner = owner
        if hasattr(owner, "attach_controller"):
            owner.attach_controller(self.controller)
        self._browser.phase_fence_check = self._browser_phase_fence_check
        if phase_gate.authority(owner) and getattr(self, "payload_gen", None) is not None:
            if (getattr(self.payload_gen, "scan_budget_state", None) is None
                    and getattr(self.payload_gen, "provider", "none") != "none"):
                self.payload_gen.scan_budget_state = llm_budget.ScanBudgetState(llm_budget.ScanBudget())
                self.payload_gen.scan_budget_state.on_change = self._persist_llm_usage
            if getattr(self.payload_gen, "scan_budget_state", None) is not None:
                self.payload_gen.scan_budget_state.on_blocked = owner.record_llm_budget_exhausted

    def _phase_recording_failed(self, reason: str) -> None:
        from wscan.phase_runtime import unavailable_phase_projection
        import logging
        self._phase_recording_unavailable = reason
        owner = getattr(self, "phase_owner", None)
        if owner is not None and getattr(owner, "recording_only", False):
            owner.disable_recording(reason)
        elif self.checkpoint is not None:
            self.checkpoint.execution = unavailable_phase_projection(reason)
        if self.monitor is not None:
            self.monitor.bind_phase_owner(owner, unavailable_reason=reason)
        logging.getLogger(__name__).warning("Phase recording unavailable: %s", reason)

    def _start_phase_recording(self) -> None:
        if not getattr(self, "record_phase_execution", False) or self.phase_owner is not None:
            return
        from wscan import phase_contract as pc
        from wscan import phase_runtime as runtime
        import uuid
        if not self.enable_checkpoint:
            self._phase_recording_failed("checkpoint_disabled")
            return
        if not runtime._interprocess_lock_available():
            self._phase_recording_failed("phase_lock_unsupported")
            return
        source = self.checkpoint.execution if self.checkpoint is not None else None
        if source and source.get("availability") == "unsupported":
            self._phase_recording_failed("phase_resume_unsupported")
            return
        spec = pc.ExecutionSpec(
            schema_version=1, depth=pc.Depth.FULL, start_phase=pc.Phase.PREPARE,
            end_phase=pc.Phase.FINALIZE,
            boundaries=tuple(pc.BoundaryRule(after=p, action=pc.BoundaryAction.AUTO)
                             for p in pc.SUPPORTED_BOUNDARY_PHASES))
        common = dict(output_base=self.output_dir.parent, target_url=self.target_url,
                      checks=self.checks, recording_only=True,
                      test_value_runtime=self.test_value_runtime)
        try:
            if source and not source.get("recording_only"):
                self._phase_recording_failed("phase_resume_unsupported")
                return
            intent = pc.StartIntent(command_id=f"record-{uuid.uuid4().hex}",
                                    kind=pc.StartIntentKind.START, execution=spec,
                                    source=None, rerun_phase=None, config={})
            owner, receipt = runtime.PhaseRunOwner.start_new(
                **common, scan_dir=self.output_dir, intent=intent,
                checkpoint_state=self.checkpoint, legacy_history=bool(self.resume_dir),
                recording_source_scan_id=Path(self.resume_dir).name if self.resume_dir else None)
            if owner is None:
                self._phase_recording_failed("phase_resume_unsupported")
                return
            self.phase_owner = owner
            self.checkpoint = owner.checkpoint_state
            if self.monitor is not None:
                self.monitor.bind_phase_owner(owner)
        except Exception:
            self._phase_recording_failed("phase_storage_unavailable")

    async def _record_phase(self, phase: str, *, interrupted: bool = False) -> None:
        owner = getattr(self, "phase_owner", None)
        if phase_gate.authority(owner):
            from wscan.phase_contract import ConfirmationDecision, Phase
            while True:  # 一時停止中に着いた区切りは、再開を待ってから渡す。
                await phase_gate.wait_resume(owner)
                owner.advance_phase(Phase(phase), interrupted=interrupted)
                pending = owner.execution_state.pending_confirmation
                if pending is not None and pending.decision == ConfirmationDecision.PENDING:
                    approved = False
                    if self.monitor is None:
                        owner.expire_pending_confirmation(disconnected=True)
                    else:
                        approved, reason, _ = await self.monitor._wait_authority_confirmation(
                            owner, pending, timeout=600.0, interactive_kind="phase_boundary")
                    if not approved:
                        self.scan_aborted = True
                        reason = owner.execution_state.reason_code or "approval_expired"
                        self.wave_errors.append(reason)
                        if phase == "finalize":
                            owner.advance_phase(Phase.FINALIZE, interrupted=True)
                if not owner.pause_pending():
                    break
            # 停止・確認の境界では、次の探索を始めずに後始末へ回る。
            if phase != "finalize" and (
                    owner.fence_active() or owner.execution_state.phase != Phase(phase)):
                raise AbortScan(f"Phase boundary: {owner.execution_state.reason_code or 'phase_closed'}")
            return
        if owner is None or not getattr(owner, "recording_only", False) or self._phase_recording_unavailable:
            return
        from wscan.phase_contract import Phase
        if (phase == "validate" and getattr(self, "_execution_failed", False)
                and owner.execution_state.phase != Phase.EXPLORE and not self.all_findings):
            # 準備失敗後の空の検証 cleanup は、実行していない Explore を作らない。
            return
        try:
            owner.record_phase(Phase(phase), interrupted=interrupted)
        except Exception as exc:
            from wscan.phase_runtime import PhaseRuntimeError
            reason = ("phase_transition_unsupported" if isinstance(exc, PhaseRuntimeError)
                      and str(exc) == "invalid_transition" else "phase_commit_failed")
            self._phase_recording_failed(reason)
        if self.monitor is not None:
            try:
                await self.monitor.emit("phase_execution", self.monitor.phase_execution_projection())
            except Exception:
                import logging
                logging.getLogger(__name__).warning("Phase projection delivery unavailable")

    def _sync_phase_coverage(self, *, status: str = "done") -> None:
        """権限付き実行の永続 detector 判定・gap・frontier を phase_runtime の coverage へ供給する。"""
        owner = phase_gate.engine_owner(self)
        if owner is None:
            return
        from wscan import phase_contract as pc
        in_scope = sorted(set(getattr(self, "checks", []) or []) | set((getattr(self, "scanners", None) or {}).keys()))
        ledger = getattr(self, "probe_ledger", None)
        ok = status == "done" and not getattr(self, "_execution_failed", False)
        reconciled = (ledger.completion_summary(in_scope, execution_success=ok)
                      if ledger is not None and callable(getattr(ledger, "completion_summary", None)) else None)
        gaps = [str(g) for g in (getattr(getattr(ledger, "manifest", None), "gaps", None) or ())]
        gaps.extend(str(e) for e in (getattr(self, "wave_errors", []) or ())
                    if str(e).startswith(("phase_", "llm_exhausted:", "llm_budget:")))
        if owner.execution_state.spec.depth != pc.Depth.FULL:
            frontier = pc.FrontierState.OPEN
        elif ledger is None or getattr(ledger, "evidence_incomplete", False):
            frontier = pc.FrontierState.UNKNOWN
        else:
            frontier = pc.FrontierState.CLOSED if (ok and not owner._closed_early) else pc.FrontierState.OPEN
        owner.update_coverage(reconciled, selected_checks=in_scope, frontier=frontier, extra_gaps=gaps)

    def _finish_phase_recording(self, status: str) -> None:
        owner = getattr(self, "phase_owner", None)
        if phase_gate.authority(owner):
            if not getattr(self, "_phase_authority_active", False):
                return
            effective_status = status
            try:
                self._sync_phase_coverage(status=status)
            except Exception:
                self.wave_errors.append("phase_coverage_sync_failed")
                if effective_status == "done":
                    effective_status = "incomplete"
            try:
                owner.finish_execution(effective_status)
            except Exception:
                # 終端を保存できなくても、ローカルのレポートは続ける。
                self.wave_errors.append("phase_finish_failed")
            return
        if owner is None or not getattr(owner, "recording_only", False) or self._phase_recording_unavailable:
            return
        try:
            owner.finish_recording(status)
        except Exception:
            self._phase_recording_failed("phase_commit_failed")

    def _browser_phase_fence_check(self, action_label: str, url: str = "") -> None:
        """Enforce active controller/phase send fence right before browser navigation/JS submit."""
        gated = phase_gate.engine_owner(self)
        if gated is not None and gated.pause_pending():
            raise PhaseInterrupted("operator_pause")  # 再開後にやり直す。
        ctrl = getattr(self, "controller", None)
        if ctrl is not None and callable(getattr(ctrl, "phase_fenced", None)) and ctrl.phase_fenced():
            reason = getattr(ctrl, "_phase_fence_reason", "") or "phase_fence_active"
            if gated is None or gated.sends_halted():
                raise AbortScan(f"Action fenced: {reason}")
        owner = getattr(self, "phase_owner", None)
        if owner is None:
            return
        from wscan import phase_contract as pc
        import uuid as _uuid
        sec = (
            pc.SideEffectClass.OBSERVATION_ONLY
            if str(action_label or "").startswith("navigate")
            else pc.SideEffectClass.NON_DESTRUCTIVE
        )
        decision = owner.evaluate_transport_fence(
            logical_id=f"browser:{action_label}:{_uuid.uuid4().hex[:10]}",
            actor=pc.Actor.BROWSER,
            strategy_id=f"browser:{action_label}",
            side_effect_class=sec,
            persist_intent=False,
        )
        if not decision.allowed:
            raise AbortScan(f"Action fenced: {decision.reason_code}")

    def _finalize_unverified_findings_on_fence(self) -> None:
        """Local-only finalization when abort/fence blocks target verification sends."""
        for f in self.all_findings:
            if f.check_type in self._VERIFIABLE_CHECKS and not f.dialog_confirmed:
                if f.verification_state not in ("reproduced", "unreproduced", "skipped"):
                    f.apply_verification(
                        "assumed",
                        "検証は中断またはフェーズフェンスによりスキップされました（対象送信なし）",
                    )

    # =========================================================================
    # Checkpoint / resume
    # =========================================================================

    def _init_payload_catalog(self) -> None:
        """検査値の写しを決める。断るときは何も送らず、checkpoint も書き換えない。

        新規は選択からこの 1 回だけ作り、再開は保存した写しだけを使う。
        """
        from wscan import checkpoint as cp, payload_catalog

        request = getattr(self, "payload_catalog_request", None)
        try:
            if getattr(self, "resume_dir", ""):
                owner = getattr(self, "phase_owner", None)
                state = getattr(owner, "checkpoint_state", None) if phase_gate.authority(owner) else None
                state = state or cp.load_checkpoint(self.resume_dir)
                if state is None or state.payload_catalog is None:
                    if request and request.get("selection"):
                        console.print("  [yellow][Resume] 検査値カタログの選択は再開には適用しません。[/yellow]")
                    return
                if not state.is_compatible_with(self.target_url, self.checks):
                    raise payload_catalog.CatalogError("snapshot_incompatible")
                snapshot = payload_catalog.validate_selection(state.payload_catalog)
            else:
                selection = {check: set_id for check, set_id in ((request or {}).get("selection") or {}).items()
                             if check in self.checks}
                if not selection:
                    return  # 選んでいない検査はカタログも参照元も読まない
                self.test_value_runtime.register_secrets()  # 秘密の判定より先に登録する
                snapshot = payload_catalog.freeze_selection(
                    request["current"], selection, revision=request["revision"],
                    sources={(source, logical): path.read_bytes()
                             for source, path, logical in catalog_source_files() if path.is_file()},
                    builtin=self._builtin_payload_values(), is_secret=cp.is_secret_value)
        except payload_catalog.CatalogError as exc:
            console.print(f"  [red]検査値カタログを使えないため中止します: {exc}[/red]")
            raise
        self.payload_catalog_snapshot = snapshot
        for check, group in snapshot["sets"].items():
            for reason, count in group["omitted"].items():
                self.wave_errors.append(f"payload_catalog_omitted:{check}:{reason}:{count}")

    def _builtin_payload_values(self) -> dict:
        """内蔵の検査が送り得る値。同じ文字列の利用者項目は内蔵扱い（確証できる）。"""
        from .payload_catalog import STANDARD_CHECKS
        from .payload_encoder import expand_payloads
        from .payload_mutator import BYPASS_SEEDS
        from .scanners import os_injection, sqli

        fixed = {
            "sqli": [*sqli.AUTH_BYPASS_PAYLOADS, *sqli.TIME_BASED_PAYLOADS,
                     *(value for pair in sqli.BOOLEAN_PAIRS for value in pair)],
            "os": os_injection.TIME_BASED_PAYLOADS,
        }
        values = {}
        for check in STANDARD_CHECKS:
            listed = self.default_payloads.get(check) or []
            values[check] = {
                *listed, *fixed.get(check, ()), *BYPASS_SEEDS.get(check, ()),
                # LLM を使わない列には符号化した変種も入る。
                *expand_payloads(listed, check, max_variants_per_payload=1, max_total=2 * len(listed)),
            }
        return values

    def _init_checkpoint(self) -> None:
        """チェックポイントを初期化する。``resume_dir`` 指定時は進捗を復元する。"""
        from wscan import checkpoint as cp

        owner = getattr(self, "phase_owner", None)
        if getattr(self, "resume_dir", "") and not phase_gate.authority(owner):
            from wscan.scan_resume import requires_execution
            if requires_execution(cp.load_checkpoint(self.resume_dir)):
                raise phase_gate.PhaseUnsupported(["execution_required"])
        if not self.enable_checkpoint:
            return
        owned_checkpoint = owner is not None and getattr(owner, "checkpoint_state", None) is not None
        if owned_checkpoint and not (phase_gate.authority(owner) and getattr(self, "resume_dir", "")):
            budget = getattr(getattr(self, "payload_gen", None), "scan_budget_state", None)
            if budget is not None and not getattr(budget, "resume_source_restored", False):
                budget.restore(owner.checkpoint_state.llm_usage)
                budget.resume_source_restored = True
            self.checkpoint = owner.checkpoint_state
            self._save_checkpoint()
            return

        state = None
        if self.resume_dir:
            loaded = owner.checkpoint_state if owned_checkpoint else cp.load_checkpoint(self.resume_dir)
            if loaded is None:
                console.print(
                    f"  [yellow][Resume] checkpoint が見つかりません: {self.resume_dir}"
                    f" — 最初から実行します。[/yellow]"
                )
            elif not loaded.is_compatible_with(self.target_url, self.checks):
                console.print(
                    "  [yellow][Resume] checkpoint のターゲット/チェックが今回と"
                    "整合しないため破棄します（最初から実行）。[/yellow]"
                )
            else:
                state = loaded
                self._user_skips = self._loaded_skips = {tuple(row) for row in state.user_skipped}
                # 前回すでに送信のあった単位（適応段の再開で同じ値を送り直さないため）
                self._resumed_sent_units = frozenset(
                    state.payload_fingerprints
                    if isinstance(state.payload_fingerprints, dict) else ())
                self.reached_urls = set(state.reached_urls or [])
                # Durable rows are always restored in full.  A subset resume
                # narrows only report/coverage views so a subsequent full
                # resume does not lose completed out-of-scope history.
                self.scan_matrix = list(state.scan_matrix)
                try:
                    if set(self.checks or []) == set(state.checks or []):
                        self._restored_status_counts = Counter({
                            int(status): int(count)
                            for status, count in (
                                state.http_status_counts or {}
                            ).items()
                        })
                    else:
                        # サブセット resume では historical HTTP counter を復元しない。
                        # out-of-scope check の 403/429 を blocked へ誤計上しない一方、
                        # in-scope check の完了済み probe に属する block も失われるため、
                        # blocked は当該 run で観測した status のみを反映する既知の制約。
                        # 完全 resume（check 集合一致）では上の分岐で counter を復元する。
                        self._restored_status_counts = Counter()
                except Exception as exc:
                    self._restored_status_counts = Counter()
                    self.wave_errors.append(
                        f"http_status_restore: {type(exc).__name__}: {exc}"
                    )
                # 既出 Finding をレポートへ復元（重複防止のため dedup へも登録）。
                # ただし今回要求されたチェックに属する Finding のみ復元する
                # （xss sqli の結果を --checks xss で再開したとき、SQLi の古い
                # Finding をレポートへ持ち込まないため）。
                restored = 0
                for fd in state.findings:
                    try:
                        f = Finding.from_dict(fd)
                    except Exception:
                        continue
                    if not self._check_type_in_scope(f.check_type):
                        continue
                    key = finding_dedup_key_for(f)
                    # 伏せた形が同じでも別の URL の finding があり得るので、伏せ字のものは全件を残す。
                    if key in self._finding_dedup and not output_masks.is_unresolved(f.url):
                        continue
                    self._finding_dedup.add(key)
                    self.all_findings.append(f)
                    restored += 1
                console.print(
                    f"  [green][Resume] {len(state.completed_units)} 済み単位 / "
                    f"{restored} 件の既出 Finding を復元しました。[/green]"
                )
                # 試行台帳を復元し、resume 後の adaptive が実履歴（status/reflection/
                # timing/evolved payload）を失って静的 list へ退化するのを防ぐ。
                try:
                    from wscan.attempt_ledger import AttemptLedger
                    if state.attempt_ledger:
                        self.attempt_ledger = AttemptLedger.from_dict(state.attempt_ledger)
                except Exception as exc:
                    self.wave_errors.append(
                        f"attempt_ledger_restore: {type(exc).__name__}: {exc}"
                    )

        if state is None:
            state = cp.CheckpointState(target_url=self.target_url, checks=list(self.checks))
        budget = getattr(getattr(self, "payload_gen", None), "scan_budget_state", None)
        if budget is not None and not getattr(budget, "resume_source_restored", False):
            budget.restore(state.llm_usage)  # 前回の使用量を持ち越す
            if owned_checkpoint:
                budget.resume_source_restored = True
        self.checkpoint = state
        self._save_checkpoint()

    def _save_checkpoint(self) -> bool:
        """現在の進捗（済み単位 + Finding スナップショット）を書き出す。"""
        if not self.enable_checkpoint or self.checkpoint is None:
            return False
        from wscan import checkpoint as cp

        try:
            budget = getattr(getattr(self, "payload_gen", None), "scan_budget_state", None)
            if runtime := getattr(self, "test_value_runtime", None):
                self.checkpoint.test_values = runtime.snapshot()
            if (catalog := getattr(self, "payload_catalog_snapshot", None)) is not None:
                self.checkpoint.payload_catalog = catalog
            if budget is not None:
                self.checkpoint.llm_usage = budget.snapshot()
            # Finding は all_findings から都度スナップショット（最新を保存）
            self.checkpoint.findings = [f.to_dict() for f in self.all_findings]
            self.checkpoint.user_skipped = sorted(
                (list(row) for row in getattr(self, "_user_skips", ())), key=repr)
            # resume-only の skip 行（status="skipped"）は resume 毎に再生成され、保存すると
            # 累積して HTML チェックリストの行上限を stale が消費する。実行行だけ永続する。
            self.checkpoint.scan_matrix = [
                row for row in (getattr(self, "scan_matrix", []) or [])
                if not (isinstance(row, dict) and row.get("status") == "skipped")
            ]
            self.checkpoint.reached_urls = sorted(
                getattr(self, "reached_urls", set()) or set()
            )
            # 試行台帳も保存（resume で adaptive 履歴を維持）。台帳未配線でも安全。
            ledger = getattr(self, "attempt_ledger", None)
            if ledger is not None:
                self.checkpoint.attempt_ledger = ledger.to_dict()
            merged_status_counts = Counter()
            browser = getattr(self, "_browser", None)
            network = (
                getattr(browser, "network", None)
                if browser is not None
                else None
            )
            try:
                merged_status_counts.update(
                    getattr(network, "status_counts", {}) or {}
                )
            except Exception:
                pass
            try:
                merged_status_counts.update(
                    getattr(self, "_worker_status_counts", {}) or {}
                )
            except Exception:
                pass
            # cleanup 前の per-page 保存でも live worker のカウンタを含める（cleanup 前の
            # クラッシュでも resume で復元できる）。cleanup は accumulator へ transfer 後に
            # _coverage_workers から除くので二重計上しない。
            for _cw in (getattr(self, "_coverage_workers", ()) or ()):
                try:
                    merged_status_counts.update(
                        getattr(_cw.network, "status_counts", {}) or {}
                    )
                except Exception:
                    pass
            try:
                merged_status_counts.update(
                    getattr(self, "_restored_status_counts", {}) or {}
                )
            except Exception:
                pass
            try:
                merged_status_counts.update(
                    getattr(self, "_probe_status_counts", {}) or {}
                )
            except Exception:
                pass
            self.checkpoint.http_status_counts = {
                str(status): int(count)
                for status, count in merged_status_counts.items()
            }
            owner = getattr(self, "phase_owner", None)
            if (owner is not None and not getattr(self, "_phase_recording_unavailable", None)
                    and callable(getattr(owner, "sync_checkpoint_fields", None))):
                if not owner.sync_checkpoint_fields(self.checkpoint):
                    if getattr(owner, "recording_only", False):
                        self._phase_recording_failed("phase_commit_failed")
                        cp.save_checkpoint(self.output_dir, self.checkpoint)
                        return True
                    self.wave_errors.append("checkpoint_save: phase_owner_sync_failed")
                    return False
                return True
            cp.save_checkpoint(self.output_dir, self.checkpoint)
            return True
        except Exception as exc:
            self.wave_errors.append(f"checkpoint_save: {type(exc).__name__}: {exc}")
            return False

    async def _run_tls_seed_scans(self) -> None:
        """TLS 設定検査を crawl 結果に依存せず operator 指定の seed origin に対して実行する。

        tls_scan は page-level のため、Playwright がナビゲートできたページでしか scan_page が
        呼ばれない。弱いプロトコル（TLS1.0/1.1 のみ受理等）で Chromium がネゴシエートできない
        origin は crawl 段階で seed ごと捨てられ、まさに検出したい弱プロトコル対象を取りこぼす。
        ここで seed の https origin を直接検査する。scanner は origin 単位で
        dedup するため crawl 済み origin は no-op。TLS は read-only なので状態変更を伴わない。

        ただし TLS ハンドシェイクは能動的プローブなので、**攻撃スコープ内の URL から導いた origin
        だけ**を対象にする。seed_urls は Hybrid の偵察で発見した探索専用 URL（外部リンク・
        PAGE_FOUND 等）を含み得るため、_is_attack_target_url（＋除外）で濾して、operator が
        テスト許可していないホストへ SSLyze を送らない。
        """
        scanner = self.scanners.get("tls_scan")
        if scanner is None:
            return
        seen: set[str] = set()
        origins: list[str] = []
        for u in [self.target_url, *self.target_urls, *self.seed_urls]:
            if not u:
                continue
            p = urlparse(u)
            if p.scheme != "https" or not p.netloc:
                continue
            # 攻撃スコープ外・明示除外の URL は能動 TLS プローブ対象にしない。
            if self._is_url_excluded(u) or not self._is_attack_target_url(u):
                continue
            origin = f"{p.scheme}://{p.netloc}"
            if origin not in seen:
                seen.add(origin)
                origins.append(origin)
        for origin in origins:
            try:
                await self.controller.checkpoint()
            except (SkipField, SkipPage):
                continue
            try:
                with ScanEngine._evidence_scope(self, f"tls_seed:{origin}", "tls_scan", url=origin):
                    findings = await scanner.scan_page(origin)
            except Exception as exc:
                self.wave_errors.append(f"tls_seed_scan: {type(exc).__name__}: {exc}")
                continue
            for f in (findings or []):
                self._record_finding(f, source="tls-seed")

    async def _run_api_template_checks(self, plans: dict | None = None) -> None:
        """API スペック由来の JSON 操作（``api_seed_requests``）を、クロール結果に
        依存せず検査する。

        JSON API は GET がページ化されない（404/405）ことが多く、その場合 page-level の
        ``scan_page`` がそれらの URL に対して一度も呼ばれない。``mass_assignment`` は
        テンプレートを直接回すが、``prototype_pollution``/``cache_poisoning``/``graphql``
        のような URL 起点の page-level 検査も取りこぼす。ここでテンプレートの URL 群に
        対して全 page-level スキャナの ``scan_page`` を明示的に起動する（各スキャナの
        ``_checked_urls``/``_done`` ガードで二重実行は無害）。
        """
        if not self.api_seed_requests:
            return
        # 検査対象 URL: 各テンプレートの URL（重複除去）＋ターゲット（mass_assignment 用）。
        urls: list[str] = []
        seen: set[str] = set()
        for tmpl in self.api_seed_requests:
            u = getattr(tmpl, "url", "") or ""
            if u and u not in seen:
                seen.add(u)
                urls.append(u)
        if self.target_url not in seen:
            urls.append(self.target_url)

        for url in urls:
            # 時間帯ゲート/一時停止/スキップ/Abort を尊重する。クロール無しの API
            # スキャンではここが最初の攻撃になり得るため controller を必ず通す。
            try:
                await self.controller.checkpoint()
            except SkipField:
                continue
            except SkipPage:
                continue
            # これから叩く URL でセッション失効を検知して再ログインする。target が
            # 公開ページで API テンプレートだけ保護されている場合、target_url だけ
            # 見ても失効を検知できず、httpx 検査が 401 を Finding 0 で「済み」記録し
            # resume が恒久スキップしてしまうため、URL 単位で確認・cookie 更新する。
            await self._maybe_relogin_for_page(url)
            # 再ログインが起きなくても、ブラウザが既に保持する当該ホストの Cookie を
            # self.cookies へ写す。マルチスコープ（別サブドメインの API/ログイン）で
            # 初期ログインが API ホストに着地済みでも httpx 検査が認証されるようにする。
            try:
                await self._sync_cookies_from_browser(self.browser, for_url=url)
            except Exception:
                pass
            # httpx ベースのセッション確認。ブラウザの GET プレフライトが見逃す API の
            # 401/login を、scanner が使うのと同じ Cookie で検出する。mass_assignment 以外
            # （graphql/cache/proto）は 401 でも空 Finding を返すだけなので、ここで失効を
            # 捉えて再ログインしないと未認証の空振りを「済み」記録→resume 恒久スキップになる。
            url_auth_failed = False
            if await self._api_session_looks_expired(url):
                if not await self._force_relogin(for_url=url):
                    url_auth_failed = True  # 復旧不能 → この URL の単位は済みにしない
            plan = (plans or {}).get(url)
            api_field_names: list[str] = []
            from wscan.attack_planner import _json_leaf_pointers
            for template in self.api_seed_requests:
                if template.url != url:
                    continue
                body = getattr(template, "json_body", None)
                if isinstance(body, (dict, list)):
                    api_field_names.extend(
                        _api_plan_field_name(template.method, url, pointer)
                        for pointer in (_json_leaf_pointers(body) or [""])
                    )
            check_names = _prioritized_checks(self.scanners.keys(), plan, api_field_names)
            for check_name in check_names:
                scanner = self.scanners[check_name]
                # 再開: 済みの API テンプレート単位は飛ばす（合成フィールド名で記録）。
                # exact URL で刻む。graphql を origin で刻むと、先行テンプレ URL の後に
                # 続く非標準 GraphQL エンドポイント（/gql 等）が丸ごと飛ばされるため。
                cp_url = _page_check_cp_url(check_name, url)
                if self._checkpoint_is_done(cp_url, "(api-template)", 0, check_name):
                    continue
                # page-level 攻撃（_attack_one_page）はこの API テンプレ pass より前に
                # 走り、proto/cache/graphql 等の非テンプレ専用検査を crawl 済み URL に
                # 対して scan_page 済みにしている。page 攻撃後・本 pass 前にクラッシュ/
                # Abort して resume すると、(page) 単位は済みでも (api-template) は未済の
                # ため scan_page を再送してしまう（proto の JSON POST 等、状態変更を伴う）。
                # API テンプレ専用でない検査は (page) 単位の完了も尊重して二重送信を防ぐ。
                if (
                    check_name not in _API_TEMPLATE_ONLY_CHECKS
                    and self._checkpoint_is_done(cp_url, "(page)", 0, check_name)
                ):
                    continue
                # 明示的な page-level 能力か page context 実装を持つ scanner だけ処理し、
                # 互換 no-op の scan_page override で人工的 tested を数えない。
                has_page_impl = getattr(
                    scanner, "HAS_PAGE_LEVEL", False
                ) or hasattr(scanner, "scan_page_context")
                if not has_page_impl:
                    continue
                # state profile: 常時状態変更 scanner（graphql/mass_assignment 等）の page-level
                # scan_page は宣言メソッド不問で POST を出すため、profile で事前に skip する。
                _page_gate = getattr(scanner, "may_run_page_scanner", None)
                if callable(_page_gate) and not _page_gate(url):
                    if check_name == "graphql":
                        from .checkpoint import unit_key
                        with ScanEngine._evidence_scope(self, unit_key(url, "(api)", 0, check_name),
                                                       check_name, rules=scanner.PASSIVE_RULES, url=url):
                            scanner.record_evidence_skip(url)
                    continue
                phase_gate.begin_step(self)
                try:
                    self._api_auth_failed = url_auth_failed
                    before_count = len(self.all_findings)
                    from .checkpoint import unit_key
                    rules = getattr(scanner, "PASSIVE_RULES", ()) if check_name == "graphql" else ()
                    _WRITE_SKIPPED.set(False)
                    with ScanEngine._evidence_scope(self, unit_key(url, "(api)", 0, check_name), check_name, rules=rules, url=url):
                        findings = await scanner.scan_page(url)
                    # 実テンプレ要求で認証失効を観測したら、再ログイン+1回だけ再試行。
                    # GET プレフライトでは検知できないメソッド限定保護(POST=401)を救済。
                    # 失効は既知なので _force_relogin（検知を介さず直接 auto_login）を使う。
                    if self._api_auth_failed:
                        relogged = await self._force_relogin(for_url=url)
                        if relogged:
                            self._api_auth_failed = False
                            # scanner は初回で url を per-URL ガード（_checked_urls 等）に
                            # 登録済みのことがあり、そのまま再実行すると [] を返す。
                            # 再試行が実際に走るようガードからこの url を外す。
                            _reset_scanner_url_guard(scanner, url)
                            with ScanEngine._evidence_scope(self, unit_key(url, "(api)", 0, check_name), check_name, rules=rules, url=url):
                                findings = await scanner.scan_page(url)
                    for f in (findings or []):
                        self._record_finding(f, source="api-spec")
                except AbortScan:
                    # 中断前に、ここまでの Finding と進捗を必ず永続化してから伝播する
                    # （resume が状態変更系テンプレートを再実行しないように）。
                    self._save_checkpoint()
                    raise
                except Exception as e:
                    console.print(
                        f"  [yellow]API template check ({check_name}) on {url}: {e}[/yellow]"
                    )
                    # 劣化した実行を coverage に残す。
                    self._record_scan_matrix(
                        url=url,
                        field_name="(api-template)",
                        check_name=check_name,
                        status="error",
                        location="API template",
                        note=f"api-template scan raised: {type(e).__name__}: {e}",
                    )
                else:
                    # 認証失効が解消しないまま空振りした単位は「済み」にしない
                    # （resume が再試行できるようにする）。
                    if not self._api_auth_failed:
                        new_findings = self.all_findings[before_count:]
                        skipped_write = _WRITE_SKIPPED.get()
                        self._record_scan_matrix(
                            url=url,
                            field_name="(api-template)",
                            check_name=check_name,
                            status="finding" if new_findings else "skipped" if skipped_write else "tested",
                            location="API template",
                            severity=_top_severity(new_findings),
                            finding_count=len(new_findings),
                            note="利用者が飛ばした操作には送っていない" if skipped_write else "",
                        )
                        if not skipped_write:
                            self._checkpoint_mark_done(cp_url, "(api-template)", 0, check_name)
            # URL 単位で進捗＋Finding スナップショットを保存（クラッシュ耐性）。
            self._save_checkpoint()

    async def _run_json_injection_checks(self, plans: dict | None = None) -> None:
        """SPA が収穫した JSON body 注入点を対応スキャナで実スキャンする。"""
        if not self.json_injection_points:
            return
        # operator が skip_page したら、その URL に属する残り全 pointer を飛ばす。
        # 1 endpoint = 複数 pointer(注入点)なので、inner break だけでは同一 URL の別
        # pointer に侵襲リクエストが続いてしまう（_run_api_template_checks は URL 単位
        # ループなので continue で足りるが、こちらは pointer 単位ループのため URL で括る）。
        skipped_urls: set[str] = set()
        for ip in self.json_injection_points:
            if ip.url in skipped_urls:
                continue
            plan = (plans or {}).get(ip.url)
            field_name = _api_plan_field_name(ip.method, ip.url, ip.parameter_id)
            if ScanEngine._is_user_skipped(self, ("api", _skip_url_key(ip.url), field_name)):
                ScanEngine._note_user_skip(self, ip.url, ip.parameter_id, ip.location)
                continue
            check_names = _prioritized_checks(
                _JSON_INJECTION_CHECKS, plan, [field_name]
            )
            for check_name in check_names:
                scanner = self.scanners.get(check_name)
                if scanner is None or not getattr(scanner, "SUPPORTS_JSON_BODY", False):
                    continue
                try:
                    await self.controller.checkpoint()
                except SkipField:
                    continue
                except SkipPage:
                    skipped_urls.add(ip.url)
                    break
                # 再開: 済み単位は auth/network 操作の**前**に飛ばす。完了済み JSON 点で
                # _maybe_relogin_for_page（browser 遷移）や _api_session_looks_expired
                # （HTTP GET）を再実行すると、resume で完了エンドポイントを無駄に再訪し
                # GET 副作用/ログインを繰り返すため。
                if self._checkpoint_is_done_ip(ip, check_name):
                    continue
                phase_gate.begin_step(self)
                await self._maybe_relogin_for_page(ip.url)
                try:
                    await self._sync_cookies_from_browser(self.browser, for_url=ip.url)
                except Exception:
                    pass
                # 再認証に失敗したまま probe を送ると、保護エンドポイントの 401/redirect を
                # 「陰性」と誤記録し resume で恒久スキップしてしまう。api-template と同じく
                # 認証失敗単位は完了記録しない（送信不能と同格の偽陰性防止）。
                auth_failed = False
                if await self._api_session_looks_expired(ip.url):
                    if not await self._force_relogin(for_url=ip.url):
                        auth_failed = True
                field = {"name": ip.display_name or ip.parameter_id}
                # scan 前にリセット。transport(_apply_json_payload) が実応答を受けたら
                # _json_probe_sent、通信失敗（timeout/TLS/DNS/proxy）で _json_probe_failed、
                # logout で _api_auth_failed を立てる。mark は「送信成功あり・失敗なし・
                # 未認証でない」の全条件を満たすときだけ。baseline は通ったが後続の攻撃
                # payload が落ちたケースも _json_probe_failed で捕らえ、attack 未実行の点を
                # 「済み」にしない。
                self._api_auth_failed = False
                self._json_probe_sent = False
                self._json_probe_failed = False
                before_count = len(self.all_findings)
                try:
                    from .checkpoint import CheckpointState
                    with ScanEngine._evidence_scope(self, CheckpointState._candidate_unit_key(ip, check_name), check_name,
                                              rules=(f"{check_name}_payload_oracle",) if check_name in {"sqli", "xss", "dom_xss"} else (),
                                              url=ip.url):
                        findings = await scanner.scan_injection_point(ip, field)
                    for finding in findings or []:
                        self._record_finding(finding, source="json-body")
                except AbortScan:
                    self._save_checkpoint()
                    raise
                except Exception as exc:
                    console.print(
                        f"  [yellow]JSON injection ({check_name}) on {ip.url}: {exc}[/yellow]"
                    )
                    self._record_scan_matrix(
                        url=ip.url,
                        field_name="(json-body)",
                        check_name=check_name,
                        status="error",
                        location="json-body",
                        note=f"json-body scan raised: {type(exc).__name__}: {exc}",
                    )
                else:
                    # transport/auth 失敗は degraded attempt として行を残すが完了にはせず、
                    # resume で再試行できるようにする。template 不在や送信成功の証拠が
                    # ない no-op は attempt に数えず、行も完了記録も残さない。
                    template_available = ip.template_id in (
                        getattr(self, "injection_templates", {}) or {}
                    )
                    if template_available and (
                        self._json_probe_failed
                        or auth_failed
                        or self._api_auth_failed
                    ):
                        self._record_scan_matrix(
                            url=ip.url,
                            field_name="(json-body)",
                            check_name=check_name,
                            status="error",
                            location="json-body",
                            note="JSON-body probe transport/authentication failure.",
                        )
                    elif template_available and self._json_probe_sent:
                        new_findings = self.all_findings[before_count:]
                        self._record_scan_matrix(
                            url=ip.url,
                            field_name="(json-body)",
                            check_name=check_name,
                            status="finding" if new_findings else "tested",
                            location="json-body",
                            severity=_top_severity(new_findings),
                            finding_count=len(new_findings),
                        )
                        self._checkpoint_mark_done_ip(ip, check_name)
            self._save_checkpoint()

    async def _run_xml_injection_checks(self, plans: dict | None = None) -> None:
        """XML body 注入点を対応スキャナで実スキャンする。"""
        if not self.xml_injection_points:
            return
        skipped_urls: set[str] = set()
        for ip in self.xml_injection_points:
            if ip.url in skipped_urls:
                continue
            plan = (plans or {}).get(ip.url)
            field_name = _api_plan_field_name(ip.method, ip.url, ip.parameter_id)
            if ScanEngine._is_user_skipped(self, ("api", _skip_url_key(ip.url), field_name)):
                ScanEngine._note_user_skip(self, ip.url, ip.parameter_id, ip.location)
                continue
            check_names = _prioritized_checks(
                _XML_INJECTION_CHECKS, plan, [field_name]
            )
            for check_name in check_names:
                scanner = self.scanners.get(check_name)
                if scanner is None or not getattr(scanner, "SUPPORTS_XML_BODY", False):
                    continue
                try:
                    await self.controller.checkpoint()
                except SkipField:
                    continue
                except SkipPage:
                    skipped_urls.add(ip.url)
                    break
                if self._checkpoint_is_done_ip(ip, check_name):
                    continue
                phase_gate.begin_step(self)
                await self._maybe_relogin_for_page(ip.url)
                try:
                    await self._sync_cookies_from_browser(self.browser, for_url=ip.url)
                except Exception:
                    pass
                auth_failed = False
                if await self._api_session_looks_expired(ip.url):
                    if not await self._force_relogin(for_url=ip.url):
                        auth_failed = True
                field = {"name": ip.display_name or ip.parameter_id}
                self._api_auth_failed = False
                self._xml_probe_sent = False
                self._xml_probe_failed = False
                before_count = len(self.all_findings)
                try:
                    findings = await scanner.scan_injection_point(ip, field)
                    for finding in findings or []:
                        self._record_finding(finding, source="xml-body")
                except AbortScan:
                    self._save_checkpoint()
                    raise
                except Exception as exc:
                    console.print(
                        f"  [yellow]XML injection ({check_name}) on {ip.url}: {exc}[/yellow]"
                    )
                    self._record_scan_matrix(
                        url=ip.url,
                        field_name="(xml-body)",
                        check_name=check_name,
                        status="error",
                        location="xml-body",
                        note=f"xml-body scan raised: {type(exc).__name__}: {exc}",
                    )
                else:
                    template_available = ip.template_id in (
                        getattr(self, "injection_templates", {}) or {}
                    )
                    if template_available and (
                        self._xml_probe_failed
                        or auth_failed
                        or self._api_auth_failed
                    ):
                        self._record_scan_matrix(
                            url=ip.url,
                            field_name="(xml-body)",
                            check_name=check_name,
                            status="error",
                            location="xml-body",
                            note="XML-body probe transport/authentication failure.",
                        )
                    elif template_available and self._xml_probe_sent:
                        new_findings = self.all_findings[before_count:]
                        self._record_scan_matrix(
                            url=ip.url,
                            field_name="(xml-body)",
                            check_name=check_name,
                            status="finding" if new_findings else "tested",
                            location="xml-body",
                            severity=_top_severity(new_findings),
                            finding_count=len(new_findings),
                        )
                        self._checkpoint_mark_done_ip(ip, check_name)
            self._save_checkpoint()

    def _check_type_in_scope(self, check_type: str) -> bool:
        """Finding の check_type が今回有効なチェック集合に属するか。

        スキャナの ``CHECK_TYPE`` は実際の検査名と一致するもの（``xss``/``sqli``）と、
        サブタイプを持つもの（``graphql_introspection``/``jwt_alg_none``/``privesc_*``）
        がある。完全一致・``"<check>_"`` 前置・エイリアス表で判定する。

        判定対象は ``self.checks`` ではなく **実際に有効なスキャナ**（``self.scanners``）。
        Cookie 認証時に自動追加される ``privesc``/``cms`` 等は ``checks`` には入らないが
        スキャナは動く。``checks`` だけで絞ると、それらの完了単位は honor される一方で
        既出 ``privesc_*`` Finding が復元されず、レポートから消えてしまう。
        """
        ct = check_type or ""
        effective = set(getattr(self, "checks", []) or []) | set(
            getattr(self, "scanners", {}).keys()
        )
        # crawl 中に条件付きで自動有効化される検査（cms/privesc）は、復元時点では
        # まだ scanners に無いことがあるため常に in-scope 扱いで既出 Finding を保つ。
        effective |= _AUTO_ENABLED_CHECKS
        for check in effective:
            if ct == check or ct.startswith(check + "_"):
                return True
            if ct in _CHECK_EXTRA_TYPES.get(check, ()):
                return True
        return False

    def _check_type_requested(self, check_type: str) -> bool:
        """Agent Finding 用の**厳格**な check_type 判定。

        ``_check_type_in_scope`` は resume 用で、Cookie 認証/CMS 検出で自動有効化される
        ``privesc``/``cms`` 等（``_AUTO_ENABLED_CHECKS``）や実行中スキャナも in-scope 扱い
        する。しかし Agent は任意の ``Type:`` を出力できるため、それを流用すると
        ``--checks xss`` でも Agent 由来の ``privesc_*``/``cms_*`` がレポートに混入する。
        ここでは**演算子が明示的に要求した ``self.checks`` のみ**（サブタイプ前置・
        エイリアスは許可）で判定し、自動有効化ぶんは含めない。
        """
        ct = check_type or ""
        for check in self.checks:
            if ct == check or ct.startswith(check + "_"):
                return True
            if ct in _CHECK_EXTRA_TYPES.get(check, ()):
                return True
        return False

    def _checkpoint_is_done(
        self, url: str, field_name: str, form_index: int, check: str,
        is_url_param: bool = False,
    ) -> bool:
        if not self.enable_checkpoint or self.checkpoint is None:
            return False
        return self.checkpoint.is_done(url, field_name, form_index, check, is_url_param)

    def _checkpoint_mark_done(
        self, url: str, field_name: str, form_index: int, check: str,
        is_url_param: bool = False,
    ) -> None:
        if not self.enable_checkpoint or self.checkpoint is None:
            return
        if phase_gate.unit_interrupted(self):
            self.wave_errors.append(f"phase_pause_unit_incomplete:{check}")
            return
        self.checkpoint.mark_done(url, field_name, form_index, check, is_url_param)

    def _checkpoint_truncation_exhausted_ip(self, ip, check: str) -> bool:
        if not self.enable_checkpoint or self.checkpoint is None:
            return False
        return self.checkpoint.is_truncation_exhausted_ip(ip, check)

    def _checkpoint_record_truncation_ip(self, ip, check: str) -> tuple[int, bool]:
        if not self.enable_checkpoint or self.checkpoint is None:
            return 0, False
        return self.checkpoint.record_truncation_ip(
            ip, check, self._field_budget_retry_limit,
        )

    def _injection_point_for(
        self,
        url: str,
        field_name: str,
        form_index: int,
        is_url_param: bool,
        dom_index: int = -1,
        field: Optional[dict] = None,
    ):
        """従来 form/URL parameter から InjectionPoint を一意に生成する。"""
        if is_url_param:
            source = (field or {}).get("_source", "crawl") if isinstance(field, dict) else "crawl"
            if source == "crawl":
                from urllib.parse import urlsplit
                p = urlsplit(url)
                clean = f"{p.scheme}://{p.netloc}{p.path}" if p.scheme and p.netloc else url
                if url in getattr(self, "_spa_harvested_urls", ()) or clean in getattr(self, "_spa_harvested_urls", ()):
                    source = "spa"
            return InjectionPoint.for_url_param(url, field_name, source=source)
        form_meta = field or {}
        return InjectionPoint.for_form(
            url,
            field_name,
            form_index,
            dom_index=dom_index,
            method=form_meta.get("_form_method", ""),
            action=form_meta.get("_form_action", ""),
            labels=form_meta.get("_form_labels", ""),
            form_tokens=form_meta.get("_form_tokens", ()),
            form_fields=form_meta.get("_form_fields", ()),
        )

    def _checkpoint_is_done_ip(self, ip, check: str) -> bool:
        if not self.enable_checkpoint or self.checkpoint is None:
            return False
        return self.checkpoint.is_done_ip(ip, check)

    def _checkpoint_mark_done_ip(self, ip, check: str) -> None:
        if not self.enable_checkpoint or self.checkpoint is None:
            return
        if phase_gate.unit_interrupted(self):
            self.wave_errors.append(f"phase_pause_unit_incomplete:{check}")
            return
        self.checkpoint.mark_done_ip(ip, check)

    # =========================================================================
    # Session expiry / auto re-login
    # =========================================================================

    def _skip_signout_in_crawl(self, url: str) -> bool:
        """認証設定時、クロールがサインアウト系 URL を踏む（自セッションを壊す）のを防ぐ。

        明示指定の target/access/seed URL 自体がサインアウトなら尊重する（opt-out）。
        スキップは access/error 行（unreached）として1URL1回だけ残す。攻撃フェーズは対象外。
        """
        from .browser import is_signout_url

        if not is_signout_url(url):
            return False
        if not (self.login_url or self.cookies or getattr(self, "cookie_list", None)
                or self.header_manager.current()):
            return False
        key = url.rstrip("/")
        explicit = [getattr(self, "target_url", ""), *getattr(self, "additional_target_urls", []),
                    *getattr(self, "access_urls", []), *getattr(self, "seed_urls", [])]
        if any(key == str(u).strip().rstrip("/") for u in explicit):
            return False
        noted = self.__dict__.setdefault("_signout_skipped", set())
        if key not in noted:
            noted.add(key)
            self._record_unscannable_url(url, note="sign-out link skipped while authenticated")
            console.print(f"  [dim yellow]Skip (sign-out link):[/dim yellow] {url}")
        return True

    def _is_destructive_candidate(self, url: str) -> bool:
        """選択肢URLの生URL・デコード後URLでの破壊判定。
        raw URL の urlparse tokenization で /%6cogout /logout に偽装して scope を通過するのを防ぐ。
        """
        if not url:
            return False
        from .state_profile import looks_destructive
        from .browser import is_session_ending_link

        decoded = unquote(url)
        if "%" in decoded:
            decoded = unquote(decoded)
        if looks_destructive(method="POST", action=url) or looks_destructive(method="POST", action=decoded):
            return True
        if is_session_ending_link(url, "") or is_session_ending_link(decoded, ""):
            return True

        parts = urlsplit(url)
        p = unquote(parts.path)
        destructive_words = ("/logout", "/delete", "/signout", "/disconnect")
        if any(w in p.lower() for w in destructive_words):
            return True

        v = parts.query
        if v:
            q_v = unquote(v)
            if looks_destructive(method="POST", action=q_v):
                return True
            vals = parse_qs(v)
            for vals_list in vals.values():
                for val in vals_list:
                    d_val = unquote(val)
                    if looks_destructive(method="POST", action=d_val) or any(
                        w in d_val.lower() for w in destructive_words
                    ):
                        return True
        return False

    def _protected_access_candidate(self, urls=None) -> str:
        """選択肢URLのデコード破壊判定を含める。raw URL の urlparse tokenization で
        /%6cogout /logout に偽装して scope を通過するのを防ぐ。"""
        from . import auth_detect
        from .state_profile import looks_destructive, may_submit

        candidates = urls if urls is not None else [
            getattr(self, "target_url", ""), *getattr(self, "additional_target_urls", []),
            *getattr(self, "access_urls", []), *getattr(self, "seed_urls", [])]
        for url in candidates:
            parsed = urlparse(url)
            if (parsed.scheme not in {"http", "https"} or not parsed.netloc
                    or parsed.username or parsed.password or parsed.fragment
                    or auth_detect.url_looks_like_login(url) or self._is_login_target_url(url)
                    or not self._is_access_allowed_url(url) or self._is_url_excluded(url)
                    or not may_submit(self.state_profile, method="GET", action=url)
                    # デコード後の path/query で破壊に該当する URL は候補外にする。
                    or self._is_destructive_candidate(url)
                    # Even a GET logout/delete URL must not become a session probe.
                    or looks_destructive(method="POST", action=url)):
                continue
            return url
        return ""

    async def _protected_resource_response(self, url: str, *, browser=None):
        import httpx
        from . import auth_detect
        if (not url or not self._is_access_allowed_url(url)
                or self._is_url_excluded(url) or self._is_destructive_candidate(url)):
            return None, "", False
        headers = {}
        if browser is not None:
            if not await self._sync_cookies_from_browser(browser, for_url=url):
                return None, "", False
            headers = self.auth_headers(url=url)
        try:
            async with httpx.AsyncClient(**self.httpx_client_kwargs(
                    timeout=self.timeout, follow_redirects=False)) as client:
                response = await client.get(url, headers=headers)
                self.record_probe_status(response.status_code, url)
                # Observe a redirect to configured login without following any hop.
                location = urljoin(url, response.headers.get("location", ""))
                login_redirect = (response.status_code in {301, 302, 303, 307, 308}
                                  and bool(response.headers.get("location"))
                                  and self._origin_for(location) == self._origin_for(url)
                                  and self._is_access_allowed_url(location)
                                  and not self._is_url_excluded(location)
                                  and auth_detect.on_login_page(location, self.login_url))
                return response.status_code, response.text, login_redirect
        except Exception:
            return None, "", False

    async def _install_browser_scope_guard(self) -> None:
        """main browser の全リクエストへ送信前 scope 判定を張る（httpx と同じ判定）。

        通常スキャンは access_urls・login_url も許可し、scope 外の静的資産 GET（CDN 等）は
        受動的なので通す。張れなければ記録だけ残してスキャンは続ける（従来挙動）。
        """
        from .runtime_scope_guard import ScopePolicy
        browser = getattr(self, "_browser", None)
        install = getattr(browser, "install_runtime_scope_guard", None)
        if not callable(install) or getattr(browser, "_runtime_scope_route", None):
            return
        policy = ScopePolicy.from_engine(self)
        if not policy.is_configured:
            return

        def _on_block(url, reason, source_action=""):
            # ページ由来の通信が大半のため証跡欠落にはしない（scope_blocks.jsonl と wave_errors に残る）。
            self.record_runtime_scope_block(
                url, reason, source_action=source_action, actor="playwright", transport="playwright",
                evidence_gap=False,
            )

        try:
            ok = await install(policy, on_block=_on_block, target_only=False, allow_passive_assets=True)
        except Exception:
            ok = False
        if not ok:
            self.wave_errors.append("scope_guard_unavailable:playwright")

    async def _auto_login(self, browser) -> bool:
        """Normal login uses one scoped resource and the scanner's HTTP session."""
        from . import login_surface as ls
        # 再ログイン前に古いトークンをクリア（stale なトークンの再利用を防ぐ）
        self.clear_synced_token()
        self.authentication_state = {"state": "incomplete", "protected_access": "unknown", "configured": True}
        candidate = self._protected_access_candidate()
        before = await self._protected_resource_response(candidate) if candidate else (None, "", False)
        proof, reason = "unknown", "protected_candidate_unavailable" if not candidate else "protected_response_unconfirmed"
        checked = False

        async def check(*, api_token_issued=None):
            nonlocal proof, reason, checked
            if candidate and not checked:
                checked = True
                after = await self._protected_resource_response(candidate, browser=browser)
                proof, reason = ls.assess_protected_access(
                    before_status=before[0], before_body=before[1],
                    before_login_redirect=before[2], after_status=after[0], after_body=after[1],
                    after_login_redirect=after[2])
                proof_url = candidate
                # 公開SPA shellでは、実観測した安全なGET APIの認証差分を確認する。
                if api_token_issued and proof == "unknown":
                    observed = getattr(getattr(browser, "network", None), "_observed_auth_headers", {})
                    for item in observed.values():
                        api = self._protected_access_candidate([item.get("url", "")]) if item.get("method") == "GET" else ""
                        if not api or api == candidate:
                            continue
                        anonymous = await self._protected_resource_response(api)
                        authenticated = await self._protected_resource_response(api, browser=browser)
                        api_proof, api_reason = ls.assess_protected_access(
                            before_status=anonymous[0], before_body=anonymous[1], before_login_redirect=anonymous[2],
                            after_status=authenticated[0], after_body=authenticated[1], after_login_redirect=authenticated[2])
                        if api_proof == "verified":
                            proof, reason, proof_url = api_proof, api_reason, api
                            break
                        if api_proof == "denied":
                            reason = "observed_api_unconfirmed"
                if proof == "verified":
                    self._authentication_probe_url = proof_url
                if (api_token_issued and proof == "denied"
                        and not any(k.lower() in {"cookie", "authorization"}
                                    for k in self.auth_headers(url=candidate))):
                    proof, reason = "unknown", "browser_token_context_unsupported"
            return proof, reason

        # ログイン（SSO の IdP 等への遷移を含む）は利用者が設定した経路なので、ログインする
        # context だけ scope 判定を止める（他 worker の context は判定を続ける）。
        guard_owner = getattr(browser, "_real", None) or browser
        login_context = getattr(browser, "_context", None)
        paused = getattr(guard_owner, "_runtime_scope_paused_contexts", None)
        if not isinstance(paused, set):
            paused = set()
            try:
                guard_owner._runtime_scope_paused_contexts = paused
            except Exception:
                pass
        newly_paused = login_context is not None and login_context not in paused
        if newly_paused:
            paused.add(login_context)
        try:
            success = await browser.auto_login(
                self.login_url, user_field=self.login_user_field, pass_field=self.login_pass_field,
                success_indicator=self.login_success_indicator, logged_in_marker=self.logged_in_marker,
                protected_access_check=check)
        finally:
            if newly_paused:
                paused.discard(login_context)
        assessment = getattr(browser, "last_login_assessment", None)
        self.authentication_state = {
            "state": ("configured" if success and proof != "verified" else assessment.state) if assessment else "incomplete",
            "protected_access": proof,
            "evidence": list(assessment.evidence) if assessment else [],
            "reasons": list(assessment.reasons) if assessment else ["assessment_unavailable"],
            "configured": True,
        }
        if proof != "verified":
            self.wave_errors.append("authentication_unverified:" + reason)
        return bool(success)

    async def _check_authenticated_session(self, browser) -> Optional[bool]:
        """直前の攻撃応答と独立した既知の保護ページで、同じセッションを確認する。"""
        from . import login_surface, session_guard
        url = getattr(self, "_authentication_probe_url", "")
        if not url:
            return None
        status, body, redirected = await self._protected_resource_response(url, browser=browser)
        if redirected or session_guard.looks_logged_out(
                status=status, final_url=url, body=body, login_url=self.login_url,
                logged_in_marker=self.logged_in_marker):
            return False
        proof, _ = login_surface.assess_protected_access(
            before_status=401, after_status=status, after_body=body)
        return True if proof == "verified" else None

    @staticmethod
    def _format_seed_load_error(label: str, exc: BaseException) -> str:
        """シード読込失敗の安全な理由文（例外の型名と、あれば行・列のみ。本文やパスは含めない）。"""
        loc = ""
        for err in (exc, getattr(exc, "__cause__", None)):
            if err is None:
                continue
            mark = getattr(err, "problem_mark", None)
            if mark is not None and isinstance(getattr(mark, "line", None), int) and isinstance(getattr(mark, "column", None), int):
                loc = f" (line {mark.line + 1}, col {mark.column + 1})"
                break
            if isinstance(getattr(err, "lineno", None), int) and isinstance(getattr(err, "colno", None), int):
                loc = f" (line {err.lineno}, col {err.colno})"
                break
        return f"{label}読み込み失敗: {type(exc).__name__}{loc}"

    def _allowed_seed_hosts(self) -> set[str]:
        """対象範囲（target_url / target_urls / access_urls）の正規化ホスト集合を返す。"""
        from urllib.parse import urlsplit
        from . import url_scope
        allowed_hosts = set()
        for u in [getattr(self, "target_url", ""), *getattr(self, "target_urls", []), *getattr(self, "access_urls", [])]:
            h = urlsplit(u).hostname
            if h:
                allowed_hosts.add(url_scope.idna_host(h))
        return allowed_hosts

    def _filter_handoff_cookies(self, cookies: list) -> list:
        """Scope-filter Phase 1 handoff cookies to in-scope origins/hosts only."""
        from . import url_scope
        allowed_hosts = self._allowed_seed_hosts()

        in_scope = []
        for c in (cookies or []):
            if not isinstance(c, dict):
                continue
            name = c.get("name")
            value = c.get("value")
            if not name or value is None:
                continue
            raw_dom = str(c.get("domain", "") or "").strip()
            if raw_dom:
                is_domain_cookie = raw_dom.startswith(".")
                dom_host = url_scope.idna_host(raw_dom.lstrip("."))
                if not any(url_scope.host_matches(ah, dom_host, allow_subdomain=is_domain_cookie) for ah in allowed_hosts if ah):
                    continue
            in_scope.append(dict(c))
        return in_scope

    async def _seed_and_verify_handoff_cookies(self, browser) -> bool:
        """Seed Phase 1 handoff cookies into engine/browser and run protected-resource proof.

        Deterministic protected-resource proof gates authenticated coverage.
        """
        from . import login_surface as ls
        in_scope = self._filter_handoff_cookies(getattr(self, "handoff_cookies", []))
        if not in_scope:
            self.authentication_state = {
                "state": "incomplete",
                "protected_access": "unknown",
                "evidence": [],
                "reasons": ["no_in_scope_handoff_cookies"],
                "configured": True,
            }
            if not any(e.startswith("authentication_unverified:") for e in self.wave_errors):
                self.wave_errors.append("authentication_unverified:no_in_scope_handoff_cookies")
            return False

        # Phase 1（Agent 偵察）でログインして引き渡された Cookie は採用済みのセッションなので、
        # 名前を伏字対象に加える。以後 jar 同期で値が変わっても、同じ名前なら伏字を保つ。
        self.session_cookie_names.update(
            c["name"] for c in in_scope if isinstance(c.get("name"), str) and c["name"])

        candidate = self._protected_access_candidate()
        before = await self._protected_resource_response(candidate) if candidate else (None, "", False)

        if browser is not None and hasattr(browser, "set_cookies_from_list"):
            await browser.set_cookies_from_list(in_scope, self.target_url)
            await self._sync_cookies_from_browser(browser, for_url=candidate or self.target_url)
        else:
            _store_synced_cookies(self, _scoped_cookie_header(in_scope, candidate or self.target_url))

        added_cookies = []
        for c in in_scope:
            if c not in self.cookie_list:
                self.cookie_list.append(c)
                added_cookies.append(c)

        after = await self._protected_resource_response(candidate, browser=browser) if candidate else (None, "", False)

        proof, reason = "unknown", "protected_candidate_unavailable" if not candidate else "protected_response_unconfirmed"
        if candidate:
            proof, reason = ls.assess_protected_access(
                before_status=before[0], before_body=before[1],
                before_login_redirect=before[2],
                after_status=after[0], after_body=after[1],
                after_login_redirect=after[2],
            )

        success = (proof == "verified")
        self.authentication_state = {
            "state": "success" if success else "incomplete",
            "protected_access": proof,
            "evidence": ["auth_cookie_set", "handoff_cookies_seeded"] if success else [],
            "reasons": [reason],
            "configured": True,
        }

        if success:
            self.auth_landing_url = (
                getattr(browser, "last_login_url", "")
                or (getattr(browser, "page", None) and browser.page.url)
                or candidate
                or self.target_url
            )
            console.print("  [green][Auth] Protected access verified via handoff session.[/green]")
        else:
            # 検証失敗時はシードした Cookie を巻き戻し、未認証スキャンが不正な資格情報を送信し続けないようにする
            for c in added_cookies:
                if c in self.cookie_list:
                    self.cookie_list.remove(c)
            _store_synced_cookies(self, "")
            if browser is not None:
                try:
                    page = getattr(browser, "page", None)
                    ctx = getattr(page, "context", None) or getattr(browser, "_context", None)
                    if ctx is not None and hasattr(ctx, "clear_cookies"):
                        import inspect
                        res = ctx.clear_cookies()
                        if inspect.isawaitable(res):
                            await res
                except Exception:
                    pass
            console.print("  [yellow][Auth] Handoff cookies seeded, but protected access unverified — continuing unauthenticated discovery; authenticated coverage is incomplete.[/yellow]")
            if not any(e.startswith("authentication_unverified:") for e in self.wave_errors):
                self.wave_errors.append("authentication_unverified:" + reason)

        return success

    async def _relogin_if_needed(
        self, browser, *, status=None, final_url: str = "", body: str = "", for_url: str = ""
    ) -> bool:
        """応答がセッション失効を示す場合に ``browser`` 上で自動再ログインする。

        再ログインに成功したら True。失効していない／再ログイン不可なら False。
        誤った連続再ログインを避けるため :mod:`wscan.session_guard` の厳しめの
        判定（401 か「ログインフォーム残存」）を通った場合だけ実行する。

        ``browser`` は呼び出し側が渡す文脈対応ブラウザ（並列時は worker、直列時は
        メイン）。worker 自身のコンテキストで再ログインすることで、別 worker が
        攻撃中のメインページを動かす副作用を避ける。
        """
        if not self.relogin_on_expiry:
            return False
        if not (self.login_url and getattr(browser, "auth_user", "")
                and getattr(browser, "auth_pass", "")):
            return False
        if not hasattr(browser, "auto_login"):
            return False
        from wscan import session_guard

        if not session_guard.looks_logged_out(
            status=status,
            final_url=final_url,
            body=body,
            login_url=self.login_url,
            logged_in_marker=self.logged_in_marker,
        ):
            return False

        # セッション失効を検知 — 再ログイン前に古いトークンをクリア
        self.clear_synced_token()

        self._relogin_count += 1
        console.print(
            f"  [bold yellow][Auth] セッション失効を検知 — 自動再ログインを試みます "
            f"(#{self._relogin_count})[/bold yellow]"
        )
        if self.monitor:
            try:
                await self.monitor.emit_status("セッション失効を検知 — 自動再ログイン中", "running")
            except Exception:
                pass
        try:
            success = await self._auto_login(browser)
            if not success:
                assessment = getattr(browser, "last_login_assessment", None)
                from .login_surface import FAILURE
                self._relogin_failed = assessment is not None and assessment.state == FAILURE
                self.wave_errors.append("authentication_incomplete:" +
                                        (",".join(assessment.reasons) if assessment else "unknown"))
        except Exception as exc:
            console.print(f"  [yellow][Auth] 再ログイン失敗: {exc}[/yellow]")
            return False
        if success:
            self._relogin_failed = False
            console.print("  [green][Auth] 再ログイン成功 — セッションを更新しました。[/green]")
            # 新しい Cookie を httpx 系（auth_headers）にも反映する。これを怠ると
            # mass_assignment/graphql/cache_poisoning/server-side proto などの直接
            # httpx 検査が失効 Cookie を送り続けて認証 API を取りこぼす。これから叩く
            # ホスト（for_url）の Cookie を採るため for_url を渡す。
            await self._sync_cookies_from_browser(browser, for_url=for_url or final_url)
        else:
            console.print("  [yellow][Auth] 再ログインできませんでした。[/yellow]")
        return bool(success)

    async def _sync_cookies_from_browser(self, browser, for_url: str = "") -> bool:
        """ブラウザコンテキストの Cookie を ``self.cookies`` 文字列へ反映する。

        ``auth_headers()`` は ``self.cookies`` を Cookie ヘッダに使うため、再ログイン
        後にここを更新しないと httpx ベースの検査が古い Cookie を送ってしまう。
        ``for_url`` のホスト（未指定なら target_url）宛に送られる Cookie のみ採用する。
        戻り値は同期を完了したか（jar 取得不能＝据え置きは False。空 jar は観測結果なので True）。
        マルチスコープ（www とは別サブドメインの API/ログイン）では、これから叩く
        ホストを渡さないと host-only Cookie が落ちて API 検査が未認証になる。
        """
        try:
            page = getattr(browser, "page", None)
            if page is None:
                return False
            cookies = await page.context.cookies()
        except Exception:
            return False

        self.session_cookie_names = getattr(self, "session_cookie_names", set())
        self.session_cookie_names.update(getattr(browser, "session_cookie_names", set()))

        # Token bridge: 観測された in-scope な Authorization/token ヘッダを抽出して同期する。
        # SPA が localStorage/sessionStorage 等に JWT を持ち、fetch/XHR で送っている場合、
        # cookie jar は空でも auth_headers が当該ヘッダを担げるようにする。ログインフロー中の
        # 送信は pairs では伏字になるため、capture の非永続スロット（redaction 前の最新値）も読む。
        target = for_url or getattr(self, "target_url", "")
        capture = getattr(browser, "network", None)
        from wscan import session_guard
        token_hdr = session_guard.extract_latest_auth_header(capture, target)
        if token_hdr:
            _store_synced_token(self, target, token_hdr)
        elif not cookies:
            _clear_synced_token(self)

        if not cookies:
            # jar が空（ログアウトで消去 / Bearer・localStorage 認証など）。stale な
            # Cookie を送り続けないようクリアする。なお page 取得不能・例外時は判定
            # できないため上の except/None 経路では据え置く（無闇に消さない）。
            _store_synced_cookies(self, "")
            return True
        # domain/path スコープした Cookie ヘッダで**常に置換**する（空でも）。per-URL 同期では、
        # 前の URL で別ホスト用に設定した self.cookies が残ると、当該ホストに無関係な Cookie を
        # 送って別セッションで検査してしまう。一致が無ければクリアして未認証で送る。
        # 並列 worker 内では task-local に閉じる（_store_synced_cookies が振り分け）。
        _store_synced_cookies(self, _scoped_cookie_header(cookies, for_url or self.target_url))
        return True

    async def cookie_header_for_url(self, url: str) -> str | None:
        """``url`` のホスト/パスへ送られる Cookie ヘッダをブラウザ jar から作る（path/domain スコープ済み）。

        ``self.cookies`` は同期時の for_url（=ページ path）でスコープされ Path=/ と Path=/admin の
        両方を含むため、origin ルート(/) の probe へそのまま送ると Path=/admin の Cookie を漏らす。
        本メソッドは URL 単位で再スコープした文字列を返し、origin と page で送り分けられるようにする
        （http_methods 等が使用）。jar 空は ""、ブラウザ未接続・取得例外時は None（呼び出し側で記録・未完了扱い）。"""
        try:
            page = getattr(self.browser, "page", None)
            if page is None:
                return None
            cookies = await page.context.cookies()
        except Exception:
            return None
        return _scoped_cookie_header(cookies, url)

    async def _maybe_relogin_for_page(self, url: str) -> None:
        """攻撃対象ページの状態を見てセッション失効なら再ログインする。

        並列時に別ワーカーのメインページを動かさないよう、文脈対応の
        ``self.browser``（worker 実行中は worker、直列時はメイン）を使う。worker は
        これから ``url`` を攻撃するので、ここでの遷移は自分自身のページに対する
        無害なものになる。``auto_login`` を持たないブラウザなら no-op。
        """
        if not self.relogin_on_expiry:
            return
        # ログインページ自体を攻撃対象にしている場合は再ログインしない。
        # ここで auto_login するとログインフォームが認証後画面に化け、ログイン
        # サーフェスへの SQLi/XSS 検査が空振りになる（_scan_login_form_preauth が
        # この経路を通るため）。
        if self._is_login_target_url(url):
            return
        browser = self.browser  # 文脈対応（worker or main）
        if not (self.login_url and getattr(browser, "auth_user", "")
                and getattr(browser, "auth_pass", "")):
            return
        if not hasattr(browser, "auto_login"):
            return
        try:
            # navigate() は >=400 応答で False を返すが、401 は失効の最強シグナル
            # なので bool で早期 return せず、ステータス/本文を見て判定する。
            await browser.navigate(url, retries=self.navigation_retries)
            body = await browser.page.content()
            final_url = browser.page.url
        except Exception:
            body = ""
            final_url = url
        status = None
        try:
            network = getattr(browser, "network", None)
            pair = network.latest_for_url(url, match_query=False) if network else None
            if pair:
                status = (pair.get("response", {}) or {}).get("status")
        except Exception:
            status = None
        # 判定材料が全く得られなければ何もしない
        if not body and status is None:
            return False
        relogged = await self._relogin_if_needed(
            browser, status=status, final_url=final_url, body=body, for_url=url
        )
        if relogged:
            if self.concurrency > 1:
                # 並列時は worker が同一 BrowserContext（cookie jar）を共有するため、再ログインによる
                # jar の書き換えが並行ページへ波及しうる。既知の残余競合を黙殺せず記録する。
                errors = getattr(self, "wave_errors", None)
                if errors is None:
                    self.wave_errors = errors = []
                errors.append("cookie_jar_shared_relogin:concurrency_gt_1")
            # 認証済みコンテンツを攻撃で見るため、対象ページへ再遷移する。
            try:
                await browser.navigate(url, retries=self.navigation_retries)
            except Exception:
                pass
        return bool(relogged)

    async def _force_relogin(self, for_url: str = "") -> bool:
        """検知を介さず直接再ログインする（失効が既知のとき用）。成功で True。

        実テンプレ要求(POST 等)で 401 を観測済みの場合、GET プレフライトでは
        失効を再検知できない（メソッド限定保護で 404/405）。そのときは検知を
        飛ばして直接 auto_login し、``for_url`` のホスト宛 Cookie を同期する。
        """
        if not self.relogin_on_expiry:
            return False
        browser = self.browser
        if not (self.login_url and getattr(browser, "auth_user", "")
                and getattr(browser, "auth_pass", "")):
            return False
        if not hasattr(browser, "auto_login"):
            return False
        try:
            success = await self._auto_login(browser)
            if not success:
                assessment = getattr(browser, "last_login_assessment", None)
                from .login_surface import FAILURE
                self._relogin_failed = assessment is not None and assessment.state == FAILURE
                self.wave_errors.append("authentication_incomplete:" +
                                        (",".join(assessment.reasons) if assessment else "unknown"))
        except Exception as exc:
            console.print(f"  [yellow][Auth] 再ログイン失敗: {exc}[/yellow]")
            return False
        if success:
            self._relogin_failed = False
            self._relogin_count += 1
            await self._sync_cookies_from_browser(browser, for_url=for_url)
        return bool(success)

    async def _api_session_looks_expired(self, url: str) -> bool:
        """``url`` への **非破壊 GET**（scanner と同じ auth_headers）で失効を判定する。

        ブラウザ GET プレフライトと異なり、httpx ベース検査が実際に送る Cookie/ヘッダで
        確認する。状態変更を避けるため必ず GET のみ（POST/PUT/PATCH テンプレを
        プレフライトで実行すると create 等が二重実行され state を壊す）。POST 専用
        エンドポイント（GET=404/405 だが実 POST=401）の失効は、実際に POST する
        mass_assignment / prototype_pollution が ``_api_auth_failed`` を立てて救済する。
        再ログイン未設定なら常に False。判定不能（例外）も False。
        """
        if not (self.relogin_on_expiry and self.login_url):
            return False
        import httpx
        from wscan import session_guard

        kwargs: dict = {"timeout": getattr(self, "timeout", 15), "follow_redirects": True}
        if hasattr(self, "httpx_client_kwargs"):
            kwargs = self.httpx_client_kwargs(**kwargs)
        elif getattr(self, "proxy", ""):
            kwargs["proxy"] = self.proxy
        headers = self.auth_headers(url=url) if hasattr(self, "auth_headers") else {}
        try:
            async with httpx.AsyncClient(**kwargs) as client:
                r = await client.get(url, headers=headers)
                self.record_probe_status(r.status_code, r.url)
        except Exception:
            return False
        return session_guard.looks_logged_out(
            status=r.status_code,
            final_url=str(r.url),
            body=r.text,
            login_url=self.login_url,
            logged_in_marker=self.logged_in_marker,
        )

    # =========================================================================
    # Public entry point
    # =========================================================================

    def _profile(self, msg: str) -> None:
        """WSCAN_PROFILE=1 のとき scan 開始からの経過秒を stderr へ即時 flush 出力する。

        E2E が SCAN_TIMEOUT_S で殺されても「どこで時間が集中したか / 最後にどの単位で止まったか」を
        残すため、まとめてでなく逐次出力する。本番は環境変数未設定で完全 no-op（オーバーヘッドなし）。
        """
        if not os.environ.get("WSCAN_PROFILE"):
            return
        import time as _t
        import sys as _s
        t0 = getattr(self, "_scan_t0", None)
        if t0 is None:
            t0 = _t.monotonic()
            self._scan_t0 = t0
        print(f"[PROFILE +{_t.monotonic() - t0:7.1f}s] {msg}", file=_s.stderr, flush=True)

    async def run(self):
        # 例外・中断時も次のスキャンへ値を持ち越さない。保存接続の秘密は Phase 4 まで保ち、終了時に必ず消去。
        import contextlib as _contextlib
        _pg = getattr(self, "payload_gen", None)
        secret_cm = _pg.secret_scope() if (_pg is not None and hasattr(_pg, "secret_scope")) else _contextlib.nullcontext()
        with url_scope.secret_scope(), output_masks.scope(getattr(self, "_mask_urls", {})), secret_cm:
            output_masks.add_output_dir(getattr(self, "output_dir", None))
            gated = phase_gate.engine_owner(self)
            self._phase_authority_active = False
            fence_token = llm_gate.phase_fence.set(gated.report_sends_closed if gated is not None else None)
            wait_token = llm_gate.phase_wait.set(
                functools.partial(phase_gate.wait_resume, gated) if gated is not None else None)
            try:
                return await self._run()
            except BaseException as exc:
                self._finish_phase_recording(
                    "aborted" if isinstance(exc, (asyncio.CancelledError, AbortScan)) else "failed")
                raise
            finally:
                owner = getattr(self, "phase_owner", None)
                if owner is not None and getattr(owner, "recording_only", False):
                    try:
                        if owner.execution_state.status.value == "running":
                            self._finish_phase_recording(self._terminal_status())
                    finally:
                        owner.close()
                elif getattr(self, "_phase_authority_active", False) and phase_gate.authority(owner):
                    await phase_gate.drain_api_requests(owner)
                    owner.close()
                llm_gate.phase_fence.reset(fence_token)
                llm_gate.phase_wait.reset(wait_token)
                _aclose = getattr(_pg, "aclose", None)
                if callable(_aclose):
                    try:
                        await _aclose()
                    except Exception:
                        pass

    async def _run(self):
        """4-phase scan pipeline."""
        owner = phase_gate.engine_owner(self)
        if (owner is not None and self.login_url
                and (self.interactive_plan or owner.execution_state.spec.plan_review_required)):
            raise phase_gate.PhaseUnsupported(["confirm_boundary_unsupported"])
        if owner is not None and self.monitor is None and (
                any(r.action.value == "confirm" for r in owner.execution_state.spec.boundaries)
                or owner.execution_state.spec.plan_review_required
                or self.interactive_plan or self.interactive_crawl_review):
            raise phase_gate.PhaseUnsupported(["confirm_boundary_unsupported"])
        gated = phase_gate.prepare(self)  # 送信を止められない構成は、何も送る前に断る
        self._phase_authority_active = gated is not None
        if self.monitor:
            await self.monitor.emit_status(f"Starting scan of {self.target_url}", "running")
            await self.monitor.emit_scan_config(
                url=self.target_url,
                checks=self.checks,
                depth=self.depth,
                concurrency=self.concurrency,
                timeout=self.timeout,
                fast_mode=self.fast_mode,
            )

        loop = asyncio.get_event_loop()
        self.controller.start(loop, monitor=self.monitor)

        # 再開可能スキャン: チェックポイントを初期化（resume 指定時は復元）
        self._init_payload_catalog()  # 断るときは checkpoint に触る前
        self._init_checkpoint()
        self._start_phase_recording()
        if (not getattr(self, "record_phase_execution", False) and self.checkpoint is not None
                and getattr(self.monitor, "_phase_unavailable_reason", None) == "mode_unsupported"):
            from wscan.phase_runtime import unavailable_phase_projection
            self.checkpoint.execution = unavailable_phase_projection("mode_unsupported")
        self.test_value_runtime.register_secrets()
        self._save_checkpoint()
        (self.output_dir / "effective_values.json").write_text(
            output_masks.mask(json.dumps(self.test_value_runtime.snapshot(), ensure_ascii=False, indent=2)),
            encoding="utf-8")
        if os.name == "posix":
            os.chmod(self.output_dir / "effective_values.json", 0o600)
        self._plan_evidence([])

        # U-3: Start manual payload listener if monitor active
        if self.monitor and not phase_gate.finite_depth(self):
            asyncio.run_coroutine_threadsafe(self._manual_payload_listener(), loop)

        # Periodic header refresh (rotating Bearer tokens etc.). Safe no-op if
        # no refresh command / interval was configured.
        self.header_manager.start_background_refresh()

        scan_aborted = False
        self.scan_aborted = False
        self._llm_gate_open = True  # 検査中だけ、LLM 枯渇の通知で呼び出し元を止める
        try:
            phase_gate.prepare_launch(self, self._browser)
            await self._browser.init()
            self._browser_ready = True  # init 成功後のみ browser 前提を「充足」とみなす
            await phase_gate.guard_browser(self, self._browser)
            if self.observation_pipeline is not None:
                await self.observation_pipeline.start()
            # coverage の blocked カウンタ用 origin フィルタは、pre-auth ログインフロー等の
            # 最初のトラフィックより前に main browser へ設定する。
            _configure_network_coverage_hosts(
                self._browser, getattr(self, "_coverage_hosts", set())
            )
            await self._install_browser_scope_guard()
            if self.cookies:
                await self._browser.set_cookies(self.cookies, self.target_url)
            if self.cookie_list:
                await self._browser.set_cookies_from_list(self.cookie_list, self.target_url)

            if phase_gate.finite_depth(self):
                from . import phase_depth
                from playwright.async_api import TimeoutError as PlaywrightTimeoutError
                try:
                    if await phase_depth.run(self):
                        # 有限の観測を終えたら送信を伴う検証へ進まず、ローカル出力だけ保存する。
                        await self._record_phase("finalize")
                        return
                except (AbortScan, TimeoutError, PlaywrightTimeoutError) as exc:
                    # 時間の上限は GET の timeout になる。残りがある時の timeout は失敗のまま。
                    if not isinstance(exc, AbortScan) and "active_seconds" not in (
                            self.phase_owner.execution_state.budget_ref.exhausted_dimensions):
                        raise
                    scan_aborted = self.scan_aborted = True
                    return
                if self.monitor:
                    asyncio.run_coroutine_threadsafe(self._manual_payload_listener(), loop)

            # pre-auth ログインフォーム検査〜attack までの停止(abort)を単一の捕捉点で
            # 扱う。controller は既に _active のため、pre-auth 検査中の停止でも
            # per-payload の AbortScan が飛ぶ。AbortScan は BaseException で外側の
            # except Exception では捕まらず、ここで受けないと run() を抜けて serve
            # ループごと落ちる（crawl 由来と同じ経路）。crawl-review の cancel も同様。
            try:
                if gated is not None:  # ログイン・WAF 検出も対象への送信なので Discover の訪問に置く
                    await self._record_phase("discover")
                # Auth-1: Auto-login if login URL provided
                if self.login_url and self._browser.auth_user and self._browser.auth_pass:
                    # Inspect the login form FIRST, while still logged out. Apps that
                    # redirect authenticated users away from /login would otherwise
                    # hide the form, leaving this attack surface untested.
                    await self._scan_login_form_preauth()
                    if gated is not None:
                        await self._record_phase("discover")
                    console.print(
                        f"  [cyan][Auth] Auto-login:[/cyan] {self.login_url}"
                    )
                    if self._mfa_solver is not None:
                        console.print(
                            f"  [cyan][Auth] MFA enabled:[/cyan] type={self._mfa_config.type} "
                            f"(external MCP)"
                        )
                    success = await self._auto_login(self._browser)
                    if not success:
                        assessment = getattr(self._browser, "last_login_assessment", None)
                        self.wave_errors.append("authentication_incomplete:" +
                                                (",".join(assessment.reasons) if assessment else "unknown"))
                    if success:
                        if self.authentication_state["protected_access"] == "verified":
                            self.auth_landing_url = getattr(self._browser, "last_login_url", "") or self._browser.page.url
                            console.print("  [green][Auth] Protected access verified.[/green]")
                        else:
                            console.print("  [yellow][Auth] Configured login indicator matched; protected access remains unverified.[/yellow]")
                        # httpx 系検査も認証されるよう、初回ログイン直後に Cookie を同期する。
                        await self._sync_cookies_from_browser(self._browser)
                        if self.auth_landing_url:
                            console.print(f"  [dim][Auth] Authenticated landing:[/dim] {self.auth_landing_url}")
                    else:
                        console.print("  [yellow][Auth] Authentication unconfirmed — continuing unauthenticated discovery; authenticated coverage is incomplete.[/yellow]")

                elif getattr(self, "handoff_cookies", None):
                    await self._seed_and_verify_handoff_cookies(self._browser)

                if ((self.login_url or self.cookies or self.cookie_list or getattr(self, "handoff_cookies", None))
                        and getattr(self, "authentication_state", {}).get("protected_access") != "verified"
                        and not any(e.startswith("authentication_unverified:") for e in self.wave_errors)):
                    self.wave_errors.append("authentication_unverified:protected_access_unknown")

                # A: Set up multi-account sessions (if --accounts supplied)
                if self.accounts and self.login_url:
                    await self._setup_account_sessions()

                # A-2: Detect WAF before crawling (if enabled)
                if self.enable_waf_detection:
                    waf_name = await self.waf_detector.detect(self.target_url, timeout=float(self.timeout))
                    if waf_name:
                        console.print(f"  [bold yellow][WAF][/bold yellow] Detected: {waf_name}")
                        bypass_hints = self.waf_detector.get_bypass_hints(waf_name)
                        console.print(f"  [dim yellow]Bypass hints: {'; '.join(bypass_hints[:3])}[/dim yellow]")
                        if self.monitor:
                            await self.monitor.emit("waf_detected", {"waf": waf_name, "hints": bypass_hints})
                    else:
                        console.print("  [dim]No WAF detected.[/dim]")
                else:
                    console.print("  [dim]WAF detection disabled.[/dim]")

                # ── Phase 1: Crawl ───────────────────────────────────────
                await self._record_phase("discover")
                if self.monitor: await self.monitor.emit_phase("crawl")
                self._profile("crawl: start")
                self.test_value_runtime.recording = not self.test_value_runtime.resumed
                crawled_pages = await self._phase_crawl()
                self.test_value_runtime.recording = False
                self._save_checkpoint()
                self._profile(f"crawl: done ({len(crawled_pages)} pages)")

                # ── Phase 1b: Crawl Review (crawl→plan 間の一時停止レビュー) ──
                _auth_owner = phase_gate.engine_owner(self)
                if _auth_owner is not None:
                    _need_discover_confirm = self.interactive_crawl_review
                    if _need_discover_confirm:
                        if self.monitor:
                            crawled_pages = await self._phase_crawl_review(crawled_pages)
                        else:
                            if not await self._await_authority_cli_confirmation(kind="crawl_review"):
                                raise AbortScan("crawl confirmation denied")
                elif self.interactive_crawl_review and self.monitor:
                    crawled_pages = await self._phase_crawl_review(crawled_pages)

                # 次の送信（アカウント登録を含む）の前に巡回の区切りを解決する。
                await self._record_phase("explore")

                # A: Auto-register accounts via registration forms (after crawl)
                if self.auto_register and self.login_url:
                    await self._auto_register_accounts(crawled_pages)
                    if self.account_sessions:
                        console.print(
                            f"  [green][A] {len(self.account_sessions)} account session(s) ready "
                            f"for privilege escalation testing.[/green]"
                        )

                # ── Phase 2: Plan ────────────────────────────────────────
                await self._record_phase("explore")
                if self.monitor: await self.monitor.emit_phase("plan")
                self._profile("plan: start")
                plans = await self._phase_plan(crawled_pages)
                self._profile("plan: done")

                # ── Phase 3: Attack ──────────────────────────────────────
                if self.monitor: await self.monitor.emit_phase("attack")
                self._profile("attack: start")
                await self._phase_attack(crawled_pages, plans)
                self._profile("attack: done")
            except AbortScan:
                scan_aborted = True
                self.scan_aborted = True
                # 中断時点の Finding と進捗を必ず永続化してから続行する。payload 単位の
                # 即時停止は _scan_field 末尾の _save_checkpoint より前に抜けるため、
                # ここで保存しないと中断フィールドで既に記録した Finding が checkpoint
                # に載らず、部分レポート（in-memory）と resume（snapshot 復元）が食い違う。
                self._save_checkpoint()
                console.print(
                    "\n[bold red][Intervention] Scan aborted by operator.[/bold red] "
                    "Generating partial report …"
                )

            # ── Phase 3b: API スペック／SPA 観測由来の本文検査 ───────────
            # JSON API は GET に 404/405 を返してページ化されないことが多く、
            # その場合 page-level の scan_page が一度も呼ばれず mass_assignment 等が
            # 空振りする。クロール結果に依存せず api_seed_requests を直接検査し、
            # SPA クロールが収穫した JSON body 注入点も専用ループで消費する。
            # 既に Abort 済みなら、状態変更系（POST/PUT/PATCH）を新たに送らないため
            # この後続フェーズは実行しない（abort 制御の信頼性を保つ）。
            if not scan_aborted:
                try:
                    self._profile("phase3b api-template: start")
                    await self._run_api_template_checks(plans)
                    self._profile("phase3b json-injection: start")
                    await self._run_json_injection_checks(plans)
                    self._profile("phase3b xml-injection: start")
                    await self._run_xml_injection_checks(plans)
                    self._profile("phase3b tls-seed: start")
                    # crawl が到達できない弱プロトコル origin を取りこぼさないため、
                    # seed origin に対して TLS 検査を直接走らせる。
                    await self._run_tls_seed_scans()
                    self._profile("phase3b: done")
                except AbortScan:
                    scan_aborted = True
                    self.scan_aborted = True

            # ── Phase 3c: Post-Auth Crawl + Attack (if SQLi bypass detected) ──
            if not scan_aborted and self.auth_bypass_detected:
                console.print(
                    "\n[bold red][Auth Bypass][/bold red] "
                    "SQL injection bypass confirmed — "
                    "re-crawling and attacking authenticated surface …"
                )
                # post-auth の crawl/plan/attack を通して停止(abort)を捕捉する。
                # post-auth crawl も独自 BFS ループを持ち wait_if_paused_or_abort を
                # 通すため、ここで受けないと crawl 由来の AbortScan が run() を抜ける。
                try:
                    await self._record_phase("discover")
                    new_pages = await self._phase_crawl_postauth()
                    await self._record_phase("explore")
                    if new_pages:
                        # 攻撃フェーズの後に出る 2 回目のプラン確認だと画面で分かるようにする。
                        self._plan_review_stage = "post_auth"
                        try:
                            new_plans = await self._phase_plan(new_pages)
                        finally:
                            self._plan_review_stage = "initial"
                        console.print(
                            Rule(
                                "[bold red] Post-Auth Attack [/bold red]",
                                style="red",
                            )
                        )
                        await self._phase_attack(new_pages, new_plans)
                    else:
                        console.print(
                            "  [dim]No new pages discovered in post-auth crawl.[/dim]"
                        )
                except AbortScan:
                    scan_aborted = True
                    self.scan_aborted = True
                    # 中断時点の Finding/進捗を永続化（resume と部分レポートの整合）。
                    self._save_checkpoint()

        except asyncio.CancelledError:
            scan_aborted = True
            self.scan_aborted = True
            self._save_checkpoint()
            raise
        except Exception as _run_exc:
            self._execution_failed = True
            console.print(f"\n[bold red]Scan error:[/bold red] {_run_exc}")
            if self.monitor:
                await self.monitor.emit_status(f"Scan error: {_run_exc}", "error")
            raise

        finally:
            self._llm_gate_open = False
            self.controller.stop()

            # ── Phase 4.5: Verification ──────────────────────────────────
            # Keep the header refresh task alive through verification: scanner
            # verify_finding() paths still make authenticated httpx calls via
            # auth_headers(), and stopping refresh here would freeze the token
            # snapshot — verifiers near token expiry would 401 and mark real
            # findings unconfirmed.
            try:
                # verify は時間ボックス対象外（attack フィールドの stale deadline が
                # verify_finding の再注入を誤って skip し finding を落とすのを防ぐ）。ContextVar は
                # 通常 _scan_field 末尾で reset 済みだが、例外離脱時の漏れに備えた安全ネット。
                _FIELD_ATTACK_DEADLINE.set(None)
                _owner = getattr(self, "phase_owner", None)
                with contextlib.suppress(AbortScan):  # 一時停止中なら再開を待ってから判定する。
                    await phase_gate.wait_resume(gated)
                _verify_fenced = (
                    scan_aborted
                    or self.scan_aborted
                    or (callable(getattr(self.controller, "phase_fenced", None)) and self.controller.phase_fenced())
                    or (_owner is not None and callable(getattr(_owner, "fence_active", None)) and _owner.fence_active())
                )
                if _verify_fenced:
                    self._finalize_unverified_findings_on_fence()
                else:
                    try:
                        await self._record_phase("validate", interrupted=getattr(self, "_execution_failed", False))
                    except AbortScan:
                        _verify_fenced = True
                        self._finalize_unverified_findings_on_fence()
                if not _verify_fenced and gated is not None and (
                        gated.fence_active() or gated.execution_state.phase.value != "validate"):
                    _verify_fenced = True
                    self._finalize_unverified_findings_on_fence()
                if not _verify_fenced:
                    self._profile("verify: start")
                    # 再現確認の再投入は、掃射を終えた単位の送信記録を「未完」へ戻さない。
                    self._verifying = True
                    await self._phase_verify()
                    self._profile("verify: done")
                self._save_checkpoint()
            finally:
                try:
                    await self.header_manager.stop_background_refresh()
                except Exception:
                    pass
                if self.observation_pipeline is not None:
                    try:
                        await self.observation_pipeline.stop()
                    except Exception as exc:
                        import logging
                        logging.getLogger(__name__).debug("observation_pipeline stop failed: %s", type(exc).__name__)
                if self.monitor is not None and self.observation_pipeline is not None:
                    pipelines = self.monitor.scan_observation_pipelines
                    if pipelines.get(self.output_dir.name) is self.observation_pipeline:
                        pipelines.pop(self.output_dir.name)
                try:
                    await self._browser.close()
                finally:
                    # planner/adaptive 用の AsyncAnthropic を決定的に閉じる。serve の反復スキャンで
                    # 接続プールが放置され transport/FD が蓄積するのを防ぐ。
                    # 以降の report 分析は sync client 経路なので、ここで閉じてよい。
                    _aclose = getattr(self.payload_gen, "aclose", None)
                    if _aclose is not None:
                        try:
                            await _aclose()
                        except Exception:
                            pass

            # Agent Finding は認可済みスコープ内だけ、決定論 Finding の生成・検証を
            # 変えずに追加する。source の異なる同一 Finding は意図的に併記する。
            self._merge_additional_report_findings()

            # 保留中の per-finding 通知を並行 drain（shutdown で cancel される取りこぼし防止）。
            await self._drain_notifications()

            # ── Phase 4: Report ──────────────────────────────────────────
            await self._record_phase("finalize", interrupted=scan_aborted or getattr(self, "_execution_failed", False))
            if self.monitor: await self.monitor.emit_phase("report")
            self._profile("report: start")
            if phase_gate.finite_depth(self):
                self._phase_report()
            else:
                await self._phase_report_async()
            self._profile("report: done")
            # 検査後（レポート生成中）の stop も終端状態は中断にする。
            scan_aborted = scan_aborted or self.scan_aborted
            with contextlib.suppress(AbortScan):
                await phase_gate.wait_resume(gated)
            self._finish_phase_recording(self._terminal_status(scan_aborted=scan_aborted))

            if self.monitor:
                self.monitor.api_findings = [f.to_dict() for f in self.all_findings]
                terminal_status = self._terminal_status(scan_aborted=scan_aborted)
                self.monitor.api_scan_status = terminal_status
                # Only expose a portal-servable scan id when the output folder
                # lives under OUTPUT_BASE; the /reports endpoint resolves ids
                # there, so a custom output_dir elsewhere would 404.
                served_scan_id = ""
                try:
                    from wscan.monitor import screen_scan_id

                    self.output_dir.resolve().relative_to(OUTPUT_BASE.resolve())
                    # フォルダ名ではなく monitor が決めた ID（イベントに付く ID と同じ）。
                    served_scan_id = screen_scan_id(self.monitor.current_scan_id)
                except ValueError:
                    served_scan_id = ""
                from wscan.scanners.base import finding_dict_confirmed
                total_f = len(self.all_findings)
                conf_f = sum(1 for f in self.monitor.api_findings if finding_dict_confirmed(f))
                await self.monitor.emit("scan_complete", {
                    "total_findings": total_f,
                    "total_findings_count": total_f,
                    "confirmed_findings_count": conf_f,
                    "hypothesis_count": total_f - conf_f,
                    "report_path": str(self.output_dir / "report.html"),
                    "scan_id": served_scan_id,
                    "findings": self.monitor.api_findings,
                    "status": terminal_status,
                    "aborted": scan_aborted,
                    "evidence_completion": self.evidence_completion(),
                    "authentication": getattr(self, "authentication_state", {}),
                    "completion_reasons": list(self.wave_errors),
                })

    # =========================================================================
    # Phase 1: Crawl
    # =========================================================================

    async def _fetch_sitemap_urls(self) -> list[str]:
        """C-3: Fetch and parse sitemap.xml and robots.txt for additional seed URLs."""
        import httpx
        discovered: list[str] = []
        base = self.target_url.rstrip("/")

        async with httpx.AsyncClient(
            **self.httpx_client_kwargs(
                timeout=10.0,
                follow_redirects=True,
            )
        ) as client:
            # robots.txt
            try:
                robots_url = f"{base}/robots.txt"
                r = await client.get(
                    robots_url,
                    headers=self.auth_headers(url=robots_url),
                )
                self.record_probe_status(r.status_code, r.url)
                if r.status_code == 200:
                    for line in r.text.splitlines():
                        line = line.strip()
                        if line.lower().startswith("sitemap:"):
                            sitemap_url = line.split(":", 1)[1].strip()
                            discovered += await self._parse_sitemap(client, sitemap_url)
                        elif line.lower().startswith("disallow:"):
                            path = line.split(":", 1)[1].strip()
                            if path and path != "/":
                                full = urljoin(base + "/", path.lstrip("/"))
                                discovered.append(full)
            except Exception:
                pass

            # sitemap.xml (try directly if not found via robots)
            try:
                sitemap_url = f"{base}/sitemap.xml"
                r = await client.get(
                    sitemap_url,
                    headers=self.auth_headers(url=sitemap_url),
                )
                self.record_probe_status(r.status_code, r.url)
                if r.status_code == 200:
                    discovered += self._extract_sitemap_locs(r.text)
            except Exception:
                pass

        # Filter to same domain
        base_parsed = urlparse(base)
        return [
            u for u in discovered
            if urlparse(u).netloc == base_parsed.netloc and u not in self.visited_urls
        ]

    async def _parse_sitemap(self, client, sitemap_url: str) -> list[str]:
        """Fetch and parse a sitemap URL (supports sitemap index)."""
        try:
            r = await client.get(
                sitemap_url,
                timeout=10.0,
                headers=self.auth_headers(url=sitemap_url),
            )
            self.record_probe_status(r.status_code, r.url)
            if r.status_code == 200:
                return self._extract_sitemap_locs(r.text)
        except Exception:
            pass
        return []

    @staticmethod
    def _page_fingerprint(html: str, url: str = "") -> str:
        """
        A: HTML の構造的フィンガープリント。
        テキスト・通常属性値を除いたタグ列に、フォームの method/action/name を加える。
        同じレイアウトでも別 action のフォームや別 URL 入力面は検査対象として残す。
        """
        import hashlib
        html_l = html.lower()
        tags = re.findall(r'<\w+', html_l)
        form_sigs: list[str] = []
        for form_html in re.findall(r'<form\b[^>]*>.*?</form>', html_l, flags=re.S):
            open_tag = form_html.split(">", 1)[0]
            method = re.search(r'\bmethod=["\']?([^"\'\s>]+)', open_tag)
            action = re.search(r'\baction=["\']?([^"\'\s>]+)', open_tag)
            names = re.findall(r'\bname=["\']?([^"\'\s>]+)', form_html)
            form_sigs.append(
                "form:"
                + (method.group(1) if method else "get")
                + ":"
                + (action.group(1) if action else "")
                + ":"
                + ",".join(sorted(names[:20]))
            )
        route_sig = ""
        if url:
            parsed = urlparse(url)
            # 完全な正規化 origin（scheme+netloc）を含めて origin-aware にする。別 origin の
            # 構造的に同一なページ（複数ターゲットの SPA ルート `/` 等）を重複スキップで
            # 落とさない。scheme も含めるので同一ホストの HTTP/HTTPS アプリも区別する。
            route_sig = f"route:{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
            query_names = sorted(
                {
                    part.split("=", 1)[0]
                    for part in parsed.query.split("&")
                    if part.split("=", 1)[0]
                }
            )
            if query_names:
                route_sig += f"?{','.join(query_names[:20])}"
        material = "".join(tags[:50]) + "|".join(sorted(form_sigs)) + route_sig
        return hashlib.md5(material.encode()).hexdigest()[:12]

    @staticmethod
    def _merge_url_params(current_params: list[str], queued_url: str) -> list[str]:
        """
        Preserve query inputs from the queued URL even if navigation redirects.

        Open redirect and post-login redirect endpoints often immediately move
        the browser away from the vulnerable URL.  Browser-side
        window.location.search then describes the destination page, not the
        original URL that should be attacked.
        """
        merged: list[str] = []
        seen: set[str] = set()
        parsed = urlparse(queued_url)
        queued_params = [
            part.split("=", 1)[0]
            for part in parsed.query.split("&")
            if part.split("=", 1)[0]
        ]
        for name in [*(current_params or []), *queued_params]:
            if name and name not in seen:
                seen.add(name)
                merged.append(name)
        return merged

    def _extract_sitemap_locs(self, xml_text: str) -> list[str]:
        """Extract <loc> URLs from a sitemap XML string."""
        urls: list[str] = []
        try:
            root = _ET.fromstring(xml_text)
            ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
            for loc in root.iter():
                if loc.tag.endswith("}loc") or loc.tag == "loc":
                    text = (loc.text or "").strip()
                    if text.startswith("http"):
                        urls.append(text)
        except Exception:
            pass
        return urls

    async def _run_sasori_provider_phase2(self):
        """Sasori Provider の制御プロキシ付きライフサイクル実行と障害・フォールバック記録。"""
        from wscan.crawler_provider import CrawlerProviderState, record_provider_notes
        from wscan.intervention import AbortScan
        from wscan.permission_boundary import SAFE_READ_ONLY_HTTP_METHODS
        from wscan.runtime_scope_guard import ScopePolicy
        from wscan.sasori_provider import SasoriProvider, resolve_sasori_dir

        resolved_dir = resolve_sasori_dir({"sasori_dir": self.sasori_dir})
        scope_policy = ScopePolicy.from_engine(self)
        if getattr(self, "allow_state_changing_probes", False):
            allowed_methods = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
            allow_body = True
        else:
            allowed_methods = tuple(sorted(SAFE_READ_ONLY_HTTP_METHODS))
            allow_body = False
        provider = SasoriProvider(
            feature_enabled=self.sasori_crawl,
            sasori_dir=resolved_dir,
            sasori_required=self.sasori_required,
            controller=self.controller,
            scope_policy=scope_policy,
            allowed_methods=allowed_methods,
            allow_request_body=allow_body,
        )
        result = await provider.run(
            self.target_url,
            max_depth=self.depth,
            headless=self.headless,
        )
        self.sasori_last_result = result
        record_provider_notes(self, result.notes)
        if result.state == CrawlerProviderState.CANCELLED:
            raise AbortScan(f"Sasori crawl cancelled: {result.reason or 'scan_aborted'}")
        if self.sasori_required and result.state in (
            CrawlerProviderState.UNAVAILABLE,
            CrawlerProviderState.FAILED,
        ):
            self._execution_failed = True
            raise RuntimeError(f"Sasori required but unavailable/failed: {result.reason}")
        return result

    async def _phase_crawl(self) -> list:
        """BFS crawl — navigate every reachable page, collect forms/HTML. No payloads."""
        if self.sasori_crawl:
            await self._run_sasori_provider_phase2()
        # main browser の coverage origin は run() の browser.init 直後に設定済み。
        console.print(Rule("[bold blue] Phase 1 / 4  ·  Crawl [/bold blue]", style="blue"))
        console.print(f"  Target: [cyan]{self.target_url}[/cyan]  depth={self.depth}")
        if len(self.target_urls) > 1 or self.access_urls:
            console.print(
                f"  Scope : [cyan]{len(self.target_urls)}[/cyan] attack scope(s), "
                f"[cyan]{len(self.access_urls)}[/cyan] access-only scope(s)\n"
            )
        else:
            console.print()

        pages: list = []
        queue: deque = deque([(self.target_url, 0, None)])  # (url, depth, parent_url)
        self.visited_urls.add(self.target_url)
        for scope_url in self.additional_target_urls:
            if (
                scope_url.startswith(("http://", "https://"))
                and scope_url not in self.visited_urls
                and not self._is_url_excluded(scope_url)
            ):
                self.visited_urls.add(scope_url)
                queue.append((scope_url, 0, self.target_url))
        # A: DOM構造フィンガープリントで類似ページを検出
        self._seen_page_fingerprints: set[str] = set()
        _first_page = True  # CMS / SPA 検出は最初のページのみ

        # 認証後の到達ページを通常クロールにも戻す。ログイン URL を起点にした診断では、
        # ここを入れないとログイン後画面を巡回しないまま攻撃フェーズへ進んでしまう。
        if self.auth_landing_url:
            try:
                if (
                    self.auth_landing_url not in self.visited_urls
                    and self._is_access_allowed_url(self.auth_landing_url)
                    and not self._is_url_excluded(self.auth_landing_url)
                ):
                    self.visited_urls.add(self.auth_landing_url)
                    queue.append((self.auth_landing_url, 0, self.target_url))
                    console.print(
                        f"  [dim cyan][Auth][/dim cyan] "
                        f"ログイン後ページをクロールキューに追加: {self.auth_landing_url}"
                    )
            except Exception:
                pass

        # ログインページ自体を必ずクロール対象に含める。認証後はログインへの
        # リンクが消えるアプリが多く、シードしないとログインフォームが
        # 攻撃対象から漏れてしまう。
        if self.login_url and self._is_attack_target_url(self.login_url):
            login_seed = self.login_url.rstrip("/")
            if (
                login_seed not in self.visited_urls
                and not self._is_url_excluded(login_seed)
            ):
                self.visited_urls.add(login_seed)
                queue.append((login_seed, 0, self.target_url))
                console.print(
                    f"  [dim cyan][Auth][/dim cyan] "
                    f"ログインページをクロールキューに追加: {login_seed}"
                )

        # O: HAR ファイルインポート — 対象範囲内の URL・Cookie・認証ヘッダだけを取り込む
        if self.har_path:
            try:
                from wscan.har_importer import (
                    HarImporter,
                    filter_har_seed_for_scope,
                    seed_origin_set,
                )
                har_seed = HarImporter().load(self.har_path)
                attack_origins = seed_origin_set([self.target_url, *self.target_urls])
                access_origins = seed_origin_set([self.target_url, *self.target_urls, *self.access_urls])
                filtered_har = filter_har_seed_for_scope(
                    har_seed,
                    is_url_allowed=lambda u: self._is_access_allowed_url(u) and not self._is_url_excluded(u),
                    attack_origins=attack_origins,
                    access_origins=access_origins,
                    allowed_hosts=self._allowed_seed_hosts(),
                    has_existing_header=self.header_manager.has,
                )
                console.print(
                    f"  [dim cyan][O-HAR][/dim cyan] {len(filtered_har.urls)} URL, "
                    f"{len(filtered_har.cookies)} Cookie, {len(filtered_har.headers)} ヘッダを取り込みました"
                )
                if any((filtered_har.dropped_urls, filtered_har.dropped_cookies, filtered_har.dropped_headers)):
                    msg = (
                        f"HAR 取り込みで対象範囲外を除外しました（理由: 対象範囲外/除外設定）: "
                        f"URL {filtered_har.dropped_urls} 件, Cookie {filtered_har.dropped_cookies} 件, "
                        f"ヘッダ {filtered_har.dropped_headers} 件"
                    )
                    console.print(f"  [yellow][O-HAR] {msg}[/yellow]")
                    if self.monitor:
                        await self.monitor.emit_status(msg, "warning")
                # 利用者指定のヘッダがある場合は未認証ではないので、採れた扱いにする。
                if (filtered_har.had_input_cookies or filtered_har.had_input_headers) and not (
                    filtered_har.cookies
                    or filtered_har.headers
                    or filtered_har.skipped_existing_headers
                ):
                    self.wave_errors.append(
                        f"HAR 取り込みで資格情報がすべて除外されました（理由: 対象範囲外/出どころ不一致）: "
                        f"Cookie 除外 {filtered_har.dropped_cookies} 件, ヘッダ 除外 {filtered_har.dropped_headers} 件"
                    )
                for _hurl in filtered_har.urls:
                    if _hurl not in self.visited_urls:
                        self.visited_urls.add(_hurl)
                        queue.append((_hurl, 0, self.target_url))
                if filtered_har.cookies:
                    await self.browser.page.context.add_cookies(filtered_har.cookies)
                if filtered_har.headers:
                    await self.header_manager.update(filtered_har.headers)
            except Exception as _har_err:
                reason = self._format_seed_load_error("HAR ", _har_err)
                console.print(f"  [yellow][O-HAR] {reason}[/yellow]")
                self.wave_errors.append(reason)
                if self.monitor:
                    await self.monitor.emit_status(reason, "warning")

        # 手動巡回インポート — 操作者が実際に辿った画面をクロールシードにする
        if self.manual_crawl_path:
            try:
                from wscan.manual_crawl import load_manual_crawl_seed
                manual_seed = load_manual_crawl_seed(
                    self.manual_crawl_path,
                    self.target_url,
                    allowed_scopes=[*self.target_urls, *self.access_urls],
                )
                console.print(
                    f"  [dim cyan][Manual Crawl][/dim cyan] {len(manual_seed.urls)} URL, "
                    f"{len(manual_seed.cookies)} Cookie を読み込みました: {self.manual_crawl_path}"
                )
                # 同一ホストへの scheme・ポート変更後の実効 origin を、設定時の scope 役割を
                # 保ったまま昇格する。訪問だけでなく手動巡回で捕捉したフォーム・パラメータも
                # 検査対象にするが、**攻撃対象 scope に一致したときだけ target_urls（攻撃可）へ**、
                # access-only scope に一致したときは access_urls（訪問のみ）へ加える。access-only の
                # IdP/支援 origin が https へリダイレクトしても攻撃対象へ昇格させない。
                # primary（target_url）だけでなく設定済みの全 scope と突き合わせる：副 target が
                # https へリダイレクトすると実効 origin が primary と別ホストになり、primary 比較だけ
                # だと scope に入らず副 target が未スキャンになる。無関係 origin は
                # _redirect_scope_to_add が host 一致を要求するので広げない。
                _added_scope, _is_attack = _promote_redirect_scope(
                    manual_seed.effective_origin,
                    self.target_url,
                    self.target_urls,
                    self.access_urls,
                )
                if _added_scope:
                    (self.target_urls if _is_attack else self.access_urls).append(_added_scope)
                # 昇格した origin には認証ヘッダを送れるよう header scope も更新する。init 時に
                # 算出済みの _header_scope_origins と、_phase_crawl 前に BrowserManager へ渡した
                # コピーの双方を同期しないと headers_for_url()／リクエスト interceptor が新 origin を
                # 弾き、未認証でクロール・攻撃してしまう。
                if _added_scope:
                    self._header_scope_origins = allowed_header_origins(
                        self.target_url,
                        self.target_urls,
                        self.access_urls,
                        self.login_url,
                    )
                    if self.browser is not None:
                        self.browser.header_scope_origins = set(self._header_scope_origins)
                for _murl in manual_seed.urls:
                    if (
                        _murl not in self.visited_urls
                        and self._is_access_allowed_url(_murl)
                        and not self._is_url_excluded(_murl)
                    ):
                        self.visited_urls.add(_murl)
                        queue.append((_murl, 0, self.target_url))
                if manual_seed.cookies:
                    await self.browser.page.context.add_cookies(manual_seed.cookies)
            except Exception as _manual_err:
                reason = self._format_seed_load_error("手動巡回", _manual_err)
                console.print(f"  [yellow][Manual Crawl] {reason}[/yellow]")
                self.wave_errors.append(reason)
                if self.monitor:
                    await self.monitor.emit_status(reason, "warning")

        # API ファースト検査 — OpenAPI/Swagger/Postman スペックから対象範囲内の
        # エンドポイント・共通ヘッダ・JSON 操作（mass_assignment 等が使う）をシードする。
        if self.api_spec_path:
            try:
                from wscan.api_spec_importer import ApiSpecImporter, filter_api_seed_for_scope
                from wscan.har_importer import seed_origin_set
                api_seed = ApiSpecImporter().load(self.api_spec_path, self.target_url,
                                                 value_resolver=self.test_value_runtime.spec_value)
                attack_origins = seed_origin_set([self.target_url, *self.target_urls])
                filtered_api = filter_api_seed_for_scope(
                    api_seed,
                    is_access_allowed=lambda u: self._is_access_allowed_url(u) and not self._is_url_excluded(u),
                    is_attack_allowed=lambda u: self._is_attack_target_url(u) and not self._is_url_excluded(u),
                    attack_origins=attack_origins,
                    has_existing_header=self.header_manager.has,
                )
                console.print(
                    f"  [dim cyan][API][/dim cyan] {len(filtered_api.urls)} URL, "
                    f"{len(filtered_api.requests)} JSON 操作を取り込みました"
                )
                if any((filtered_api.dropped_urls, filtered_api.dropped_requests,
                        filtered_api.dropped_headers)):
                    msg = (
                        f"API 仕様取り込みで対象範囲外を除外しました（理由: 対象範囲外/除外設定）: "
                        f"URL {filtered_api.dropped_urls} 件, JSON 操作 {filtered_api.dropped_requests} 件, "
                        f"ヘッダ {filtered_api.dropped_headers} 件"
                    )
                    console.print(f"  [yellow][API] {msg}[/yellow]")
                    if self.monitor:
                        await self.monitor.emit_status(msg, "warning")
                if (
                    filtered_api.had_input_headers
                    and not filtered_api.headers
                    and filtered_api.skipped_existing_headers == 0
                ):
                    self.wave_errors.append(
                        f"API 仕様取り込みで認証ヘッダがすべて除外されました（理由: 対象範囲外/出どころ不一致）: "
                        f"ヘッダ 除外 {filtered_api.dropped_headers} 件"
                    )
                for _aurl in filtered_api.urls:
                    if _aurl not in self.visited_urls:
                        self.visited_urls.add(_aurl)
                        queue.append((_aurl, 0, self.target_url))
                self.api_seed_requests.extend(filtered_api.requests)
                self.api_seed_urls.update(filtered_api.api_seed_urls)
                if filtered_api.headers:
                    await self.header_manager.update(filtered_api.headers)
            except Exception as _api_err:
                reason = self._format_seed_load_error("API 仕様", _api_err)
                console.print(f"  [yellow][API] {reason}[/yellow]")
                self.wave_errors.append(reason)
                if self.monitor:
                    await self.monitor.emit_status(reason, "warning")

        # Proxy エクスポート（OWASP ZAP / Burp Suite）取り込み — エンドポイント・共通ヘッダ・
        # JSON 操作（mass_assignment 等が使う）をシードする。
        if self.proxy_export_path:
            try:
                from wscan.proxy_importer import load_proxy_export
                proxy_seed = load_proxy_export(
                    self.proxy_export_path,
                    target_urls=self.target_urls,
                    access_urls=self.access_urls,
                    exclude_urls=list(self.exclude_urls),
                )
                console.print(
                    f"  [dim cyan][Proxy Export][/dim cyan] {len(proxy_seed.urls)} URL, "
                    f"{len(proxy_seed.requests)} JSON 操作を読み込みました: {self.proxy_export_path}"
                )
                if proxy_seed.rejected_scope_reasons:
                    for reason, count in sorted(proxy_seed.rejected_scope_reasons.items()):
                        self._record_scan_note(f"proxy_export_rejected:{reason}:{count}")
                if len(proxy_seed.urls) == 0 and proxy_seed.rejected_scope_count == 0:
                    self._record_scan_note("proxy_export_empty:no_requests_found")
                for _purl in proxy_seed.urls:
                    if (
                        _purl not in self.visited_urls
                        and self._is_access_allowed_url(_purl)
                        and not self._is_url_excluded(_purl)
                    ):
                        self.visited_urls.add(_purl)
                        queue.append((_purl, 0, self.target_url))
                # JSON ボディ操作はスコープ内のものだけ mass_assignment へ渡す
                proxy_requests = [
                    r for r in proxy_seed.requests
                    if self._is_attack_target_url(r.url) and not self._is_url_excluded(r.url)
                ]
                self.api_seed_requests.extend(proxy_requests)
                self.api_seed_urls.update(
                    {u for u in (proxy_seed.urls or []) if not self._is_url_excluded(u)}
                    | {r.url for r in proxy_requests}
                )
                if getattr(proxy_seed, "headers", None):
                    proxy_hdrs = {
                        k: v for k, v in proxy_seed.headers.items()
                        if k.lower() not in ("cookie", "content-length", "host")
                        and not self.header_manager.has(k)
                        and v != "<redacted>"
                    }
                    if proxy_hdrs:
                        await self.header_manager.update(proxy_hdrs)
            except Exception as _proxy_err:
                msg = self._format_seed_load_error("Proxy エクスポート", _proxy_err)
                console.print(f"  [yellow][Proxy Export] {msg}[/yellow]")
                self._record_scan_note(f"proxy_export_error:{type(_proxy_err).__name__}:load_failed")
                if self.monitor:
                    await self.monitor.emit_status(f"⚠️ {msg}", "warning")

        # C-3: Seed crawl queue from sitemap.xml / robots.txt (if enabled)
        sitemap_urls = await self._fetch_sitemap_urls() if self.enable_sitemap_crawl else []
        if sitemap_urls:
            console.print(
                f"  [dim cyan][C-3] Sitemap/robots.txt:[/dim cyan] "
                f"{len(sitemap_urls)} additional URL(s) discovered"
            )
            for su in sitemap_urls[:30]:  # cap at 30 seed URLs
                if (
                    su not in self.visited_urls
                    and self._is_access_allowed_url(su)
                    and not self._is_url_excluded(su)
                ):
                    self.visited_urls.add(su)
                    queue.append((su, 0, self.target_url))  # depth=0: treat as root-level

        # ハイブリッドモード: Agent偵察で発見したURLをシードとして追加
        if self.seed_urls:
            added = 0
            for su in self.seed_urls:
                if (
                    su not in self.visited_urls
                    and self._is_access_allowed_url(su)
                    and not self._is_url_excluded(su)
                ):
                    self.visited_urls.add(su)
                    queue.append((su, 0, self.target_url))
                    added += 1
            if added:
                console.print(
                    f"  [dim cyan][Hybrid] Agent偵察シード:[/dim cyan] "
                    f"{added} URL をクロールキューに追加"
                )

        _spa_cap_warned = False
        while queue:
            # 停止(abort)/一時停止(pause)をクロール中も尊重する。従来はこのループが
            # チェックポイントを一切通さず、停止要求が attack フェーズ開始まで
            # 無視されていた（深い/広いサイトほど「止まらない」体感になる）。
            await self.controller.wait_if_paused_or_abort()

            url, depth, parent_url = queue.popleft()

            # Skip excluded URLs (exact match or prefix match)
            if self._is_url_excluded(url):
                console.print(f"  [dim yellow]Skip (excluded URL):[/dim yellow] {url}")
                continue
            if self._skip_signout_in_crawl(url):
                continue
            if not self._is_access_allowed_url(url):
                console.print(f"  [dim yellow]Skip (out of scope):[/dim yellow] {url}")
                continue

            console.print(f"  [dim]Crawling[/dim] ({depth + 1}/{self.depth}): {url}")
            if self.monitor:
                await self.monitor.emit_page_start(url)

            success = await self.browser.navigate(url, retries=self.navigation_retries)
            if not success:
                console.print(f"  [yellow]  ✘ could not load[/yellow]")
                self._record_unscannable_url(url)
                continue

            # SPA の描画確定待ちは navigate() 内(spa_settle)で行うため、ここでの明示待ちは不要。

            # Detect session expiry: if we've been redirected to the login page,
            # re-authenticate before collecting forms from this page.
            # Skip when we deliberately navigated to the login page itself — the
            # login form is a valid attack surface and must be crawled/attacked
            # rather than mistaken for an expired session.
            if (
                self.login_url
                and self.relogin_on_expiry
                and self._browser.is_on_login_page(self.login_url)
                and not self._is_login_target_url(url)
            ):
                console.print(
                    "  [yellow][Auth] Session expired during crawl — re-authenticating...[/yellow]"
                )
                ok = await self._auto_login(self._browser)
                if not ok:
                    assessment = getattr(self._browser, "last_login_assessment", None)
                    self.wave_errors.append("authentication_incomplete:" +
                                            (",".join(assessment.reasons) if assessment else "unknown"))
                if ok:
                    console.print("  [green][Auth] Re-login successful — resuming crawl.[/green]")
                    await self._sync_cookies_from_browser(self._browser)
                    # Navigate back to the intended page after re-login
                    success = await self.browser.navigate(url, retries=self.navigation_retries)
                    if not success:
                        console.print(f"  [yellow]  ✘ could not re-load after login[/yellow]")
                        self._record_unscannable_url(
                            url,
                            note="Navigation failed after successful re-login: "
                            + self._navigation_failure_note(),
                        )
                        continue
                    # 再ログイン後の再navigate も navigate() 内(spa_settle)で settle する。
                else:
                    console.print(
                        "  [yellow][Auth] Re-login may have failed — skipping page.[/yellow]"
                    )
                    self._record_unscannable_url(
                        url,
                        note="Re-login failed — authenticated content not accessible.",
                    )
                    continue

            if (
                self.login_url
                and self._browser.is_on_login_page(self.login_url)
                and not self._is_login_target_url(url)
            ):
                self._record_unscannable_url(
                    url,
                    note="Redirected to login (authenticated content not accessible).",
                )
                continue
            landed_url = self.browser.page.url or url
            self._note_coverage_origin(landed_url)
            self.reached_urls.add(url)
            try:
                html = await self.browser.page.content()
            except Exception:
                html = ""

            # 技術フィンガープリント用の主要応答ヘッダを一度だけ捕捉（plan フェーズでは
            # network がクリアされ取得不能なため、ここで engine に保持する）。best-effort。
            try:
                from wscan.attack_planner import extract_tech_headers, canonical_origin
                # リダイレクトで最終到達した URL の応答を選ぶ（キュー URL だとリダイレクト
                # 応答＝プロキシの Server 等を掴む）。fingerprint を origin 別に出すため
                # origin ごとに一度だけ捕捉する（multi-origin --target-url でスタックを取り違えない）。
                # origin は canonical_origin で正規化し、lookup 側(CrawledPage.url)と表現を揃える。
                _landed = landed_url
                _origin = canonical_origin(_landed)
                if _origin and _origin not in self.detected_tech_headers:
                    _pair = self.browser.network.best_pair_for_page(_landed)
                    _resp_headers = ((_pair or {}).get("response", {}) or {}).get("headers", {}) or {}
                    _hdrs = extract_tech_headers(_resp_headers)
                    if _hdrs:
                        self.detected_tech_headers[_origin] = _hdrs
            except Exception:
                pass

            # SPA 検出は _first_page にも重複スキップにも縛らず、有効化されるまで各ページで
            # 評価する。マルチターゲット/マルチオリジン scan で、主 URL が通常ページだったり、
            # 二次オリジンの SPA シェルが origin 非依存の _page_fingerprint で主ページと衝突して
            # 重複スキップされると、後続 SPA の動的ルート/API を見逃す。
            # そのため重複スキップより前に検出し、必要なら settle して html を採り直す。
            # ただし landed_url が access スコープ外（in-scope URL が未設定の外部 IdP/SSO 等へ
            # リダイレクトした場合）は検出も有効化もしない。さもないと後段の explore が外部
            # ページの相対リンク/タブ/ボタンをスコープ外でクリックする。
            spa_just_enabled = False
            if (
                html
                and self.auto_spa_crawl
                and not self.spa_crawl
                and self._is_access_allowed_url(landed_url)
            ):
                try:
                    from wscan.spa_detect import detect_spa

                    self.detected_spa = detect_spa(html)
                    if self.detected_spa.is_spa and self.detected_spa.confidence == "high":
                        self.spa_crawl = True
                        self._spa_auto_enabled = True
                        spa_just_enabled = True
                        # __init__ 後の反転なので BrowserManager 側も同期する。
                        self._browser.spa_settle = True
                        console.print(
                            f"  [cyan][SPA] {self.detected_spa.framework} を検出 — "
                            "SPA クロールを自動有効化[/cyan]"
                        )
                        # 検出ページの navigate は spa_settle=False のまま完了しており、フラグ
                        # 反転は以降のナビゲーションにしか効かない。到達ページが本番シェル
                        # （空マウント）の場合、この場で settle して html を採り直さないと、
                        # 直後の重複判定・find_forms()/get_url_params()・CrawledPage が hydration
                        # 前の空 DOM を見て forms/route/url_params が 0 件になる。
                        try:
                            await self.browser.settle_spa()
                            html = await self.browser.page.content()
                            # settle 中の client-side redirect で landed が変わりうる。以降の
                            # スコープ判定（explore ガード・base_url）が古い in-scope 値を使わ
                            # ないよう landed_url を採り直す。
                            landed_url = self.browser.page.url or landed_url
                        except Exception:
                            pass
                except Exception:
                    pass

            # settle 中の client-side redirect で landed が access スコープ外へ出た場合、
            # このイテレーションで外部ドキュメントを forms 抽出・CrawledPage 記録・
            # collect_links_rich(url) すると、外部ページを元 URL のターゲットとして保存し
            # 相対リンクを元 origin に解決して偽のクロール/攻撃対象を作る。外部へ出たら
            # unscannable として記録し、以降の処理をスキップする。
            # SPA モードが有効な間は navigate() 内でも settle が走る（検出イテレーション
            # 以降の全ページ）ので、self.spa_crawl 有効時の全ナビに適用する。非SPA の
            # リダイレクト挙動は変えない。
            if (
                self.spa_crawl
                and landed_url
                and not self._is_access_allowed_url(landed_url)
            ):
                self._record_unscannable_url(
                    url,
                    note="SPA settle 中に access スコープ外へリダイレクトしたため未検査。",
                )
                continue

            # A: 重複ページスキップ (DOM構造フィンガープリント)
            if html:
                if self.flag_finder:
                    self._check_page_for_flags(html, url)
                fp = self._page_fingerprint(html, url)
                # このイテレーションで SPA を自動検出したページは、origin 非依存の
                # fingerprint が別 origin の既出ページと衝突しても重複スキップしない
                # （下の add で登録はする）。さもないと唯一の SPA ページの forms/探索/
                # harvest を落とす。
                if spa_just_enabled:
                    pass
                elif fp in self._seen_page_fingerprints:
                    console.print(f"  [dim]重複ページスキップ: {url} (同一構造を検出)[/dim]")
                    # リンクは抽出するが、スキャン対象には追加しない
                    if depth + 1 < self.depth:
                        try:
                            link_entries = await self.browser.collect_links_rich(url, same_domain=False)
                            for entry in link_entries:
                                link = entry["url"]
                                clean = link.split("#")[0]
                                if self._is_script_subresource(clean):
                                    if (
                                        pages
                                        and self._is_access_allowed_url(clean)
                                        and not self._is_url_excluded(clean)
                                        and clean not in pages[-1].external_scripts
                                    ):
                                        body = await self._fetch_script_subresource(clean)
                                        if body:
                                            pages[-1].external_scripts[clean] = body
                                    continue
                                if (
                                    clean not in self.visited_urls
                                    and self._is_access_allowed_url(clean)
                                    and not self._is_url_excluded(clean)
                                ):
                                    self.visited_urls.add(clean)
                                    self._transition_via.setdefault(clean, {
                                        "text": entry.get("text", ""),
                                        "selector": entry.get("selector", ""),
                                        "rect": entry.get("rect"),
                                        "viewport": entry.get("viewport"),
                                    })
                                    queue.append((link, depth + 1, url))
                        except Exception:
                            pass
                    continue
                self._seen_page_fingerprints.add(fp)

            # C: CMS / SPA 検出 (最初のページのみ)
            if _first_page:
                _first_page = False
                try:
                    from wscan.cms_detect import detect_cms
                    # HTTP ヘッダはブラウザ経由では取得困難なため空辞書で渡す
                    # html は landed ページのものなので、CMS 検出 URL と origin も
                    # landed(page.url) から導く（リダイレクトで pre-redirect URL と
                    # 食い違い、別 origin に CMS を誤帰属しないため）。
                    from wscan.attack_planner import canonical_origin as _canon_origin
                    _cms_landed = self.browser.page.url or url
                    self.detected_cms = detect_cms(html, {}, _cms_landed)
                    self._cms_origin = _canon_origin(_cms_landed)
                    if self.detected_cms.is_known:
                        console.print(
                            f"  [cyan][CMS] 検出:[/cyan] {self.detected_cms.name}"
                            + (f" v{self.detected_cms.version}" if self.detected_cms.version else "")
                            + f" (信頼度: {self.detected_cms.confidence})"
                        )
                        # CMS スキャナーを自動有効化
                        if "cms" not in self.scanners:
                            from wscan.scanners.cms import CmsScanner
                            self.scanners["cms"] = CmsScanner(self)
                except Exception:
                    pass

            forms = await self.browser.find_forms()
            # 遷移後 URL がキュー URL と別パスなら（リダイレクトで別ページへ移動）、
            # ここで収集した form は遷移先のもの。元 URL に紐付けると別ページの脆弱性を
            # 元 URL へ誤帰属する（例: open_redirect 安全ツインで遷移先の反射 XSS が
            # 元 URL の finding として出る）。form は遷移先 URL へ寄せ（未訪問かつ
            # スコープ内なら巡回キューへ積み）、URL パラメータはリダイレクト系
            # エンドポイント自体の検査用に元 URL へ残す（_merge_url_params の方針）。
            if forms:
                try:
                    landed = (self.browser.page.url or "").split("#")[0]
                except Exception:
                    landed = ""
                # scheme/host/path で比較する。パスだけだと、同一パスで別オリジンへ飛ぶ
                # リダイレクト（例: 社内 /login → 外部 SSO /login）を「同一ページ」と誤認し、
                # 外部ページの form を元 URL に残してしまう。
                def _origin_path(u: str) -> tuple:
                    p = urlparse(u)
                    return (p.scheme, p.netloc, p.path.rstrip("/"))

                if landed and _origin_path(landed) != _origin_path(url):
                    if (
                        landed not in self.visited_urls
                        and self._is_access_allowed_url(landed)
                        and not self._is_url_excluded(landed)
                    ):
                        self.visited_urls.add(landed)
                        queue.append((landed, depth, parent_url))
                    forms = []
            url_params = self._merge_url_params(await self.browser.get_url_params(), url)
            screenshot_b64 = await self.browser.screenshot_b64(f"Crawl: {url}")

            # Record in page_graph for the transition diagram
            via = self._transition_via.get(url.split("#")[0])
            self.page_graph[url] = {
                "parent": parent_url,
                "screenshot_b64": screenshot_b64,
                "depth": depth,
                "via": via,
            }

            # CTF: scan page HTML for flags even during crawl
            if self.flag_finder and not html:
                self._check_page_for_flags(html, url)

            # Count and flag registration forms during crawl (informational only;
            # actual skipping happens in _attack_page)
            reg_form_count = 0
            if self.skip_registration:
                reg_form_count = sum(
                    1 for f in forms
                    if self._is_registration_form(f)
                )
                if self._is_registration_url(url):
                    reg_form_count = len(forms)  # whole page will be skipped

            input_count = sum(len(f.get("inputs", [])) for f in forms) + len(url_params)
            # Persist counts so the offline report's diagram can show them too.
            self.page_graph[url].update(
                {"forms": len(forms), "inputs": input_count, "params": len(url_params)}
            )
            if self.monitor:
                await self.monitor.emit_page_graph_update(
                    url=url,
                    parent=parent_url,
                    depth=depth,
                    forms=len(forms),
                    inputs=input_count,
                    params=len(url_params),
                    status="done",
                    via=via,
                    screenshot_b64=screenshot_b64,
                )
            reg_note = (
                f"  [dim yellow]({reg_form_count} registration form(s) will be skipped)[/dim yellow]"
                if reg_form_count else ""
            )
            console.print(
                f"    [dim]forms:[/dim] {len(forms)}  "
                f"[dim]url params:[/dim] {len(url_params)}  "
                f"[dim]inputs:[/dim] {input_count}"
                + (f"\n    {reg_note}" if reg_note else "")
            )

            is_attack_target = self._is_attack_target_url(url)
            if is_attack_target:
                pages.append(CrawledPage(
                    url=url, html=html, forms=forms,
                    url_params=url_params, depth=depth,
                    external_scripts=self._snapshot_external_scripts(html, url),
                ))
            else:
                console.print(
                    f"    [dim cyan]access-only scope: forms and parameters were collected "
                    f"for navigation context but will not be attacked[/dim cyan]"
                )

            # ① SPA crawl: discover dynamically-rendered routes via click interaction
            # landed_url が access スコープ外（in-scope URL が外部 IdP/SSO へリダイレクト等）の
            # ときはクリック探索しない。外部ページの相対リンク/タブ/ボタンをスコープ外で
            # 操作するのを防ぐ（spa_crawl が既に有効でも landed で判定）。
            #
            # クリック探索は state を変えうる（削除/送信/管理操作の nav a や button[data-route]）。
            # 自動有効化（既定 ON）では read-only 運用とし、クリック探索は明示 --spa-crawl か
            # allow_state_changing_probes の opt-in がある場合のみ行う。opt-in が無くても
            # settle と GET XHR harvest（ページが自ら投げた read-only な観測）は継続する
            # ので、API 到達性の主要な利得は保たれる。
            _spa_click_allowed = (
                not self._spa_auto_enabled or self.allow_state_changing_probes
            )
            if (
                self.spa_crawl
                and self._is_access_allowed_url(landed_url)
                and _spa_click_allowed
            ):
                try:
                    # base_url は landed_url を渡す。相対 href/routing 属性は landed
                    # ドキュメント URL で解決されるため、pre-redirect の url を渡すと
                    # スコープ判定と実リクエスト先がずれる。
                    spa_links = await self._browser.explore_spa_interactions(
                        self._browser.page, landed_url, max_clicks=20,
                        is_in_scope=self._is_access_allowed_url,
                    )
                    # 発見ルートの巡回キュー投入は通常リンクと同じ深度ガードに従う。
                    # これが無いと --depth 1 でも探索ルートを訪問し再帰的に深追いして
                    # 操作者の深度=トラフィック上限を超える。現ページの
                    # クリック探索と XHR harvest（同一ページの攻撃面拡充）は深度非依存で継続。
                    if depth + 1 < self.depth:
                        for spa_link in spa_links:
                            clean_spa = spa_link.split("#")[0]
                            if (
                                clean_spa not in self.visited_urls
                                and self._is_access_allowed_url(clean_spa)
                                and not self._is_url_excluded(clean_spa)
                            ):
                                self.visited_urls.add(clean_spa)
                                queue.append((spa_link, depth + 1, url))
                except Exception:
                    pass

            # クリック探索が起こした遅延 GET XHR の応答が network.pairs に載るのを待って
            # から harvest する。explore_spa_interactions() は domcontentloaded で返るため、
            # 待ちが無いと in-flight の検索/フィルタ API を取りこぼす（次の navigate で消える）。
            if self.spa_crawl:
                try:
                    await self.browser.settle_spa()
                except Exception:
                    pass

            # SPA が描画中に呼び出した GET API を既存 URL パラメータ経路へ載せる。
            if self.spa_crawl:
                try:
                    from . import spa_harvest

                    # 設定済み攻撃スコープ全体の netloc を許可（現在ページと別オリジンの
                    # API も、両方が攻撃対象なら拾う）。精密なスコープ判定は下の
                    # _is_attack_target_url が担う。
                    attack_netlocs = {
                        urlparse(t).netloc
                        for t in self.target_urls
                        if urlparse(t).netloc
                    }
                    url_cap = max(200, self.depth * 50)
                    harvested_count = 0
                    for target in spa_harvest.harvest_get_targets(
                        self.browser.network.pairs,
                        base_netlocs=attack_netlocs,
                    ):
                        # ページ跨ぎの大域 dedup：同一 (endpoint, param集合) は値違いでも
                        # 一度だけ。値保持で URL が値ごとに変わるため、visited_urls だけだと
                        # timestamp/pagination 等で URL cap を食い潰し payload が増える。
                        endpoint_key = (
                            target["endpoint"],
                            tuple(sorted(target["params"])),
                        )
                        if endpoint_key in self._spa_harvest_seen:
                            continue
                        clean = target["url"]
                        # harvest したエンドポイントは *攻撃対象* になる（Phase3 で注入
                        # される）。access-only スコープ（訪問のみ許可）への注入を防ぐため、
                        # access ではなく attack target スコープを要求する。
                        if (
                            clean not in self.visited_urls
                            and self._is_attack_target_url(clean)
                            and not self._is_url_excluded(clean)
                        ):
                            if len(self.visited_urls) >= url_cap:
                                if not _spa_cap_warned:
                                    console.print(
                                        f"  [yellow]Crawl URL cap ({url_cap}) reached — "
                                        f"some pages may have been skipped.[/yellow]"
                                    )
                                    _spa_cap_warned = True
                                break
                            self._spa_harvest_seen.add(endpoint_key)
                            self._spa_harvested_urls.add(target["url"])
                            self._spa_harvested_urls.add(clean)
                            self.visited_urls.add(clean)
                            # harvest した GET endpoint は observed かつ以降 attack 対象＝到達済み。
                            # reached にも入れ、not-attempted 誤分類を防ぐ。
                            self.reached_urls.add(clean)
                            pages.append(CrawledPage(
                                url=target["url"],
                                html="",
                                forms=[],
                                url_params=target["params"],
                                depth=depth + 1,
                                source="spa",
                            ))
                            harvested_count += 1
                    if harvested_count:
                        console.print(
                            f"  [dim cyan][SPA][/dim cyan] "
                            f"{harvested_count} 個の API エンドポイントを対象化"
                        )

                except Exception:
                    pass

            # SPA 観測の JSON body は CrawledPage 化せず、専用の攻撃ループへ
            # 引き渡すメモリ内キューにだけ積む。
            # 非GET body の harvest→_run_json_injection_checks は変異 body を再送する
            # 状態変更操作。自動有効化（既定 read-only）ではクリック探索と同様、明示
            # --spa-crawl か allow_state_changing_probes の opt-in がある場合のみ行う
            # （autosave/cart 等の POST/PUT/PATCH を勝手に攻撃再送しない）。
            # GET XHR harvest（上）は read-only 相当なので既定でも継続する。
            if self.spa_crawl and (
                not self._spa_auto_enabled or self.allow_state_changing_probes
            ):
                try:
                    from . import spa_harvest

                    attack_netlocs = {
                        urlparse(t).netloc
                        for t in self.target_urls
                        if urlparse(t).netloc
                    }
                    json_ip_cap = max(200, self.depth * 50)
                    # 2 予算を分離する。**キュー予算**＝json_ip_cap は engine が cross-page
                    # dedup **後**に json_injection_points へ掛ける（下）。**parse 作業予算**は harvester の
                    # max_targets で、キュー予算より広くとる（×4）。両者を等値にすると、1 endpoint の
                    # 値churn（autosave/polling で timestamp/nonce だけ変わる distinct body 群）が
                    # semantic collapse する前に parse 予算を食い潰し、後続の別 endpoint が未 parse＝
                    # 未 queue になる。headroom を与えて churn を吸収する。
                    # 残容量ではなく固定上限にするのは、後続ページが先頭で cross-page 重複を出すと
                    # 残容量ベースの budget を重複が食い潰し新規 endpoint が未 queue になるため。
                    json_parse_budget = json_ip_cap * 4
                    # キュー満杯でも harvest は続ける。既出 endpoint の再観測は下の
                    # existing_tid 分岐で template の headers/body を最新化するため、満杯を理由に harvest を
                    # 止めると、後続ページで token/nonce/version/resource-id が rotate しても stale なまま
                    # attack replay して 401/403/409 を招く。**新規 point の追加**だけを容量で抑える
                    # （下の round-robin 配分が残容量 0 で空を返す）。
                    # 精密スコープ判定（scope=query除去/exclusion=原文）で body パース前にフィルタ。
                    # 新規 target を一旦集め、pointer 配分は target 間 round-robin で行う。
                    accepted_targets: list = []
                    for target in spa_harvest.harvest_json_body_targets(
                        self.browser.network.pairs,
                        base_netlocs=attack_netlocs,
                        is_in_scope=self._json_target_in_scope,
                        max_targets=json_parse_budget,
                    ):
                        # dedup identity は **observed url（query 込み）**＋**body_signature**（値まで含む
                        # 正規化 body の署名）。キー順違いは collapse しつつ、query 別 operation
                        # （?op=create/delete）や値で多重化する operation（JSON-RPC method/GraphQL
                        # operationName）を別扱いにする。body_signature が無い旧形式は
                        # sorted pointer に fallback。
                        dedup_key = (
                            target["method"],
                            target["url"],
                            target.get("body_signature")
                            or tuple(sorted(target["pointers"])),
                            # media type で版/operation を分ける API（vnd.acme.v1+json vs v2+json）を
                            # page 跨ぎの engine dedup でも collapse しない（harvest 側の
                            # raw/semantic 識別子と一貫）。
                            spa_harvest._norm_content_type(target.get("content_type")),
                        )
                        existing_tid = self._spa_json_harvest_seen.get(dedup_key)
                        if existing_tid is not None:
                            # 再観測: point は追加せず、template を最新観測の headers/body で更新して
                            # refresh された Authorization/CSRF を attack 時に最新へ保つ。
                            tmpl = self.injection_templates.get(existing_tid)
                            if isinstance(tmpl, dict):
                                tmpl["headers"] = target["headers"]
                                tmpl["content_type"] = target["content_type"]
                                tmpl["json_body"] = target["json_body"]
                            continue
                        # 新規 target は一旦集める（template 登録と pointer 配分は下で round-robin）。
                        accepted_targets.append((dedup_key, target))

                    # 公平配分: 1 endpoint（多 pointer body）が global キューを独占して
                    # 後続 endpoint を全廃しないよう、残容量を target 間 round-robin で配る（純粋関数）。
                    # スロットを得た target のみ template 登録＋dedup mark する（0 slot の dead template を作らない）。
                    json_remaining_slots = json_ip_cap - len(self.json_injection_points)
                    tid_by_index: dict = {}
                    for ti, pointer in spa_harvest.allocate_pointers_round_robin(
                        [t for _, t in accepted_targets], json_remaining_slots
                    ):
                        dedup_key, target = accepted_targets[ti]
                        template_id = tid_by_index.get(ti)
                        if template_id is None:
                            # 決定論的 ID: 連番 jb-N は観測順依存なので、dedup_key から
                            # 決定論生成し template dict / verify 突合を同一 run 内で一貫させる
                            # （checkpoint キーには含めない＝resume 安定性。stable_key_parts 参照）。
                            template_id = _stable_json_template_id(dedup_key)
                            self._spa_json_harvest_seen[dedup_key] = template_id
                            self.injection_templates[template_id] = {
                                "method": target["method"],
                                "url": target["url"],
                                "endpoint": target["endpoint"],
                                "json_body": target["json_body"],
                                "content_type": target["content_type"],
                                "headers": target["headers"],
                            }
                            tid_by_index[ti] = template_id
                        self.json_injection_points.append(
                            InjectionPoint.for_json_body(
                                target["method"],
                                target["url"],
                                pointer,
                                template_id=template_id,
                            )
                        )
                except Exception:
                    pass

            # explore が張ったスコープ外リクエスト遮断 route を、settle/harvest 完了後に
            # 剥がす。遅延リクエスト（setTimeout fetch 等）を settle 中も遮断するため探索
            # 直後には剥がさない。
            if self.spa_crawl:
                try:
                    await self._browser.clear_scope_route()
                except Exception:
                    pass

            # SPA クリック探索で復帰不能だった場合、ページが別ドキュメントに残って
            # いることがある。collect_links_rich(url) が誤 DOM から相対リンクを拾って
            # 偽ルートを作らないよう、landed から drift していたら landed へ戻す。
            # navigate の成否と最終 URL を検証し、復元できなければ link 収集をスキップする
            # （誤 DOM から偽ルートを拾わない）。
            _links_ok = True
            if self.spa_crawl and landed_url:
                try:
                    _cur = (self._browser.page.url or "").split("#")[0]
                    if _cur != landed_url.split("#")[0]:
                        _ok = await self._browser.navigate(
                            landed_url, retries=self.navigation_retries
                        )
                        _cur = (self._browser.page.url or "").split("#")[0]
                        _links_ok = bool(_ok) and _cur == landed_url.split("#")[0]
                except Exception:
                    _links_ok = False
            if _links_ok and depth + 1 < self.depth:
                link_entries = await self.browser.collect_links_rich(url, same_domain=False)
                url_cap = max(200, self.depth * 50)
                _cap_warned = False
                for entry in link_entries:
                    link = entry["url"]
                    clean = link.split("#")[0]
                    if len(self.visited_urls) >= url_cap:
                        if not _cap_warned:
                            console.print(
                                f"  [yellow]Crawl URL cap ({url_cap}) reached — "
                                f"some pages may have been skipped.[/yellow]"
                            )
                            _cap_warned = True
                        break
                    if self._is_script_subresource(clean):
                        if (
                            pages
                            and self._is_access_allowed_url(clean)
                            and not self._is_url_excluded(clean)
                            and clean not in pages[-1].external_scripts
                        ):
                            body = await self._fetch_script_subresource(clean)
                            if body:
                                pages[-1].external_scripts[clean] = body
                        continue
                    if (clean not in self.visited_urls
                            and self._is_access_allowed_url(clean)
                            and not self._is_url_excluded(clean)):
                        self.visited_urls.add(clean)
                        self._transition_via.setdefault(clean, {
                            "text": entry.get("text", ""),
                            "selector": entry.get("selector", ""),
                            "rect": entry.get("rect"),
                            "viewport": entry.get("viewport"),
                        })
                        queue.append((link, depth + 1, url))

        total_inputs = sum(
            sum(len(f.get("inputs", [])) for f in p.forms) + len(p.url_params)
            for p in pages
        )
        console.print(
            f"\n  [bold green]Crawl complete[/bold green]  "
            f"[cyan]{len(pages)}[/cyan] page(s) · "
            f"[cyan]{total_inputs}[/cyan] input(s) discovered"
        )
        return pages

    # =========================================================================
    # Phase 2: Plan
    # =========================================================================

    def _get_llm_semaphore(self):
        """LLM 呼び出しの並列度を絞る semaphore を遅延生成する（実行ループへ束縛）。"""
        if self._llm_semaphore is None:
            limit = self.llm_concurrency or _default_llm_concurrency(
                getattr(self.payload_gen, "provider", "none")
            )
            _conn_conc = getattr(self.payload_gen, "active_concurrency", lambda: None)()
            if _conn_conc is not None:
                limit = min(int(limit), int(_conn_conc))
            self._llm_semaphore = asyncio.Semaphore(max(1, int(limit)))
        return self._llm_semaphore

    # どの計画パスのプラン確認か（"initial" / "post_auth"）。monitor へそのまま渡す。
    _plan_review_stage = "initial"

    async def _emit_plan_review(self, plans_data: list) -> None:
        """最初の計画は従来どおりの呼び方で送り、ログイン後の追加計画だけ stage を付ける。"""
        if self._plan_review_stage == "initial":
            await self.monitor.emit_plan_review(plans_data)
        else:
            await self.monitor.emit_plan_review(plans_data, stage=self._plan_review_stage)

    def _raise_if_aborted_during_plan_review(self) -> None:
        """プラン確認待ちの間に停止された場合、攻撃を始めずに AbortScan で抜ける。"""
        event = getattr(self.monitor, "scan_abort_event", None)
        if isinstance(event, asyncio.Event) and event.is_set():
            raise AbortScan("Scan aborted by operator during plan review")

    async def _phase_plan(self, pages: list) -> dict:
        """Build per-page attack plans with cross-page awareness, then confirm with user."""
        console.print(Rule("[bold cyan] Phase 2 / 4  ·  Attack Planning [/bold cyan]", style="cyan"))
        # フォームへの書き込みを飛ばすかの判定に使う（認証後の巡回でもう一度呼ばれるので足していく）
        self._skip_pages = [*getattr(self, "_skip_pages", []), *pages]

        plans: dict = {}

        if not self.use_planner:
            if self.interactive_plan:
                # Manual planning mode: generate heuristic base plans so the user
                # has something to start from, then open the interactive editor.
                console.print(
                    "  [bold yellow]手動プラン作成モード[/bold yellow]  "
                    "(AIプランナー無効 — ヒューリスティック分析から開始)\n"
                )
                plans = self._generate_heuristic_plans_for_pages(pages)
                if plans:
                    shown = self._restore_skip_marks(pages, plans)
                    self.attack_plans = list(plans.values())
                    self._print_all_plans(plans)
                    console.print()
                    if self.monitor or phase_gate.authority(self.phase_owner):
                        if self.monitor:
                            console.print(
                                "  [bold cyan][Web Dashboard][/bold cyan] "
                                "プラン確認モーダルが開きます。ダッシュボードで確認後に攻撃を開始してください。"
                            )
                        await self._confirm_plan_review(plans)
                    else:
                        # Terminal fallback: interactive CUI editor
                        self._interactive_plan_editor(plans)
                        console.print(
                            "[bold]  手動プランが完成しました。[/bold] "
                            "[green]Enter[/green] で攻撃開始、[red]Ctrl+C[/red] で中断。"
                        )
                        try:
                            await asyncio.get_event_loop().run_in_executor(None, input, "  → ")
                        except (KeyboardInterrupt, EOFError):
                            raise SystemExit("\nAborted by user.")
                    self._record_skip_marks(pages, plans, shown)
                elif phase_gate.authority(self.phase_owner):
                    await self._confirm_plan_review(plans)
            else:
                console.print("  [dim]Planner disabled — all checks will run on every field.[/dim]")
            if (
                not self.interactive_plan
                and phase_gate.authority(self.phase_owner)
                and self.phase_owner.execution_state.spec.plan_review_required
            ):
                await self._confirm_plan_review(plans)
            return plans

        # Build a site map string so LLM can reason about cross-page flows
        # (e.g., stored XSS: input on /post, reflected on /feed)
        site_map_lines = []
        for i, p in enumerate(pages):
            inp_count = sum(len(f.get("inputs", [])) for f in p.forms) + len(p.url_params)
            site_map_lines.append(
                f"  [{i+1}] {p.url}  ({len(p.forms)} form(s), {len(p.url_params)} URL param(s), "
                f"{inp_count} input(s) total)"
            )
        site_map = "\n".join(site_map_lines)

        console.print(f"  Site map ({len(pages)} page(s)):")
        console.print(f"[dim]{site_map}[/dim]\n")

        from wscan.attack_planner import (
            build_planner_fingerprint,
            summarize_api_schema,
            canonical_origin,
            _json_leaf_pointers,
        )

        api_fields_by_url: dict[str, list[str]] = {}

        def _add_api_field(url: str, method: str, pointer: str) -> None:
            if not url:
                return
            name = _api_plan_field_name(method, url, pointer)
            fields = api_fields_by_url.setdefault(url, [])
            if name not in fields:
                fields.append(name)

        for ip in self.json_injection_points:
            if getattr(ip, "location", "") == "json_body":
                _add_api_field(ip.url, ip.method, ip.parameter_id)
        for template in self.api_seed_requests:
            body = getattr(template, "json_body", None)
            if not isinstance(body, (dict, list)):
                continue
            pointers = _json_leaf_pointers(body) or [""]
            for pointer in pointers:
                _add_api_field(template.url, template.method, pointer)

        planner_pages: list[tuple[CrawledPage, list[str]]] = []
        known_urls: set[str] = set()
        for page in pages:
            api_fields = api_fields_by_url.get(page.url, [])
            if page.forms or page.url_params or api_fields:
                planner_pages.append((page, api_fields))
            known_urls.add(page.url)
        for url, api_fields in api_fields_by_url.items():
            if url not in known_urls:
                # POST-only API endpoints may not produce a crawl page; retain the
                # exact request URL so the phase-3b consumer can find this plan.
                planner_pages.append((CrawledPage(
                    url=url, html="", forms=[], url_params=[], depth=0,
                ), api_fields))

        pages_with_inputs = planner_pages
        pages_no_inputs   = [p for p in pages if not p.forms and not p.url_params
                             and not api_fields_by_url.get(p.url)]
        for p in pages_no_inputs:
            console.print(f"  [dim]No inputs on {p.url}, skipping[/dim]")

        async def _plan_one(page, api_fields):
            console.print(f"  [dim cyan]Planning:[/dim cyan] {page.url}")
            # fingerprint はページの origin 別に構築する（multi-origin スキャンで origin B の
            # ページに origin A のスタックを渡さない）。WAF は target 単位の単一検出のため共通。
            # capture 側と同じ canonical_origin でキーを揃える（default port/host 大小の食い違い回避）。
            _origin = canonical_origin(page.url)
            # WAF は follow_redirects で probe した「最終到達 origin」にだけ帰属させる
            # （detect() は follow_redirects=True で最終応答を見るため、_detected は
            # pre-redirect の target ではなく landed origin を表す）。probe origin が
            # 不明なら注入しない（別 origin への誤帰属を避ける）。
            _waf_origin = getattr(self.waf_detector, "_detected_origin", None)
            _waf = (
                getattr(self.waf_detector, "_detected", None)
                if _origin and _waf_origin and _origin == _waf_origin
                else None
            )
            planner_fingerprint = build_planner_fingerprint(
                waf=_waf,
                cms=(self.detected_cms if self._cms_origin and self._cms_origin == _origin else None),
                tech_headers=self.detected_tech_headers.get(_origin, {}),
                api_schema=summarize_api_schema(
                    self.json_injection_points, self.api_seed_requests, origin=_origin
                ),
            )
            planner_forms = page.forms[:self.max_forms]
            if api_fields:
                planner_forms = [*planner_forms, {
                    "inputs": [{"name": name, "type": "json"} for name in api_fields]
                }]
            async with self._get_llm_semaphore():
                plan = await self.attack_planner.analyze_page(
                    url=page.url,
                    page_html=page.html,
                    forms=planner_forms,
                    url_params=page.url_params,
                    site_map=site_map,
                    fingerprint=planner_fingerprint,
                )
            if self.interactive_plan:
                plan.align_to_inputs(planner_forms, page.url_params)
            if self.monitor:
                await self.monitor.emit_status(f"Plan: {output_masks.clip(plan.page_purpose, 60)}")
            return page.url, plan

        results = await asyncio.gather(
            *[_plan_one(p, api_fields) for p, api_fields in pages_with_inputs],
            return_exceptions=True,
        )
        for r in results:
            # AbortScan 等は値で返るので送出し直す（gather は全タスクの終了を待ち済み）。
            if isinstance(r, BaseException) and not isinstance(r, Exception):
                raise r
            if isinstance(r, Exception):
                console.print(f"  [yellow]Planning error: {r}[/yellow]")
                continue
            page_url, plan = r
            plans[page_url] = plan
            self.attack_plans.append(plan)

        # 再開時は、前回飛ばすと決めた欄を確認画面でも選んだ状態にする
        review_pages = [page for page, _ in planner_pages]
        shown = self._restore_skip_marks(review_pages, plans)

        # Print all plans summary (terminal log)
        if plans:
            self._print_all_plans(plans)

        # ── Confirm / edit plans ─────────────────────────────────────
        # When the web dashboard is active, send plans there and wait for
        # the operator to click "Start Attack" (edits are applied below).
        # Without a dashboard, fall back to the terminal interactive editor.
        _authority_plan_review = bool(
            phase_gate.authority(self.phase_owner)
            and (self.interactive_plan or self.phase_owner.execution_state.spec.plan_review_required)
        )
        if self.monitor:
            if plans and not (self.interactive_plan or _authority_plan_review):
                # 手動レビュー無効（既定）: モーダルを出さず待たない。件数だけ通知して続行する。
                n_fields = sum(len(getattr(pl, "fields", []) or []) for pl in plans.values())
                note = (
                    f"攻撃プランを {len(plans)} ページ / {n_fields} フィールド分生成しました。"
                    "手動レビューは無効のため自動で攻撃を開始します。"
                )
                await self.monitor.emit_status(note)
                console.print(f"  [dim]{note}[/dim]")
            elif plans or _authority_plan_review:
                console.print(
                    "\n  [bold cyan][Web Dashboard][/bold cyan] "
                    "プラン確認モーダルが開きます。ダッシュボードで確認・修正後に攻撃を開始してください。"
                )
                await self._confirm_plan_review(plans)
            else:
                # Empty plans on a dashboard run: nothing to confirm.
                # Never block on input() — the WebUI has no way to respond.
                await self.monitor.emit_status(
                    "攻撃プランが生成できませんでした (入力フィールド無し)。次フェーズに進みます。"
                )
                console.print(
                    "  [dim]No plans to review — continuing without confirmation.[/dim]"
                )
        elif _authority_plan_review:
            await self._confirm_plan_review(plans)
        elif self.interactive_plan:
            # Terminal fallback: show interactive editor then wait for Enter
            if plans:
                self._interactive_plan_editor(plans)
            console.print()
            console.print(
                "[bold]  Plans are ready.[/bold] "
                "Press [green]Enter[/green] to start the attack, or [red]Ctrl+C[/red] to abort."
            )
            try:
                await asyncio.get_event_loop().run_in_executor(None, input, "  → ")
            except (KeyboardInterrupt, EOFError):
                raise SystemExit("\nAborted by user.")
        elif plans:
            console.print("  [dim]Plan review skipped — non-interactive scan continues.[/dim]")

        self._record_skip_marks(review_pages, plans, shown)
        return plans

    async def _confirm_plan_review(self, plans: dict) -> None:
        """プラン確認を実行する。権限付き owner のみ None を不承認として中止する。"""
        if self.monitor:
            await self._emit_plan_review(self._serialize_plans(plans) if plans else [])
            edits = await self.monitor.wait_for_plan_confirm()
            self._raise_if_aborted_during_plan_review()
            if phase_gate.authority(self.phase_owner) and edits is None:
                raise AbortScan("plan confirmation denied")
            if edits:
                self._apply_plan_edits(plans, edits)
                console.print("  [dim]プラン編集が適用されました。[/dim]")
        elif phase_gate.authority(self.phase_owner):
            if not await self._await_authority_cli_confirmation(kind="plan_review"):
                raise AbortScan("plan confirmation denied")

    def _print_all_plans(self, plans: dict):
        """Print a summary table of all page attack plans."""
        t = Table(
            title="Attack Plan Summary",
            show_header=True,
            header_style="bold magenta",
            box=rbox.ROUNDED,
        )
        t.add_column("#",           justify="right",  style="dim")
        t.add_column("Page",        style="cyan",      no_wrap=False, max_width=40)
        t.add_column("Purpose",     style="white",     max_width=30)
        t.add_column("Fields",      justify="center")
        t.add_column("Top risk",    justify="center",  style="bold")
        t.add_column("Planned by",  style="dim")

        for i, (url, plan) in enumerate(plans.items(), 1):
            top = max((fp.risk_score for fp in plan.fields), default=0)
            risk_color = "red" if top >= 8 else ("yellow" if top >= 5 else "green")
            t.add_row(
                str(i),
                output_masks.clip(url, -40),
                output_masks.clip(plan.page_purpose, 30),
                str(len(plan.fields)),
                f"[{risk_color}]{top}[/{risk_color}]",
                plan.planned_by,
            )
        console.print(t)

    # =========================================================================
    # Plan serialisation / deserialisation (web dashboard ↔ engine)
    # =========================================================================

    def _serialize_plans(self, plans: dict) -> list:
        """Convert plans dict → JSON-serialisable list for the web dashboard."""
        names = self._review_names(plans)
        result = []
        for url, plan in plans.items():
            fields = []
            for index, fp in enumerate(plan.fields):
                fields.append({
                    # 同じ名前の欄を区別して編集を戻すための、行の位置による識別子
                    "id": f"#field:{index}",
                    "name": fp.name,
                    "risk_score": fp.risk_score,
                    "priority_checks": fp.priority_checks,
                    "rationale": fp.rationale or "",
                    "is_url_param": fp.is_url_param,
                    "form_index": fp.form_index,
                    "custom_payloads": fp.custom_payloads or {},
                    "skip": fp.skip,
                })
            result.append({
                "url": names[url],
                "page_purpose": plan.page_purpose,
                "planned_by": plan.planned_by,
                "fields": fields,
            })
        return result

    def _shown_url(self, url: str) -> str:
        shown = getattr(getattr(self, "monitor", None), "shown_url", None)
        return shown(url) if shown else url_scope.redact_url_values(url)

    def _review_names(self, urls) -> dict:
        """``{実 URL: レビュー画面へ渡す値}``。

        伏せ処理は配信側で 1 回だけ行う（登録値の置換は冪等でない）ので、通常は実 URL のまま渡す。
        表示が衝突する URL だけ番号付きの表示名にする。
        """
        return {
            real: real if name == self._shown_url(real) else name
            for name, real in self._review_url_table(urls).items()
        }

    def _review_url_table(self, urls) -> dict:
        """レビュー画面へ配る ``{表示形: 実 URL}``。戻りの引き当て用にも覚えておく。"""
        if not hasattr(self, "_review_urls"):
            self._review_urls = {}
        return url_scope.numbered_shown_urls(urls, self._shown_url, self._review_urls)

    def _real_url(self, url: str) -> Optional[str]:
        """画面から戻った URL を実 URL にする。対応が決まらない伏字入りは ``None``。

        番号の無い表示は、番号付きの名前を割り当てた後も一覧や検出結果に出る。複数の URL が
        同じ表示になる場合は、割り当て済みでも推測しない。
        """
        table = getattr(self, "_review_urls", {})
        matches = {u for u in (*getattr(self, "visited_urls", ()), *table.values())
                   if self._shown_url(u) == url}
        if len(matches) > 1:
            return None
        if url in table:
            return table[url]
        if matches:
            return matches.pop()
        return None if url_scope.has_config_mark(url) else url

    def _real_flow(self, flow):
        """シナリオの移動先を実 URL にする。引き当てられない伏字があれば ``None``。"""
        if not isinstance(flow, dict):
            return flow
        steps = []
        for step in flow.get("steps") or []:
            if isinstance(step, dict) and isinstance(step.get("url"), str) and step["url"]:
                real = self._real_url(step["url"])
                if real is None:
                    return None
                step = {**step, "url": real}
            steps.append(step)
        return {**flow, "steps": steps}

    def _apply_plan_edits(self, plans: dict, edits: dict) -> None:
        """
        Apply edits from the web dashboard back into the plan objects.

        edits format:
          {url: {field_id_or_name: {risk_score, priority_checks, custom_payloads, skip}}}
        """
        # ダッシュボードへは伏せた URL を渡しているため、同じ対応表で元の URL に引き直す
        shown = self._review_url_table(plans)
        for url, field_edits in edits.items():
            # 画面が返すのは表示名なので対応表を先に見る（実 URL と同じ文字列でも取り違えない）
            target = shown.get(url, url)
            if target in plans:
                self._apply_page_edits(plans[target], field_edits)

    def _plan_skip_form(self, page, fp) -> Optional[dict]:
        """計画の 1 行が指すフォーム。URL パラメータと JSON 本文の欄は None。"""
        forms = page.forms if page else []
        if not fp.is_url_param and 0 <= fp.form_index < len(forms) and any(
            inp.get("name") == fp.name for inp in forms[fp.form_index].get("inputs", [])
        ):
            return forms[fp.form_index]
        return None

    def _plan_skip_ref(self, url: str, page, fp) -> tuple:
        """計画の 1 行が指す欄の識別子。"""
        name = output_masks.mask_identity(fp.name)
        if fp.is_url_param:
            return ("url_param", _skip_url_key(url), name)
        form = self._plan_skip_form(page, fp)
        if form is not None:
            return _form_skip_ref(url, form, fp.name)
        return ("api", _skip_url_key(url), name)   # JSON 本文の欄（form を持たない）

    def _restore_skip_marks(self, pages: list, plans: dict) -> dict:
        """保存してある「飛ばす」を計画へ反映し、確認前の状態（``_record_skip_marks`` に渡す）を返す。"""
        skips, wild = getattr(self, "_user_skips", set()), getattr(self, "_wild_skips", ())
        by_url = {page.url: page for page in pages}
        for url, plan in plans.items():
            plan.skip = _skip_listed(skips, ("page", _skip_url_key(url)), wild)
            for fp in plan.fields:
                page = by_url.get(url)
                form = self._plan_skip_form(page, fp)
                fp.skip = plan.skip or (
                    ScanEngine._form_field_skipped(self, url, page.forms, form, fp.name)
                    if form is not None else _skip_listed(skips, self._plan_skip_ref(url, page, fp), wild))
        return {id(row): row.skip for plan in plans.values() for row in (plan, *plan.fields)}

    def _record_skip_marks(self, pages: list, plans: dict, shown: dict) -> None:
        """利用者が確認で変えた分（``shown`` との差）だけを、保存する指定へ反映する。

        今の画面との照合の結果では、指定を足さず、書き換えず、消さない。戻した行は完全に一致する
        指定を消し、それでもゆるい一致で当たるなら元の指定を残して ``("allow", ...)`` を足す。
        """
        by_url = {page.url: page for page in pages}
        new, kept, released, pages_off = set(), set(), [], set()
        for url, plan in plans.items():
            page, page_ref = by_url.get(url), ("page", _skip_url_key(url))
            rows = [(self._plan_skip_ref(url, page, fp), fp) for fp in plan.fields]
            kept.update(ref for ref, fp in rows if fp.skip)
            new.update(ref for ref, fp in rows if fp.skip and not shown[id(fp)])
            released += [(ref, url, page, fp) for ref, fp in rows if shown[id(fp)] and not fp.skip]
            # 欄を 1 つでも戻したら、ページごとの指定は解く
            if plan.skip and all(fp.skip for fp in plan.fields):
                kept.add(page_ref)
                if not shown[id(plan)]:
                    new.add(page_ref)
            elif shown[id(plan)]:
                pages_off.add(page_ref)
                new.update(ref for ref, fp in rows if fp.skip)   # 残りは行ごとの指定で飛ばし続ける
        # 見分けられない行が残れば飛ばす。伏せ字を含む指定は画面に無い別の欄も指すので解かない
        released = [row for row in released if row[0] not in kept and not _masked_skip(row[0])]
        skips = (getattr(self, "_user_skips", set()) | new) - {row[0] for row in released}
        skips -= {ref for ref in pages_off - kept if not _masked_skip(ref)}
        for ref, url, page, fp in released:
            form = self._plan_skip_form(page, fp)
            if form is not None:
                for saved, _ in _match_form_skips(skips, url, page.forms, form, fp.name):
                    skips.add(("allow", *ref, saved[3], saved[4]))
        skips = {row for row in skips if row[:1] != ("allow",)
                 or (len(row) == 9 and (*row[1:4], row[7], row[8], row[6]) in skips)}
        self._user_skips = skips
        if count := sum(bool(ref) and ref[0] != "allow" for ref in skips):
            console.print(f"  [yellow]利用者が飛ばす指定: {count} 件（攻撃の値を送りません）[/yellow]")
        if getattr(self, "enable_checkpoint", False):
            self._save_checkpoint()

    @staticmethod
    def _apply_page_edits(plan, field_edits: dict) -> None:
        # 識別子つきの編集は行に 1 対 1 で当てる。名前だけの旧形式は同名の全行に当たる
        by_id = any(str(key).startswith("#field:") for key in field_edits)
        for index, fp in enumerate(plan.fields):
            fe = field_edits.get(f"#field:{index}" if by_id else fp.name)
            if not fe:
                continue
            if "risk_score" in fe:
                fp.risk_score = int(fe["risk_score"])
            if "priority_checks" in fe:
                fp.priority_checks = list(fe["priority_checks"])
            # 伏せ字入りで戻った payload は engine の実 payload を壊すので上書きしない
            if "custom_payloads" in fe and not (
                    url_scope.has_secret_marker(json.dumps(fe["custom_payloads"]))
                    or url_scope.has_config_mark(json.dumps(fe["custom_payloads"]))):
                fp.custom_payloads = dict(fe["custom_payloads"])
            # 明示の skip を使う。skip を持たない旧形式は risk_score 0 を「飛ばす」と読む
            if "skip" in fe:
                fp.skip = bool(fe["skip"])
            elif "risk_score" in fe and int(fe["risk_score"]) == 0:
                fp.skip = True

    # =========================================================================
    # Interactive Plan Editor (terminal fallback)
    # =========================================================================

    def _interactive_plan_editor(self, plans: dict) -> None:
        """
        Per-field interactive attack plan editor.
        Runs after LLM/heuristic planning, before the attack phase.
        Lets the user review, adjust, or override every field's plan.
        """
        console.print(Rule("[bold yellow] 手動プラン編集モード [/bold yellow]", style="yellow"))
        console.print(
            "  各フィールドのリスク・検査項目・カスタムペイロードを設定できます。\n"
            "  [dim]操作: [Enter] 確定  [番号] フィールド編集  [s] ページスキップ  [a] 全ページ確定[/dim]"
        )

        page_list = list(plans.items())
        for page_idx, (url, plan) in enumerate(page_list):
            if not plan.fields:
                continue

            while True:
                console.print(f"\n  [bold cyan]ページ {page_idx + 1}/{len(page_list)}:[/bold cyan] {url}")
                console.print(f"  [dim]目的:[/dim] {plan.page_purpose}  [dim]計画:[/dim] {plan.planned_by}")
                self._print_editable_fields(plan)

                try:
                    raw = input(
                        "\n  操作 → [Enter]=確定  [番号]=編集  [s]=スキップ  [a]=全確定: "
                    ).strip().lower()
                except (KeyboardInterrupt, EOFError):
                    raise SystemExit("\nAborted.")

                if raw == "a":
                    console.print("  [green]全ページを確定しました。[/green]")
                    return
                if raw == "s":
                    plan.skip = True
                    for fp in plan.fields:
                        fp.skip = True
                    console.print(f"  [yellow]  ページをスキップします。[/yellow]")
                    break
                if raw == "":
                    break
                if raw.isdigit():
                    idx = int(raw) - 1
                    sorted_fields = plan.sorted_fields()
                    if 0 <= idx < len(sorted_fields):
                        self._edit_field(sorted_fields[idx])
                    else:
                        console.print(f"  [red]  1〜{len(sorted_fields)} の番号を入力してください。[/red]")

    def _print_editable_fields(self, plan) -> None:
        """Print a numbered table of fields for interactive editing."""
        t = Table(show_header=True, header_style="bold", box=rbox.SIMPLE, padding=(0, 1))
        t.add_column("#",         justify="right", style="dim", width=3)
        t.add_column("フィールド",  style="cyan",   no_wrap=True, max_width=20)
        t.add_column("種別",       style="dim",    width=8)
        t.add_column("Risk",       justify="center", width=5)
        t.add_column("検査項目",   style="green",  max_width=30)
        t.add_column("PL",         justify="right", style="dim", width=4)

        for i, fp in enumerate(plan.sorted_fields(), 1):
            if fp.skip:
                risk_disp = "[dim]SKIP[/dim]"
            else:
                rc = "red" if fp.risk_score >= 8 else ("yellow" if fp.risk_score >= 5 else "green")
                risk_disp = f"[{rc}]{fp.risk_score}[/{rc}]"
            kind = "URL param" if fp.is_url_param else "form"
            pl_count = sum(len(v) for v in fp.custom_payloads.values()) if fp.custom_payloads else 0
            checks_str = " · ".join(fp.priority_checks[:4]) if fp.priority_checks else "[dim]—[/dim]"
            t.add_row(str(i), fp.name, kind, risk_disp, checks_str, str(pl_count) if pl_count else "-")
        console.print(t)

    def _edit_field(self, fp) -> None:
        """Interactive editor for a single FieldAttackPlan."""
        console.print(f"\n  [bold]編集中:[/bold] [cyan]{fp.name}[/cyan]"
                      f"  [dim](現在: risk={fp.risk_score}, checks={' '.join(fp.priority_checks)})[/dim]")

        # ── Risk score ───────────────────────────────────────────────
        try:
            r = input(f"  リスクスコア (1-10) [{fp.risk_score}]: ").strip()
        except (KeyboardInterrupt, EOFError):
            return
        if r.isdigit():
            fp.risk_score = max(1, min(10, int(r)))

        # ── Checks ───────────────────────────────────────────────────
        console.print("  実施する検査:")
        for i, c in enumerate(self.checks, 1):
            mark = "[green]●[/green]" if c in fp.priority_checks else "[dim]○[/dim]"
            console.print(f"    [{i:>2}] {mark} {c}")

        try:
            c_raw = input(
                f"  番号 (スペース区切り) / 'all' / 'none'  [現在: {' '.join(fp.priority_checks) or '—'}] [Enter=変更なし]: "
            ).strip().lower()
        except (KeyboardInterrupt, EOFError):
            c_raw = ""

        if c_raw == "all":
            fp.priority_checks = list(self.checks)
            fp.skip = False
        elif c_raw == "none":
            fp.skip = True
            console.print("  [yellow]  スキップに設定しました。[/yellow]")
            return
        elif c_raw:
            selected = []
            for token in c_raw.split():
                if token.isdigit() and 1 <= int(token) <= len(self.checks):
                    selected.append(self.checks[int(token) - 1])
                elif token in self.checks:
                    selected.append(token)
            if selected:
                fp.priority_checks = selected
                fp.skip = False

        # ── Custom payloads ──────────────────────────────────────────
        try:
            add_pl = input("  カスタムペイロードを追加しますか? (y/N): ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            add_pl = ""

        if add_pl in ("y", "yes") and fp.priority_checks:
            # Choose check type
            console.print("  どの検査用ペイロードを追加しますか?")
            for i, c in enumerate(fp.priority_checks, 1):
                console.print(f"    [{i}] {c}")
            try:
                ct_raw = input(f"  番号 [{fp.priority_checks[0]}]: ").strip()
            except (KeyboardInterrupt, EOFError):
                ct_raw = ""
            check_type = fp.priority_checks[0]
            if ct_raw.isdigit() and 1 <= int(ct_raw) <= len(fp.priority_checks):
                check_type = fp.priority_checks[int(ct_raw) - 1]
            elif ct_raw in self.checks:
                check_type = ct_raw

            console.print(f"  [dim]{check_type} 用ペイロードを1行ずつ入力 (空行で終了)[/dim]")
            new_payloads: list = []
            while True:
                try:
                    p = input("    > ").strip()
                except (KeyboardInterrupt, EOFError):
                    break
                if not p:
                    break
                new_payloads.append(p)

            if new_payloads:
                existing = fp.custom_payloads.get(check_type, [])
                fp.custom_payloads[check_type] = existing + new_payloads
                console.print(f"  [green]  ✔ {len(new_payloads)} 件のペイロードを追加しました[/green]")

        # ── Summary ──────────────────────────────────────────────────
        pl_total = sum(len(v) for v in fp.custom_payloads.values())
        console.print(
            f"  [green]  ✔ 更新:[/green] risk={fp.risk_score}  "
            f"checks={' · '.join(fp.priority_checks) or '—'}  "
            f"custom_payloads={pl_total}件"
        )

    # =========================================================================
    # Phase 3: Attack
    # =========================================================================

    def _snapshot_external_scripts(self, html: str, base_url: str) -> dict:
        """クロール時点の network 捕捉から、このページが参照する外部スクリプト
        本文を ``{絶対URL: body}`` で抜き出す。

        攻撃フェーズでは ``navigate()`` が network をクリアするため、ここで本文を
        確保しておくと js_static が別ページ遷移後でも外部 JS を解析できる。
        リダイレクト（302 等）されている場合は network 内の遷移先 pair を追跡して
        最終的な本文を確保する。リダイレクト先の最終 URL がスコープ外または除外対象の
        場合はスキャン対象として保存しない。失敗・未捕捉は単に空のまま（best-effort）。
        """
        from urllib.parse import urljoin
        from wscan.component_intel import _active_script_srcs, follow_redirect_chain_in_network
        from wscan.scanners.secret_leak import is_script_scan_allowed

        network = getattr(self.browser, "network", None)
        if not network or not hasattr(network, "latest_for_url"):
            return {}
        out: dict = {}
        srcs, base_href = _active_script_srcs(html or "")
        script_base = urljoin(base_url, base_href) if base_href else base_url
        in_scope = getattr(self, "_is_access_allowed_url", None)
        is_excluded = getattr(self, "_is_url_excluded", None)
        seen_srcs: set[str] = set()

        for src in srcs:
            abs_url = urljoin(script_base, src)
            if abs_url in seen_srcs:
                continue
            seen_srcs.add(abs_url)

            final_url, pair = follow_redirect_chain_in_network(network, abs_url)
            # リダイレクトされたスクリプトの場合、最終 URL をスコープおよび除外ルールで検証する。
            # スコープ外または除外対象の場合、スキャン対象として保存しない。
            if final_url != abs_url:
                if not is_script_scan_allowed(final_url, in_scope_fn=in_scope, is_excluded_fn=is_excluded):
                    continue
                if not is_script_scan_allowed(abs_url, in_scope_fn=None, is_excluded_fn=is_excluded):
                    continue
                store_key = final_url
            else:
                if not is_script_scan_allowed(abs_url, in_scope_fn=None, is_excluded_fn=is_excluded):
                    continue
                store_key = abs_url

            if store_key in out:
                continue
            body = (pair or {}).get("response", {}).get("body", "") if pair else ""
            if body and body.strip():
                out[store_key] = body
        return out

    async def _phase_attack(self, pages: list, plans: dict):
        """
        Execute attacks guided by the plan.

        Serial mode (concurrency=1):  same sequential flow as before.
        Concurrent mode (concurrency>1): worker pool — each worker holds its
        own Playwright page (WorkerBrowser) and processes pages in parallel.
        Within a single page, fields are still tested sequentially so that
        form state is consistent.
        """
        self._plan_evidence(pages)
        console.print(Rule("[bold red] Phase 3 / 4  ·  Attack [/bold red]", style="red"))

        if self.concurrency > 1:
            console.print(
                f"  [bold cyan][Concurrent][/bold cyan] "
                f"{self.concurrency} parallel worker(s)"
            )
            await self._phase_attack_concurrent(pages, plans)
        else:
            await self._phase_attack_serial(pages, plans)

        # Phase 3c: chain / stored vulnerability detection (runs after ALL pages attacked)
        chain_findings = await self.chain_scanner.run(
            source_pages=[p for p in pages if p.forms],
            observation_pages=pages,
            attack_plans=plans,
            max_forms=self.max_forms,
            is_skipped=lambda page, form, name: ScanEngine._form_field_skipped(
                self, page.url, page.forms, form, name),
        )
        for cf in chain_findings:
            self._record_finding(cf.finding, source=f"chain:{cf.source_url}→{cf.trigger_url}")

    # ── Serial attack (original flow) ─────────────────────────────────────

    async def _phase_attack_serial(self, pages: list, plans: dict):
        # Reset progress counters at the start of each attack phase
        self.completed_fields = 0
        self.total_fields = 0
        attacked_urls: set = set()

        for page in pages:
            try:
                await self.controller.checkpoint()
            except SkipPage:
                console.print(f"  [yellow][Intervention] Skipping page: {page.url}[/yellow]")
                continue

            attacked_urls.add(page.url)
            findings_before = len(self.all_findings)
            if self.monitor:
                await self.monitor.emit_url_start(page.url, len(pages))
            await self._attack_one_page(page, plans)
            if self.monitor:
                await self.monitor.emit_url_complete(page.url)

            new_findings = self.all_findings[findings_before:]
            if new_findings and self.use_planner:
                remaining = [p for p in pages if p.url not in attacked_urls]
                if remaining:
                    self._adaptive_rerank(new_findings, remaining, plans)

    # ── Concurrent attack ─────────────────────────────────────────────────

    async def _phase_attack_concurrent(self, pages: list, plans: dict):
        """
        Distribute pages across N WorkerBrowser instances.
        Reset progress counters so dashboard starts from 0 each time.

        Concurrency model:
        - N worker coroutines run as asyncio Tasks (N = self.concurrency).
        - Each worker picks a page from the queue, sets _CURRENT_WORKER
          in its task-local ContextVar, runs _attack_one_page(), then
          returns the worker to the pool.
        - Since asyncio is cooperative (not preemptive) and each page-attack
          is a single sequential coroutine, there are no data races on
          per-worker browser state.
        - The shared findings list and scanned_forms set are guarded by
          asyncio Locks at yield points.
        """
        # Reset progress counters at the start of each attack phase
        self.completed_fields = 0
        self.total_fields = 0
        # Create (concurrency-1) additional worker pages; worker[0] = main page.
        extra_workers = []
        coverage_workers = getattr(self, "_coverage_workers", None)
        if coverage_workers is None:
            coverage_workers = []
            self._coverage_workers = coverage_workers
        for i in range(self.concurrency - 1):
            try:
                w = await self._browser.create_worker()
                _configure_network_coverage_hosts(
                    w,
                    getattr(self, "_coverage_hosts", set()),
                )
                extra_workers.append(w)
                coverage_workers.append(w)
                console.print(f"  [dim]Worker {i + 2} page created[/dim]")
            except Exception as e:
                console.print(f"  [yellow]Could not create worker {i + 2}: {e}[/yellow]")

        # Worker pool queue: None = use main browser, WorkerBrowser = use worker
        worker_pool: asyncio.Queue = asyncio.Queue()
        await worker_pool.put(None)          # slot 0 → main _browser
        for w in extra_workers:
            await worker_pool.put(w)

        flow_gate = _FlowGate()
        self._concurrent_attack_ran = True
        page_queue: asyncio.Queue = asyncio.Queue()
        for p in pages:
            await page_queue.put(p)

        # Shared abort signal — any worker that catches AbortScan sets this
        # so that other workers stop starting new pages.
        _abort_event = asyncio.Event()
        tasks: list = []  # populated below; referenced inside worker_loop

        async def worker_loop():
            while True:
                if _abort_event.is_set():
                    return
                try:
                    page = page_queue.get_nowait()
                except asyncio.QueueEmpty:
                    return

                worker_browser = await worker_pool.get()
                token = _CURRENT_WORKER.set(worker_browser)
                # この task の Cookie 状態を共有 self.cookies のスナップショットで種付けする。
                # 以降 _sync_cookies_from_browser はこの ContextVar へ書き（_store_synced_cookies）、
                # pre-attack flow 後・per-page 再スコープの Cookie が task 内に閉じて別 worker を
                # 汚染しない。slot 0（メインブラウザ・_CURRENT_WORKER=None）も独立して種付けされる。
                cookie_seed = None
                cookie_token = None
                token_seed = None
                token_ctx = None
                exclusive = False
                gate_held = False
                skip_this_page = False
                try:
                    # flow 付きページは共有 cookie jar を書き換えるため他ページと排他実行する。
                    # 判定が例外を投げても finally（task_done/pool 返却/token reset）を必ず通すため
                    # try 内で行う（外だと page_queue.join() がハングする）。
                    exclusive = bool(self._match_pre_attack_flows(page))
                    await flow_gate.acquire(exclusive)
                    gate_held = True
                    # gate 通過後に共有 baseline で種付けする。並列フェーズ中に共有 self._cookies を
                    # 書く経路は無い（worker-local 値は意図的に昇格しない）ので、これは常に baseline。
                    # flow が発行した Cookie は _attack_one_page 冒頭の per-page 再同期で jar から
                    # 取り込まれる。グローバル昇格を足すと URL スコープ違いの Cookie が混線する。
                    cookie_seed = self._cookies
                    cookie_token = _WORKER_COOKIES.set(cookie_seed)
                    token_seed = getattr(self, "_synced_token", {})
                    token_ctx = _WORKER_AUTH_TOKEN.set(token_seed)
                    try:
                        await self.controller.checkpoint()
                    except SkipPage:
                        console.print(
                            f"  [yellow][Intervention] Skipping page: {page.url}[/yellow]"
                        )
                        skip_this_page = True
                    if not skip_this_page:
                        if self.monitor:
                            await self.monitor.emit_url_start(page.url, page_queue.qsize() + 1)
                        await self._attack_one_page(page, plans)
                        if self.monitor:
                            await self.monitor.emit_url_complete(page.url)
                except AbortScan:
                    _abort_event.set()
                    raise
                except Exception as exc:
                    console.print(f"  [yellow][Worker] Error on {page.url}: {exc}[/yellow]")
                finally:
                    # task-local Cookie は global self._cookies へ昇格させない（URL スコープ違いの
                    # Cookie が並行ページ/verification へ混線するため）。verification は URL 毎に
                    # browser jar から再スコープする（_phase_verify）。
                    # worker ごとに独立した BrowserContext を保持して cookie jar を隔離。
                    if cookie_token is not None:
                        _WORKER_COOKIES.reset(cookie_token)
                    if token_ctx is not None:
                        _WORKER_AUTH_TOKEN.reset(token_ctx)
                    if gate_held:
                        await flow_gate.release(exclusive)
                    _CURRENT_WORKER.reset(token)
                    await worker_pool.put(worker_browser)
                    page_queue.task_done()

        n_slots = 1 + len(extra_workers)
        tasks[:] = [asyncio.create_task(worker_loop()) for _ in range(n_slots)]
        try:
            # return_exceptions=True so one AbortScan doesn't cancel other tasks mid-page;
            # they will exit cleanly at the top-of-loop _abort_event check.
            results = await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            # Even if gather() propagates a cancellation, try to close every
            # worker so their browser contexts don't leak. Exceptions from one
            # worker must not prevent the next one from closing.
            for w in extra_workers:
                try:
                    self._worker_status_counts.update(
                        getattr(w.network, "status_counts", {}) or {}
                    )
                except Exception:
                    pass
                try:
                    await w.close()
                except Exception as _close_exc:
                    console.print(
                        f"  [yellow][Worker cleanup] close() failed: {_close_exc}[/yellow]"
                    )
                try:
                    coverage_workers.remove(w)
                except ValueError:
                    pass
            self._save_checkpoint()

        # Propagate AbortScan to the caller (_phase_attack → run)
        if _abort_event.is_set():
            raise AbortScan()

    # ── SQLi auth-bypass signal ───────────────────────────────────────────

    def signal_auth_bypass(self, login_url: str, payload: str, post_url: str) -> None:
        """
        Called by SQLiScanner when a payload successfully bypasses authentication.
        Records the bypass event and schedules a post-authentication re-crawl
        (executed after Phase 3 completes).
        """
        if not self.auth_bypass_detected:
            self.auth_bypass_detected = True
            self.auth_bypass_login_url = login_url
            self.auth_bypass_post_url = post_url
            console.print(
                f"\n  [bold red][SQLi Auth Bypass][/bold red] "
                f"Login bypassed at [cyan]{login_url}[/cyan] "
                f"with payload [yellow]{payload!r}[/yellow]\n"
                f"  Redirected to: [green]{post_url}[/green]\n"
                f"  → Post-authentication re-crawl scheduled for after Phase 3."
            )
            # Monitor notification is done lazily at async context (see _phase_crawl_postauth)

    # ── Crawl review (interactive pause between crawl and plan) ───────────

    async def _phase_crawl_review(self, pages: list) -> list:
        """
        Pause between crawl and plan phases so the operator can review the
        discovered pages on the screen-transition diagram (dashboard 巡回マップ),
        request a re-crawl, add manually-recorded URLs, or proceed to the attack
        phase.  Only an explicit "recrawl" command loops back to crawl; "continue"
        always proceeds (so the review never re-appears after the operator starts
        the scan).  Repeats until the operator clicks "continue" / "cancel" (or the
        review times out).
        """
        current = list(pages)
        # Track scenarios already merged so re-crawl loops do not duplicate them.
        applied_flow_sigs: set[str] = set()
        while True:
            actions = [f.get("action") or p.url for p in current for f in (p.forms or [])]
            names = self._review_names([p.url for p in current] + actions)
            pages_data = [
                {
                    "url": names[p.url],
                    "depth": p.depth,
                    "forms": len(p.forms or []),
                    "params": len(p.url_params or []),
                    # Rich detail for the manual scenario builder: form actions and
                    # their input fields so the operator can compose steps visually.
                    "param_names": list(p.url_params or []),
                    "form_details": [
                        {
                            "action": names[f.get("action") or p.url],
                            "method": (f.get("method") or "get"),
                            "fields": [
                                {
                                    "name": (inp.get("name") or inp.get("id") or ""),
                                    "type": (inp.get("type") or "text"),
                                }
                                for inp in (f.get("inputs") or [])
                                if (inp.get("name") or inp.get("id"))
                            ],
                        }
                        for f in (p.forms or [])
                    ],
                }
                for p in current
            ]
            console.print(
                f"\n  [bold cyan][Crawl Review][/bold cyan] "
                f"{len(current)} 画面を巡回しました。ダッシュボードで確認してください。"
            )
            await self.monitor.emit_status(
                f"巡回完了: {len(current)} 画面。ダッシュボードで確認してください。",
                "running",
            )
            await self.monitor.emit_crawl_review(pages_data)
            action = await self.monitor.wait_for_crawl_review()
            if phase_gate.authority(self.phase_owner) and not action.get("approved"):
                raise AbortScan(f"crawl confirmation denied ({action.get('reason_code') or 'approval_expired'})")
            command = (action.get("command") or "continue").lower()

            extra_urls = []
            for u in action.get("extra_urls") or []:
                if not isinstance(u, str) or not u.strip():
                    continue
                real = self._real_url(u.strip())
                if real is None:
                    console.print("  [yellow][Crawl Review] 伏字の URL は使えないため除外しました[/yellow]")
                elif real.startswith(("http://", "https://")):
                    extra_urls.append(real)
            # 追加URLは除外パターンに合致するものを除いてシードに登録
            extra_urls = [
                u for u in extra_urls
                if self._is_access_allowed_url(u) and not self._is_url_excluded(u)
            ]
            for eu in extra_urls:
                if eu not in self.visited_urls:
                    self.visited_urls.add(eu)

            manual_file = (action.get("manual_crawl_file") or "").strip()
            if manual_file:
                self.manual_crawl_path = manual_file

            # Manual attack scenarios composed in the dashboard builder. Merge any
            # newly-defined scenarios into the flows executed before each attack,
            # deduplicating so re-crawl iterations do not register them twice.
            for raw_flow in (action.get("flows") or []):
                try:
                    sig = json.dumps(raw_flow, sort_keys=True, ensure_ascii=False)
                except (TypeError, ValueError):
                    continue
                if sig in applied_flow_sigs:
                    continue
                applied_flow_sigs.add(sig)
                raw_flow = self._real_flow(raw_flow)
                if raw_flow is None:
                    console.print("  [yellow][Crawl Review] 伏字の URL を含むシナリオは追加しません[/yellow]")
                    continue
                try:
                    self.flows.append(ScanFlow.from_dict(raw_flow))
                    console.print(
                        f"  [cyan][Crawl Review][/cyan] 手動シナリオを追加: "
                        f"{raw_flow.get('name', 'scenario')} "
                        f"({len(raw_flow.get('steps') or [])} ステップ)"
                    )
                except Exception as exc:
                    console.print(f"  [yellow][Crawl Review] シナリオ取り込み失敗: {exc}[/yellow]")

            if _crawl_review_wants_recrawl(command):
                console.print(
                    f"  [cyan][Crawl Review][/cyan] 再巡回を実行 "
                    f"(+{len(extra_urls)} URL, manual={'on' if manual_file else 'off'})"
                )
                await self.monitor.emit_status("再巡回中...", "running")
                # Seed the new crawl with the user-supplied URLs so they are
                # actually visited even if the previous crawl already enqueued
                # the application root.
                prev_seed = list(self.seed_urls)
                if extra_urls:
                    self.seed_urls = list({*prev_seed, *extra_urls})
                try:
                    additional = await self._phase_crawl()
                finally:
                    self.seed_urls = prev_seed
                # Merge new pages, deduplicating by URL.
                seen = {p.url for p in current}
                for p in additional:
                    if p.url not in seen:
                        current.append(p)
                        seen.add(p.url)
                continue

            if command == "cancel":
                console.print("  [yellow][Crawl Review][/yellow] 操作者が検査を中断しました。")
                raise AbortScan("crawl review cancelled")

            return current

    async def _await_authority_cli_confirmation(
        self, *, kind: str, timeout: float | None = None,
        grant_remaining_seconds: float | None = None, session_remaining_seconds: float | None = None, input_fn=None,
    ) -> bool:
        """権限付き実行の CLI 確認待ち。EOF・中断・timeout は不承認（fail-closed）として確定する。"""
        import contextlib as _ctxlib
        import threading as _threading
        from wscan import phase_contract as pc
        import uuid as _uuid

        owner = phase_gate.engine_owner(self)
        if owner is None:
            return True
        await phase_gate.wait_resume(owner)
        conf = (
            owner.open_boundary_confirmation(pc.Phase.EXPLORE, grant_remaining_seconds=grant_remaining_seconds,
                                             session_remaining_seconds=session_remaining_seconds)
            if kind == "crawl_review" else
            owner.open_plan_confirmation(grant_remaining_seconds=grant_remaining_seconds,
                                         session_remaining_seconds=session_remaining_seconds)
        )
        if isinstance(conf, pc.Rejection):
            return False
        cap = float(pc.DEFAULT_CONFIRMATION_TIMEOUT_SECONDS)
        wait_sec = min(cap if timeout is None else min(cap, max(0.0, float(timeout))),
                       max(0.0, conf.expires_at_utc - time.time()))
        loop = asyncio.get_running_loop()
        done_ev = asyncio.Event()
        result_box: dict = {}
        timed_out = [False]
        def _read_stdin_line(prompt: str) -> str:
            # Python 3.12 では daemon thread が sys.stdin の BufferedReader ロックを握ったまま
            # 終了すると _enter_buffered_busy で SIGABRT する。OS の生 fd (os.read) で 1 byte ずつ
            # 読めば POSIX/Windows 共通で BufferedReader ロックを取らず安全に終了できる。
            import os as _os
            import sys as _sys
            try:
                fd = _sys.stdin.fileno()
            except Exception:
                return input(prompt)
            if prompt:
                with _ctxlib.suppress(Exception):
                    _sys.stdout.write(prompt)
                    _sys.stdout.flush()
            buf = bytearray()
            while not timed_out[0]:
                chunk = _os.read(fd, 1)
                if not chunk:
                    if not buf:
                        raise EOFError("stdin closed")
                    break
                if chunk == b"\n":
                    break
                if chunk != b"\r":
                    buf.extend(chunk)
            return buf.decode("utf-8", errors="replace")

        reader = input_fn or _read_stdin_line

        def _read_in_daemon() -> None:
            try:
                val = reader("  Confirm [y/N] → ")
                if not timed_out[0]:
                    result_box["answer"] = val
            except BaseException as exc:
                if not timed_out[0]:
                    result_box["exc"] = exc
            finally:
                with _ctxlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(done_ev.set)

        _threading.Thread(target=_read_in_daemon, name="wscan-cli-confirm", daemon=True).start()
        try:
            await asyncio.wait_for(done_ev.wait(), timeout=wait_sec)
        except asyncio.TimeoutError:
            timed_out[0] = True
            owner.expire_pending_confirmation(reason_code="approval_expired", force_timeout=True)
            return False
        if "exc" in result_box:
            owner.expire_pending_confirmation(reason_code="approval_expired", disconnected=True)
            return False
        answer = result_box.get("answer")
        approved = str(answer or "").strip().lower() in ("y", "yes")
        res, _ = owner.apply_operator_command(
            pc.ControlCommand(
                command_id=f"cli-{'confirm' if approved else 'refuse'}-{_uuid.uuid4().hex[:12]}",
                identity=owner.identity, expected_revision=owner.revision,
                kind=(pc.ControlCommandKind.CONFIRM_BOUNDARY if approved else pc.ControlCommandKind.REFUSE_BOUNDARY),
                phase_visit_id=owner.execution_state.phase_visit_id, confirmation_id=conf.confirmation_id,
            ),
            principal="cli_operator",
        )
        return approved and not isinstance(res, pc.Rejection)

    # ── Post-authentication re-crawl ──────────────────────────────────────

    @staticmethod
    def _postauth_seed_urls(landing_url: str, target_url: str, is_excluded=None) -> list[str]:
        """post-auth crawl の seed を末尾 slash **キー**で dedup しつつ、navigation 用に
        **元 URL を保持**して返す（純粋）。landing_url(rstrip 済) と target_url(生) が末尾 slash 差で
        別 seed になり root を二度 crawl する FLOW-002 を、キー dedup で防ぐ。ただし navigation URL は
        書き換えない（/app/ と /app が別リソースの slash-sensitive サーバを壊さない）。
        """
        seen: set = set()
        out: list[str] = []
        # target_url を先に（原 URL の末尾 slash を navigation で保つ）。dedup は
        # 末尾 slash 除去の**キー**でのみ行い、queue へは**元 URL** を返す（slash-sensitive な
        # サーバで navigation URL を書き換えない）。同一ページの二重 seed（root 二度 crawl）だけ防ぐ。
        for u in (target_url, landing_url):
            if not u:
                continue
            # 除外候補は key を消費させない（target が除外・landing が許可の同一 key で、
            # 許可 landing を取りこぼさない）。除外判定は caller の predicate を使う。
            if is_excluded is not None and is_excluded(u):
                continue
            key = u.rstrip("/")
            if key not in seen:
                seen.add(key)
                out.append(u)
        return out

    async def _phase_crawl_postauth(self) -> list:
        """
        Re-crawl the application with the authenticated session gained via SQL
        injection auth bypass.

        Key difference from the initial crawl: we re-visit ALL pages regardless of
        whether they were visited before authentication.  Pages that previously just
        returned the login redirect may now show actual authenticated content (forms,
        data) that must be scanned.

        Deduplication is only within this crawl pass (auth_visited), NOT against
        self.visited_urls.  A page whose content changed after authentication is
        treated as new and re-added to new_pages for attack.
        """
        console.print(Rule(
            "[bold red] Phase 3c  ·  Post-Auth Crawl (SQLi Bypass) [/bold red]",
            style="red"
        ))
        console.print(
            "  [bold red]Session obtained via SQL injection authentication bypass.[/bold red]\n"
            f"  Re-crawling authenticated surface from "
            f"[cyan]{self.target_url}[/cyan]  depth={self.depth}\n"
        )
        if self.monitor:
            await self.monitor.emit_status(
                "Post-auth crawl: re-crawling authenticated surface (SQLi bypass)", "running"
            )

        # Navigate to target URL with authenticated session to find the landing page
        # (e.g., target is /login but authenticated session redirects to /dashboard)
        landing_success = await self._browser.navigate(
            self.target_url, retries=self.navigation_retries
        )
        landing_url = self._browser.page.url.rstrip("/")
        if landing_success:
            self._note_coverage_origin(landing_url)
            # 成功したランディングを BFS ループ前に reached 計上する。ループ先頭の
            # abort でループ内 navigate に到達しなくても、実際に読めたページが部分
            # カバレッジから欠落しないようにする（reached を足すのは
            # unreached を減らすだけで偽警告を生まない安全側）。
            self.reached_urls.add(landing_url)

        # If we landed on the login page, session may have expired — try to re-login.
        # Unless the target itself is the login page (then staying on it is expected).
        if (
            self.relogin_on_expiry
            and self._browser.is_on_login_page(self.login_url)
            and not self._is_login_target_url(self.target_url)
        ):
            console.print("  [yellow][Post-Auth] Session appears expired — re-authenticating …[/yellow]")
            if self.login_url and self._browser.auth_user:
                ok = await self._auto_login(self._browser)
                if not ok:
                    assessment = getattr(self._browser, "last_login_assessment", None)
                    self.wave_errors.append("authentication_incomplete:" +
                                            (",".join(assessment.reasons) if assessment else "unknown"))
                if not ok:
                    console.print(
                        "  [red][Post-Auth] Re-authentication failed — cannot crawl authenticated surface.[/red]"
                    )
                    return []
                await self._sync_cookies_from_browser(self._browser)
                landing_url = self._browser.page.url.rstrip("/")
                self._note_coverage_origin(landing_url)
                # 再ログイン後のランディングも同様に reached 計上。
                self.reached_urls.add(landing_url)

        new_pages: list = []
        # auth_visited: only prevents re-queueing within THIS crawl (not against pre-auth crawl)
        auth_visited: set = set()
        queue: deque = deque()

        for seed in self._postauth_seed_urls(
            landing_url, self.target_url, is_excluded=self._is_url_excluded
        ):
            seed_key = seed.rstrip("/")
            if seed_key and seed_key not in auth_visited and not self._is_url_excluded(seed):
                auth_visited.add(seed_key)  # dedup はキー、navigation は元 URL
                queue.append((seed, 0, None))

        while queue:
            # 初回 crawl と同様、post-auth 再クロール中も停止(abort)/一時停止を尊重する。
            await self.controller.wait_if_paused_or_abort()

            url, depth, parent_url = queue.popleft()

            if self._is_url_excluded(url) or self._skip_signout_in_crawl(url):
                continue

            console.print(
                f"  [dim][Post-Auth][/dim] Crawling ({depth + 1}/{self.depth}): {url}"
            )
            if self.monitor:
                await self.monitor.emit_page_start(url)

            success = await self._browser.navigate(url, retries=self.navigation_retries)
            if not success:
                console.print(f"  [yellow]  ✘ could not load[/yellow]")
                self._record_unscannable_url(url)
                continue

            # Check actual URL after navigation (may redirect)
            actual_url = self._browser.page.url.rstrip("/")

            # If redirected to login, session expired mid-crawl — unless this URL
            # is the login page itself, which is a legitimate page to crawl.
            if (
                self._browser.is_on_login_page(self.login_url)
                and not self._is_login_target_url(url)
            ):
                console.print(
                    "  [yellow][Post-Auth] Redirected to login — session expired.[/yellow]"
                )
                self._record_unscannable_url(
                    url,
                    note="Redirected to login during post-auth crawl (session lost).",
                )
                break

            self._note_coverage_origin(actual_url)
            self.reached_urls.add(actual_url)
            # redirect で actual_url が queued url と違っても、queued url(visited_urls に登録済み)を
            # reached にして not-attempted 誤分類を防ぐ。
            self.reached_urls.add(url.rstrip("/"))
            try:
                html = await self._browser.page.content()
            except Exception:
                html = ""

            forms = await self._browser.find_forms()
            url_params = self._merge_url_params(await self._browser.get_url_params(), url)
            screenshot_b64 = await self._browser.screenshot_b64(
                f"Post-Auth Crawl: {actual_url}"
            )

            was_known = url in self.visited_urls or actual_url in self.visited_urls

            via = self._transition_via.get(actual_url.split("#")[0]) or \
                self._transition_via.get(url.split("#")[0])
            self.page_graph[actual_url] = {
                "parent": parent_url,
                "screenshot_b64": screenshot_b64,
                "depth": depth,
                "via": via,
            }
            # Mark as visited so the main scanner doesn't double-count
            self.visited_urls.add(actual_url)

            input_count = (
                sum(len(f.get("inputs", [])) for f in forms) + len(url_params)
            )
            self.page_graph[actual_url].update(
                {"forms": len(forms), "inputs": input_count, "params": len(url_params)}
            )
            label = "[dim](re-crawled with auth)[/dim]" if was_known else "[green][NEW][/green]"
            console.print(
                f"    {label} "
                f"forms: {len(forms)}  "
                f"url params: {len(url_params)}  "
                f"inputs: {input_count}"
            )

            # Always add to new_pages — authenticated content may differ completely
            # from what was seen pre-auth (login form vs real page content)
            new_pages.append(
                CrawledPage(url=actual_url, html=html, forms=forms,
                            url_params=url_params, depth=depth,
                            external_scripts=self._snapshot_external_scripts(html, actual_url))
            )

            # If actual_url differs from queued url (redirect), also mark in auth_visited
            if actual_url != url.rstrip("/") and actual_url not in auth_visited:
                auth_visited.add(actual_url)

            if self.monitor:
                await self.monitor.emit_page_graph_update(
                    url=actual_url,
                    parent=parent_url,
                    depth=depth,
                    forms=len(forms),
                    inputs=input_count,
                    params=len(url_params),
                    status="done",
                    via=via,
                    screenshot_b64=screenshot_b64,
                )

            # BFS: collect links from actual page
            if depth + 1 < self.depth:
                try:
                    link_entries = await self._browser.collect_links_rich(actual_url, same_domain=True)
                except Exception:
                    link_entries = []
                url_cap = max(200, self.depth * 50)
                for entry in link_entries:
                    link = entry["url"]
                    clean = link.split("#")[0].split("?")[0]
                    clean_key = clean.rstrip("/")
                    if len(auth_visited) >= url_cap:
                        break
                    if self._is_script_subresource(clean):
                        if (
                            not self._is_url_excluded(clean)
                            and clean not in new_pages[-1].external_scripts
                        ):
                            body = await self._fetch_script_subresource(clean)
                            if body:
                                new_pages[-1].external_scripts[clean] = body
                        continue
                    if (
                        clean_key not in auth_visited
                        and not self._is_url_excluded(clean)
                    ):
                        auth_visited.add(clean_key)  # dedup はキー、queue は元 URL（slash 保持）
                        # queued post-auth URL を scan-level state にも残し、abort 時に
                        # coverage が pending を unreached(not attempted)へ分類できるようにする
                        # （main crawl と同型）。
                        self.visited_urls.add(clean)
                        self._transition_via.setdefault(clean, {
                            "text": entry.get("text", ""),
                            "selector": entry.get("selector", ""),
                            "rect": entry.get("rect"),
                            "viewport": entry.get("viewport"),
                        })
                        queue.append((clean, depth + 1, actual_url))

        total_inputs = sum(
            sum(len(f.get("inputs", [])) for f in p.forms) + len(p.url_params)
            for p in new_pages
        )
        console.print(
            f"\n  [bold green]Post-Auth Crawl complete[/bold green]  "
            f"[cyan]{len(new_pages)}[/cyan] page(s) · "
            f"[cyan]{total_inputs}[/cyan] input(s) discovered\n"
        )
        return new_pages

    # ── Single-page attack (shared by serial and concurrent modes) ────────

    async def _ensure_authenticated(self, intended_url: str = "") -> bool:
        """
        Detect session expiry (redirect to login page) and re-authenticate.
        Called before attacking each page.  Returns True if session is valid
        (or if no auto-login is configured).

        When *intended_url* is the login page itself we are deliberately about to
        attack the login form, so a re-login (which would navigate away) is
        suppressed.
        """
        br = self.browser  # context-aware: returns worker in concurrent mode
        if not self.login_url and not br.auth_user:
            return True
        # --no-relogin（relogin_on_expiry=False）のときは、セッション失効を検知しても
        # 自動再ログインしない。利用者が保とうとした対象状態を勝手に変えないため、
        # 新フラグをこの既存パスでも尊重する。
        if not self.relogin_on_expiry:
            return True
        if self._is_login_target_url(intended_url):
            return True
        if br.is_on_login_page(self.login_url):
            console.print(
                "  [yellow][Auth] Session expired — re-authenticating...[/yellow]"
            )
            if self.monitor:
                await self.monitor.emit_status("Session expired — re-authenticating", "running")
            success = await self._auto_login(br)
            if not success:
                assessment = getattr(br, "last_login_assessment", None)
                self.wave_errors.append("authentication_incomplete:" +
                                        (",".join(assessment.reasons) if assessment else "unknown"))
            if success:
                console.print("  [green][Auth] Re-login successful.[/green]")
                await self._sync_cookies_from_browser(br)
            else:
                console.print("  [yellow][Auth] Re-login may have failed — continuing.[/yellow]")
            return success
        return True

    async def _scan_login_form_preauth(self) -> None:
        """Capture and attack the login form while still unauthenticated.

        Runs BEFORE auto-login. Apps that redirect authenticated users away from
        the login page would otherwise hide the form entirely, so the login form
        (reflected XSS in the username/error message, SQLi auth bypass, etc.)
        must be observed and tested in a logged-out context. Marks the login URL
        as visited so the authenticated crawl does not re-record post-login
        content under it.
        """
        if not (self.login_url and self._is_attack_target_url(self.login_url)):
            return
        login_seed = self.login_url.rstrip("/")
        if self._is_url_excluded(login_seed):
            return

        console.print(
            Rule(
                "[bold magenta] Pre-Auth · Login Form Inspection [/bold magenta]",
                style="magenta",
            )
        )
        console.print(
            f"  [dim]未認証コンテキストでログインフォームを検査:[/dim] {login_seed}"
        )

        if not await self._browser.navigate(login_seed, retries=self.navigation_retries):
            console.print("  [yellow]  ✘ ログインページを読み込めませんでした[/yellow]")
            self._record_unscannable_url(
                login_seed,
                note="Pre-auth login page load failed: "
                + self._navigation_failure_note(),
            )
            return

        try:
            landed_url = self._browser.page.url or login_seed
        except Exception:
            landed_url = login_seed
        # canonical redirect(bare→www 等)で netloc が変わっても、同一 host かつ同一 path なら
        # login target とみなす（path 不一致の別ページ redirect は form の有無で別途判定する）。
        def _same_canonical_login(a: str, b: str) -> bool:
            try:
                if canonical_host(a) != canonical_host(b):
                    return False
                from urllib.parse import urlsplit as _us
                return _us(a).path.rstrip("/") == _us(b).path.rstrip("/")
            except Exception:
                return False
        try:
            html = await self._browser.page.content()
        except Exception:
            html = ""
        forms = await self._browser.find_forms()
        url_params = self._merge_url_params(
            await self._browser.get_url_params(), login_seed
        )
        # reached: login target(canonical host+path)に着地した、または form/URL param が
        # 実際に見つかった(=このあと検査/攻撃する)なら path が違っても login ページは到達済み
        # （/login→/auth/login 等）。form 無しで別ページへ逸れた場合のみ未到達。
        if (
            self._is_login_target_url(landed_url)
            or _same_canonical_login(landed_url, login_seed)
            or forms
            or url_params
        ):
            self.reached_urls.add(login_seed)

        if not forms and not url_params:
            console.print(
                "  [dim]ログインページに入力フォームが見つかりませんでした。[/dim]"
            )
            return

        console.print(
            f"  [cyan]{len(forms)}[/cyan] form(s) · "
            f"[cyan]{len(url_params)}[/cyan] URL param(s) を検出"
        )
        page = CrawledPage(
            url=login_seed, html=html, forms=forms, url_params=url_params, depth=0,
            external_scripts=self._snapshot_external_scripts(html, login_seed),
        )
        self.page_graph.setdefault(
            login_seed, {"parent": None, "screenshot_b64": "", "depth": 0}
        )

        if phase_gate.engine_owner(self) is not None:
            # capture は Discover、送信を伴う検査の直前が最初の出口。
            from .phase_contract import BoundaryAction, Phase
            if self.phase_owner.execution_state.spec.end_phase == Phase.DISCOVER:
                return  # ここで区切りを渡すと終点に達し、ログインと巡回もせずに終わる。
            if (self.interactive_crawl_review or self.phase_owner.execution_state.spec.boundary_for(Phase.DISCOVER)
                    == BoundaryAction.CONFIRM):
                if self.monitor:
                    await self._phase_crawl_review([page])
                elif not await self._await_authority_cli_confirmation(kind="crawl_review"):
                    raise AbortScan("crawl confirmation denied")
            await self._record_phase("explore")

        # 認証前のログインフォーム検査。pre-attack flow（ログイン等）をここで走らせると
        # auto-login 前の pre-auth 検査を汚染するため無効化する。
        await self._attack_one_page(page, {}, run_pre_attack_flows=False)

        # Prevent the authenticated crawl/attack from re-visiting the login page
        # (which, on redirect-on-auth apps, would only capture post-login content).
        self.visited_urls.add(login_seed)

    def _match_pre_attack_flows(self, page: "CrawledPage") -> list:
        """このページを target とする pre-attack flow を **file 順に全て** 返す（無ければ空）。

        flow の最後の navigate step の URL がページ URL と一致するものを prerequisite とみなす。
        同一遷移先の flow が複数あっても取りこぼさず、呼び出し側が順次再生する。
        `_urls_same_page` 等価を使うので `/checkout` と `/checkout/`・fragment 差も同一視して選ぶ。
        """
        matched = []
        for flow in self.flows:
            if not flow.steps:
                continue
            last_nav = next(
                (s for s in reversed(flow.steps) if s.action == "navigate"), None
            )
            # 着地先検証と同じ比較器を使う：fragment 差（`#settings`）は
            # 同一ページ扱いで flow を選び、query 値差（`?next=/` と `?next=`）は別物として
            # 誤選択しない。生の rstrip("/") 比較だと fragment 付き flow を取りこぼす一方、
            # query 末尾スラッシュだけ違う別 target を同一視して誤った state 変更 flow を走らせうる。
            # record 時の初期 redirect 着地（landed_url）も照合する（実行はしないメタデータ）。
            if last_nav and (
                self._urls_same_page(last_nav.url, page.url)
                or (last_nav.landed_url and self._urls_same_page(last_nav.landed_url, page.url))
            ):
                matched.append(flow)
        return matched

    async def _refresh_page_after_flow(self, page: "CrawledPage") -> None:
        """成功した pre-attack flow の後、現在のページから form/url_param を採り直して page に union する。

        flow が新たに露出したフォーム/パラメータ（add-to-cart 後の checkout/coupon 等）を攻撃対象へ
        含める（再生前 crawl 時の stale な CrawledPage のまま攻撃すると新出フォームを検査しない）。既存の crawl フォームは失わず、新規のみ署名で重複排除して追加する。
        ベストエフォート（抽出失敗時は既存のまま）。
        """
        # flow 最終 action が非同期 DOM 更新（click→AJAX→coupon モーダル等）を起こす場合、
        # runner の domcontentloaded 待ちは document 既ロードで即返り、直後の find_forms が描画前に
        # 走って空 form を authoritative に採用し露出フォームを取りこぼす。ネットワークが静まるのを
        # 短く待ってからスナップショットする（bounded・失敗は無視）。
        try:
            await self.browser.page.wait_for_load_state("networkidle", timeout=5000)
        except Exception:
            pass
        try:
            # raise_on_error=True で「成功して空」と「抽出失敗」を区別する。find_forms は既定で
            # 例外を握り潰し [] を返すため、これが無いと transient 失敗で crawl form を消す。
            fresh_forms = await self.browser.find_forms(raise_on_error=True)  # 成功時は list（空もあり）
        except Exception:
            fresh_forms = None  # 抽出失敗（None で成功-空 [] と区別する）
        try:
            fresh_params = self._merge_url_params(
                await self.browser.get_url_params(), page.url
            )
        except Exception:
            fresh_params = []

        def _sig(f: dict):
            names = tuple(sorted(str(i.get("name", "")) for i in (f.get("inputs") or [])))
            return (str(f.get("action", "")), str(f.get("method", "") or "").lower(), names)

        if page.forms is None:
            page.forms = []
        # 抽出が **成功** したら fresh を正典にする。crawl 時に採った form の
        # DOM index は flow が form を削除/並べ替えると陳腐化し、stale な crawl-only form を
        # 後ろに残すと _attack_page がその index を fill_and_submit_form へ渡して別 form を掴む/
        # 署名変化で同一 live form を二重攻撃する。post-flow の現在ページ（_on_target 済み）から
        # 採り直した fresh がそのページの権威。抽出 **失敗時のみ** 既存を保持し到達性を落とさない。
        if fresh_forms is None:
            added = 0  # 抽出失敗: 既存 page.forms をそのまま維持
        else:
            prev_sigs = {_sig(f) for f in page.forms}
            added = sum(1 for f in fresh_forms if _sig(f) not in prev_sigs)
            page.forms = list(fresh_forms)
        if fresh_params:
            if page.url_params is None:
                page.url_params = []
            existing = set(page.url_params)
            for name in fresh_params:
                if name not in existing:
                    page.url_params.append(name)
                    existing.add(name)
        # flow が URL を変えずに inline/外部 JS を露出し得る。js_static は page.html /
        # page.external_scripts を見るため、HTML スナップショットも採り直す。
        # 相対 script の解決基点は **ブラウザの実 URL**（page.url は crawl 時の値で、末尾
        # スラッシュ等価な遷移先だと `/app` vs `/app/` がずれ `src="bundle.js"` を `/bundle.js`
        # と誤解決して external_scripts を空にする）。現在 URL が取れなければ page.url へ退避。
        self.browser._evidence_refresh_ok = False
        try:
            fresh_html = await self.browser.get_page_source()
            if fresh_html:
                try:
                    base_url = self.browser.page.url or page.url
                except Exception:
                    base_url = page.url
                self.browser._evidence_refresh_ok = True
                page.html = fresh_html
                page.external_scripts = self._snapshot_external_scripts(fresh_html, base_url)
        except Exception:
            pass
        # flow が入力（form/url_param）を露出したら「flow-exposed」marker を **page-level 検査より
        # 前に** 永続化する。field checkpoint が1つも書かれる前に中断されても、resume が本ページを
        # 「入力なし＝page-level のみ」と誤断して flow を捨て、露出フィールドを恒久的に取りこぼすのを
        # 防ぐ。sentinel 名なので _checkpoint_has_field_units には数えられない。
        if page.forms or page.url_params:
            self._checkpoint_mark_done(page.url, "(flow-exposed)", 0, "(flow-exposed)")
        if added:
            console.print(
                f"  [cyan][Flow] prerequisite exposed {added} new form(s) — scanning them too[/cyan]"
            )
        return None

    @staticmethod
    def _flow_fingerprint(flow) -> str:
        """flow 内容（steps）の fingerprint（純粋）。同名でも内容が変われば別物として扱う。"""
        import hashlib
        import json as _json
        payload = _json.dumps(flow.to_dict().get("steps", []), ensure_ascii=False, sort_keys=True)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

    def _checkpoint_mark_flow_ran(self, url: str, flow) -> None:
        """この URL で当該 flow（内容 fingerprint）が完走したことを永続化する。"""
        fp = self._flow_fingerprint(flow)
        self._checkpoint_mark_done(url, "(flow-ran)", 0, f"(flow-ran:{fp})")

    def _checkpoint_flow_ran(self, url: str, flow) -> bool:
        """当該 flow が過去 run でこの URL に対し完走済みか。resume で新規/変更された --flows を
        「完全 checkpoint 済み」として捨て、露出フォームを取りこぼすのを防ぐ。"""
        fp = self._flow_fingerprint(flow)
        return self._checkpoint_is_done(url, "(flow-ran)", 0, f"(flow-ran:{fp})")

    def _checkpoint_has_flow_exposed_marker(self, url: str) -> bool:
        """この URL で過去 run の flow が入力を露出した marker が checkpoint にあるか。

        flow-exposed だが field checkpoint 完了前に中断されたページを resume で skip しないための
        signal。field 単位が無くてもこの marker があれば flow を再生して露出入力を再構成する。
        """
        return self._checkpoint_is_done(url, "(flow-exposed)", 0, "(flow-exposed)")

    def _page_level_checks_pending(self, page: "CrawledPage") -> bool:
        """page-level 検査でこのページに未完了(=実際に probe する)単位が残るか。

        resume 時の pre-attack flow 再生要否を判定するための保守的な述語。実際に走る
        scanner だけを pending に数える：``scan_page_context`` は常時対象、``scan_page`` は
        ``may_run_page_scanner`` が許可する場合のみ（read-only profile で state 変更系が
        skip されるなら走らない＝pending でない）。API テンプレート専用は本ループでは走らない。
        checkpoint と純粋 gate のみで I/O 無し。``record_skip=False`` で観測ノートを二重記録しない。
        """
        for check_name, scanner in self.scanners.items():
            if check_name in _API_TEMPLATE_ONLY_CHECKS:
                continue
            has_page_impl = getattr(
                scanner, "HAS_PAGE_LEVEL", False
            ) or hasattr(scanner, "scan_page_context")
            if not has_page_impl:
                continue
            if not hasattr(scanner, "scan_page_context"):
                gate = getattr(scanner, "may_run_page_scanner", None)
                if callable(gate) and not gate(page.url, record_skip=False):
                    continue
            cp_url = _page_check_cp_url(check_name, page.url)
            if not self._checkpoint_is_done(cp_url, "(page)", 0, check_name):
                return True
        return False

    def _checkpoint_has_field_units(self, url: str) -> bool:
        """この URL に field/param 単位の完了記録があるか（checkpoint 参照のみ・純粋）。

        crawl スナップショットが入力ゼロでも、前回 run で pre-attack flow が露出したフォーム/
        パラメータを検査済みなら **本物の** field 単位が残る。resume の flow skip 判定で
        「入力なし＝page-level のみ」と誤断して flow を捨て、中断された field 検査を取りこぼす
        のを防ぐ signal。pending 単位は保存されないため、field 単位が1つでも
        あれば安全側に倒して flow を再生する（=残作業を再構成できる）。

        checkpoint sentinel（``(page)``＝page-level、``(api-template)``＝API テンプレート）は
        field_name が括弧付きの疑似名で、real な form/URL-param ではない。これらを field 単位と
        誤カウントすると、入力ゼロ・page 済みの resume ページで無関係な API 完了記録のせいで skip
        されず、状態変更 flow（add-to-cart 等）を無駄に再生して target 状態を汚す。
        括弧で囲まれた sentinel 名は除外し、実フィールド/パラメータ名だけを数える。
        """
        if not self.enable_checkpoint or self.checkpoint is None:
            return False
        from wscan.url_normalize import key_url
        target = key_url(url)
        for key in self.checkpoint.completed_units:
            parts = key.split("\x1f")
            if len(parts) < 2 or parts[0] != target:
                continue
            field = parts[1]
            # sentinel（"(page)"/"(api-template)" 等の括弧付き疑似名）は field 単位ではない。
            if field and not (field.startswith("(") and field.endswith(")")):
                return True
        return False

    @staticmethod
    def _urls_same_page(current: str, target: str) -> bool:
        """flow 選択・着地先検証用の URL 同一ページ判定（``url_scope.same_page`` へ委譲）。

        route fragment 保持・query 厳密一致の規則は url_scope 側の docstring を正典とする。
        flow 再生（flow_runner・flow_recorder）の via_click fallback 判定と同じ比較器を共有する。
        """
        return url_scope.same_page(current, target)

    async def _attack_one_page(self, page: CrawledPage, plans: dict, *, run_pre_attack_flows: bool = True):
        """
        Run all checks on a single crawled page.
        Uses ``self.browser`` which transparently returns the worker's browser
        when called from inside a concurrent worker task.
        """
        self._profile(
            f"attack page START: {page.url} "
            f"(forms={len(page.forms)} params={len(page.url_params)})"
        )
        # ── セッション失効チェック（全検査の前に一度）────────────────────
        # 長時間スキャンでセッションが切れると以降が全てログイン画面/401 に化け、
        # 検出力が静かにゼロになる。ページ単位検査（graphql/cache/proto/mass 等）も
        # 失効レスポンスに当ててしまわないよう、page-level・field 双方の前に実行する。
        # 失効チェック/pre-attack flow の準備 navigate が stored-XSS sink を読んで 4+ dialog を
        # 発火し全 dismiss 成功すると、page-level の baseline は準備後に取るため delta 0＝flood 未検知になる。
        # 準備区間をここから bracket し、page-level 検査の前に回復する（正常時 fired<=3 で不変）。
        _dlg_prep = getattr(self.browser, "dialog_total", 0)
        await self._maybe_relogin_for_page(page.url)
        # 再ログインが起きなくても、この page.url 宛に送られる Cookie を self.cookies へ
        # 同期する。domain/path フィルタにより target_url 同期では Path=/admin の
        # セッション Cookie が落ちるため、graphql/cache/proto の httpx 検査が認証 Cookie
        # 無しで /admin を叩かないよう、ページ毎にそのパス宛 Cookie を採り直す。
        # 並列(--concurrency>1)でも安全：worker task 内では _sync_cookies_from_browser が
        # task-local な ContextVar へ書き（_store_synced_cookies）、共有 self.cookies を
        # 書き換えず別 worker を汚染しない。直列時は従来どおり self.cookies を更新する。
        try:
            await self._sync_cookies_from_browser(self.browser, for_url=page.url)
        except Exception:
            pass

        # ── Pre-attack flow は page-level 検査より前に実行する──
        # ログイン/セットアップ flow が失敗したまま page-level（graphql/cache/proto 等）や
        # field を検査すると、未認証ページを "tested" として checkpoint し誤結果を生む。
        # 失敗時は coverage gap を記録し、以降の全検査を skip する。
        # ただし認証前のログインフォーム検査（_scan_login_form_preauth）から呼ばれた場合は、
        # auto-login 前の pre-auth 検査を汚染しないよう flow を実行しない。
        from .browser_evidence import emit, snapshot, network_scope
        from .probe_ledger import sha256_hex, body_length
        if self.browser is not None:
            self.browser._evidence_refresh_ok = True
        _evidence_parent = emit(self.browser, "page_source", input_hash=sha256_hex(getattr(page, "html", "")),
                                input_length=body_length(getattr(page, "html", "")),
                                complete=bool(getattr(page, "html", "")))
        matched_flows = self._match_pre_attack_flows(page) if run_pre_attack_flows else []
        # 再開時、フォーム/URLパラメータの無いページで page-level 単位が全て checkpoint 済みなら
        # pre-attack flow を再生しない。state 変更を伴う前提 flow（add-to-cart 等）を
        # 「残 probe 0」で再実行し、アプリ操作を無駄に繰り返す/状態を汚すのを防ぐ。安全側限定：入力の
        # 無いページは page-level 検査だけが走り field/adaptive/multi-param 単位を持たないため「残作業
        # なし」を厳密に判定できる。入力のあるページは従来どおり再生する（field/adaptive 単位の厳密
        # 列挙は取りこぼし時に必要な flow を誤 skip＝偽陰性を生むため行わない）。
        if (matched_flows and not page.forms and not page.url_params
                and not self._page_level_checks_pending(page)
                and not self._checkpoint_has_field_units(page.url)
                and not self._checkpoint_has_flow_exposed_marker(page.url)
                and all(self._checkpoint_flow_ran(page.url, f) for f in matched_flows)):
            # crawl スナップショットが入力ゼロでも、前回 flow が露出した入力を検査した痕跡
            # （field 単位）があれば skip しない：refresh が入力を再露出し、中断された field
            # 検査を再開できるようにする。field 単位が無ければ従来どおり
            # state 変更 flow の無駄な再実行を避ける。
            console.print(
                f"  [dim][Flow] Skip pre-attack flow (page fully checkpointed): "
                f"{escape(matched_flows[0].name)} @ {escape(page.url)}[/dim]"
            )
            # The checkpoint marker is execution history, never proof of prerequisite evidence.
            emit(self.browser, "flow_resume", parent_id=_evidence_parent, outcome="skipped")
            _evidence_parent = ""
            matched_flows = []
        if matched_flows:
            # 同一遷移先に一致する flow を **file 順に全て順次再生** する（1つでも失敗したら
            # そのページの検査を skip）。以前は最初の1つしか再生せず残りを黙って無視していた。
            for matched_flow in matched_flows:
                _flow_id = emit(self.browser, "flow", parent_id=_evidence_parent,
                                input_hash=sha256_hex(self._flow_fingerprint(matched_flow)),
                                total=len(matched_flow.steps))
                _flow_tail = _flow_id
                def _record_flow_step(index, total, outcome):
                    nonlocal _flow_tail
                    if outcome == "started":
                        _flow_tail = emit(self.browser, "flow_action", parent_id=_flow_tail,
                                          flow_id=_flow_id or "", index=index, total=total)
                        return network_scope(self.browser, _flow_tail, check="browser_flow", role="discover")
                    _flow_tail = emit(self.browser, "flow_step", parent_id=_flow_tail,
                                      flow_id=_flow_id or "", index=index, total=total,
                                      outcome=outcome, complete=outcome in {"matched", "no_match"})
                # scope 外/除外 URL への navigate を含む flow は実行しない。最終遷移が target へ
                # 戻っても、記録された flow が中間 navigate で scope 設定を迂回して未認可の外部/
                # 除外アプリを訪問・操作しうる。access_urls（login 等の訪問許可）は
                # _is_access_allowed_url が許すため auth flow は通る。
                _bad_nav = next(
                    (
                        s.url for s in matched_flow.steps
                        if s.action == "navigate" and s.url
                        and (
                            not self._is_access_allowed_url(s.url)
                            or self._is_url_excluded(s.url)
                        )
                    ),
                    None,
                )
                if _bad_nav:
                    emit(self.browser, "flow_end", parent_id=_flow_id, flow_id=_flow_id or "", outcome="blocked")
                    console.print(
                        f"  [yellow][Flow] Skip '{escape(matched_flow.name)}': "
                        f"navigate to out-of-scope/excluded URL {_bad_nav} — "
                        f"skipping checks on {page.url}[/yellow]"
                    )
                    self._record_unscannable_url(
                        page.url,
                        note=(
                            f"Pre-attack flow '{matched_flow.name}' navigates to an "
                            "out-of-scope or excluded URL; refused to run for scope safety"
                        ),
                    )
                    return
                console.print(
                    f"\n  [cyan][Flow] Pre-attack flow:[/cyan] {escape(matched_flow.name)}"
                )
                # navigate の実着地（redirect 追従後）も scope 検証する（静的 step 検査の補完）。
                _flow_scope_ok = lambda u: (
                    self._is_access_allowed_url(u) and not self._is_url_excluded(u)
                )
                if not await FlowRunner(self.browser, scope_check=_flow_scope_ok, recorder=_record_flow_step, engine=self).run(matched_flow):
                    emit(self.browser, "flow_end", parent_id=_flow_tail, flow_id=_flow_id or "", outcome="unexecutable")
                    console.print(
                        f"  [yellow][Flow] Pre-attack flow failed: {escape(matched_flow.name)} — "
                        f"skipping all checks on {page.url}[/yellow]"
                    )
                    self._record_unscannable_url(
                        page.url,
                        note=(
                            f"Pre-attack flow '{matched_flow.name}' failed: a prerequisite "
                            "step could not complete (e.g. missing field/selector)"
                        ),
                    )
                    return
                _evidence_parent = emit(self.browser, "flow_end", parent_id=_flow_tail,
                                        flow_id=_flow_id or "", outcome="no_match", complete=True)
            # flow の最終遷移が login/error ページへ redirect（200）されると navigate は True でも
            # target に居ない。page-level 検査の前に着地先 URL を検証し、復帰できなければ未認証/
            # 誤ページを "tested" と誤記録しないよう記録して skip する。
            # 比較は fragment を無視する：`page.url#settings` 等の同一文書内の tab 遷移を
            # 「target から離脱」と誤判定して flow が用意した状態を破棄しないため。
            def _on_target() -> bool:
                try:
                    cur = self.browser.page.url
                except Exception:
                    return False
                return self._urls_same_page(cur, page.url)

            if not _on_target():
                recovered = await self.browser.navigate(
                    page.url, retries=self.navigation_retries
                )
                if not recovered or not _on_target():
                    try:
                        landed = self.browser.page.url or "?"
                    except Exception:
                        landed = "?"
                    console.print(
                        f"  [yellow][Flow] Pre-attack flow did not reach {page.url} "
                        f"(landed on {landed}) — skipping[/yellow]"
                    )
                    self._record_unscannable_url(
                        page.url,
                        note=(
                            f"Pre-attack flow '{matched_flow.name}' did not reach the target "
                            "page (redirected to login/error or navigation failed)"
                        ),
                    )
                    return
            # 完走記録は**着地先を検証できた後**にだけ書く。step 成功直後に書くと、login へ redirect
            # された flow も「完走済み」となり、次の resume で恒久的に skip される。
            for _ran_flow in matched_flows:
                self._checkpoint_mark_flow_ran(page.url, _ran_flow)
            # 成功した flow はセッション Cookie を発行/更新し得る。HTTP scanner は browser jar
            # ではなく engine.cookies（auth_headers）から Cookie ヘッダを得るため、flow 後に
            # 採り直して乖離を防ぐ（さもないと page-level が空/失効 Cookie で protected を叩く）。
            # 並列(--concurrency>1)でも安全：worker task 内では task-local な
            # ContextVar に閉じ（_store_synced_cookies）、この worker の HTTP scanner にだけ
            # flow 発行 Cookie が載る。別 worker は自分の baseline/flow Cookie を保つ。
            try:
                await self._sync_cookies_from_browser(self.browser, for_url=page.url)
            except Exception:
                pass
            # 前提 flow が checkout/coupon 等のフォームや URL パラメータを新たに露出し得る。
            # 再生前に採取した CrawledPage のまま攻撃すると新出フォームを検査しないため、
            # 攻撃対象を決める前に現在のページから form/url_param を採り直す。
            await self._refresh_page_after_flow(page)

        # 準備区間（失効チェック/flow）の flood/wedge を page-level 検査の前に回復する。復旧失敗・
        # 再生成後に target へ戻れなければ全検査を未 checkpoint のまま止める（resume で回収）。
        await self._recover_if_dialog_flood(_dlg_prep)
        if not await self._recovered_page_healthy(page):
            self._save_checkpoint()
            return

        snapshot(self.browser, page, _evidence_parent)

        # ── Page-level checks (header inspection, clickjacking, session, etc.) ──
        # 入力の無い stored-XSS 観測ページは scan_page 中に alert flood/wedge しうる。
        # ここで dialog_total を控え、page-level 区間末で回復して field 攻撃へ劣化を持ち越さない。
        # 準備回復の復帰 navigate 分を数え直さないよう、回復・復帰の後で取る。
        _dlg_pagelevel = getattr(self.browser, "dialog_total", 0)
        for check_name, scanner in self.scanners.items():
            # API テンプレート専用スキャナ（mass_assignment）はここで動かさない。
            # body-operation の URL は crawl キューにも入るため、GET 可能なら本ループと
            # _run_api_template_checks の両方で状態変更系プローブを二重送信し、resume も
            # 重複する。これらは checkpoint を刻む _run_api_template_checks に一本化する。
            if check_name in _API_TEMPLATE_ONLY_CHECKS:
                continue
            has_page_impl = getattr(
                scanner, "HAS_PAGE_LEVEL", False
            ) or hasattr(scanner, "scan_page_context")
            if not has_page_impl:
                continue
            # 既知の制約: HAS_PAGE_LEVEL=True でも、GET-only spec の
            # mass_assignment や、host/origin 単位で 1 回だけ走る request_smuggling/graphql の
            # ように、当該ページで実際にはプローブを送らず no-op になる場合がある。その際も
            # "tested" 行を1件記録するため attempts が上振れしうる（page-level 実行を per-page で
            # 数える設計の副作用）。堅牢化には各スキャナが「実際に work したか」を報告する仕組みが
            # 要り、~21 スキャナ横断＋並行実行下では比例しない。findings_total は all_findings が
            # 権威ソースで影響を受けない。attempts の page-level 分は自己制御スキャナで上限寄りに
            # なりうる点に留意する。
            # 再開: 済みの page-level 単位 (url,"(page)",check) は飛ばす。intrusive な
            # page-level プローブ（proto の JSON POST、graphql コスト探索）を resume で
            # 再送しないため。exact URL で刻む（origin だと別 URL を取りこぼす）。
            cp_url = _page_check_cp_url(check_name, page.url)
            if self._checkpoint_is_done(cp_url, "(page)", 0, check_name):
                continue
            phase_gate.begin_step(self)
            page_errored = False
            # この scanner 実行中に wedge したか（recover と同じ判定。正常時は False で分岐しない）。
            _dlg_scanner = getattr(self.browser, "dialog_total", 0)
            page_wedged = False
            _WRITE_SKIPPED.set(False)
            # scan_page の前に既存の sticky wedge（前段 navigation/flow の dismissal 失敗）を解消する。
            # blocked page で無有界 page.content() を掴むと post-scan 復旧に到達できない。sticky でない
            # 通常時はこの分岐に入らない。
            if getattr(self.browser, "dialog_dismiss_failed", False):
                _dlg_pagelevel = await self._recover_if_dialog_flood(_dlg_scanner)
                if not await self._recovered_page_healthy(page):
                    self._save_checkpoint()
                    return
            try:
                if hasattr(scanner, "scan_page_context"):
                    from .checkpoint import unit_key
                    with ScanEngine._evidence_scope(self, unit_key(cp_url, "(page)", 0, check_name), check_name,
                                                    rules=("js_static_snapshot",) if check_name == "js_static" else (),
                                                    url=page.url):
                        page_findings = await scanner.scan_page_context(page)
                else:
                    _page_gate = getattr(scanner, "may_run_page_scanner", None)
                    if callable(_page_gate) and not _page_gate(page.url):
                        if check_name in {"graphql", "websocket"}:
                            from .checkpoint import unit_key
                            with ScanEngine._evidence_scope(self, unit_key(cp_url, "(page)", 0, check_name),
                                                           check_name, rules=scanner.PASSIVE_RULES, url=page.url):
                                scanner.record_evidence_skip(page.url)
                        continue
                    from .checkpoint import unit_key
                    rules = (("cors_wildcard_credentials", "cors_origin_reflection") if check_name == "cors"
                             else getattr(scanner, "PASSIVE_RULES", ()))
                    with ScanEngine._evidence_scope(self, unit_key(cp_url, "(page)", 0, check_name), check_name, rules=rules, url=page.url):
                        page_findings = await scanner.scan_page(page.url)
                page_findings = page_findings or []
                for f in page_findings:
                    self._record_finding(f, source="page-level")
                page_wedged = self._dialog_wedged_since(_dlg_scanner)
                self._record_scan_matrix(
                    url=page.url,
                    field_name="(page)",
                    check_name=check_name,
                    # wedge 中の空結果は blocked read の可能性があり「tested」にしない
                    # （finding は陽性証拠なので残す）。
                    status=(
                        "finding" if page_findings
                        else "error" if page_wedged
                        else "skipped" if _WRITE_SKIPPED.get() else "tested"
                    ),
                    location="page-level",
                    severity=_top_severity(page_findings),
                    finding_count=len(page_findings),
                    note=("page-level scan ran on a dialog-wedged page" if page_wedged
                          else "利用者が飛ばした操作には送っていない" if _WRITE_SKIPPED.get() else ""),
                )
                self._record_external_script_scan_matrix(
                    page, check_name, page_findings, page_wedged=page_wedged,
                )
            except Exception as e:
                page_errored = True
                page_wedged = self._dialog_wedged_since(_dlg_scanner)
                # 例外前に得ていた partial finding の副作用（通知/監視 emit 等）を回す。
                # record_finding で all_findings には既登録だが、engine 側の _record_finding を
                # 通さないと webhook 等が走らない。dedup 済みなので二重にならない。
                for _pf in (getattr(e, "findings", None) or []):
                    self._record_finding(_pf, source="page-level")
                console.print(f"  [yellow]Page-level ({check_name}): {e}[/yellow]")
                # 実行途中で例外（probe timeout 等）＝劣化した実行。field-level と同様に
                # error 行を残し、coverage の attempts/by_status から消えないようにする。
                self._record_scan_matrix(
                    url=page.url,
                    field_name="(page)",
                    check_name=check_name,
                    status="error",
                    location="page-level",
                    note=f"page-level scan raised: {type(e).__name__}: {e}",
                )
                self._record_external_script_scan_matrix(
                    page, check_name, [], page_wedged=page_wedged,
                    error_note=f"page-level scan raised: {type(e).__name__}: {e}",
                )
            if not page_errored and not page_wedged and not _WRITE_SKIPPED.get():
                self._checkpoint_mark_done(cp_url, "(page)", 0, check_name)
            if page_wedged:
                # wedge した scanner は checkpoint 完了化せず（resume で再実行。finding は dedup 済み）、
                # 後続 scanner が blocked page を掴んで空 tested になる前にここで復旧する。
                # 復旧後は since 基準を進め、区間末の復旧が累積 dialog_total を再カウントして
                # 健全 page を二重再生成するのを避ける。
                _dlg_pagelevel = await self._recover_if_dialog_flood(_dlg_scanner)
                if not await self._recovered_page_healthy(page):
                    self._save_checkpoint()
                    return  # 残 scanner は未 checkpoint＝resume 回収
        # page-level のみのページ（フォーム/URLパラメータ無し）でも進捗を永続化する。
        self._save_checkpoint()

        # page-level(scan_page) 区間の flood/wedge をここで回復する。入力の無い
        # stored-XSS 観測ページは直後に早期 return するため、field 攻撃前の回復には到達しない。
        # 早期 return より前・後続の再認証/flow navigate より前に回復し、wedge を持ち越さない。
        await self._recover_if_dialog_flood(_dlg_pagelevel)
        if self._page_recovery_failed(page.url):
            return  # wedge page のまま field 攻撃しない（未攻撃 field は未完のまま resume で回収）

        if not page.forms and not page.url_params:
            return

        # 前提 flow は page-level 検査の前に実行・成否判定済み（上参照）。ここでは attack の
        # ため browser が target ページに居ることを確認し、ずれていれば復帰する。
        # matched_flows は常に定義済み（空リスト可）。flow を1本でも再生したときだけ確認する
        # （単数 matched_flow は _match_pre_attack_flows へのリネームで廃止）。
        # attack-phase の入口 navigate（flow 復帰 / 再認証+goto）が stored-XSS sink を読んで 4+ dialog を
        # 発火し全 dismiss 成功すると dialog_dismiss_failed は立たず、以降の baseline は navigate 後に
        # 取るため delta 0＝flood 未検知になる。入口をここで bracket する（正常時 fired<=3 で不変）。
        _dlg_entry = getattr(self.browser, "dialog_total", 0)
        if matched_flows:
            # Verify the browser ended on the intended target page.
            # A failed step in the flow may leave the browser on the wrong URL.
            try:
                # fragment 差（#settings 等）は同一ページ扱いで再navしない（flowが用意した
                # tab/状態を破棄しない）。真に別ページ（path/query差）のときのみ復帰する。
                if not self._urls_same_page(self.browser.page.url, page.url):
                    console.print(
                        f"  [yellow][Flow] Ended on {self.browser.page.url}, "
                        f"re-navigating to {page.url}[/yellow]"
                    )
                    if not await self.browser.navigate(page.url, retries=self.navigation_retries) \
                            or not self._urls_same_page(self.browser.page.url, page.url):
                        self._record_unscannable_url(
                            page.url,
                            note="Pre-attack flow ended on a different URL and re-navigation failed: "
                            + self._navigation_failure_note(),
                        )
                        return
            except Exception:
                if not await self.browser.navigate(page.url, retries=self.navigation_retries):
                    self._record_unscannable_url(
                        page.url,
                        note="Pre-attack flow recovery navigation failed: "
                        + self._navigation_failure_note(),
                    )
                    return
        else:
            # ── Re-authenticate if session expired ───────────────────────
            await self._ensure_authenticated(page.url)
            # Navigate back to page for form interaction (skip for SPA API GET endpoints with synced token)
            is_spa_api = (
                getattr(page, "source", "") == "spa"
                or page.url in getattr(self, "_spa_harvested_urls", ())
            )
            synced_token = _effective_synced_token(self)
            from . import session_guard
            should_skip_nav = (
                is_spa_api
                and not page.forms
                and session_guard.should_route_to_api_get(
                    url=page.url,
                    source=getattr(page, "source", ""),
                    synced_token=synced_token,
                    engine=self,
                )
            )
            if not should_skip_nav:
                success = await self.browser.navigate(page.url, retries=self.navigation_retries)
                if not success:
                    self._record_unscannable_url(
                        page.url,
                        note="Attack phase could not load page: " + self._navigation_failure_note(),
                    )
                    return

        await self._recover_if_dialog_flood(_dlg_entry)
        if not await self._recovered_page_healthy(page):
            self._save_checkpoint()
            return

        # CTF: re-check page after navigating (dynamic content may differ from crawl)
        if self.flag_finder:
            try:
                attack_html = await self.browser.page.content()
                self._check_page_for_flags(attack_html, page.url)
            except Exception:
                pass

        console.print(f"\n  [bold]Attacking:[/bold] {page.url}")
        plan = plans.get(page.url)

        # Phase 3a + 3b: individual field scan + adaptive AI
        self.browser._recovery_failed = False  # 前ページの stale 値を持ち込まない
        await self._attack_page(page, plan)
        if getattr(self.browser, "_recovery_failed", False):
            return  # _attack_page 内で復旧失敗済み（記録済み）。wedge page で multi-param しない

        # Phase 3d: multi-parameter simultaneous injection
        # 組合せ毎に _phase_multi_param 内で回復する（P2-E: phase 末の外側回復は累積 dialog_total を
        # 再カウントして回復済みの健全 page を二重に再生成するため削除）。
        await self._phase_multi_param(page, plan)

    async def _attack_page(self, page: CrawledPage, plan: Optional[PageAttackPlan]):
        """Run all scanners on all fields of a single page."""
        # 除外URLが page.url の場合は丸ごとスキップ（防御的: 通常は crawl で
        # 弾かれるが、HAR/手動巡回/シードから直接到達した場合への保険）
        if self._is_url_excluded(page.url):
            console.print(
                f"  [dim yellow]Skip (excluded URL):[/dim yellow] {page.url}"
            )
            return
        all_forms = page.forms[:self.max_forms]

        # ── Registration form exclusion ───────────────────────────────
        if self.skip_registration:
            # Also skip the whole page if its URL looks like a registration page
            if self._is_registration_url(page.url):
                console.print(
                    f"  [dim yellow]Skip (registration page):[/dim yellow] {page.url}"
                )
                return
            forms = []
            for form in all_forms:
                if self._is_registration_form(form):
                    action_hint = urlparse(form.get("action", "")).path or page.url
                    console.print(
                        f"  [dim yellow]Skip (registration form):[/dim yellow] "
                        f"action={action_hint}"
                    )
                else:
                    forms.append(form)
        else:
            forms = all_forms

        # ── Exclude forms whose action URL matches exclude_urls ───────
        # action="/logout" 等の破壊系エンドポイントを攻撃しないための保険。
        if self.exclude_urls:
            kept = []
            for form in forms:
                action_url = self._form_action_url(form, page.url)
                if self._is_url_excluded(action_url):
                    console.print(
                        f"  [dim yellow]Skip (excluded action):[/dim yellow] {action_url}"
                    )
                    continue
                kept.append(form)
            forms = kept

        # Build ordered field list
        from wscan.token_lifecycle import is_token_field_name

        field_queue: list = []
        for fi, form in enumerate(forms):
            dom_idx = form.get("index", fi)
            form_token_names = tuple(
                str(inp.get("name"))
                for inp in form.get("inputs", [])
                if inp.get("name") and is_token_field_name(str(inp.get("name")))
            )
            for inp in form.get("inputs", []):
                field = dict(inp)
                field["_form_method"] = form.get("method") or "GET"
                field["_form_action"] = form.get("action") or page.url
                field["_form_labels"] = form.get("labels") or ""
                field["_form_tokens"] = form_token_names
                field["_form_fields"] = tuple(
                    (str(item.get("name")), str(item.get("value", "")))
                    for item in form.get("inputs", []) if item.get("name")
                )
                field["_user_skipped"] = ScanEngine._form_field_skipped(
                    self, page.url, page.forms, form, field.get("name", ""))
                field_queue.append((fi, dom_idx, field, False))
        page_source = getattr(page, "source", "crawl")
        for param in page.url_params:
            field_queue.append((0, 0, {"name": param, "type": "text", "_source": page_source}, True))

        # Sort by risk score from the plan
        if plan:
            def _sort_key(item):
                fi, _dom, inp, is_url = item
                fp = plan.get_field_plan(inp.get("name", ""), fi, is_url)
                return -(fp.risk_score if fp else 5)
            field_queue.sort(key=_sort_key)

        skipped = sum(
            1 for _, _, inp, _ in field_queue
            if inp.get("name", "").lower() in self.exclude_fields
        )
        console.print(
            f"  [cyan]{len(forms)}[/cyan] form(s) · "
            f"[cyan]{len(page.url_params)}[/cyan] URL param(s)"
            + (f" · [yellow]{skipped} excluded[/yellow]" if skipped else "")
        )
        # NOTE: total_fields is incremented inside the scanned_forms lock below,
        # so it only counts fields that are actually going to be scanned.
        # This prevents overcounting when multiple concurrent workers process
        # pages with overlapping URL params.

        for fi, dom, field, is_url_param in field_queue:
            field_name = field.get("name", f"field_{fi}")
            self._profile(f"  field: {field_name} @ {page.url}")
            if field["_user_skipped"] if "_user_skipped" in field else ScanEngine._is_user_skipped(
                self, ("url_param", _skip_url_key(page.url), field_name)
            ):
                ScanEngine._note_user_skip(
                    self, page.url, field_name,
                    "url_param" if is_url_param else "form", -1 if is_url_param else dom,
                )
                continue
            key = (f"{page.url}||url_param||{field_name}" if is_url_param
                   else f"{page.url}||{fi}||{field_name}")
            # Guard scanned_forms with a lock so concurrent workers don't
            # both pick up the same field simultaneously.
            async with self._scanned_forms_lock:
                if key in self.scanned_forms:
                    continue
                self.scanned_forms.add(key)
                self.total_fields += 1  # Only count fields we'll actually scan

            if field_name.lower() in self.exclude_fields:
                console.print(f"  [dim]Skip excluded: {field_name}[/dim]")
                continue

            # Intervention checkpoint — allows skip-field / skip-page / abort
            try:
                await self.controller.checkpoint()
            except SkipField:
                console.print(f"  [yellow][Intervention] Skipping field: {field_name}[/yellow]")
                continue
            except SkipPage:
                console.print(f"  [yellow][Intervention] Skipping rest of page: {page.url}[/yellow]")
                return
            # AbortScan propagates up

            field_plan = plan.get_field_plan(field_name, fi, is_url_param) if plan else None
            # 回復判定は field 毎の dialog_total スナップショットで行う。ループ末に
            # 1 度だけだと、早い field の flood/wedge した page で後続 field の navigate/submit が
            # timeout/未送達になり見逃す。各 field 走査の直後（restore navigate の前）に回復する。
            _dlg_field = getattr(self.browser, "dialog_total", 0)
            try:
                await self._scan_field(
                    page.url,
                    fi,
                    field,
                    is_url_param,
                    field_plan,
                    dom_index=dom,
                    crawl_html=page.html,
                    external_scripts=page.external_scripts,
                )
            except (AbortScan, SkipPage):
                raise
            except Exception as e:
                console.print(f"  [dim red]Field scan error ({field_name}): {e}[/dim red]")
                # 例外途中で flood/wedge していても次 field へ持ち越さない。
                await self._recover_if_dialog_flood(_dlg_field)
                # 復旧失敗・recreate 後 navigate 失敗・着地 off-target なら残 field を未走査で止める。
                if not await self._recovered_page_healthy(page):
                    return
                continue

            # restore navigate は wedge した page に対しては hang/失敗するため、その前に回復する。
            await self._recover_if_dialog_flood(_dlg_field)
            if self._page_recovery_failed(page.url):
                return  # 残 field は未走査＝未完（checkpoint 完了化しない）

            # recreate 後の page は blank。carrier 問わず target へ戻す（url_param 後の form field が
            # navigate 無しの SQLi baseline を blank page で取って失敗するのを防ぐ）。非 recreate の
            # url_param は従来どおり navigate しない。
            if not is_url_param or getattr(self.browser, "_page_recreated", False):
                # restore navigate 自体が stored-XSS listing で再 flood/wedge しうる。
                # 直前の baseline から回復すると次 field が degraded page で走る（次 field の baseline は
                # 走査直前ではなく _scan_field 呼び出し前に取るため、restore の劣化を検知できない）。
                # restore の直前で baseline を取り直し、restore 後にも回復して次 field を健全 page で走らせる。
                _was_recreated = getattr(self.browser, "_page_recreated", False)
                _dlg_restore = getattr(self.browser, "dialog_total", 0)
                _restored = await ScanEngine._restore_page_evidence(self, page)
                if not _restored:
                    self._record_unscannable_url(
                        page.url,
                        field_name=field_name,
                        note="Could not restore page after field scan: "
                        + self._navigation_failure_note(),
                    )
                if _was_recreated and (not _restored or not self._landed_on_target(page)):
                    # recreate 後の blank から target へ戻れていない（失敗 or login/error への redirect）。
                    # 次 field を about:blank/wrong page で走らせ tested 化する偽陰性を防ぐ（未走査で止める）。
                    self.wave_errors.append(f"page_recreate_failed:{page.url}:restore")
                    self.browser._recovery_failed = True
                    return
                await self._recover_if_dialog_flood(_dlg_restore)
                # restore 直後に再 flood して再生成した場合も target へ戻し着地まで検証する。
                if not await self._recovered_page_healthy(page):
                    return

    async def _recover_if_dialog_flood(self, since: int) -> int:
        """dialog flood/wedge を検知したら現在の browser の page を作り直す。

        トリガは (1) この区間で dialog が閾値超え発火（flood）または (2) dismiss 失敗フラグ
        （初回 alert が未解消で wedge＝以降 dialog が開けず件数が伸びないケースを直接捕捉）。
        stored-XSS の未解消ダイアログは以降のページの goto/inject を張り付かせ、post-flood の全
        フィールドを無言で未攻撃＝偽陰性化させる（page は is_closed()=False のまま劣化するため閉塞
        検知では復旧できない）。page-level(scan_page)・field・multi-param の各区間末で呼び、劣化した
        page を次区間/次ページへ持ち越さない。新しい dialog_total baseline を返す。例外は復旧を試みる
        だけで scan を止めない（加算的・安全側）。
        """
        br = self.browser
        try:
            fired = getattr(br, "dialog_total", 0) - since
            wedged = getattr(br, "dialog_dismiss_failed", False)
            # 直近呼び出しの復旧失敗を browser（worker 毎）に保持する（呼び出し側が _page_recovery_failed で参照）。
            br._recovery_failed = False
            br._page_recreated = False
            if _dialog_flooded(fired, wedged):
                if await br.recreate_page():
                    br._page_recreated = True  # 呼び出し側が blank page から target へ復帰する目印
                    self.wave_errors.append(
                        f"page_recreated_after_dialog_flood:fired={fired},wedged={wedged}"
                    )
                else:
                    br._recovery_failed = True
        except Exception:
            try:
                br._recovery_failed = True
            except Exception:
                pass
        return getattr(br, "dialog_total", 0)

    async def _restore_page_evidence(self, page):
        from .browser_evidence import emit, network_scope
        br = self.browser
        parent = (getattr(br, "_evidence_recovery_parent", "") if getattr(br, "_page_recreated", False)
                  else getattr(br, "_evidence_last_decision", ""))
        try:
            with network_scope(br, parent, check="browser_recovery", role="cleanup") as requests:
                result = await br.navigate(page.url, retries=self.navigation_retries)
        except BaseException:
            emit(br, "restore", parent_id=parent, role="cleanup", outcome="verification_error")
            raise
        emit(br, "restore", parent_id=parent, role="cleanup",
             request_attempt_id=requests[-1] if requests else "",
             outcome="no_match" if result and self._landed_on_target(page) else "unexecutable",
             complete=bool(result and self._landed_on_target(page)))
        return result

    async def _recovered_page_healthy(self, page) -> bool:
        """直前の復旧後、次の browser 依存 page-level scanner を走らせてよいか。

        復旧失敗なら False。recreate した場合は tab が about:blank なので page.url へ戻し、戻れなければ
        False（blank を検査して空 tested を checkpoint 化する偽陰性を防ぐ）。復旧不要なら True。"""
        # 失敗時は browser._recovery_failed を立て、caller の return が外側ガード（multi-param skip 等）
        # へ一律に伝播するようにする。正常経路では立てない。
        if self._page_recovery_failed(page.url):
            self.browser._recovery_failed = True
            return False
        if getattr(self.browser, "_page_recreated", False):
            _restored = await ScanEngine._restore_page_evidence(self, page)
            if not _restored:
                self.wave_errors.append(f"page_recreate_failed:{page.url}:navigate")
                self.browser._recovery_failed = True
                return False
            # navigate は login/error への 200 redirect でも True を返す（session 復元失敗時など）。
            # 実際に target へ着地したかを確認し、ずれていれば不健全＝後続 scanner に wrong document を
            # 検査・checkpoint させない。
            if not self._landed_on_target(page):
                landed = getattr(getattr(self.browser, "page", None), "url", "") or ""
                self.wave_errors.append(f"page_recreate_failed:{page.url}:landed={landed}")
                self.browser._recovery_failed = True
                return False
        return True

    def _landed_on_target(self, page) -> bool:
        """browser が page.url に着地しているか（fragment 差は同一扱い）。"""
        landed = getattr(getattr(self.browser, "page", None), "url", "") or ""
        return self._urls_same_page(landed, page.url)

    def _dialog_wedged_since(self, since: int) -> bool:
        """``_recover_if_dialog_flood`` と同じ flood/wedge 判定（純粋な観測・副作用なし）。"""
        br = self.browser
        try:
            return _dialog_flooded(
                getattr(br, "dialog_total", 0) - since,
                getattr(br, "dialog_dismiss_failed", False),
            )
        except Exception:
            return False

    def _page_recovery_failed(self, where: str) -> bool:
        """直前の ``_recover_if_dialog_flood`` が復旧に失敗していれば True（記録つき）。

        wedge した page のまま残作業を走らせると空/timeout 応答を tested として checkpoint 完了化し
        サイレント偽陰性になる。True のとき呼び出し側は残作業を打ち切り、checkpoint を完了化しない
        （＝resume で回収）。"""
        if not getattr(self.browser, "_recovery_failed", False):
            return False
        self.wave_errors.append(f"page_recreate_failed:{where}")
        return True

    # =========================================================================
    # Phase 3d: Multi-parameter simultaneous injection
    # =========================================================================

    async def _phase_multi_param(self, page: CrawledPage, plan: Optional[PageAttackPlan]):
        """
        Fill ALL relevant fields in each form simultaneously with their
        respective check-type payloads and test the combined submission.

        Catches:
        - Cross-parameter WAF bypasses (each field clean alone, dangerous together)
        - Vulnerabilities that need valid companion field values to trigger
        - Concatenated rendering (multiple fields appear together on another page)
        """
        if not page.forms:
            return

        # Only run when there are forms with 2+ testable fields
        forms_to_test = [
            (fi, form) for fi, form in enumerate(page.forms[:self.max_forms])
            if len([
                inp for inp in form.get("inputs", [])
                if inp.get("name", "").lower() not in self.exclude_fields
            ]) >= 2
        ]
        if not forms_to_test:
            return

        console.print(
            f"\n  [bold magenta][MultiParam][/bold magenta] "
            f"Multi-parameter attack on {page.url}  "
            f"({len(forms_to_test)} form(s) with 2+ fields)"
        )

        xss_scanner = self.scanners.get("xss")
        sqli_scanner = self.scanners.get("sqli")

        for fi, form in forms_to_test:
            dom_idx = form.get("index", fi)
            inputs = [
                inp for inp in form.get("inputs", [])
                if inp.get("name", "").lower() not in self.exclude_fields
                and not ScanEngine._form_field_skipped(
                    self, page.url, page.forms, form, inp.get("name", ""))
            ]

            # Build a per-field payload map for each relevant check type
            for check_name in [c for c in ("xss", "sqli", "ssti") if c in self.scanners]:
                scanner = self.scanners[check_name]
                multi_ip = InjectionPoint.for_form(
                    page.url,
                    f"multi[{fi}]",
                    fi,
                    dom_index=dom_idx,
                    method=form.get("method") or "GET",
                    action=form.get("action") or page.url,
                    labels=form.get("labels") or "",
                )
                may_scan_ip = getattr(scanner, "may_scan_injection_point", None)
                if callable(may_scan_ip) and not may_scan_ip(multi_ip):
                    continue
                field_payloads: dict = {}

                for inp in inputs:
                    fname = inp.get("name", "")
                    if not fname:
                        continue

                    fp = plan.get_field_plan(fname, fi, False) if plan else None
                    # Use check if: explicitly planned OR field name heuristically relevant
                    if fp and fp.priority_checks and check_name not in fp.priority_checks:
                        continue

                    plan_payloads = (fp.custom_payloads.get(check_name) if fp else None) or []
                    defaults = self.payload_gen.default_payloads.get(check_name, [])
                    candidates = plan_payloads + [p for p in defaults if p not in plan_payloads]
                    if candidates:
                        field_payloads[fname] = candidates[0]  # pick first/best payload

                if len(field_payloads) < 2:
                    continue  # skip if only 1 field would be filled — that's already tested

                # JS 制御フォーム（検出済み）への結合送信も単一フィールド経路と同じく
                # 空振りするため、送信前に短絡する。note は 1 form×check 1 件
                # （_js_form_noted が単一フィールド経路分と重複を抑止する）。
                _multi_gate = getattr(scanner, "_js_handled_form_gate", None)
                if callable(_multi_gate):
                    try:
                        if _multi_gate(multi_ip):
                            continue
                    except Exception:
                        pass

                console.print(
                    f"  [dim magenta]  {check_name.upper()} × "
                    f"{len(field_payloads)} fields: "
                    f"{', '.join(field_payloads)}[/dim magenta]"
                )

                # multi-param は fill_and_submit_form_multi で直接送信するため、送信前に
                # 停止(abort)/一時停止を尊重し、残りの結合 payload を送り続けないようにする。
                await self.controller.wait_if_paused_or_abort()

                # 各結合送信の直前に dialog baseline を控える。1 回で phase 全体を
                # bracket すると、最初の XSS 組合せが flood/wedge した page で後続 SQLi/SSTI 組合せや
                # 追加フォームが navigate 失敗・skip され偽陰性化する。組合せ毎に回復する。
                _dlg_combo = getattr(self.browser, "dialog_total", 0)

                ok = await self.browser.navigate(page.url, retries=self.navigation_retries)
                if not ok:
                    self._record_unscannable_url(
                        page.url,
                        field_name=f"multi[{','.join(field_payloads)}]",
                        note="Multi-parameter scan could not load page: "
                        + self._navigation_failure_note(),
                    )
                    # navigate 自体が stored-XSS sink で dialog wedge して失敗しうる。復旧せず continue
                    # すると以降の全組合せが wedge page で未攻撃になる（偽陰性）。
                    await self._recover_if_dialog_flood(_dlg_combo)
                    if not await self._recovered_page_healthy(page):
                        return
                    continue
                self.browser.reset_dialog()

                # 結合送信前のフォームページを baseline として控える。単一フィールド経路と同じく、
                # 「注入前から在る」マーカー（ページ自身の <script> / 自前ハンドラ / SQL エラー風文言）
                # を payload の証拠としないための比較対象。応答本文が取れるときはそれを優先する
                # （DOM 直列化は属性値を再エスケープし、反射の有無を歪めるため）。
                baseline_source = ""
                try:
                    baseline_source = await self.browser.get_page_source()
                    if check_name == "xss" and xss_scanner is not None:
                        _body_for = getattr(xss_scanner, "_response_body_for", None)
                        _base_body = _body_for(page.url) if callable(_body_for) else ""
                        if _base_body:
                            baseline_source = _base_body
                except Exception:
                    baseline_source = ""

                # 結合送信で各フィールドへ投入する payload を、単一パラメータ経路と同じく
                # BaseScanner.log_payload_test（payloads.jsonl の一元記録）へ送信前に残す。
                for _fname, _fpayload in field_payloads.items():
                    await scanner.log_payload_test(
                        _fname, _fpayload, check_name, page.url
                    )

                source, pair = await self.browser.fill_and_submit_form_multi(
                    dom_idx, field_payloads
                )
                await asyncio.sleep(self._effective_delay)

                # 送達しなかった結合 probe では判定しない（ページ内容だけを根拠にしない）。
                # JS 制御フォームと判定できた場合は 1 form×check 1 件の js_handled_form
                # note に置き換わり、呼び出し先 JSON エンドポイントが注入点登録される
                # （単一フィールド経路と同じ記録経路。投入 payload 群も template 値から
                # 除去される）。判定できなければ従来の transport_error ノート。
                delivered = getattr(self.browser, "last_probe_delivered", True)
                if not delivered:
                    _record_outcome = getattr(scanner, "_record_delivery_outcome", None)
                    if callable(_record_outcome):
                        _record_outcome(multi_ip, tuple(field_payloads.values()))
                    else:
                        _record_note = getattr(scanner, "_record_scan_note", None)
                        if callable(_record_note):
                            _delivery_note = getattr(scanner, "_probe_delivery_note", None)
                            _note = (
                                _delivery_note(multi_ip, "probe_not_delivered")
                                if callable(_delivery_note)
                                else f"transport_error:{check_name}:probe_not_delivered"
                            )
                            _record_note(_note)

                # CTF flag check on combined result
                if self.flag_finder and source:
                    self._check_page_for_flags(source, page.url)

                # ── XSS detection ──────────────────────────────────────
                if check_name == "xss" and xss_scanner:
                    if self.browser.dialog_fired:
                        f = await xss_scanner.record_finding(
                            url=page.url,
                            field_name=f"multi[{','.join(field_payloads)}]",
                            payload=str(field_payloads),
                            evidence=(
                                f"[MultiParam] XSS dialog triggered with simultaneous "
                                f"multi-field injection: '{self.browser.dialog_message}'"
                            ),
                            pair=pair,
                            severity="critical",
                            dialog_confirmed=True,
                            dialog_message=self.browser.dialog_message,
                        )
                        self._record_finding(f, source="multi-param")
                    elif delivered and source:
                        # DOM 直列化は属性値を再エスケープするため、捕捉した生応答本文を優先する。
                        reflect_source = (
                            (pair.get("response", {}) or {}).get("body") or source
                        )
                        for fname, p in field_payloads.items():
                            reflected = xss_scanner._check_reflected(
                                reflect_source, p, baseline_source
                            )
                            # 結合送信は field 単位の応答相関を持たないため、一般的なマーカー
                            # （<script> / alert( 等）だけでは帰属できない。payload 自身が
                            # そのまま反射していることを要求する。
                            if reflected and p in reflect_source:
                                f = await xss_scanner.record_finding(
                                    url=page.url,
                                    field_name=f"multi[{','.join(field_payloads)}]",
                                    payload=str(field_payloads),
                                    evidence=(
                                        f"[MultiParam] XSS reflected in combined submission "
                                        f"(field '{fname}'): '{output_masks.clip(reflected, 80)}'"
                                    ),
                                    pair=pair,
                                    severity="high",
                                )
                                self._record_finding(f, source="multi-param")
                                break

                # ── SQLi detection ─────────────────────────────────────
                elif check_name == "sqli" and sqli_scanner and delivered and source:
                    sqli_patterns = [
                        r"SQL syntax.*MySQL", r"Warning.*mysql_",
                        r"PostgreSQL.*ERROR", r"ORA-\d{5}",
                        r"SQLite.*Exception", r"ODBC.*Driver",
                        r"Microsoft.*ODBC.*SQL Server",
                        r"syntax error.*sqlite",
                        r"Unclosed quotation mark",
                    ]
                    matched = sqli_scanner.check_response_for_patterns(source, sqli_patterns)
                    # baseline に既にある文言はページ本来の内容（payload 起因ではない）。
                    if matched and matched.lower() in (baseline_source or "").lower():
                        matched = None
                    if matched:
                        f = await sqli_scanner.record_finding(
                            url=page.url,
                            field_name=f"multi[{','.join(field_payloads)}]",
                            payload=str(field_payloads),
                            evidence=(
                                f"[MultiParam] SQLi error in combined submission: "
                                f"'{output_masks.clip(matched, 120)}'"
                            ),
                            pair=pair,
                            severity="high",
                        )
                        self._record_finding(f, source="multi-param")

                # この結合送信で flood/wedge したら次の組合せ/フォームへ持ち越さず
                # ここで page を作り直す（外側の 1 回 bracket では後続組合せが wedge page で走る）。
                await self._recover_if_dialog_flood(_dlg_combo)
                if not await self._recovered_page_healthy(page):
                    return

    def _adaptive_rerank(self, new_findings: list, remaining_pages: list, plans: dict):
        """
        Elevate risk scores on remaining pages for fields matching the newly found
        vulnerability types. This allows the attack to prioritise similar targets.
        """
        affected_checks = {f.check_type for f in new_findings}
        elevated = 0
        for page in remaining_pages:
            plan = plans.get(page.url)
            if not plan:
                continue
            for fp in plan.fields:
                if any(c in affected_checks for c in fp.priority_checks):
                    old = fp.risk_score
                    fp.risk_score = min(10, fp.risk_score + 2)
                    if fp.risk_score != old:
                        elevated += 1
        if elevated:
            checks_str = ", ".join(affected_checks)
            console.print(
                f"\n  [bold yellow][Adaptive Replan][/bold yellow] "
                f"New findings ({checks_str}) → "
                f"elevated risk on [cyan]{elevated}[/cyan] field(s) in remaining pages"
            )

    async def _scan_field(
        self,
        url: str,
        form_index: int,
        field: dict,
        is_url_param: bool = False,
        field_plan: Optional[FieldAttackPlan] = None,
        dom_index: int = -1,
        crawl_html: str = "",
        external_scripts: Optional[dict] = None,
    ):
        """Run enabled scanners on a single field, guided by the attack plan."""
        field_name = field.get("name", "unknown")
        # このフィールドの attack 時間ボックスを task-local に張り直す（フィールド毎に fresh・
        # 並行ワーカー間で汚染しない）。token は関数末尾で reset（verify 側でも安全ネットで None 化）。
        _budget = getattr(self, "_field_attack_budget_s", 0.0) or 0.0
        _deadline = (time.monotonic() + _budget) if _budget > 0 else None
        _dl_token = _FIELD_ATTACK_DEADLINE.set(_deadline)
        _waited_token = _FIELD_WAITED.set(_WaitedTime())
        _notes_token = _FIELD_BUDGET_NOTES.set(set())
        _trunc_token = _FIELD_BUDGET_TRUNCATED.set(set())
        # 第3要素は carrier（scan_matrix の location と同語彙）。form/URL param 同名でも区別する。
        _ident_token = _FIELD_BUDGET_IDENT.set(
            (url, field_name, "URL param" if is_url_param else "form field")
        )
        _candidate_seen_token = _FIELD_CANDIDATE_PHASES_SEEN.set(set())
        _evolution_observations: dict[str, tuple[dict, set[str]]] = {}
        ip = self._injection_point_for(
            url, field_name, form_index, is_url_param, dom_index, field
        )
        location = "URL param" if is_url_param else "form field"

        if field_plan and field_plan.priority_checks:
            planned = [c for c in field_plan.priority_checks if c in self.scanners]
            rest = [c for c in self.scanners if c not in set(planned)]
            ordered_checks = planned + rest
            risk_label = f"risk={field_plan.risk_score}/10"
        else:
            ordered_checks = list(self.scanners.keys())
            risk_label = "risk=?"

        console.print(
            f"  [dim]Testing {location}:[/dim] [green]{field_name}[/green] "
            f"[dim]({risk_label})[/dim]"
        )
        if field_plan and field_plan.rationale:
            console.print(f"    [dim cyan]Plan:[/dim cyan] [dim]{output_masks.clip(field_plan.rationale, 100)}[/dim]")

        # 実際に実行した（resume でスキップしなかった）チェック数と、resume で
        # 完了済みとして飛ばしたチェック数。両方 0＝このフィールドに in-scope な
        # チェックが無い（＝adaptive も走らせない）。adaptive の要否は下部で
        # 「(adaptive) 完了マーカー」と併せて判定する（abort 中断時の再開網羅性のため）。
        checks_executed = 0
        checks_skipped_done = 0
        # 早い check（XSS 等）が dialog flood/wedge させた page で後続 check が空振りし
        # tested/checkpoint 完了化される偽陰性を防ぐため、check 毎に bracket して回復する。
        # 回復不能なら残 check と adaptive を未 checkpoint のまま打ち切る（resume で回収）。
        field_unhealthy = False
        baseline_recovery_blocked_checks: set[str] = set()
        _target_page = SimpleNamespace(url=url)
        for check_name in ordered_checks:
            scanner = self.scanners.get(check_name)
            if scanner is None:
                continue
            _raise_if_stopping(self)
            defer_marker = False
            generates_first = getattr(scanner, "GENERATES_BEFORE_SEND", False) is True

            requires_preflight = getattr(
                scanner, "requires_state_profile_preflight", None
            )
            may_scan_ip = getattr(scanner, "may_scan_injection_point", None)
            if (
                callable(requires_preflight)
                and requires_preflight()
                and callable(may_scan_ip)
                and not may_scan_ip(ip)
            ):
                self._record_scan_matrix(
                    url=url,
                    field_name=field_name,
                    check_name=check_name,
                    status="skipped",
                    location=location,
                    note=f"Skipped by state profile: {self.state_profile}.",
                )
                continue

            # 再開可能スキャン: 既に完了した (url, field, location, check) 単位は飛ばす
            if self._checkpoint_is_done_ip(ip, check_name):
                self._record_scan_matrix(
                    url=url,
                    field_name=field_name,
                    check_name=check_name,
                    status="skipped",
                    location=location,
                    note="Skipped — already completed in a previous run (resume).",
                )
                checks_skipped_done += 1
                continue
            phase_gate.begin_step(self)
            # Budget gate precedes fingerprint initialization: a check skipped before
            # dispatch has no sent-history to protect and must not leave an incomplete
            # fingerprint record that would make a later resume fail closed.
            _budget_gate = getattr(scanner, "_field_budget_gate", None)
            if callable(_budget_gate) and _budget_gate():
                self._record_scan_matrix(
                    url=url,
                    field_name=field_name,
                    check_name=check_name,
                    status="partial",
                    location=location,
                    note="field attack budget exceeded before scan (time-box)",
                )
                continue
            _checkpoint_state = getattr(self, "checkpoint", None)
            if _checkpoint_state is not None:
                has_fingerprint_record = _checkpoint_state.has_payload_fingerprint_record_ip(
                    ip, check_name
                )
                needs_baseline_recovery = (
                    _checkpoint_state.is_baseline_unrecovered_ip(ip, check_name)
                    or has_fingerprint_record
                )
                prior_legacy_attempt = False
                if (
                    not has_fingerprint_record
                    and _checkpoint_state.source_version < 11
                ):
                    from wscan import url_scope
                    from wscan.url_normalize import key_url
                    expected_url = url_scope.redact_url_values(url)
                    prior_legacy_attempt = any(
                        isinstance(row, dict)
                        and row.get("check") == check_name
                        and row.get("field_name") == field_name
                        and row.get("location") == location
                        and key_url(row.get("url", "")) == key_url(expected_url)
                        and row.get("status") != "skipped"
                        for row in (_checkpoint_state.scan_matrix or [])
                    )
                    needs_baseline_recovery = needs_baseline_recovery or prior_legacy_attempt
                if needs_baseline_recovery:
                    complete, _, reason = _checkpoint_state.get_payload_fingerprints_ip(
                        ip, check_name
                    )
                    if not complete:
                        blocked_reason = reason or "fingerprints_missing"
                        baseline_recovery_blocked_checks.add(check_name)
                        self._record_scan_matrix(
                            url=url,
                            field_name=field_name,
                            check_name=check_name,
                            status="error",
                            location=location,
                            note=f"Baseline recovery blocked: {blocked_reason}.",
                        )
                        self.wave_errors.append(
                            f"baseline_llm_recovery_blocked:{check_name}:{blocked_reason}"
                        )
                        continue
                    _checkpoint_state.mark_baseline_unrecovered_ip(ip, check_name)
                # 先に生成する scanner の印は、get_payloads が最初の送信の直前に保存する。
                # 生成（LLM 待ち）の中断で「送ったかもしれない」記録を残さないため。
                elif (not generates_first
                        and not _checkpoint_state.begin_payload_fingerprints_ip(ip, check_name)):
                    baseline_recovery_blocked_checks.add(check_name)
                    self._record_scan_matrix(
                        url=url, field_name=field_name, check_name=check_name,
                        status="error", location=location,
                        note="Baseline recovery blocked: fingerprint checkpoint unavailable.",
                    )
                    self.wave_errors.append(
                        f"baseline_llm_recovery_blocked:{check_name}:fingerprints_unavailable"
                    )
                    continue
                # 印を遅らせる単位でもここで保存する。直前の単位の完了と Finding を、
                # この後の生成待ちの中断で失わないため。書けなければ生成も送信もしない。
                elif not self._save_checkpoint():
                    baseline_recovery_blocked_checks.add(check_name)
                    self._record_scan_matrix(
                        url=url, field_name=field_name, check_name=check_name,
                        status="error", location=location,
                        note="Baseline recovery blocked: incomplete marker could not be saved.",
                    )
                    self.wave_errors.append(
                        f"baseline_llm_recovery_blocked:{check_name}:checkpoint_write"
                    )
                    continue
                else:
                    defer_marker = generates_first
            if (_checkpoint_state is not None
                    and _checkpoint_state.is_truncation_exhausted_ip(ip, check_name + ":probe")):
                self._record_scan_matrix(
                    url=url, field_name=field_name, check_name=check_name, status="error",
                    location=location, note="Probe retry limit reached; unit remains incomplete.")
                checks_skipped_done += 1
                continue
            if _checkpoint_state is not None and (
                _checkpoint_state.has_legacy_truncation_without_candidates(ip, check_name)
                or _checkpoint_state.is_legacy_candidate_unknown_ip(ip, check_name)
            ):
                _checkpoint_state.mark_legacy_candidate_unknown_ip(ip, check_name)
                self._record_scan_matrix(
                    url=url,
                    field_name=field_name,
                    check_name=check_name,
                    status="error",
                    location=location,
                    note=(
                        "Legacy truncated check has no saved candidate queue; historical candidates "
                        "are unknown and this unit remains incomplete."
                    ),
                )
                self.wave_errors.append(
                    f"legacy_candidate_state_unknown:{check_name}:{url}:{field_name}"
                )
                checks_skipped_done += 1
                continue
            _is_truncation_exhausted = getattr(
                self, "_checkpoint_truncation_exhausted_ip", None
            )
            if callable(_is_truncation_exhausted) and _is_truncation_exhausted(
                ip, check_name
            ):
                # 完了ではない。繰返し打切りで全 field を永久停止させないため、未到達を
                # scan matrix/wave_errors に残したままこの run の後続 check へ譲る。
                self._record_scan_matrix(
                    url=url,
                    field_name=field_name,
                    check_name=check_name,
                    status="partial",
                    location=location,
                    note="Skipped — field budget retry limit reached; unit remains incomplete.",
                )
                self.wave_errors.append(
                    f"field_budget_retry_exhausted:{check_name}:{url}:{field_name}"
                )
                checks_skipped_done += 1
                continue

            # 注意: 以前はこのフィールドで critical finding が確定すると残りの
            # チェックをスキップしていた。しかし critical が過検知（false positive）
            # の場合、他の本物の脆弱性を取りこぼしてしまう。過検知の可能性がある以上、
            # 「脆弱性が見つかったから」といって他チェックを飛ばさず、全チェック種別を
            # 常に実行する（重複証跡は record_finding の dedup が抑止する）。

            # Merge plan payloads with defaults (LLM extras come first, defaults appended)
            # Use a per-task ContextVar so parallel workers never contaminate each other.
            plan_payloads = field_plan.custom_payloads.get(check_name) if field_plan else None
            _override_token = None
            if plan_payloads:
                defaults = self.payload_gen.default_payloads.get(check_name, [])
                merged = plan_payloads + [p for p in defaults if p not in plan_payloads]
                current_overrides = _FIELD_PAYLOAD_OVERRIDES.get() or {}
                _override_token = _FIELD_PAYLOAD_OVERRIDES.set({**current_overrides, check_name: merged})

            check_errored = False
            check_wedged = False
            self._api_auth_failed = False
            scan_row = None
            _scan_note_start = len(self.wave_errors)
            probe_failures = set()
            probe_failure_token = _FIELD_PROBE_FAILURES.set(probe_failures)
            checks_executed += 1
            from .payload_gen import _baseline_completion_status
            _baseline_completion_status.set("ok")
            _marker_token = _DEFERRED_SEND_MARKER.set(defer_marker)
            _dlg_check = getattr(self.browser, "dialog_total", 0)
            _begin_observation = getattr(scanner, "_begin_evolution_observation", None)
            _observation_scope = _begin_observation() if callable(_begin_observation) else None
            try:
                before_count = len(self.all_findings)
                from .checkpoint import CheckpointState
                with ScanEngine._evidence_scope(self, CheckpointState._candidate_unit_key(ip, check_name), check_name,
                                                rules=(f"{check_name}_payload_oracle",) if check_name in {"sqli", "xss", "dom_xss"} else (),
                                                url=ip.url):
                    with finishing_unit():
                        findings = await scanner.scan_injection_point(ip, field)
                if (
                    _checkpoint_state is not None
                    and not any(
                        note.startswith("baseline_llm_recovery_blocked:")
                        for note in self.wave_errors[_scan_note_start:]
                    )
                ):
                    _checkpoint_state.mark_payload_fingerprints_complete_ip(ip, check_name)
                if getattr(self, "enable_evolution_observation_reuse", False):
                    _get_observation = getattr(scanner, "_get_evolution_observation", None)
                    _observation = (
                        _get_observation() if callable(_get_observation)
                        else getattr(scanner, "_last_evolution_observation", None)
                    )
                    if _observation:
                        _evolution_observations[check_name] = _observation
                _ssti_control_unavailable = any(
                    note.startswith("baseline_unavailable:ssti")
                    for note in self.wave_errors[_scan_note_start:]
                )
                _sqli_auth_lost = (
                    getattr(self, "_api_auth_failed", False)
                    or any(
                        note.startswith("auth_lost:sqli")
                        for note in self.wave_errors[_scan_note_start:]
                    )
                )
                _sqli_all_blocked = any(
                    note.startswith("all_probes_blocked:sqli")
                    for note in self.wave_errors[_scan_note_start:]
                )
                _sqli_indeterminate = _sqli_auth_lost or _sqli_all_blocked
                if _ssti_control_unavailable or _sqli_indeterminate:
                    check_errored = True
                for f in (findings or []):
                    if f is None:
                        continue
                    self._record_finding(f, source=field_name)
                new_findings = [
                    f for f in self.all_findings[before_count:]
                    if f.url == url and f.field_name == field_name and f.check_type == check_name
                ]
                check_wedged = self._dialog_wedged_since(_dlg_check)
                self._record_scan_matrix(
                    url=url,
                    field_name=field_name,
                    check_name=check_name,
                    # wedge 中の空結果は blocked read の可能性があり「tested」にしない
                    # （finding は陽性証拠なので残す）。
                    status=(
                        "finding" if new_findings
                        else "error" if check_wedged or _ssti_control_unavailable or _sqli_indeterminate else "tested"
                    ),
                    location=location,
                    severity=_top_severity(new_findings),
                    finding_count=len(new_findings),
                    note=(
                        "field scan ran on a dialog-wedged page" if check_wedged
                        else "SSTI control response unavailable" if _ssti_control_unavailable
                        else "SQLi attack indeterminate: session lost" if _sqli_auth_lost
                        else "SQLi attack indeterminate: all probes blocked or unavailable" if _sqli_all_blocked
                        else ""
                    ),
                )
                matrix = getattr(self, "scan_matrix", None)
                if matrix:
                    scan_row = matrix[-1]
            except AbortScan:
                # payload 単位の即時停止でこの check は途中終了した。「済み」に
                # しないことで resume が未完の payload を取りこぼさない（finally の
                # mark_done を抑止するため check_errored を立ててから伝播する）。
                check_errored = True
                raise
            except Exception as e:
                check_errored = True
                check_wedged = self._dialog_wedged_since(_dlg_check)
                self._record_scan_matrix(
                    url=url,
                    field_name=field_name,
                    check_name=check_name,
                    status="error",
                    location=location,
                    note=output_masks.clip(str(e), 240),
                )
                console.print(f"    [yellow]Scanner error ({check_name}): {e}[/yellow]")
            finally:
                _DEFERRED_SEND_MARKER.reset(_marker_token)
                _FIELD_PROBE_FAILURES.reset(probe_failure_token)
                if probe_failures:
                    check_errored = True
                    if scan_row is not None:
                        if scan_row["status"] == "tested":
                            scan_row["status"] = "error"
                        scan_row["note"] = "probe incomplete: " + ", ".join(sorted(probe_failures))
                    attempts, exhausted = self._checkpoint_record_truncation_ip(ip, check_name + ":probe")
                    if exhausted and scan_row is not None:
                        scan_row["note"] += f"; retry limit reached after {attempts} attempts"
                if _observation_scope is not None:
                    scanner._restore_evolution_observation(_observation_scope)
                if _override_token is not None:
                    _FIELD_PAYLOAD_OVERRIDES.reset(_override_token)
                # この (url, field, check) 単位を完了として記録（再開時に飛ばす）。
                # ただし例外で終わった単位は「未完了」のまま残し、再開時に再試行する
                # （一時的なブラウザ/ネットワーク障害で取りこぼした検査を resume が
                # 飛ばしてしまわないようにする — 再開の網羅性を守る）。
                # budget 超過で注入を打ち切った check は「完了」にしない（空応答と同じ
                # ('',{}) が返るため放置すると tested 扱い→_checkpoint_mark_done_ip され、resume が
                # 未送信/一部送信の check を恒久スキップして見逃す）。truncated は resume で再試行する。
                _truncated = _FIELD_BUDGET_TRUNCATED.get() or set()
                if check_name in _truncated:
                    if scan_row is not None:
                        # finding は送達の陽性証拠なので残し、未検出の行だけを partial にする。
                        if scan_row.get("status") != "finding":
                            scan_row["status"] = "partial"
                        scan_row["note"] = "field attack budget exceeded; check remains incomplete"
                    _record_truncation = getattr(
                        self, "_checkpoint_record_truncation_ip", None
                    )
                    if callable(_record_truncation):
                        attempts, exhausted = _record_truncation(ip, check_name)
                        if exhausted:
                            self.wave_errors.append(
                                f"field_budget_retry_exhausted:{check_name}:{url}:{field_name}"
                            )
                        else:
                            self.wave_errors.append(
                                f"field_budget_retry_deferred:{check_name}:{attempts}:{url}:{field_name}"
                            )
                _candidate_phase_gaps = set()
                if _checkpoint_state is not None:
                    _candidate_key = _checkpoint_state._candidate_unit_key(ip, check_name)
                    _seen_phases = _FIELD_CANDIDATE_PHASES_SEEN.get() or set()
                    _candidate_phase_gaps = {
                        phase for phase in _checkpoint_state.candidate_phases_ip(ip, check_name)
                        if phase != "adaptive"
                        and (_candidate_key, phase) not in _seen_phases
                    }
                    if _candidate_phase_gaps:
                        check_errored = True
                        if scan_row is not None:
                            scan_row["status"] = "error"
                            scan_row["note"] = (
                                (scan_row.get("note", "") + "; ") if scan_row.get("note") else ""
                            ) + "saved candidate phase not reached: " + ", ".join(sorted(_candidate_phase_gaps))
                        self.wave_errors.append(
                            f"candidate_phase_unreached:{check_name}:{','.join(sorted(_candidate_phase_gaps))}"
                        )
                _baseline_status = _baseline_completion_status.get()
                from .payload_gen import baseline_status_requires_resume
                if baseline_status_requires_resume(_baseline_status):
                    check_errored = True
                    if _checkpoint_state is not None:
                        _checkpoint_state.mark_baseline_unrecovered_ip(ip, check_name)
                        _checkpoint_state.clear_candidate_snapshots_ip(ip, check_name, {"baseline"})
                    if not any(
                        note.startswith(f"baseline_llm_unrecovered:{check_name}:")
                        for note in self.wave_errors[_scan_note_start:]
                    ):
                        self.wave_errors.append(f"baseline_llm_unrecovered:{check_name}:{_baseline_status}")
                elif _baseline_status in {"unavailable", "permanent", "ok", "context_exceeded"}:
                    if _checkpoint_state is not None:
                        _checkpoint_state.clear_baseline_unrecovered_ip(ip, check_name)
                if _field_check_checkpointable(
                    check_errored, check_name in _truncated, check_wedged
                ):
                    if _checkpoint_state is not None:
                        _checkpoint_state.clear_candidate_snapshots_ip(
                            ip,
                            check_name,
                            _checkpoint_state.candidate_phases_ip(ip, check_name) - {"adaptive"},
                        )
                    self._checkpoint_mark_done_ip(ip, check_name)
                elif check_wedged:
                    self.wave_errors.append(
                        f"dialog_wedged_check_deferred:{check_name}:{url}:{field_name}"
                    )
            if check_wedged:
                # 後続 check が blocked page を掴んで空 tested になる前にここで page を作り直し
                # target へ戻す。戻れなければ残 check は未走査（未 checkpoint）で打ち切る。
                await self._recover_if_dialog_flood(_dlg_check)
                if not await self._recovered_page_healthy(_target_page):
                    field_unhealthy = True
                    break
                if (
                    getattr(self.browser, "_page_recreated", False)
                    and ip.location == "form"
                    and not await self.browser.has_form_field(ip.submit_index, ip.parameter_id)
                ):
                    self.wave_errors.append(
                        f"page_recreate_form_state_unavailable:{url}:{field_name}"
                    )
                    field_unhealthy = True
                    break

        # CTF: check page source after all scanners ran on this field
        if self.flag_finder and not field_unhealthy:
            try:
                post_html = await self.browser.page.content()
                self._check_page_for_flags(post_html, url)
            except Exception:
                pass

        # ── Adaptive AI round ────────────────────────────────────────────
        # 以前は critical finding があると adaptive パスをスキップしていたが、過検知で
        # ある可能性を踏まえ「見つかったからスキップ」はしない。
        #
        # adaptive は field×check_type の独立単位として管理する。一部 check が失敗しても
        # 成功済み check の完了記録を残し、resume では失敗分だけを再試行する。
        # 旧 checkpoint の field 単位 "(adaptive)" marker は「全 check 完了」として尊重し、
        # 読み込み互換と完了済みフィールドへの再送防止を維持する。
        legacy_adaptive_done = self._checkpoint_is_done_ip(ip, "(adaptive)")
        adaptive_checks = [
            check_name for check_name in ordered_checks
            if check_name in self.scanners
            and check_name not in _ADAPTIVE_PAGE_LEVEL_CHECKS
            and check_name not in baseline_recovery_blocked_checks
        ]
        adaptive_pending = any(
            not self._checkpoint_is_done_ip(
                ip, _adaptive_checkpoint_check(check_name)
            )
            for check_name in adaptive_checks
        )
        # checks_skipped_done>0 は first-pass 完了後・adaptive 実行前に中断した resume を
        # 拾う。個々の済み判定は _adaptive_attack_field 側でも行い、再攻撃を防ぐ。
        if (
            self.adaptive_enabled
            and not field_unhealthy
            and not legacy_adaptive_done
            and adaptive_pending
            and (checks_executed > 0 or checks_skipped_done > 0)
        ):
            adaptive_payloads = await self._adaptive_attack_field(
                url,
                form_index,
                field,
                is_url_param,
                [check for check in ordered_checks if check not in baseline_recovery_blocked_checks],
                field_plan,
                dom_index=dom_index,
                crawl_html=crawl_html,
                external_scripts=external_scripts,
                evolution_observations=_evolution_observations,
            )
            # None はいずれかの check が未完、list は今回対象がすべて完了。
            # 完了記録自体は check_type ごとに _adaptive_attack_field が行う。
            if adaptive_payloads is not None:
                if self.monitor:
                    await self.monitor.emit_status(
                        f"adaptive payloads generated: {len(adaptive_payloads)}件"
                    )

        # このフィールドの task-local 時間ボックス状態を解除（次フィールド/verify へ漏らさない）。
        _FIELD_ATTACK_DEADLINE.reset(_dl_token)
        _FIELD_WAITED.reset(_waited_token)
        _FIELD_BUDGET_NOTES.reset(_notes_token)
        _FIELD_BUDGET_TRUNCATED.reset(_trunc_token)
        _FIELD_BUDGET_IDENT.reset(_ident_token)
        _FIELD_CANDIDATE_PHASES_SEEN.reset(_candidate_seen_token)

        self.completed_fields += 1
        # フィールド完了ごとに進捗を永続化（中断しても次回ここから再開できる）
        self._save_checkpoint()
        if self.monitor and self.total_fields > 0:
            await self.monitor.emit_progress(
                current=self.completed_fields,
                total=self.total_fields,
                message=f"{field_name} ({url})",
                phase="attack",
                unit="field",
                total_known=False,
            )

    def _page_js_risks(self, url, crawl_html, external_scripts, check_names) -> list:
        """クロール時スナップショット（インライン＋外部 script）を静的解析し、
        DOM source→sink risk を返す（純粋・注入不要・**ページ単位でキャッシュ**）。

        観測を消費するのは DOM 系 check（_DOM_OBS_CHECKS）だけなので、それが check_names に
        無ければ解析しない（例: --checks sqli では無駄に解析しない）。crawl_html/
        external_scripts はページ単位なので url をキーに 1 度だけ解析し、同一ページの各
        フィールドで使い回す（大きなバンドル script × 多入力での再解析を避ける）。
        """
        if not (_DOM_OBS_CHECKS & set(check_names or [])):
            return []
        cache = self._js_risks_cache
        if url in cache:
            return cache[url]
        from wscan import js_analysis
        risks: list = []
        try:
            for body in js_analysis.extract_inline_scripts(crawl_html or ""):
                risks.extend(js_analysis.analyze_js(body))
            for body in (external_scripts or {}).values():
                if body:
                    risks.extend(js_analysis.analyze_js(body))
        except Exception:
            risks = []
        cache[url] = risks
        return risks

    async def _adaptive_attack_field(
        self,
        url: str,
        form_index: int,
        field: dict,
        is_url_param: bool,
        check_names: list,
        field_plan: Optional[FieldAttackPlan],
        dom_index: int = -1,
        crawl_html: str = "",
        external_scripts: Optional[dict] = None,
        evolution_observations: Optional[dict[str, tuple[dict, set[str]]]] = None,
    ) -> Optional[list[str]]:
        """
        Phase 3b: Adaptive AI round.
        For each check type, get current page HTML, ask LLM to generate
        context-aware bypass payloads, then run the scanner again with those payloads.
        """
        # 時間ボックス超過なら LLM 可用性 probe / page.content() の前に戻る。
        # dialog-wedge 中の page.content() は無有界にブロックしうるため、setup 後のチェックでは
        # 元の stall を防げない。checkpoint は完了化しない（None＝未完・resume で回収）。
        _dl0 = field_deadline()
        if _dl0 is not None and time.monotonic() > _dl0:
            return None

        field_name = field.get("name", "unknown")
        ip = self._injection_point_for(
            url, field_name, form_index, is_url_param, dom_index, field
        )

        # state profile: adaptive も同じ preflight を適用する（DOMXSS/StoredXSS 等は
        # 独自 _apply_payload/browser 送信で base の _apply_ip を通らないため）。
        _gated_checks = []
        for _cn in check_names:
            _sc = self.scanners.get(_cn)
            _pf = getattr(_sc, "requires_state_profile_preflight", None)
            _ms = getattr(_sc, "may_scan_injection_point", None)
            if callable(_pf) and _pf() and callable(_ms) and not _ms(ip):
                continue
            _gated_checks.append(_cn)
        check_names = _gated_checks
        if not check_names:
            return None

        _candidate_state = (
            getattr(self, "checkpoint", None)
            if getattr(self, "enable_checkpoint", True) else None
        )
        _saved_adaptive: dict[str, list[str]] = {}
        _candidate_errors: set[str] = set()
        if _candidate_state is not None:
            for _cn in check_names:
                if _cn in _ADAPTIVE_PAGE_LEVEL_CHECKS:
                    continue
                try:
                    _found, _queue = _candidate_state.get_candidate_snapshot_ip(
                        ip, _cn, "adaptive"
                    )
                    if _found:
                        _saved_adaptive[_cn] = _queue or []
                    elif _candidate_state.is_candidate_regeneration_required_ip(ip, _cn, "adaptive"):
                        # 機密値を含んでいた候補列は再利用禁止。再開時に再生成を試みる。
                        pass
                    elif (
                        not self._checkpoint_is_done_ip(ip, _adaptive_checkpoint_check(_cn))
                        and (
                            _candidate_state.has_legacy_truncation_without_candidates(
                                ip, _cn, phase="adaptive"
                            )
                            or _candidate_state.is_legacy_candidate_unknown_ip(ip, _cn, "adaptive")
                        )
                    ):
                        _candidate_state.mark_legacy_candidate_unknown_ip(ip, _cn, "adaptive")
                        self._save_checkpoint()
                        _candidate_errors.add(_cn)
                        self.wave_errors.append(
                            f"legacy_adaptive_candidate_state_unknown:{_cn}:{url}:{field_name}"
                        )
                except Exception as exc:
                    _candidate_errors.add(_cn)
                    self.wave_errors.append(
                        f"candidate_snapshot_error:{_cn}:adaptive:{type(exc).__name__}"
                    )
        _needs_adaptive_generation = any(
            _cn not in _saved_adaptive
            and _cn not in _candidate_errors
            and _cn not in _ADAPTIVE_PAGE_LEVEL_CHECKS
            and not self._checkpoint_is_done_ip(ip, _adaptive_checkpoint_check(_cn))
            for _cn in check_names
        )

        # provider 自体が使えない場合はフォールバック完了として収束させる。
        # 個別 generate() の一時失敗とは分離し、可用性 probe は scan 中に一度だけ行う。
        if _needs_adaptive_generation and self._adaptive_llm_available is None:
            async with self._adaptive_llm_availability_lock:
                if self._adaptive_llm_available is None:
                    from contextlib import nullcontext
                    _use_role = getattr(self.payload_gen, "use_role", None)
                    with (_use_role("adaptive") if callable(_use_role) else nullcontext()):
                        self._adaptive_llm_available = (
                            await self.payload_gen._check_llm_available()
                        )
                    if self.monitor:
                        availability = "利用可能" if self._adaptive_llm_available else "利用不可"
                        await self.monitor.emit_status(
                            f"Adaptive LLM 可用性: {availability}"
                        )

        if self._adaptive_llm_available is False:
            if _candidate_state is not None:
                for _cn in check_names:
                    if _candidate_state.is_candidate_regeneration_required_ip(ip, _cn, "adaptive"):
                        _candidate_errors.add(_cn)
                        self.wave_errors.append(
                            f"secret_candidate_regeneration_unavailable:{_cn}:{url}:{field_name}"
                        )
        if self._adaptive_llm_available is False and not _saved_adaptive:
            if _adaptive_llm_fixable(self.payload_gen):
                return None  # 接続を直した後の resume で作り直す
            checkpoint_updated = False
            for check_name in check_names:
                if (
                    check_name not in self.scanners
                    or check_name in _ADAPTIVE_PAGE_LEVEL_CHECKS
                    or check_name in _candidate_errors
                ):
                    continue
                adaptive_checkpoint_check = _adaptive_checkpoint_check(check_name)
                if self._checkpoint_is_done_ip(ip, adaptive_checkpoint_check):
                    continue
                self._checkpoint_mark_done_ip(ip, adaptive_checkpoint_check)
                checkpoint_updated = True
            if checkpoint_updated:
                self._save_checkpoint()
            if not _candidate_errors:
                return []

        # Get current page HTML as probe context
        try:
            # 有界版（無限ハング時は ""）。事前 deadline チェック後に始めた read が wedge で
            # 永久ブロックしないよう、かつ "" は取得不能として中断（未完）扱いにする。
            if _needs_adaptive_generation and self._adaptive_llm_available:
                page_html = await self.browser.get_page_source()
                if not page_html:
                    return None
            else:
                page_html = ""
        except Exception:
            return None

        # DOM source→sink 観測（ページ単位・キャッシュ・注入なし）。反射 probe は
        # 注入を伴い際限のないエッジ（validation/並行/監査/resume/型）を生むためここでは
        # 導入しない。反射文脈は初回 evolution wave の観測を保持・再利用する形で別途扱う。
        det_js_risks: list = []
        try:
            det_js_risks = self._page_js_risks(
                url, crawl_html or page_html, external_scripts, check_names
            )
        except Exception:
            det_js_risks = []

        generated_payloads: list[str] = []
        generation_failed = False
        for check_name in check_names:
            scanner = self.scanners.get(check_name)
            if scanner is None:
                continue

            # Don't bother adaptive pass on page-level-only scanners
            if check_name in _ADAPTIVE_PAGE_LEVEL_CHECKS:
                continue

            adaptive_checkpoint_check = _adaptive_checkpoint_check(check_name)
            if self._checkpoint_is_done_ip(ip, adaptive_checkpoint_check):
                continue
            _raise_if_stopping(self)
            _LLM_HELD.set(False)
            if check_name in _candidate_errors:
                generation_failed = True
                continue

            # フィールド時間ボックス超過中は adaptive を実行/完了化しない。
            # 同じ期限切れ deadline 下では送信が _field_budget_gate で短絡され空振りするだけで、
            # ここで checkpoint を完了化すると resume が adaptive payload を恒久 skip して見逃す。
            # 未完のまま残し（mark_done しない）resume で回収する。deadline は monotonic 単調増加
            # なので、超過したら残りの check も超過＝break で以降を未完のまま残す。
            _dl = field_deadline()
            if _dl is not None and time.monotonic() > _dl:
                break

            # 別 field/check の恒久失敗で可用性キャッシュが倒れた場合も、以降は
            # LLM を呼ばずフォールバック完了として収束させる。
            if check_name not in _saved_adaptive and self._adaptive_llm_available is False:
                if _adaptive_llm_fixable(self.payload_gen):
                    generation_failed = True
                    continue
                self._checkpoint_mark_done_ip(ip, adaptive_checkpoint_check)
                self._save_checkpoint()
                continue

            # Standard payloads that were tried in the first pass
            plan_payloads = field_plan.custom_payloads.get(check_name, []) if field_plan else []
            defaults = self.payload_gen.default_payloads.get(check_name, [])
            tried = plan_payloads + [p for p in defaults if p not in plan_payloads]
            group = (getattr(self, "payload_catalog_snapshot", None) or {}).get("sets", {}).get(check_name)
            if group and group["mode"] == "replace":
                # 未送信の内蔵値を送信済みと伝えない。
                tried = [item["value"] for item in group["items"]]
            # 再構成した静的 list だけでなく、試行台帳に実際に記録された payload
            # （evolution/mutation wave 由来を含む）を先頭に加える。これで adaptive(LLM) が
            # 「本当に送った変種」を観測でき、既に弾かれた形の再提案を避けられる。壊れても
            # 従来の静的 tried に安全側フォールバック。
            # 試行台帳の rich metadata（payload→status/len/reflected/timing/
            # error）を adaptive(LLM) の観測へ実際に供給する。adaptive は「最初の掃射の後」に
            # 走るため、ここが履歴が確実に埋まっている history-aware 生成ステップになる
            # （baseline generate の履歴節は初回パスでは台帳が空で不発になりうるのを補う）。
            history_note = ""
            try:
                _ledger = getattr(self, "attempt_ledger", None)
                if _ledger is not None:
                    _entries = _ledger.history(ip.stable_key_parts(), check_name)
                    # 台帳内の重複（SQL boolean のペア payload・反復 probe 等）も除去する。
                    # adaptive は先頭30件しか消費しないため、重複を放置すると本来 expose
                    # したい evolution/mutation payload を押し出してしまう。順序保持で一意化。
                    from wscan.attempt_ledger import (
                        format_history_for_prompt,
                        unique_payloads,
                    )
                    _real = unique_payloads(_entries, set(tried))
                    if _real:
                        tried = _real + tried
                    history_note = format_history_for_prompt(_entries)
            except Exception:
                history_note = ""

            # 反射観測(field 固有)は全 check に、JS の DOM sink(page 全体)は DOM 系 check
            # にだけ付与する（SQLi 等の無関係 check に DOM XSS flow を grounded として
            # 提示し生成を誤誘導しないため）。
            from wscan.adaptive_observations import format_deterministic_observations
            _js_for_check = det_js_risks if check_name in _DOM_OBS_CHECKS else None
            det_obs = format_deterministic_observations(_js_for_check)
            evolution_obs = ""
            if getattr(self, "enable_evolution_observation_reuse", False):
                try:
                    _context, _surviving = (evolution_observations or {}).get(
                        check_name, ({}, set())
                    )
                    from wscan.context_mutator import format_reflection_observation
                    evolution_obs = format_reflection_observation(_context, _surviving)
                except Exception:
                    evolution_obs = ""
            extra = "\n".join(x for x in (history_note, det_obs, evolution_obs) if x)

            # Ask LLM for bypass payloads (include detected WAF for targeted evasion)
            if check_name in _saved_adaptive:
                adaptive_payloads, generation_status = _saved_adaptive[check_name], "snapshot"
            else:
                adaptive_payloads, generation_status = await self.adaptive_engine.generate(
                    check_type=check_name,
                    field_name=field_name,
                    url=url,
                    payloads_tried=tried,
                    page_html=page_html,
                    waf_name=self.waf_detector._detected,
                    extra_observations=extra,
                    return_status=True,
                )

            # API キー・モデル・URL 等の恒久不備が判明したら scan 内キャッシュを倒す。
            # 後続 field/check は上の可用性ゲートで収束し、同じ失敗呼び出しを繰り返さない。
            # empty/transient は resume での再試行と recall を維持するため倒さない。
            if generation_status in {"permanent", "unavailable"}:
                self._adaptive_llm_available = False

            # 生成中に別の単位が中断を決めたら、この単位の送信は始めない。
            _raise_if_stopping(self)
            # 判断待ちや、接続を直せば作れる生成は、空の候補列を保存も完了もせず resume で作り直す。
            if (_LLM_HELD.get() or adaptive_payloads is None
                    or (not adaptive_payloads and generation_status in {"permanent", "unavailable", "denied"}
                        and _adaptive_llm_fixable(self.payload_gen))):
                generation_failed = True
                continue

            if check_name not in _saved_adaptive and _candidate_state is not None:
                try:
                    adaptive_payloads = _candidate_state.save_candidate_snapshot_ip(
                        ip, check_name, "adaptive", adaptive_payloads, "adaptive_engine"
                    )
                    if not self._save_checkpoint():
                        raise RuntimeError("checkpoint_candidate_snapshot_save_failed")
                except Exception as exc:
                    generation_failed = True
                    self.wave_errors.append(
                        f"candidate_snapshot_save_error:{check_name}:adaptive:{type(exc).__name__}"
                    )
                    continue

            generated_payloads.extend(adaptive_payloads)
            if not adaptive_payloads:
                if _candidate_state is not None:
                    _candidate_state.clear_candidate_snapshots_ip(ip, check_name, {"adaptive"})
                self._checkpoint_mark_done_ip(ip, adaptive_checkpoint_check)
                self._save_checkpoint()
                continue

            # Run scanner again with adaptive payloads — isolated via ContextVar
            current_overrides = _FIELD_PAYLOAD_OVERRIDES.get() or {}
            _adaptive_token = _FIELD_PAYLOAD_OVERRIDES.set({**current_overrides, check_name: adaptive_payloads})
            _stage_token = _FIELD_PAYLOAD_STAGE.set("adaptive")

            try:
                with finishing_unit():
                    # 再開で未送信の値が無ければ基準値も送らず、単位を完了にする
                    has_unsent = getattr(scanner, "has_unsent_on_resume", None)
                    findings = (await scanner.scan_injection_point(ip, field)
                                if has_unsent is None or has_unsent(ip, adaptive_payloads) else [])
                for f in (findings or []):
                    if f is None:
                        continue
                    # Tag adaptive findings so they're identifiable
                    f.evidence = f"[AdaptiveAI] {f.evidence}"
                    self._record_finding(f, source=f"{field_name}[adaptive]")
                # 過検知の可能性があるため、critical が出ても残りのチェック種別の
                # adaptive パスを打ち切らない（見つかったからスキップしない）。
            except Exception as e:
                # payload 生成だけでなく実スキャンも adaptive 作業単位の一部。
                # 一時的なブラウザ/スキャン障害を完了扱いにせず resume で回収する。
                generation_failed = True
                console.print(f"    [yellow]Adaptive scanner error ({check_name}): {e}[/yellow]")
            else:
                # pre-check で deadline 有効でも scan 実行中に期限切れになると、
                # scanner 側 gate が payload を短絡し _FIELD_BUDGET_TRUNCATED に記録して正常 return する。
                # ここで truncated を再チェックせず mark_done すると resume が未送信 adaptive payload を
                # 恒久 skip して見逃す。truncated なら完了化せず未完のまま残す（resume で回収）。
                _truncated = _FIELD_BUDGET_TRUNCATED.get() or set()
                if check_name in _truncated:
                    generation_failed = True
                    _mark_partial = getattr(
                        self, "_mark_scan_matrix_budget_partial", None
                    )
                    if callable(_mark_partial):
                        _mark_partial(
                            ip,
                            check_name,
                            "field attack budget exceeded during adaptive pass; "
                            "check remains incomplete",
                        )
                else:
                    if _candidate_state is not None:
                        _candidate_state.clear_candidate_snapshots_ip(ip, check_name, {"adaptive"})
                        _candidate_state.mark_payload_fingerprints_complete_ip(
                            ip, check_name, "adaptive"
                        )
                    self._checkpoint_mark_done_ip(ip, adaptive_checkpoint_check)
                    # 後続 check の失敗やプロセス中断でも部分成功を保持する。
                    self._save_checkpoint()
            finally:
                _FIELD_PAYLOAD_STAGE.reset(_stage_token)
                _FIELD_PAYLOAD_OVERRIDES.reset(_adaptive_token)

            # CTF: scan page again after adaptive probe
            if self.flag_finder:
                try:
                    post_html = await self.browser.page.content()
                    self._check_page_for_flags(post_html, url)
                except Exception:
                    pass

        # 一部のチェックだけ成功した場合も、失敗分を resume で回収できるよう未完とする。
        return None if generation_failed else generated_payloads

    def _generate_heuristic_plans_for_pages(self, pages: list) -> dict:
        """
        Generate heuristic attack plans for all pages without calling the LLM.
        Used as a starting point for manual (interactive) plan editing.
        """
        plans: dict = {}
        for page in pages:
            if not page.forms and not page.url_params:
                continue
            plan = self.attack_planner._heuristic_plan(
                url=page.url,
                forms=page.forms[:self.max_forms],
                url_params=page.url_params,
            )
            plans[page.url] = plan
            console.print(
                f"  [dim cyan][HeuristicPlan][/dim cyan] {page.url}  "
                f"→ {len(plan.fields)} field(s)"
            )
        return plans

    def _is_script_subresource(self, url: str) -> bool:
        """URL が JavaScript スクリプトサブリソース（.js/.mjs/.cjs）かを判定する。"""
        from .url_extraction import is_script_subresource_url
        return is_script_subresource_url(url)

    async def _fetch_script_subresource(self, url: str) -> Optional[str]:
        """Fetch an external script subresource via direct GET.
        Returns the text body if 2xx, otherwise None."""
        if not self._is_access_allowed_url(url) or self._is_url_excluded(url):
            return None
        cache = getattr(self, "_script_subresource_cache", None)
        if cache is None:
            cache = {}
            self._script_subresource_cache = cache
        if url in cache:
            return cache[url]
        kwargs = self.httpx_client_kwargs(timeout=min(self.timeout, 10.0), follow_redirects=True)
        headers = self.auth_headers(url=url) if hasattr(self, "auth_headers") else {}
        body = None
        try:
            import httpx
            async with httpx.AsyncClient(**kwargs) as client:
                resp = await client.get(url, headers=headers)
                if 200 <= resp.status_code < 300 and resp.text:
                    body = resp.text
        except Exception:
            body = None
        cache[url] = body
        return body

    def _is_url_excluded(self, url: str) -> bool:
        return is_url_excluded(url, getattr(self, "exclude_urls", None))


    def _form_action_url(self, form: dict, page_url: str) -> str:
        """Return the resolved (absolute) action URL of a form, or page_url."""
        action = (form.get("action") or "").strip()
        if not action:
            return page_url
        if action.startswith(("http://", "https://")):
            return action
        try:
            return urljoin(page_url, action)
        except Exception:
            return page_url

    def _is_registration_url(self, url: str) -> bool:
        """Return True if the URL path looks like a new-account registration page."""
        return bool(_REGISTRATION_URL_RE.search(urlparse(url).path))

    def _is_registration_form(self, form: dict) -> bool:
        """
        Return True if this form appears to be a signup / account-creation form.
        Detection signals (any one is sufficient):
          1. A field name / id matches the confirm-password pattern.
          2. The form action URL matches the registration URL pattern.
        """
        # Signal 1: confirm-password field present
        for inp in form.get("inputs", []):
            name = inp.get("name", "") or inp.get("id", "")
            if name and _REGISTRATION_FIELD_RE.match(name):
                return True
        # Signal 2: form action points to a registration endpoint
        action = form.get("action", "")
        if action and _REGISTRATION_URL_RE.search(urlparse(action).path):
            return True
        return False

    def _check_page_for_flags(self, text: str, source: str = ""):
        """Search text for CTF flags; print a banner and store any new finds."""
        if not self.flag_finder or not text:
            return
        found = self.flag_finder.find(text)
        for flag in found:
            # 同じ flag を伏せる前後の本文の両方から見つけるので、生と伏せた形の組だけ重複にする
            # （秘密の値だけが違う 2 件は別の flag）。
            masked = output_masks.mask(flag)
            if not any(flag == f or flag == output_masks.mask(f) or masked == f for f, _ in self.ctf_found_flags):
                self.ctf_found_flags.append((flag, source))
                console.print()
                console.print(
                    f"  [bold white on red]  🚩 FLAG FOUND  [/bold white on red]"
                )
                console.print(
                    f"  [bold yellow]{flag}[/bold yellow]"
                    f"  [dim](source: {source})[/dim]"
                )
                console.print()

    def _notify_defer_until_verify(self, f: Finding) -> bool:
        """検出時通知を保留し verify 後に通知すべきか。

        _phase_verify が最終 state を確定する finding（verifiable かつ非 dialog）は True。
        これらは confidence=confirmed 起点で reproduced でも後で unreproduced へ落ちうるため、
        検出時に confirmed 通知せず、reproduced 確定後にのみ通知する。dialog 確証や
        非 verifiable（mail_header の OOB 等）は verify を通らないので検出時に通知する。
        """
        return f.check_type in self._VERIFIABLE_CHECKS and not f.dialog_confirmed

    def _record_finding(self, f: Finding, source: str = ""):
        if f is None:
            return
        dedup_key = finding_dedup_key_for(f)
        if dedup_key not in self._finding_dedup and output_masks.replace_restored(
                self.all_findings, f, finding_dedup_key_for):
            self._finding_dedup.add(dedup_key)
        if dedup_key not in self._finding_dedup:
            # Finding bypassed scanner.record_finding (e.g. direct engine creation).
            # Register it in the shared state now.
            self._finding_dedup.add(dedup_key)
            self.all_findings.append(f)
        # Side effects must always run here.
        # scanner.record_finding() pre-adds the dedup key and appends to all_findings
        # so the branch above is skipped for normal scanner findings — but console
        # output, webhook, payload learning, and flag scanning were never triggered
        # because the old early-return prevented reaching this code.
        # verify で最終 state が確定する finding（verifiable かつ非 dialog）は検出時に通知しない。
        # confidence=confirmed 起点で reproduced になっていても _phase_verify が unreproduced/
        # skipped へ落としうるため、早期の confirmed 誤通知を避け、確定後（reproduced 分岐）に通知する。
        if self._notifier and not self._notify_defer_until_verify(f):
            # fire-and-forget せず task を保持し、scan 終了前に並行 drain する。
            self._notify_tasks.append(
                asyncio.ensure_future(
                    self._notifier.notify_finding(f, self.target_url)
                )
            )
        label = f.check_type.upper()
        loc = f" on [yellow]{source}[/yellow]" if source else ""
        console.print(
            f"    [bold red][FINDING][/bold red] {label}{loc} — {output_masks.clip(f.evidence, 80)}"
        )
        # 利用者の検査値は学習ファイル（別の保存先）へ写さない。
        if f.payload and self.enable_payload_learning and "payload_catalog" not in f.evidence_details:
            # 記録の鍵は finding 自身の url の origin（scheme://host[:port]・primary target_url
            # ではない）。マルチオリジンスキャン（target_urls）で origin B の finding を primary
            # バケツへ入れると、B 固有のトークン/コールバックを含む payload が origin A の
            # プロンプトへ漏れ、統計が誤ターゲットを誘導する。host だけだと同一ホスト別
            # scheme/port を取り違える。origin_key は userinfo を除外するので、埋め込み資格情報
            # を永続学習ファイルへ書かない。参照側（base.get_payloads）も同じ origin_key で揃える。
            _domain = origin_key(f.url)
            self.payload_learner.record(f.check_type, f.payload, success=True, domain=_domain)
        if self.flag_finder:
            self._check_page_for_flags(f.evidence, f.url)
            body = (f.response or {}).get("body", "") or ""
            if body:
                self._check_page_for_flags(body, f.url)
            if f.dialog_message:
                self._check_page_for_flags(f.dialog_message, f.url)

    # =========================================================================
    # Phase 4.5: Verification — re-test each finding to catch false positives
    # =========================================================================

    _VERIFIABLE_CHECKS = frozenset({
        "xss",
        "sqli",
        "os",
        "ssti",
        "path_traversal",
        "open_redirect",
        "header_injection",
        "nosql",
        "ssrf",
        "deserialization",
        "ldap",
        "xxe",
        "file_upload",
        "race_condition",
        "request_smuggling",
        "websocket",
        "graphql_introspection",
        "graphql_batch",
        "graphql_injection",
        "graphql_sensitive",
        "jwt_no_expiry",
        "jwt_sensitive_data",
        "jwt_weak_secret",
        "jwt_alg_none",
        "jwt_kid_injection",
        "jwt_payload_tamper",
        "cors",
        "host_header",
        "dom_xss",
        "stored_xss",
        "privesc_unauth",
        "privesc_vertical",
        "privesc_horizontal",
        "privesc_param_idor",
        "privesc_cross_acct",
        "privesc_action",
        "privesc_bypass",
        "info_disclosure",
        "directory_artifacts",
        "session",
        "security_headers",
    })

    async def _drain_notifications(self) -> None:
        """保留中の per-finding 通知タスクを並行 drain する。

        検出時・検証昇格時の通知は ensure_future で非ブロッキングに投げ、ここで
        まとめて gather する。await 直列化（低速 webhook で verify が最大10秒×件数
        ブロックし watchdog 終了）を避けつつ、shutdown 前の取りこぼしを防ぐ。
        """
        tasks = [t for t in getattr(self, "_notify_tasks", []) if t is not None]
        self._notify_tasks = []
        if tasks:
            import asyncio as _asyncio
            await _asyncio.gather(*tasks, return_exceptions=True)

    async def _phase_verify(self):
        """
        Re-inject each finding's exact payload to confirm the vulnerability
        is reproducible.  Findings that cannot be verified are kept as assumed;
        findings that do not reproduce are marked verified=False (kept in the
        report with a ⚠ badge, not deleted).
        """
        from urllib.parse import parse_qs, urlparse

        # 読み戻した finding の URL は伏せた形。今回の実 URL が 1 つに決まるものだけ戻す。
        for f in self.all_findings:
            if output_masks.is_unresolved(f.url):
                f.url = output_masks.real_url(f.url, (*self.visited_urls, *self.reached_urls))
        to_verify = [
            f for f in self.all_findings
            if f.check_type in self._VERIFIABLE_CHECKS and not f.dialog_confirmed
            and not ScanEngine._finding_user_skipped(self, f)
        ]
        ledger = getattr(getattr(self, "request_logger", None), "probe_ledger", None)
        if ledger is not None:
            from .checkpoint import unit_key
            for finding in to_verify:
                check = "graphql" if finding.check_type.startswith("graphql_") else finding.check_type
                rules = ((finding.evidence_type,) if check in {"cors", "security_headers", "websocket"} else
                         (finding.check_type,) if check == "graphql" else
                         ("dom_xss_verify",) if check == "dom_xss" else ())
                ledger.expect(unit_key(finding.url, finding.field_name, 0, check)
                              + "\x1everify:" + finding.evidence_type, check, rules=rules,
                              role="verify", reason="" if rules else "uninstrumented_detector_contract")
            ledger.write_manifest()
        if not to_verify:
            return

        console.print(
            Rule(
                f"[bold blue] Phase 4.5  ·  Verification ({len(to_verify)} finding(s)) [/bold blue]",
                style="blue",
            )
        )
        if self.monitor:
            await self.monitor.emit_status(
                f"Verification: re-testing {len(to_verify)} finding(s)", "running"
            )

        self._profile(f"verify: {len(to_verify)} findings to verify")
        # verify 1 件あたりの上限。固定 180s だと利用者設定の --timeout（上限なし）を無視し、
        # 遅い対象では正当な検証（navigate+baseline+apply+fire+content の複数リクエスト）が
        # cancel されて skipped 化し、confirmed からも通知からも漏れる。
        # request timeout があれば数ステップ分（×6）を確保しつつ、従来の 180s を下限に保つ。
        _browser = getattr(self, "browser", None)
        _req_to = ((getattr(_browser, "timeout", 0) or 0) / 1000.0) if _browser else 0.0
        verify_budget = (
            max(_VERIFY_ONE_TIMEOUT_S, 6.0 * _req_to) if _req_to else _VERIFY_ONE_TIMEOUT_S
        )
        _recover = getattr(self, "_recover_if_dialog_flood", None)
        _dlg_verify = getattr(_browser, "dialog_total", 0)
        for i, finding in enumerate(to_verify):
            skipped = False
            state = ""
            phase_gate.mark_unit(self)
            self._profile(
                f"  verify #{i+1}/{len(to_verify)}: {getattr(finding, 'check_type', '?')} "
                f"@ {getattr(finding, 'url', '?')}"
            )
            try:
                if _browser is not None and callable(_recover):
                    _dlg_verify = await asyncio.wait_for(
                        _recover(_dlg_verify), timeout=verify_budget
                    )
                    if getattr(_browser, "_recovery_failed", False):
                        raise RuntimeError("verification page recovery failed")
                if getattr(self, "_concurrent_attack_ran", False):
                    # 並列 attack 後は global cookie が baseline のままなので、finding URL 宛の
                    # Cookie を browser jar から都度再スコープする（worker-local 値は捨てられている）。
                    # 再同期失敗時は前 finding の scoped Cookie が残るため、別ホスト/
                    # path のセッションで検証（漏えい＋偽陰性）せず下の except で skipped へ倒す。
                    # 再同期自体も wedge しうる（page.context.cookies()）ため verify 1 件と同じ上限で有界化し、
                    # TimeoutError は下の except で skipped へ倒す。
                    if not await asyncio.wait_for(
                        self._sync_cookies_from_browser(
                            self._browser, for_url=getattr(finding, "url", "") or ""
                        ),
                        timeout=verify_budget,
                    ):
                        raise RuntimeError("per-finding cookie 再同期に失敗（誤セッション検証を回避）")
                # 1 件の finding 検証が wedge しても verify フェーズ全体（＝スキャン）を
                # 止めないよう有界化する。verify_finding は navigate/baseline/apply/fire を
                # 重ねるため、特定 finding（例: 反射 XSS の再現）で内部 await が返らないと
                # 外側 SCAN_TIMEOUT_S まで到達し全 E2E が停止していた。
                # timeout は下の except（TimeoutError も Exception）で "skipped"＝未検証
                # （要手動確認）に倒す：finding は消さず、CONFIRMED にも上げない。
                state = await asyncio.wait_for(
                    self._verify_one(finding), timeout=verify_budget
                )
            except Exception as exc:
                # 想定外の例外（破損 provenance の復元失敗など）や上記 timeout で verify
                # フェーズ全体を止めない。1 件の異常が残り全 finding の検証を巻き込むのを防ぐ。
                # 黙って検出力を落とさないよう wave_errors に記録する。
                skipped = True
                errors = getattr(self, "wave_errors", None)
                if errors is None:
                    self.wave_errors = errors = []
                errors.append(
                    f"verify:{finding.check_type}: {type(exc).__name__}: {exc}"
                )
                console.print(
                    f"  [yellow][VERIFY-SKIP][/yellow] {finding.check_type.upper()} "
                    f"on [yellow]{finding.field_name}[/yellow]: "
                    f"{type(exc).__name__} — 未検証（要手動確認）"
                )
            # 再検証が発火させた flood を次 finding へ持ち越さない。復旧失敗も未検証として
            # Finding を残し、劣化 page の空応答を正常な非再現へ丸めない。
            if _browser is not None and callable(_recover):
                try:
                    _dlg_verify = await asyncio.wait_for(
                        _recover(_dlg_verify), timeout=verify_budget
                    )
                    if getattr(_browser, "_recovery_failed", False):
                        raise RuntimeError("verification page recovery failed")
                except Exception as exc:
                    skipped = True
                    self.wave_errors.append(
                        f"verify_recovery:{finding.check_type}: {type(exc).__name__}: {exc}"
                    )
            if state == "unreproduced" and phase_gate.unit_interrupted(self):
                skipped = True  # 一時停止で再送を省いた検証は「再現しない」と言えない。
            if skipped:
                # 検証を実行できなかった＝**再現していない**。report/SARIF で可視化するため
                # verified を倒し（既存の ⚠ 要確認 + note 経路に載せる）、正常な非再現
                # （false positive 疑い）とは別文言で理由を残す。finding は削除せず manual
                # review 扱いにする（過検知を消さない＝検出力は落とさない）。CONFIRMED
                # （reproduced）には決して落とさない。
                finding.apply_verification(
                    "skipped", "検証が例外で実行できず未再現（要手動確認）"
                )
            elif state == "reproduced":
                finding.apply_verification("reproduced", "")
                # 検出時は assumed(verified=False)で通知ゲートに弾かれた verifiable finding が、
                # ここで reproduced へ昇格する。確証時に通知する（dedup 済のものは再送されない）。
                _notifier = getattr(self, "_notifier", None)
                if _notifier:
                    # 昇格通知を task として保持（await で verify を直列ブロックしない）。
                    # scan 終了前に _drain_notifications() が並行 drain するため取りこぼさない。
                    # dedup 済は再送されない。
                    getattr(self, "_notify_tasks", []).append(
                        asyncio.ensure_future(
                            _notifier.notify_finding(finding, getattr(self, "target_url", ""))
                        )
                    )
                label = ("[yellow][ASSUMED][/yellow]" if "payload_catalog" in finding.evidence_details
                         else "[green][CONFIRMED][/green]")
                console.print(
                    f"  {label} {finding.check_type.upper()} "
                    f"on [yellow]{finding.field_name}[/yellow]: reproduced"
                    + ("（互換性不明の検査値のため未確証）"
                       if "payload_catalog" in finding.evidence_details else "")
                )
            elif state == "assumed":
                # 検証不能は finding を落とさない従来方針を維持しつつ、実再現とは分ける。
                finding.apply_verification("assumed", "")
                console.print(
                    f"  [yellow][ASSUMED][/yellow] {finding.check_type.upper()} "
                    f"on [yellow]{finding.field_name}[/yellow]: kept (not re-verified)"
                )
            else:
                finding.apply_verification(
                    "unreproduced",
                    "2回目の試行で再現できませんでした (possible false positive)",
                )
                console.print(
                    f"  [yellow][UNCONFIRMED][/yellow] {finding.check_type.upper()} "
                    f"on [yellow]{finding.field_name}[/yellow]: not reproduced"
                )
            if self.monitor:
                # 生成時の初期 state（assumed 等）で積まれた snapshot を検証結果で差し替え、
                # ライブ（/api・ダッシュボード）が最終 scan_complete を待たず正しく見えるようにする。
                await self.monitor.emit_finding_update(finding.to_dict())
                await self.monitor.emit_status(
                    f"検証 {i+1}/{len(to_verify)}: {finding.check_type}/{finding.field_name}",
                    "running",
                )
                await self.monitor.emit_progress(
                    current=self.completed_fields,
                    total=self.total_fields,
                    message=f"verification {i+1}/{len(to_verify)}",
                    phase="verify",
                    unit="finding",
                    total_known=True,
                    eta_current=i + 1,
                    eta_total=len(to_verify),
                )

    @staticmethod
    def _finding_has_unsendable_redaction(f: Finding) -> bool:
        """finding の再送元に資格情報の伏せ字マーカーが入っていて、実値として送れないか（純粋）。

        checkpoint は finding の証跡（url のクエリ・request 等）の資格情報値を伏せて保存する。resume で
        復元した finding の verify では、url（クエリ値）は常に再送元。request/evidence_details は
        provenance（form/url_param/json_body）を持たない検証（privesc/graphql/websocket 等）だけが
        再送元で、provenance 付きは証跡としてのみ使う。マーカーは保存時の label に依らず形で判定する。
        """
        import json as _j
        if url_scope.has_secret_marker(f.url) or output_masks.is_unresolved((f.url, f.payload)):
            return True
        if f.injection_location:
            return False
        # 再送元は request のほか、検証が読む evidence_details（ws_url 等）にもなりうる
        dumped = _j.dumps([f.request or {}, f.evidence_details or {}], ensure_ascii=False, default=str)
        return url_scope.has_secret_marker(dumped) or output_masks.is_unresolved(dumped)

    @staticmethod
    def _record_verify_skip(engine, f: Finding, scanner) -> None:
        """verify を再送せず terminal にする場合の probe 台帳記録（graphql/websocket のみ）。

        台帳が検証を「実行 0」の EVIDENCE_INCOMPLETE と誤表示しないよう、skip を明示する。
        state-profile ゲートと伏せ字ゲートが共有する。"""
        if scanner is None:
            return
        from .checkpoint import unit_key
        if f.check_type.startswith("graphql_"):
            check, rules = "graphql", (f.check_type,)
        elif f.check_type == "websocket":
            check, rules = "websocket", (f.evidence_type,)
        else:
            return
        with ScanEngine._evidence_scope(engine, unit_key(f.url, f.field_name, 0, check)
                + "\x1everify:" + f.evidence_type, check, rules=rules, role="verify", url=f.url):
            scanner.record_evidence_skip(f.url, rules=rules, role="verify")

    async def _verify_one(self, f: Finding) -> str:
        """
        Re-inject f.payload into f.field_name on f.url and check if the
        vulnerability is still reproducible.  Returns ``reproduced`` only when
        the second attempt confirms it, ``unreproduced`` when the second attempt
        does not, and ``assumed`` when verification cannot be performed and the
        finding must be kept without penalty.
        """
        from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
        import re as _re

        # state profile: 検証再送も profile に従う。復元 finding の再構築 ip は method/action
        # metadata を欠く（GET 既定になる）ため、finding が実際に送った request の method/url で
        # 判定する（unrestricted checkpoint を read-only/controlled-write で resume した際に、
        # 破壊的 POST finding が verify で再送されるのを防ぐ）。method 既知時のみ gate する。
        from wscan.state_profile import may_submit as _may_submit
        _req = f.request or {}
        # 常時状態変更 scanner（deserialization/nosql/graphql/mass_assignment/prototype_pollution）は
        # request に method を持たなくても POST 相当。宣言メソッド不問で POST として判定する。
        _vscanner = self.scanners.get(
            "graphql" if f.check_type.startswith("graphql_")
            else "jwt" if f.check_type.startswith("jwt_")
            else "privesc" if f.check_type.startswith("privesc_")
            else f.check_type
        )
        if ScanEngine._finding_has_unsendable_redaction(f):
            # 伏せ字を実値として再送すると偽の失敗（ログイン失敗等）で誤判定する → penalize しない terminal
            ScanEngine._record_verify_skip(self, f, _vscanner)
            self.wave_errors.append(f"verify_skipped_redacted_request:{f.check_type}")
            return "assumed"
        _forced_post = bool(getattr(_vscanner, "ALWAYS_STATE_CHANGING", False))
        _req_method = ("POST" if _forced_post else "") or _req.get("method") or f.injection_method or ""
        _req_target = _req.get("url") or f.url
        if _req_method and not _may_submit(
            getattr(self, "state_profile", "unrestricted"),
            method=_req_method,
            action=f"{_req_target} {f.url}",
        ):
            errors = getattr(self, "wave_errors", None)
            if errors is None:
                self.wave_errors = errors = []
            errors.append(f"state_change_skipped:verify:{f.check_type}")
            ScanEngine._record_verify_skip(self, f, _vscanner)
            return "assumed"  # profile がこの再送を許さない → penalize しない terminal state

        if f.check_type.startswith("graphql_"):
            scanner_key = "graphql"
        elif f.check_type.startswith("jwt_"):
            scanner_key = "jwt"
        elif f.check_type.startswith("privesc_"):
            scanner_key = "privesc"
        else:
            scanner_key = f.check_type
        scanner = self.scanners.get(scanner_key)
        if scanner is None:
            return "assumed"  # no scanner available → keep without claiming reproduction

        verifier = getattr(scanner, "verify_finding", None)
        if verifier:
            # json verify 中に失効/transport 失敗が起きたら、汎用フォールバック
            # （下の _apply_ip 再送）へ落とさず terminal な "assumed"（penalize しない
            # indeterminate）にする。scanner の verify が None を返しても _verify_one は
            # 既定でフォールバックを実行し、401/空応答を脆弱性応答として評価して
            # unreproduced にしてしまうため。
            self._api_auth_failed = False
            self._json_probe_failed = False
            from .checkpoint import unit_key
            rules = ((f.evidence_type,) if scanner_key in {"cors", "security_headers", "websocket"} else
                     (f.check_type,) if scanner_key == "graphql" else
                     ("dom_xss_verify",) if scanner_key == "dom_xss" else ())
            if scanner_key in {"graphql", "websocket"}:
                f.evidence_details.pop("verification_attempt_ids", None)
            with ScanEngine._evidence_scope(self, unit_key(f.url, f.field_name, 0, scanner_key) + "\x1everify:" + f.evidence_type,
                                      scanner_key, rules=rules, role="verify", url=f.url):
                scanner_result = await verifier(f)
            # 結果値(None/False/True)に関わらず、verify 中に失効/transport 失敗が起きたら
            # 判定を信頼せず terminal な "assumed" にする。scanner の verify は transport 失敗
            # 時に False を返す経路（error-based の空 body・boolean の空 baseline）があり、
            # None だけを見ると「検証リクエストが失敗しただけ」で unreproduced に誤格下げ
            # してしまうため、結果値より前に flag を確認する。
            if self._api_auth_failed or self._json_probe_failed:
                return "assumed"
            if scanner_key in {"graphql", "websocket"} and scanner_result is not None:
                ledger = getattr(getattr(self, "request_logger", None), "probe_ledger", None)
                accepted = []
                ids = (f.evidence_details or {}).get("verification_attempt_ids", ())
                if ledger:
                    from .probe_recorder import completion_identity
                    unit = completion_identity(unit_key(f.url, f.field_name, 0, scanner_key) + "\x1everify:" + f.evidence_type)
                    accepted = [r for rows in ledger._correlated_decisions().values() for r in rows
                                if r.get("attempt_id") in ids and r.get("role") == "verify"
                                and r.get("completion_unit") == unit
                                and r.get("outcome") == ("matched" if scanner_result else "no_match")]
                if not accepted or ledger.evidence_incomplete:
                    return "assumed"
            if scanner_key in {"graphql", "websocket"} and scanner_result is None:
                return "assumed"
            # SSTI/SQLi needs a retrieved control or valid probe. An indeterminate scanner result must
            # not become confirmed or refuted through the generic expected-string fallback.
            if f.check_type in {"sqli", "ssti"} and scanner_result is None:
                return "assumed"
            if scanner_result is not None:
                # SSTI has an HTTP-level fallback below for URL parameters. Use
                # it when browser-based scanner verification could not reproduce
                # the finding, because loaded assets can make the latest browser
                # response pair point at a script rather than the vulnerable URL.
                if f.check_type == "ssti" and scanner_result is False:
                    pass
                else:
                    return "reproduced" if scanner_result else "unreproduced"

        # scanner 固有 verify で判定不能だった場合も、保存済み provenance を唯一の注入先にする。
        try:
            ip = injection_point_from_finding(f)
        except ProvenanceError:
            return "assumed"  # 壊れた provenance は再送せず、既存慣行どおり penalize しない。
        if ip is None:
            # location が空の旧 Finding だけ、従来の URL クエリ推測へ fallback する。
            is_url_param_guess = f.field_name in parse_qs(
                urlparse(f.url).query, keep_blank_values=True
            )
            ip = (
                InjectionPoint.for_url_param(f.url, f.field_name)
                if is_url_param_guess
                else InjectionPoint.for_form(f.url, f.field_name, 0)
            )

        if f.check_type == "ssti" and ip.location == "url_param":
            try:
                import httpx
                from wscan.scanners.ssti import SSTI_PROBES
                expected_values = [
                    expected for probe, expected, _engine in SSTI_PROBES
                    if probe == f.payload
                ]
                if expected_values:
                    parsed = urlparse(f.url)
                    qs = parse_qs(parsed.query, keep_blank_values=True)

                    def _with_value(value: str) -> str:
                        new_qs = dict(qs)
                        new_qs[f.field_name] = [value]
                        return urlunparse(parsed._replace(query=urlencode(new_qs, doseq=True)))

                    async with httpx.AsyncClient(
                        **self.httpx_client_kwargs(
                            follow_redirects=True,
                            timeout=self.timeout,
                        )
                    ) as client:
                        baseline_url = _with_value("wscan_ssti_baseline")
                        probe_url = _with_value(f.payload)
                        baseline_resp = await client.get(
                            baseline_url,
                            headers=self.auth_headers(url=baseline_url),
                        )
                        self.record_probe_status(
                            baseline_resp.status_code, baseline_resp.url
                        )
                        probe_resp = await client.get(
                            probe_url,
                            headers=self.auth_headers(url=probe_url),
                        )
                        self.record_probe_status(probe_resp.status_code, probe_resp.url)
                    baseline_text = baseline_resp.text
                    probe_text = probe_resp.text
                    for expected in expected_values:
                        base_count = baseline_text.count(expected)
                        if expected in probe_text and (
                            base_count == 0 or probe_text.count(expected) > base_count
                        ):
                            return "reproduced"
                    return "unreproduced"
            except Exception:
                pass

        try:
            await self.browser.navigate(f.url, retries=self.navigation_retries)
            self.browser.reset_dialog()
            self._api_auth_failed = False
            self._json_probe_failed = False
            source, pair = await scanner._apply_ip(ip, f.payload)
            await asyncio.sleep(self._effective_delay)

            # 汎用フォールバックの json 再送でも失効/transport 失敗を拾い、401/空応答を
            # 脆弱性応答として評価せず terminal な "assumed" へ倒す。
            if ip.location == "json_body" and (
                self._api_auth_failed or self._json_probe_failed
            ):
                return "assumed"

            if f.check_type == "xss":
                reproduced = self.browser.dialog_fired or bool(
                    source and scanner._check_reflected(source, f.payload)
                )
                return "reproduced" if reproduced else "unreproduced"

            elif f.check_type == "sqli":
                body = pair.get("response", {}).get("body", "") or source or ""
                reproduced = bool(scanner.check_response_for_patterns(body, SQL_ERROR_PATTERNS))
                return "reproduced" if reproduced else "unreproduced"

            elif f.check_type == "os":
                OS_OUT_PATTERNS = [r"root:x:", r"uid=\d+\(", r"volume serial", r"directory of"]
                reproduced = any(
                    _re.search(p, source or "", _re.IGNORECASE)
                    for p in OS_OUT_PATTERNS
                )
                return "reproduced" if reproduced else "unreproduced"

            elif f.check_type == "ssti":
                try:
                    from wscan.scanners.ssti import SSTI_PROBES
                    expected_values = [
                        expected for probe, expected, _engine in SSTI_PROBES
                        if probe == f.payload
                    ] or [expected for _probe, expected, _engine in SSTI_PROBES]
                except Exception:
                    expected_values = ["49", "7777777", "7046029209275649121"]
                reproduced = any(expected in (source or "") for expected in expected_values)
                return "reproduced" if reproduced else "unreproduced"

            else:
                return "assumed"  # path_traversal etc. — difficult to re-check, keep without claiming reproduction

        except Exception:
            return "assumed"  # navigation/injection failure → keep without claiming reproduction

    # =========================================================================
    # Phase 4: Report
    # =========================================================================

    def _merge_additional_report_findings(self) -> None:
        """スコープ内の外部 Finding を一度だけ追加する（重複も出自別に保持）。"""
        if not self.additional_report_findings:
            return

        allowed_findings: list[Finding] = []
        excluded_count = 0
        for finding in self.additional_report_findings:
            url = str(getattr(finding, "url", "") or "").strip()
            if (
                self._is_attack_target_url(url)
                and not self._is_url_excluded(url)
                and self._check_type_requested(finding.check_type)
            ):
                allowed_findings.append(finding)
            else:
                excluded_count += 1

        self.all_findings.extend(allowed_findings)
        self.additional_report_findings.clear()
        if excluded_count:
            console.print(
                f"  [yellow]Agent Finding をスコープ/除外設定により "
                f"{excluded_count} 件除外しました。[/yellow]"
            )

    def _phase_report(self):
        console.print(Rule("[bold green] Phase 4 / 4  ·  Report [/bold green]", style="green"))
        self._save_evidence()
        self._generate_report()
        self._print_summary()
        # A-3: Save payload learning data (if enabled)
        if self.enable_payload_learning:
            try:
                self.payload_learner.save()
            except Exception as e:
                # 書込不可でも scan 結果は有効（学習のみスキップ＝検査入力は減らさない）。
                console.print(f"[yellow]payload 学習データを保存できません（学習をスキップ、scan は継続）: {e}[/yellow]")

    async def _phase_report_async(self):
        """Async wrapper for report phase — runs A-1 AI analysis + J remediation after report."""
        # J: LLM リメディエーション提案
        if self.enable_ai_analysis and self.all_findings:
            try:
                from wscan.remediation import generate_fix
                for finding in self.all_findings:
                    if not getattr(finding, "ai_fix", ""):
                        fix_text, fix_is_ai = await generate_fix(finding, self.payload_gen)
                        finding.ai_fix = fix_text
                        # 実際に LLM で生成したか（静的テンプレートか）を記録し、
                        # レポートで "AI 推奨修正" と静的ガイダンスを出し分ける。
                        finding.ai_fix_is_ai = fix_is_ai
            except Exception:
                pass

        # core report/evidence を先に永続化する。AI 分析(_ai_analysis_report)は集約1+finding毎
        # 最大10リクエスト×60s×retries で数十分かかりうるため、先に決定論スキャンの成果物を確実に
        # 残し、途中中断でも core report を失わない。
        self._phase_report()
        await self._drain_notifications()  # 完了通知（長い AI 分析の前に送り切る）
        # A-1: post-scan AI analysis（永続化後に実行）。その report-role 呼び出しは evidence.json の
        # llm_calls 集計後に llm_calls.jsonl へ追記されるため、完了後に集計値だけ refresh して
        # 監査ファイルと総数を一致させる（core report/report ファイルはそのまま）。
        if self.enable_ai_analysis:
            ai_text = await self._ai_analysis_report()
            self._refresh_evidence_observability()
            if ai_text and self.monitor:
                await self.monitor.emit("ai_analysis", {"text": ai_text})

    def _refresh_evidence_observability(self) -> None:
        """AI 分析後に evidence.json と HTML の observability（llm_calls 総数）を実態へ更新する。

        core report/evidence は _phase_report で先に永続化済み。post-scan AI 呼び出しは集計後に
        llm_calls.jsonl へ追記されるため、その分を反映して総数を実態に合わせる。evidence.json は
        原子的に置換し、HTML はテンプレートを再描画する（描画時に live 値を読むので集計値が
        JSONL/evidence と一致する）。失敗しても既存の成果物は壊さない（ベストエフォート）。
        """
        import json
        import os
        path = self.output_dir / "evidence.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return
        try:
            data["observability"] = self._observability_report_data()
            if getattr(self, "scan_aborted", False) and not data.get("aborted"):
                # AI 分析中の stop は core evidence の保存後に起きるので、終端状態を直す。
                from .terminal_outcome import terminal_outcome
                data.update(aborted=True, status="aborted", terminal_outcome=terminal_outcome(
                    "aborted", "; ".join(str(reason) for reason in self.wave_errors)
                ))
            # アトミックに置換する。write_text は書き込み前に既存の有効な evidence.json を
            # truncate するため、途中中断/ディスク満杯で core evidence を空/破損させ得る。
            # 一時ファイルへ書き切ってから os.replace で入れ替える（失敗時も元ファイルは無傷）。
            tmp = path.with_name(path.name + ".tmp")
            tmp.write_text(
                output_masks.mask(json.dumps(data, ensure_ascii=False, indent=2)), encoding="utf-8"
            )
            os.replace(tmp, path)
        except Exception:
            pass
        # HTML も再描画して observability の表示値を分析後の実数に一致させる（ブラウザは再オープン
        # しない）。初回の core-report 永続化は済んでいるので、失敗しても成果物は残る。
        try:
            self._render_report_templates()
        except Exception:
            pass

    def _init_llm_budget(self, explicit: dict, yaml_budget, saved_llm) -> None:
        """検査の LLM 予算を決めて配線する。費用上限があるのに単価が不明なら始めない。"""
        saved = None
        if saved_llm is not None:
            from . import llm_settings

            saved = llm_settings.load_saved_llm(saved_llm.raw).budget
        budget = llm_budget.resolve_scan_budget(explicit, llm_budget.env_budget(), yaml_budget, saved)
        pg = self.payload_gen
        pg.scan_budget_state = llm_budget.ScanBudgetState(budget) if budget else None
        if budget:
            pg.scan_budget_state.on_change = self._persist_llm_usage
            if phase_gate.authority(getattr(self, "phase_owner", None)):
                pg.scan_budget_state.on_blocked = self.phase_owner.record_llm_budget_exhausted
        pg.on_rate_wait = self._on_llm_rate_wait
        pg.on_budget_notice = self._on_llm_budget_notice
        pg.check_llm_abort = self._check_llm_abort
        unknown = llm_budget.unknown_price_connections(
            pg, budget, ("planner", "payload", "adaptive", "report", "page_analysis", "passive_alert"))
        if unknown:
            raise llm_budget.BudgetConfigError(
                "費用の上限がありますが、単価（price）が設定されていない LLM 接続があります: "
                + ", ".join(unknown))

    def _persist_llm_usage(self) -> bool:
        """予約の前後に使用量を保存する。保存先があるのに書けなかったときだけ False。"""
        if not self.enable_checkpoint or self.checkpoint is None:
            return True  # --no-checkpoint と初期化前はメモリだけで数える
        return self._save_checkpoint()

    def _on_llm_rate_wait(self, seconds: float) -> None:
        # レート待ちは利用者の一時停止と同じく、欄の時間予算に数えない。
        now = time.monotonic()
        _exclude_from_field_deadline(now, now + seconds)
        if self.monitor and getattr(self, "_llm_rate_wait_event", None) is None:
            self._llm_rate_wait_event = asyncio.create_task(
                self.monitor.emit_status("LLM のレート待ち", "info"))

    def _on_llm_budget_notice(self, message: str) -> None:
        if self.monitor:
            self._llm_budget_event = asyncio.create_task(self.monitor.emit_status(message, "warning"))

    def _check_llm_abort(self) -> None:
        if self.controller.abort_requested():
            raise AbortScan()

    async def _on_llm_exhausted(self, action: str, role: str, reason: str) -> None:
        """LLM の主接続と候補が尽きたときの pause / stop（``llm.on_llm_exhausted``）。

        判断（pause/stop）は 1 スキャンに 1 回。検査中の呼び出しはここで止まる。stop は
        ``AbortScan`` を送出し、pause は再開か中止まで待つので、呼び出し元が「LLM は
        使えない」として適応検査を完了扱いにすることはない。
        """
        controller = self.controller
        if not getattr(self, "_llm_exhausted_seen", False):
            self._llm_exhausted_seen = True
            if action == "pause" and (self.monitor is None or not self.monitor.has_operator()):
                console.print(
                    "[yellow]on_llm_exhausted: 操作者がいないため pause は stop として扱います[/yellow]"
                )
                action = "stop"
            self.wave_errors.append(f"llm_exhausted:{action}:{role or 'default'}:{reason}")
            if action == "stop":
                _stop_for_llm(self)
                message = "LLM の接続候補が尽きたため、スキャンを中断します"
            elif controller.request_pause():
                message = "LLM の接続候補が尽きたため一時停止しました。再開か中止を選んでください"
                self._llm_pause_watch = asyncio.create_task(
                    _stop_when_operator_leaves(self, role, reason)
                )
                await self.monitor.emit_intervention_state(paused=True)
            else:
                return  # 検査ループ終了後（レポート生成中など）は止める対象が無い
            console.print(f"[yellow]{message}[/yellow]")
            if self.monitor:
                await self.monitor.emit_status(message, "paused" if action == "pause" else "warning")
        stopping = getattr(self, "_llm_stop", False)
        if not (getattr(self, "_llm_gate_open", False) and (stopping or controller.paused())):
            return
        # 生成済みの単位の中の補助生成（mutation）は、単位の完了を左右しない。
        optional = in_finishing_unit() and role != "payload"
        if role == "adaptive" and not optional:
            _LLM_HELD.set(True)
        started = time.monotonic()
        try:
            await controller.wait_if_paused_or_abort()
        except AbortScan:
            # LLM 起因の stop（待っている間に決まった場合も含む）では、補助生成なしで
            # 単位を送り切らせる。利用者の中止は除く。
            if not optional or controller.abort_requested():
                raise
        # 判断を待った時間は、欄の時間予算に数えない。
        _exclude_from_field_deadline(started, time.monotonic())

    def _terminal_status(self, *, scan_aborted: Optional[bool] = None) -> str:
        """暗号化された保存証明・live completion 共通の終端ステータス判定。
        aborted を最優先し、authentication failure または unverified のとき「incomplete」に
        し、正常完了時のみ「done」とする（不一致 terminal truth を防止）。
        """
        aborted = getattr(self, "scan_aborted", False) if scan_aborted is None else scan_aborted
        if aborted:
            return "aborted"
        if getattr(self, "_execution_failed", False):
            return "failed"
        auth_state = getattr(self, "authentication_state", {"state": "unknown"})
        auth_failed = (auth_state.get("state") in ("failure", "configured")) or any(
            e.startswith(("authentication_incomplete:", "authentication_unverified:"))
            for e in getattr(self, "wave_errors", [])
        )
        recon_incomplete = any(
            str(e).startswith(("hybrid_agent_recon_incomplete:", "hybrid_agent_recon_coverage_gap:"))
            for e in getattr(self, "wave_errors", [])
        )
        # 権限付きの検査だけが記録する（phase_gate の goto 包み）。移れなかった画面は検査していない。
        unfinished = phase_gate.engine_owner(self) is not None and (
            bool(getattr(self, "_phase_failed_gotos", None))
            or any(reason in getattr(self, "wave_errors", []) for reason in (
                "phase_document_not_judged", "phase_concurrency_wait_timeout")))
        return "incomplete" if auth_failed or recon_incomplete or unfinished else "done"

    def _save_evidence(self):
        findings_dicts = [f.to_dict() for f in self.all_findings]

        # I: 差分スキャン
        diff_data: dict = {}
        if self.previous_scan_dir:
            try:
                from wscan.diff_scan import load_previous, diff as _diff
                old_findings = load_previous(self.previous_scan_dir)
                diff_result = _diff(old_findings, findings_dicts)
                diff_data = diff_result.to_dict()
                # new/persistent は今回の finding、fixed は前回 evidence 由来（旧版は平文のことがある）
                for _k in ("new", "persistent", "fixed"):
                    diff_data[_k] = [url_scope.redact_finding_dict(f) for f in diff_data.get(_k, [])]
                console.print(f"  [cyan][Diff][/cyan] {diff_result.summary()}")
            except Exception as exc:
                console.print(f"  [yellow]差分スキャン失敗: {exc}[/yellow]")

        llm_summary = self._llm_runtime_summary()
        terminal_status = self._terminal_status()
        from .terminal_outcome import terminal_outcome
        evidence = {
            "target": self.target_url,
            "scan_date": datetime.datetime.now().isoformat(),
            "status": terminal_status,
            "terminal_outcome": terminal_outcome(
                terminal_status, "; ".join(str(reason) for reason in self.wave_errors)
            ),
            "aborted": bool(self.scan_aborted),
            "checks": self.checks,
            "visited_urls": list(self.visited_urls),
            "llm_summary": llm_summary,
            "findings": findings_dicts,
            "scan_matrix": self._scan_matrix_for_display(),
            "observability": self._observability_report_data(),
            "coverage": self._report_coverage_data(),
            "ctf_flags": [{"flag": flag, "source": src} for flag, src in self.ctf_found_flags],
            "diff": diff_data,
            "attack_plans": [
                {
                    "url": p.url,
                    "page_purpose": p.page_purpose,
                    "planned_by": p.planned_by,
                    "fields": [
                        {
                            "name": fp.name,
                            "risk_score": fp.risk_score,
                            "priority_checks": fp.priority_checks,
                            "rationale": fp.rationale,
                            "skip": fp.skip,
                        }
                        for fp in p.fields
                    ],
                }
                for p in self.attack_plans
            ],
        }
        ledger = getattr(getattr(self, "request_logger", None), "probe_ledger", None)
        if ledger is not None:
            ledger.reconcile_persisted()
            ledger.write_manifest(selected=set(self.checks) | set(self.scanners),
                                  execution_success=self.evidence_completion()["execution_success"])
            evidence["coverage"]["evidence_completion"] = self.evidence_completion()
        evidence_path = self.output_dir / "evidence.json"
        with open(evidence_path, "w", encoding="utf-8") as fp:
            safe = url_scope.redact_url_fields({**evidence, "findings": []})  # visited_urls・scan_matrix 等
            safe["target"] = url_scope.redact_url_values(self.target_url)
            safe["findings"] = [url_scope.redact_finding_dict(f) for f in evidence["findings"]]
            fp.write(output_masks.mask(json.dumps(safe, ensure_ascii=False, indent=2)))
        console.print(f"  [dim]Evidence:[/dim] {evidence_path}")
        if llm_summary.get("provider") != "none":
            console.print(
                "  [dim]LLM:     [/dim]"
                f"{llm_summary.get('provider')} / {llm_summary.get('model')} "
                f"(plans: {llm_summary.get('llm_plans')}"
                f" LLM, {llm_summary.get('heuristic_plans')} fallback)"
            )

        # Reproduction package: machine-readable steps + curl script.
        try:
            from wscan.reproduction import write_reproduction_package
            repro = write_reproduction_package(self.all_findings, self.output_dir)
            console.print(f"  [dim]Repro:   [/dim] {repro['json']}")
            console.print(f"  [dim]Curl:    [/dim] {repro['shell']}")
        except Exception as _repro_err:
            console.print(f"  [yellow][Repro] 書き出し失敗: {_repro_err}[/yellow]")

        # Developer-oriented remediation task export.
        try:
            from wscan.action_plan import write_action_plan
            action_plan = write_action_plan(self.all_findings, self.output_dir)
            console.print(f"  [dim]Actions: [/dim] {action_plan['markdown']}")
            console.print(f"  [dim]Tasks:   [/dim] {action_plan['json']}")
        except Exception as _plan_err:
            console.print(f"  [yellow][ActionPlan] 書き出し失敗: {_plan_err}[/yellow]")

        # K: SARIF 2.1.0 出力
        sarif_out = ""
        if self.sarif:
            try:
                from wscan.sarif import write_sarif
                sarif_path = write_sarif(
                    self.all_findings,
                    target_url=self.target_url,
                    output_path=self.output_dir / "report.sarif",
                    lang=getattr(self, "report_lang", "ja"),
                    coverage=self.coverage_summary(),  # 検査カバレッジを SARIF へ
                    status=terminal_status,
                    status_reasons=list(self.wave_errors),
                )
                sarif_out = str(sarif_path)
                console.print(f"  [dim]SARIF:   [/dim] {sarif_path}")
            except Exception as _sarif_err:
                console.print(f"  [yellow][SARIF] 書き出し失敗: {_sarif_err}[/yellow]")

        # L: 終端状態通知
        if self._notifier and self._notifier.notify_complete:
            # 完了サマリーは confirmed(verified) のみを脆弱性として数える。
            _confirmed = [_f for _f in self.all_findings if _f.verified]
            _counts: dict[str, int] = {}
            for _f in _confirmed:
                _counts[_f.severity] = _counts.get(_f.severity, 0) + 1
            _summary = {
                "total": len(_confirmed),
                "critical": _counts.get("critical", 0),
                "high":     _counts.get("high", 0),
                "medium":   _counts.get("medium", 0),
                "low":      _counts.get("low", 0),
                "hypothesis": len(self.all_findings) - len(_confirmed),
            }
            try:
                import asyncio as _asyncio
                # ここは実行中ループ内の同期関数。task にして _phase_report_async が drain する。
                _loop = _asyncio.get_running_loop()
                self._notify_tasks.append(_loop.create_task(
                    self._notifier.notify_scan_complete(
                        _summary,
                        target_url=self.target_url,
                        report_path=str(self.output_dir / "report.html"),
                        sarif_path=sarif_out,
                        status=terminal_status,
                        status_reason="; ".join(self.wave_errors),
                    )
                ))
            except Exception as _notify_err:
                console.print(f"  [yellow][Notification] 完了通知失敗: {type(_notify_err).__name__}[/yellow]")

    def _render_report_templates(self):
        """audit/executive/developer の HTML を現在の state から描画し audit のパスを返す。

        observability(llm_calls 等) は描画時に live 値を読むため、post-scan AI 分析後に
        再描画すれば HTML の集計値も実態と一致する。ブラウザ起動/monitor 登録は含めない
        （初回描画・分析後 refresh の双方から呼ぶ）。
        """
        from .report import ReportGenerator
        gen = ReportGenerator(self.output_dir, lang=getattr(self, "report_lang", "ja"))
        display_scan_matrix = self._scan_matrix_for_display()
        report_coverage = getattr(self, "_report_coverage_data", None)
        coverage_data = report_coverage() if callable(report_coverage) else self.coverage_summary()

        # 差分スキャン結果を読み込む (evidence.json に書き込み済み)
        diff_result = None
        if self.previous_scan_dir:
            try:
                from wscan.diff_scan import load_previous, diff as _diff
                old_findings = load_previous(self.previous_scan_dir)
                findings_dicts = [f.to_dict() for f in self.all_findings]
                diff_result = _diff(old_findings, findings_dicts)
            except Exception:
                pass

        # F: マルチテンプレートレポート (audit + executive + developer)
        report_path = gen.generate(
            target=self.target_url,
            findings=self.all_findings,
            visited_urls=list(self.visited_urls),
            checks=self.checks,
            attack_plans=self.attack_plans,
            ctf_flags=self.ctf_found_flags,
            page_graph=self.page_graph,
            scan_matrix=display_scan_matrix,
            llm_summary=self._llm_runtime_summary(),
            observability=self._observability_report_data(),
            coverage=coverage_data,
            template="audit",
            diff_result=diff_result,
        )
        # Executive / Developer テンプレートも生成
        for tmpl in ("executive", "developer"):
            try:
                gen.generate(
                    target=self.target_url,
                    findings=self.all_findings,
                    visited_urls=list(self.visited_urls),
                    checks=self.checks,
                    attack_plans=self.attack_plans,
                    ctf_flags=self.ctf_found_flags,
                    page_graph=self.page_graph,
                    scan_matrix=display_scan_matrix,
                    llm_summary=self._llm_runtime_summary(),
                    observability=self._observability_report_data(),
                    coverage=coverage_data,
                    template=tmpl,
                    diff_result=diff_result,
                )
            except Exception:
                pass
        return report_path

    def _report_coverage_data(self) -> dict:
        """レポート受信側に終端状態を加え、通常の coverage 集計契約を保つ。"""
        from .url_scope import redact_event_data
        from .terminal_outcome import terminal_outcome
        data = self.coverage_summary()
        status_getter = getattr(self, "_terminal_status", None)
        status = status_getter() if callable(status_getter) else "done"
        data["completion_reasons"] = redact_event_data({
            "reasons": list(getattr(self, "wave_errors", []) or [])
        })["reasons"]
        data["scan_status"] = status
        data["terminal_outcome"] = terminal_outcome(status, "; ".join(data["completion_reasons"]))
        return data

    def _generate_report(self):
        report_path = self._render_report_templates()

        # D: CI/CD API — レポートパスを monitor に登録
        if self.monitor:
            self.monitor.api_report_path = str(report_path)

        if self.open_report:
            try:
                from wscan.open_policy import open_in_browser
                open_in_browser(report_path.as_uri())
            except Exception:
                pass

    def _llm_runtime_summary(self) -> dict:
        provider = getattr(self.payload_gen, "provider", "none")
        model = ""
        if provider == "ollama":
            model = getattr(self.payload_gen, "ollama_model", "")
        elif provider == "openai":
            model = getattr(self.payload_gen, "openai_model", "")
        elif provider == "gemini":
            model = getattr(self.payload_gen, "gemini_model", "")
        elif provider == "claude":
            model = getattr(self.payload_gen, "claude_model", "")
        total = len(self.attack_plans)
        llm_plans = sum(1 for p in self.attack_plans if getattr(p, "planned_by", "") == "llm")
        heuristic_plans = sum(1 for p in self.attack_plans if getattr(p, "planned_by", "") != "llm")
        note = ""
        if provider != "none" and heuristic_plans:
            note = "Some pages used heuristic fallback because the LLM response was unavailable or invalid."
        return {
            "provider": provider,
            "model": model,
            "role_models": self.payload_gen.role_model_summary(),
            "total_plans": total,
            "llm_plans": llm_plans,
            "heuristic_plans": heuristic_plans,
            "note": note,
        }

    async def _manual_payload_listener(self) -> None:
        """U-3: Background coroutine — executes manual payloads requested from dashboard."""
        if not self.monitor:
            return
        _PAYLOAD_CATALOG_OFF.set(True)  # この task だけ
        while self.controller._active:
            try:
                msg = await asyncio.wait_for(
                    self.monitor.manual_payload_queue.get(), timeout=0.3
                )
            except asyncio.TimeoutError:
                continue
            except Exception:
                break
            url        = msg.get("url", "")
            field_name = msg.get("field", "")
            payload    = msg.get("payload", "")
            check_type = msg.get("check_type", "xss")
            if not url or not field_name or not payload:
                continue
            shown = url
            url = self._real_url(url)
            if url is None:
                table = getattr(self, "_review_urls", {})
                names = sorted(
                    name for name, real in table.items()
                    if url_scope.has_config_mark(name) and self._shown_url(real) == shown)
                reason = ("手動ペイロードを送りませんでした: 伏字の URL がどのページか一意に決まりません。"
                          + (f"次のどれかを指定してください: {' , '.join(names)}" if names
                             else "伏せる部分の無い URL を指定してください。"))
                console.print(f"  [yellow][U-3 Manual] {reason}[/yellow]")
                await self.monitor.emit_status(reason, "running")
                continue
            console.print(
                f"  [bold cyan][U-3 Manual][/bold cyan] "
                f"{check_type.upper()} payload on {field_name} @ {self._shown_url(url)}"
            )
            try:
                scanner = self.scanners.get(check_type)
                if scanner:
                    field = {"name": field_name, "type": "text"}
                    prev = self.custom_payloads.get(check_type)
                    self.custom_payloads[check_type] = [payload]
                    findings = await scanner.scan_field(url, 0, field, is_url_param=False)
                    if prev is None:
                        self.custom_payloads.pop(check_type, None)
                    else:
                        self.custom_payloads[check_type] = prev
                    for f in (findings or []):
                        if f is None:
                            continue
                        f.evidence = f"[ManualExec] {f.evidence}"
                        self._record_finding(f, source=f"manual:{field_name}")
                else:
                    # Generic: just navigate and check for payload in response
                    await self.browser.navigate(url, retries=self.navigation_retries)
                    source, pair = await self.browser.fill_and_submit_form(0, field_name, payload)
                    if payload in (source or ""):
                        console.print(
                            f"  [dim yellow][U-3 Manual] Payload reflected in response[/dim yellow]"
                        )
                    if self.monitor:
                        await self.monitor.emit("manual_result", {
                            "reflected": payload in (source or ""),
                            "field": field_name,
                            "payload": payload,
                        })
            except Exception as e:
                console.print(f"  [yellow][U-3 Manual] Error: {e}[/yellow]")

    # =========================================================================
    # A: Multi-account privilege escalation helpers
    # =========================================================================

    async def _setup_account_sessions(self) -> None:
        """
        For each account in self.accounts, log in via the login URL and
        capture the resulting cookies as a cookie string.
        Populates self.account_sessions and self.account_auth_outcomes.
        """
        if not hasattr(self, "account_auth_outcomes") or self.account_auth_outcomes is None:
            self.account_auth_outcomes = []
        if not hasattr(self, "account_sessions") or self.account_sessions is None:
            self.account_sessions = []
        if not self.login_url:
            for acct in self.accounts:
                username = acct.get("username", "")
                role = acct.get("role", "user")
                self.account_auth_outcomes.append({
                    "username": username,
                    "role": role,
                    "status": "incomplete",
                    "reason": "no_login_url",
                })
            return
        console.print(
            f"  [cyan][A] Setting up {len(self.accounts)} account session(s)…[/cyan]"
        )
        for acct in self.accounts:
            username = acct.get("username", "")
            password = acct.get("password", "")
            role = acct.get("role", "user")
            if not username or not password:
                self.account_auth_outcomes.append({
                    "username": username or "<unknown>",
                    "role": role,
                    "status": "incomplete",
                    "reason": "missing_credentials",
                })
                continue
            cookie_str = await self._browser.create_session_for_account(
                username=username,
                password=password,
                login_url=self.login_url,
                user_field=self.login_user_field,
                pass_field=self.login_pass_field,
                success_indicator=self.login_success_indicator,
                logged_in_marker=self._explicit_logged_in_marker,
            )
            if cookie_str:
                self.account_sessions.append({
                    "username": username,
                    "cookies": cookie_str,
                    "role": role,
                })
                self.account_auth_outcomes.append({
                    "username": username,
                    "role": role,
                    "status": "authenticated",
                    "reason": "login_succeeded",
                })
                console.print(
                    f"    [green]✓[/green] {username} ({role}) — session captured"
                )
            else:
                self.account_auth_outcomes.append({
                    "username": username,
                    "role": role,
                    "status": "incomplete",
                    "reason": "login_failed",
                })
                console.print(
                    f"    [yellow]✗[/yellow] {username} — login failed, skipping"
                )

    async def _auto_register_accounts(self, pages: list) -> None:
        """
        Auto-detect registration forms in the crawled pages and create
        self.auto_register_count test accounts.  Each successfully
        registered account is then logged in and added to account_sessions.
        """
        import random
        import string

        if not hasattr(self, "account_auth_outcomes") or self.account_auth_outcomes is None:
            self.account_auth_outcomes = []
        if not hasattr(self, "account_sessions") or self.account_sessions is None:
            self.account_sessions = []

        if not self.login_url:
            return

        # Find registration forms
        reg_forms = []
        for page in pages:
            if self._is_registration_url(page.url):
                if page.forms:
                    reg_forms.append((page.url, page.forms[0]))
                    break
            for form in page.forms:
                if self._is_registration_form(form):
                    reg_forms.append((page.url, form))
                    break
            if reg_forms:
                break

        if not reg_forms:
            console.print(
                "  [yellow][A] No registration form detected — "
                "cannot auto-register accounts.[/yellow]"
            )
            return

        reg_url, reg_form = reg_forms[0]
        console.print(
            f"  [cyan][A] Auto-registering up to {self.auto_register_count} "
            f"test account(s) via {reg_url}[/cyan]"
        )

        for i in range(self.auto_register_count):
            rand = "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
            username = f"wscan_{rand}"
            password = f"Wscan@{rand}1!"
            email = f"wscan_{rand}@example-test.invalid"

            # Fill and submit the registration form via Playwright
            try:
                await self._browser.navigate(reg_url, retries=self.navigation_retries)
                form_inputs = reg_form.get("inputs", [])
                for inp in form_inputs:
                    iname = inp.get("name", "")
                    itype = inp.get("type", "text")
                    if not iname:
                        continue
                    if itype == "email" or "email" in iname.lower():
                        val = email
                    elif "user" in iname.lower() or "login" in iname.lower() or "name" == iname.lower():
                        val = username
                    elif "pass" in iname.lower():
                        val = password
                    else:
                        val = username  # fill unknown fields with username as placeholder
                    await self._browser.page.evaluate(
                        """([n, v]) => {
                            const el = document.querySelector(`[name="${n}"],[id="${n}"]`);
                            if (el) {
                                el.value = v;
                                ['input','change','blur'].forEach(e =>
                                    el.dispatchEvent(new Event(e, {bubbles:true}))
                                );
                            }
                        }""",
                        [iname, val],
                    )

                # Submit
                await self._browser.page.evaluate(
                    """() => {
                        const form = document.querySelector('form');
                        if (!form) return;
                        const btn = form.querySelector(
                            'button[type="submit"],input[type="submit"],[type="submit"]'
                        ) || form.querySelector('button:not([type="button"])');
                        if (btn) btn.click(); else form.submit();
                    }"""
                )
                await self._browser.page.wait_for_load_state("domcontentloaded", timeout=10000)
            except Exception as e:
                console.print(f"    [yellow]✗[/yellow] Auto-register failed for {username}: {e}")
                continue

            # Try to log in with the newly registered credentials
            cookie_str = await self._browser.create_session_for_account(
                username=username,
                password=password,
                login_url=self.login_url,
                user_field=self.login_user_field,
                pass_field=self.login_pass_field,
                success_indicator=self.login_success_indicator,
                logged_in_marker=self._explicit_logged_in_marker,
            )
            if cookie_str:
                self.account_sessions.append({
                    "username": username,
                    "cookies": cookie_str,
                    "role": "registered",
                })
                self.account_auth_outcomes.append({
                    "username": username,
                    "role": "registered",
                    "status": "authenticated",
                    "reason": "registered_and_logged_in",
                })
                console.print(
                    f"    [green]✓[/green] {username} registered & logged in"
                )
            else:
                self.account_auth_outcomes.append({
                    "username": username,
                    "role": "registered",
                    "status": "incomplete",
                    "reason": "registration_login_failed",
                })
                console.print(
                    f"    [yellow]✗[/yellow] {username} registered but login failed"
                )

    # =========================================================================
    # ⑧ ⑨  Enhanced AI Analysis (chain reasoning + per-finding fix suggestions)
    # =========================================================================

    async def _ai_analysis_report(self) -> str:
        """
        A-1 (enhanced): Generate a comprehensive AI analysis of all findings.

        Enhancements:
          ⑧ Vulnerability chain reasoning — asks LLM to identify multi-step
             attack scenarios from combinations of findings.
          ⑨ AI report writing — for each Critical/High finding, the LLM
             produces a business impact statement, code-level fix, and
             OWASP/CWE reference.

        Returns the analysis text (also saved to output_dir/ai_analysis.md).
        Per-finding AI fixes are saved to output_dir/ai_finding_fixes.json.
        """
        if not self.all_findings:
            return ""
        from contextlib import nullcontext
        _use_role = getattr(self.payload_gen, "use_role", None)
        with (_use_role("report") if callable(_use_role) else nullcontext()):
            if not await self.payload_gen._check_llm_available():
                return ""

        from .content_provenance import ContentSource, ContentType, wrap_untrusted_observation

        findings_summary_raw = "\n".join(
            f"- [{f.severity.upper()}] {f.check_type} on {f.url} "
            f"(field: {f.field_name}): {output_masks.clip(f.evidence, 150)}"
            for f in self.all_findings[:60]
        )
        wrapped_summary = wrap_untrusted_observation(
            findings_summary_raw,
            source=ContentSource.HTTP.value,
            origin=self.target_url,
            content_type=ContentType.EVIDENCE.value,
        ).format_tagged_block()

        # ── ⑧ Chain reasoning prompt ────────────────────────────────────
        chain_section = (
            "\n\n## 攻撃チェーン分析 (Vulnerability Chain Analysis)\n"
            "以下の発見を組み合わせた多段攻撃シナリオを最大3つ分析してください。\n"
            "各シナリオには以下を含めてください:\n"
            "  Step 1, Step 2, ... (使用する脆弱性), 攻撃者が得るもの, 最終的なビジネス影響\n"
            "例: XSS → CSRF token 窃取 → アカウント乗っ取り\n"
        )

        prompt = (
            f"You are a security analyst reviewing findings from an automated web security scan.\n"
            f"Target: {wrap_untrusted_observation(self.target_url, source=ContentSource.HTTP.value, origin=self.target_url, content_type=ContentType.OBSERVATION.value).format_tagged_block()}\n\n"
            f"Findings ({len(self.all_findings)} total):\n{wrapped_summary}\n\n"
            f"Please provide (in Japanese):\n"
            f"1. 全体的な攻撃シナリオのナラティブ (これらの脆弱性がどう連鎖するか)\n"
            f"2. 優先度上位3件の修正手順 (具体的なコード例を含む)\n"
            f"3. 推奨 WAF ルールまたは HTTP セキュリティヘッダー設定\n"
            f"4. アプリケーション全体のリスク評価 (Critical/High/Medium/Low)"
            + chain_section
        )
        # 未検出試行・block/error・未実行範囲を隠さないよう台帳要約を前置する（空なら従来 prompt）。
        from .probe_evidence_ledger import evidence_for_llm
        evidence_block, evidence = evidence_for_llm(self.payload_gen, "report", origin=self.target_url)
        if evidence_block:
            prompt = f"{evidence_block}\n\n{prompt}"
        full_text = ""
        try:
            resp_text = await self._call_llm_text(
                prompt, template="engine.report.analysis@1", evidence=evidence)
            if resp_text:
                full_text += resp_text
        except Exception as e:
            console.print(f"  [yellow][A-1] AI analysis failed: {e}[/yellow]")

        # ── ⑨ Per-finding fix suggestions ────────────────────────────────
        high_critical = [
            f for f in self.all_findings
            if f.severity in ("critical", "high")
        ][:10]  # cap to avoid excessive LLM calls

        finding_fixes: list[dict] = []
        for f in high_critical:
            wrapped_finding_evidence = wrap_untrusted_observation(
                output_masks.clip(f.evidence, 300),
                source=ContentSource.HTTP.value,
                origin=f.url,
                content_type=ContentType.EVIDENCE.value,
            ).format_tagged_block()
            clean_field = wrap_untrusted_observation(
                f.field_name or "",
                source=ContentSource.DOM.value,
                origin=f.url,
                content_type=ContentType.OBSERVATION.value,
            ).format_tagged_block()
            fix_prompt = (
                f"Security finding: [{f.severity.upper()}] {f.check_type}\n"
                f"URL: {wrap_untrusted_observation(f.url or '', source=ContentSource.HTTP.value, origin=f.url or '', content_type=ContentType.OBSERVATION.value).format_tagged_block()}  Field: {clean_field}\n"
                f"Evidence:\n{wrapped_finding_evidence}\n\n"
                f"Please respond in Japanese with:\n"
                f"1. ビジネス影響 (非技術者向け、2〜3文)\n"
                f"2. 修正コード例 (推定される言語/フレームワークで)\n"
                f"3. OWASP トップ10 / CWE 参照番号と URL\n"
                f"Keep the response under 400 words."
            )
            try:
                fix_block, fix_evidence = evidence_for_llm(
                    self.payload_gen, "report", check=f.check_type, origin=f.url or "")
                if fix_block:
                    fix_prompt = f"{fix_block}\n\n{fix_prompt}"
                fix_text = await self._call_llm_text(
                    fix_prompt, template="engine.report.finding_fix@1", evidence=fix_evidence)
                if fix_text:
                    finding_fixes.append({
                        "check_type": f.check_type,
                        "url": f.url,
                        "field_name": f.field_name,
                        "severity": f.severity,
                        "ai_fix": fix_text,
                    })
                    # Attach to the Finding object for the report renderer
                    f.__dict__["ai_fix"] = fix_text
                    f.__dict__["ai_fix_is_ai"] = True
            except Exception:
                pass

        if finding_fixes:
            fixes_path = self.output_dir / "ai_finding_fixes.json"
            fixes_path.write_text(
                output_masks.mask(json.dumps(finding_fixes, ensure_ascii=False, indent=2)),
                encoding="utf-8",
            )
            full_text += (
                f"\n\n---\n## Individual Finding AI Fixes\n"
                f"See {fixes_path} for per-finding remediation details.\n"
            )

        if full_text:
            analysis_path = self.output_dir / "ai_analysis.md"
            analysis_path.write_text(output_masks.mask(full_text), encoding="utf-8")
            console.print(
                f"  [dim cyan][A-1][/dim cyan] AI analysis saved → {analysis_path}"
            )

        return full_text

    async def _call_llm_text(self, prompt: str, *, template: str = "", evidence=None) -> str:
        """Call the configured LLM and return raw text response."""
        from . import llm_client

        with self.payload_gen.use_role("report"):
            # report 分析も one-shot。固定 60s ではなく設定済みの one-shot timeout を使う
            # （--llm-timeout / config llm.timeout_seconds を尊重）。
            text = await llm_client.complete_text(
                self.payload_gen, prompt, max_tokens=1500,
                timeout=self.payload_gen.llm_timeout_seconds,
                prompt_template_version=template, evidence=evidence,
            )
        return text or ""

    def _print_summary(self):
        console.print()
        console.print(f"  Target   : [cyan]{self.target_url}[/cyan]")
        console.print(f"  Pages    : [cyan]{len(self.visited_urls)}[/cyan]")
        console.print(f"  Plans    : [cyan]{len(self.attack_plans)}[/cyan]")
        obs_summary = self.observability_summary()
        cov_summary = self.coverage_summary()
        has_issues = (
            getattr(self, "scan_aborted", False)
            or int(obs_summary.get("total", 0) or 0) > 0
            or int(cov_summary.get("unreached_count", 0) or 0) > 0
            or int(cov_summary.get("user_skipped_count", 0) or 0) > 0
        )
        if self.all_findings:
            console.print(f"  Findings : [red]{len(self.all_findings)}[/red]")
        elif has_issues:
            console.print(
                "  Findings : [bold yellow]0 件 (未完了/中断/エラーあり — 0件は安全を意味しません)[/bold yellow]"
            )
        else:
            console.print("  Findings : [green]0[/green]")
        if cov_summary.get("user_skipped_count"):
            console.print(
                f"  [yellow]利用者が飛ばした欄: {cov_summary['user_skipped_count']} 件"
                "（検査していません）[/yellow]"
            )
        observability_warning = _observability_warning_text(obs_summary, len(self.all_findings))
        if observability_warning:
            console.print(f"  [yellow]{observability_warning}[/yellow]")
        if obs_summary.get("budget_skipped"):
            console.print(
                "  [yellow]予算で未実施の LLM 利用: " + ", ".join(obs_summary["budget_skipped"])
                + "（上限を上げて --resume すると残りを検査します）[/yellow]")
        coverage = cov_summary
        coverage_color = (
            "yellow"
            if int((coverage.get("http_status", {}) or {}).get("blocked", 0) or 0) > 0
            or int(coverage.get("unreached_count", 0) or 0) > 0
            else "cyan"
        )
        console.print(f"  [{coverage_color}]{_coverage_summary_text(coverage)}[/{coverage_color}]")
        adaptive_count = sum(1 for f in self.all_findings if "[AdaptiveAI]" in f.evidence)
        if adaptive_count:
            console.print(
                f"  [bold magenta]Adaptive AI[/bold magenta] : "
                f"[magenta]{adaptive_count}[/magenta] finding(s) discovered via LLM-generated bypass payloads"
            )
        chain_count = sum(1 for f in self.all_findings if "[ChainDetect]" in f.evidence)
        if chain_count:
            console.print(
                f"  [bold yellow]Chain Detect[/bold yellow] : "
                f"[yellow]{chain_count}[/yellow] finding(s) from stored/second-order vulnerability chain"
            )
        multi_count = sum(1 for f in self.all_findings if "[MultiParam]" in f.evidence)
        if multi_count:
            console.print(
                f"  [bold cyan]Multi-Param [/bold cyan] : "
                f"[cyan]{multi_count}[/cyan] finding(s) from simultaneous multi-field injection"
            )

        if self.all_findings:
            t = Table(show_header=True, header_style="bold magenta", box=rbox.SIMPLE)
            t.add_column("Type",     style="cyan")
            t.add_column("Severity", style="red")
            t.add_column("Field")
            t.add_column("Evidence")
            for f in self.all_findings:
                sc = {"critical": "red", "high": "yellow", "medium": "blue", "low": "green"}.get(f.severity, "white")
                t.add_row(
                    f.check_type.upper(),
                    f"[{sc}]{f.severity}[/{sc}]",
                    f.field_name,
                    output_masks.clip(f.evidence, 60),
                )
            console.print(t)

        if self.ctf_found_flags:
            console.print()
            console.print(Rule("[bold white on red]  🚩  CTF FLAGS CAPTURED  🚩  [/bold white on red]", style="red"))
            for flag, src in self.ctf_found_flags:
                console.print(f"  [bold yellow]{flag}[/bold yellow]  [dim]← {src}[/dim]")
            console.print(Rule(style="red"))

        console.print(f"\n  [bold green]Report:[/bold green] [cyan]{self.output_dir / 'report.html'}[/cyan]")

    # =========================================================================
    # Helpers
    # =========================================================================

    def _register_configured_secret_values(self, auth_user, auth_pass) -> None:
        """設定済み資格情報の値を値ベース redaction に登録する（キー名に依らず永続化/表示から伏せる）。"""
        from . import url_scope
        url_scope.clear_secret_values()
        # 値集合の正典は url_scope.collect_configured_secret_values（serve の
        # scan_started 配信前登録と共有）。ここではライフサイクル（clear→register）だけ持つ。
        items, self.session_cookie_names = url_scope.collect_configured_secret_values(
            auth_user=auth_user,
            auth_pass=auth_pass,
            accounts=self.accounts,
            cookies=self._cookies,
            low_priv_cookies=self.low_priv_cookies,
            cookie_list=self.cookie_list,
            low_priv_cookie_list=self.low_priv_cookie_list,
            headers=self.header_manager.current(),
        )
        url_scope.register_secret_values(items)
        self._redaction_skipped = sorted(set(url_scope.skipped_secret_labels))

    def _load_yaml(self, path: str) -> dict:
        try:
            with open(path, encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        except Exception as e:
            console.print(f"[yellow]Warning: Could not load {path}: {e}[/yellow]")
            return {}
