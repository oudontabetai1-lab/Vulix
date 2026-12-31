"""生テキストを返す LLM 呼び出しの共通クライアント。"""
from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import os
import re
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Literal

import httpx

from . import llm_endpoint, llm_gate
from .content_provenance import normalize_injection_signals


_RETRYABLE_STATUS_CODES = {408, 429, 500, 502, 503, 504, 529}
# SDK によっては httpx の後継の httpx2 で送る（入っていなければ httpx だけ）。
_RETRYABLE_TRANSPORT_ERRORS = tuple(
    getattr(lib, name)
    for lib in (httpx, llm_gate.httpx2) if lib
    for name in ("TimeoutException", "ConnectError", "ReadError", "WriteError",
                 "CloseError", "RemoteProtocolError")
)

_INJECTION_SIGNAL_ATTR = re.compile(r'injection_signals="([a-z_,]*)"')
_INJECTION_SIGNAL_DISCARDED_ATTR = re.compile(r'injection_signals_discarded_count="([0-9]+)"')


def _prompt_injection_signal_metadata(prompt) -> tuple[list[dict], int]:
    """Read and normalize category IDs emitted by provenance envelopes only."""
    if not isinstance(prompt, str):
        return [], 0
    candidates = [
        item
        for match in _INJECTION_SIGNAL_ATTR.finditer(prompt)
        for item in match.group(1).split(",")
        if item
    ]
    claimed_discarded = 0
    for match in _INJECTION_SIGNAL_DISCARDED_ATTR.finditer(prompt):
        claimed_discarded = min(1_000_000, claimed_discarded + int(match.group(1)))
    return normalize_injection_signals(candidates, previously_discarded=claimed_discarded)


def _prompt_injection_signals(prompt) -> list[str]:
    """Read known category IDs emitted by provenance envelopes."""
    signals, _discarded = _prompt_injection_signal_metadata(prompt)
    return sorted({signal["pattern"] for signal in signals})

# denied は送信境界の拒否、budget は予算・レート。どちらも可用性を倒さず、単位は未完のまま残す。
# context_exceeded は確認済み context_window 超過による送信抑止（同じ入力では再試行しても
# 同じ結果になるため --resume で永久未完にせず完了扱いとし、理由を wave_errors へ残す）。
CompletionStatus = Literal[
    "ok", "empty", "unavailable", "transient", "permanent", "blocked", "denied", "budget",
    "context_exceeded",
]


# 次の候補へ切り替える失敗。ok/empty/blocked（内容の安全判定・分類不能）は切り替えない。
SWITCHABLE_STATUSES = frozenset({
    "transient", "permanent", "unavailable", "denied", "budget", "context_exceeded",
})
# 接続を替えても解けない予算の理由。
_SCAN_WIDE_REASONS = ("scan_budget", "checkpoint_save")
# 切り替え先で記録する (元の接続 ID, 理由の種別)。
_fallback_trace: ContextVar[tuple[str, str] | None] = ContextVar("wscan_llm_fallback_trace", default=None)
# 語の一致だけでは拒否にしない（"unknown field content_filter" のような無関係な 400 を除く）。
_CONTENT_REFUSAL = re.compile(
    r"""['"]code['"]\s*:\s*['"](?:content_filter|content_policy_violation|invalid_prompt)['"]"""
    r"""|['"]type['"]\s*:\s*['"]content_filter['"]"""
    r"|content[ _]?policy[ _]?violation"
    r"|content (?:management|filtering) policy"
    r"|violat\w* (?:our )?(?:usage|content) polic",
    re.I,
)
# 接続を試す直前の判定（llm_runtime の予算確保）。False の接続は試さず次へ進む。
_connection_gate: ContextVar[Any] = ContextVar("wscan_llm_connection_gate", default=None)
# 自前 streaming の 1 回分の結果。並行する呼び出し（asyncio task）で混ざらないようにする。
_call_state: ContextVar[dict | None] = ContextVar("wscan_llm_call_state", default=None)


class CallLocal:
    """インスタンス属性を呼び出し（task）ごとの値にする記述子。

    ``wait_for`` が作る子 task からの書き込みも親で読めるよう、dict の中身を書き換える。
    """

    def __init__(self, default: Any) -> None:
        self.default = default

    def __set_name__(self, owner, name: str) -> None:
        self.key = (owner.__name__, name)

    def __get__(self, obj, owner=None):
        return self if obj is None else (_call_state.get() or {}).get(self.key, self.default)

    def __set__(self, obj, value) -> None:
        state = _call_state.get()
        if state is None:
            _call_state.set(state := {})
        state[self.key] = value


def new_call_state() -> None:
    """1 回分の呼び出しを始める前に、前回の結果を切り離す。"""
    _call_state.set({})


@contextmanager
def connection_gate(gate):
    """この文脈の ``run_with_fallback`` で、接続ごとに ``gate(pg)`` を確認する。"""
    token = _connection_gate.set(gate)
    try:
        yield
    finally:
        _connection_gate.reset(token)


def is_refusal_choice(choice: Any) -> bool:
    """OpenAI 互換の choice（streaming の delta を含む）が内容の安全判定による拒否か（純粋）。"""
    if not isinstance(choice, dict):
        return False
    return choice.get("finish_reason") == "content_filter" or any(
        isinstance(choice.get(key), dict) and choice[key].get("refusal")
        for key in ("message", "delta")
    )


def _note_refusal(pg, status: str, reason: str) -> None:
    """内容拒否を種別と役割だけ 1 度記録する（分類不能の送信中止は別に記録される）。"""
    wave_errors = getattr(pg, "wave_errors", None)
    if status != "blocked" or reason != "blocked" or not isinstance(wave_errors, list):
        return
    role = pg.current_role() if hasattr(pg, "current_role") else ""
    note = f"llm_content_refusal:{role or 'default'}"
    if note not in wave_errors:
        wave_errors.append(note)


def is_content_refusal(status: Any, body: Any) -> bool:
    """HTTP 400 で返る内容の安全判定（Azure の content_filter 等）か（純粋）。

    通常の 4xx と区別し、拒否された内容を別の宛先へ回さないために使う。
    """
    return status == 400 and bool(_CONTENT_REFUSAL.search(str(body or "")))


def _fallback_list(pg) -> list:
    fn = getattr(pg, "fallback_targets", None)
    targets = fn() if callable(fn) else []
    return targets if isinstance(targets, list) else []


def has_credentials(pg) -> bool:
    """現在の接続に API キーがあるか（ollama はキー不要）。"""
    provider = getattr(pg, "provider", "none")
    if provider == "openai":
        return bool(getattr(pg, "openai_api_key", None))
    if provider == "claude":
        return bool(os.environ.get("ANTHROPIC_API_KEY"))
    if provider == "gemini":
        return bool(os.environ.get("GEMINI_API_KEY"))
    return provider == "ollama"


def stream_status(
    pg, raw, *, timed_out: bool, permanent: bool, bad_status, errored: bool, refused: bool,
) -> CompletionStatus:
    """自前 streaming 経路の 1 回分の結果を ``complete_text`` と同じ失敗種別にする。"""
    if refused:
        return "blocked"
    if permanent:
        return "permanent"
    if raw and not (timed_out and fallback_count(pg)):
        return "ok"
    if not has_credentials(pg):
        return "unavailable"
    if timed_out or errored or bad_status is not None:
        return "transient"
    return "empty"


def _known_unusable(pg) -> bool:
    """現在の接続が、試すまでもなく使えないと分かっているか。"""
    probe_failed = getattr(pg, "is_probe_failed", None)
    if callable(probe_failed) and probe_failed():
        return True
    is_unavail = getattr(pg, "is_llm_unavailable", None)
    return bool(callable(is_unavail) and is_unavail(availability_key(pg)))


def _passes_precheck(pg) -> bool:
    """送らずに分かる範囲で、現在の接続が使えるか（不達・キー・送信ポリシー）。"""
    from . import llm_privacy

    provider = getattr(pg, "provider", "none")
    if _known_unusable(pg) or not has_credentials(pg):
        return False
    endpoint = llm_privacy.resolve_provider_endpoint(
        provider,
        openai_base_url=str(getattr(pg, "openai_base_url", "") or ""),
        ollama_url=str(getattr(pg, "ollama_url", "") or ""),
    )
    return llm_privacy.evaluate_egress_policy(
        llm_privacy.policy_from_pg(pg), provider=provider, endpoint=endpoint
    ).allowed


@contextmanager
def usable_connection(pg):
    """主接続が使えないと事前に分かる場合だけ、使える最初の候補を一時的に適用する。

    ``complete_text`` の手前で可用性・送信可否を確かめる呼び出し側（runtime / advisor）用。
    候補が無ければ何もしない。実際の切り替えと記録は ``run_with_fallback`` が主接続から行う。
    """
    chosen = None
    targets = _fallback_list(pg)
    if targets:
        with pg.use_connection(None):
            primary_ok = _passes_precheck(pg)
        if not primary_ok:
            for target in targets:
                with pg.use_connection(target):
                    if _passes_precheck(pg):
                        chosen = target
                        break
    if chosen is None:
        yield
    else:
        with pg.use_connection(chosen):
            yield


def fallback_count(pg) -> int:
    return len(_fallback_list(pg))


def _note_fallback(pg, source: str, target: str, reason: str) -> None:
    notes = getattr(pg, "_llm_fallback_notes", None)
    if notes is None or (source, target) in notes:
        return
    notes.add((source, target))
    wave_errors = getattr(pg, "wave_errors", None)
    if isinstance(wave_errors, list):
        wave_errors.append(f"llm_fallback:{source}->{target}:{reason}")


async def run_with_fallback(pg, attempt):
    """主接続、明示された候補の順に ``attempt`` を呼び ``(value, status)`` を返す。

    ``attempt()`` は現在の接続で 1 回分（再試行込み）を実行して
    ``(value, status, reason)`` を返す。送信判定・機密最小化・キー解決は attempt 内で
    毎回やり直すこと。呼び出し側は役割の ``use_role`` 内で呼ぶ。
    切り替え時は前の接続の値（途中で切れた部分出力）を捨てる。
    全滅時は transient が 1 つでもあれば transient（resume で回収できる状態）を返す。
    transient の後の候補が blocked / empty でも、主接続の一時障害は transient のまま返す。
    """
    from . import llm_budget

    targets = _fallback_list(pg)
    gate = _connection_gate.get()

    async def call(patience):
        try:
            with llm_budget.patience(patience):
                value, status, reason = await attempt()
        except llm_budget.BudgetBlocked as blocked:
            return None, "budget", blocked.reason, blocked.wait
        _note_refusal(pg, status, reason)
        return value, status, reason, 0.0

    if not targets:
        if gate is not None and not gate(pg):
            value, status, reason = None, "budget", "budget"
        else:
            value, status, reason, _wait = await call(None)
        _note_gate_status(pg, status, reason)
    else:
        value, reason, statuses, previous = None, "unavailable", [], None
        # 1 巡目はレート待ちを短く切り上げて次の候補へ。全部待ちなら最も早く空く候補を待つ。
        queue = [(target, llm_budget.FALLBACK_PATIENCE_SECONDS) for target in [None, *targets]]
        waiting: list = []
        while queue or waiting:
            if not queue:
                waiting.sort(key=lambda item: item[0])
                queue.append((waiting.pop(0)[1], None))
            target, patience = queue.pop(0)
            with pg.use_connection(target):
                connection_id = pg.active_connection_id()
                if _known_unusable(pg):
                    statuses.append("unavailable")
                    previous = previous or (connection_id, "unavailable")
                    continue
                if gate is not None and not gate(pg):
                    statuses.append("budget")
                    _note_gate_status(pg, "budget", "budget")
                    previous = previous or (connection_id, "budget")
                    continue
                if previous and previous[0] != connection_id:
                    _note_fallback(pg, previous[0], connection_id, previous[1])
                token = _fallback_trace.set(previous)
                try:
                    value, status, reason, wait = await call(patience)
                    _note_gate_status(pg, status, reason)
                finally:
                    _fallback_trace.reset(token)
            if reason == "rate_wait":
                waiting.append((wait, target))
                previous = (connection_id, reason)
                continue
            if reason in _SCAN_WIDE_REASONS:  # 検査の上限は接続を替えても変わらない
                statuses.append("budget")
                break
            if status not in SWITCHABLE_STATUSES:
                if status != "ok" and "transient" in statuses:
                    return None, "transient"
                return value, status
            statuses.append(status)
            previous = (connection_id, reason)
        value = None
        # 回収できる状態を優先して返す（恒久失敗の候補が混じっても resume の余地を残す）。
        status = "budget" if reason in _SCAN_WIDE_REASONS else next(
            (s for s in ("transient", "budget", "denied") if s in statuses),
            (statuses or ["unavailable"])[0],
        )
    # 長すぎる prompt（文脈長・TPM）は枯渇ではない。stop / pause を起こすと既定ペイロードの検査まで止まる。
    if (status in SWITCHABLE_STATUSES - {"context_exceeded"}
            and reason not in ("provider_none", "policy_disabled", "role_disabled", "connection_tpm")):
        report = getattr(pg, "report_llm_exhausted", None)
        if inspect.iscoroutinefunction(report):
            await report(reason)
    return value, status


def _note_gate_status(pg, status: str, reason: str) -> None:
    """送信境界の拒否と予算切れを役割ごとに 1 回だけ残す。"""
    if status not in ("denied", "budget") or reason == "rate_wait":
        return
    role = (pg.current_role() if hasattr(pg, "current_role") else "") or "default"
    # connection_tpm は待っても解けないので、ほかの予算不足と分けて残す。
    scope = {"scan_budget": "scan", "checkpoint_save": "checkpoint_save",
             "connection_tpm": "connection_tpm"}.get(reason, "connection")
    llm_gate.note(pg, f"llm_denied:{reason}:{role}" if status == "denied"
                  else f"llm_budget:{scope}:{role}")


def _gemini_block_reason(data: dict) -> str | None:
    """Gemini の安全フィルタ等によるブロック応答（本文なし）を検出する。

    Gemini は安全ブロック時も HTTP 200 を返し、``promptFeedback.blockReason`` や
    ``finishReason: SAFETY`` 等で本文を返さないことがある。同じ prompt を再試行しても
    無駄なので、これを検出して呼び出し側が収束できるようにする。ブロック理由文字列を
    返す（通常応答なら ``None``）。
    """
    if not isinstance(data, dict):
        return None
    feedback = data.get("promptFeedback") or {}
    if feedback.get("blockReason"):
        return str(feedback["blockReason"])
    candidates = data.get("candidates") or []
    if not candidates:
        return "NO_CANDIDATES"
    first = candidates[0] or {}
    finish = first.get("finishReason")
    # STOP / MAX_TOKENS 以外の終了理由で、かつ本文(parts.text)が無いものはブロック扱い。
    if finish and finish not in ("STOP", "MAX_TOKENS"):
        parts = (first.get("content") or {}).get("parts") or []
        has_text = any(isinstance(p, dict) and p.get("text") for p in parts)
        if not has_text:
            return str(finish)
    return None


class _RetryableResponseError(Exception):
    """成功ステータスだが応答形式が一時的に壊れていることを表す。"""


def is_permanent_status(status: Any) -> bool:
    """HTTP ステータスが恒久失敗か判定する（純粋）。

    complete_text 非経由の自前 streaming 経路（planner/mutate）が非 200 を
    分類するために complete_text と同じ基準を共有する。4xx のうち一時失敗の
    408（timeout）と 429（rate limit）は除外する。
    """
    return (
        isinstance(status, int) and 400 <= status < 500
        and status not in _RETRYABLE_STATUS_CODES
    )


def is_retryable(status_or_exc: Any) -> bool:
    """HTTP ステータスまたは例外が一時的な失敗を示すか判定する。"""
    if isinstance(status_or_exc, int):
        return status_or_exc in _RETRYABLE_STATUS_CODES

    status_code = getattr(status_or_exc, "status_code", None)
    if isinstance(status_code, int):
        return status_code in _RETRYABLE_STATUS_CODES

    if isinstance(status_or_exc, (*_RETRYABLE_TRANSPORT_ERRORS, _RetryableResponseError)):
        return True

    # Anthropic SDK は httpx の接続・タイムアウト例外を専用例外で包む。
    return status_or_exc.__class__.__name__ in {"APIConnectionError", "APITimeoutError"}


def backoff_seconds(attempt: int, base: float = 0.5, cap: float = 8.0) -> float:
    """0 始まりの再試行番号から指数バックオフ秒数を計算する。"""
    return min(cap, base * (2 ** max(0, attempt)))


def _retry_after_seconds(response: Any, cap: float = 8.0) -> float | None:
    """Retry-After の秒指定を cap 内で返す。日付形式・不正値は無視する。"""
    headers = getattr(response, "headers", None)
    if not headers:
        return None
    value = headers.get("Retry-After")
    if value is None:
        value = headers.get("retry-after")
    if value is None:
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return None
    if seconds < 0:
        return None
    return min(cap, seconds)


_REASONING_MODEL_RE = re.compile(r"^(?:o1|o3|o4|gpt-5)(?:$|[-_./])", re.I)
_UNSUPPORTED_PARAM_HINT = re.compile(
    r"unsupported|unrecognized|not[_ ]supported|unknown (?:name|field|parameter|argument)"
    r"|does not support|only the default|invalid (?:option|parameter)|extra inputs are not permitted"
    r"|deprecated",
    re.I,
)
_TOO_LARGE_HINT = re.compile(
    r"too\s+large|exceeds?\s+(?:the\s+)?max|maximum\s+is|must\s+be\s+(?:at\s+most|<=|less)",
    re.I,
)
_KNOWN_DROPPABLE_PARAMS = ("reasoning_effort", "temperature", "max_tokens", "max_completion_tokens")


def is_reasoning_model(model: str) -> bool:
    """OpenAI の reasoning 系モデル（max_completion_tokens を使う系統）か（純粋）。"""
    return bool(_REASONING_MODEL_RE.match(str(model or "").strip()))


def is_official_openai_base(base_url: str) -> bool:
    """送信先が公式 OpenAI API か（純粋）。互換サーバーではモデル名だけでパラメータ名を変えない。"""
    return str(base_url or "").strip().rstrip("/") == llm_endpoint.DEFAULT_OPENAI_BASE


def detect_unsupported_param_400(
    status_code: Any,
    body: Any,
    sent_params: set[str] | frozenset[str],
    *,
    provider: str = "openai",
) -> tuple[str, str] | None:
    """HTTP 400 の応答が送信済みパラメータの非対応を明示しているときだけ ``(action, param)`` を返す（純粋）。

    出力上限（``max_tokens`` / ``max_completion_tokens``）は外さず、OpenAI 系での相互付け替えのみ許可し、
    ``too large`` 系の値超過エラーは付け替えも外しもしない。
    """
    if status_code != 400 or not sent_params or is_content_refusal(400, body):
        return None
    raw = str(body or "")
    msg, err_param = raw, ""
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            err = parsed.get("error") if isinstance(parsed.get("error"), dict) else parsed
            msg = str(err.get("message") or raw)
            err_param = str(err.get("param") or "").strip()
    except (TypeError, ValueError):
        pass
    if not _UNSUPPORTED_PARAM_HINT.search(msg):
        return None
    candidates = [p for p in _KNOWN_DROPPABLE_PARAMS if p in sent_params]
    matched = err_param if err_param in candidates else next(
        (p for p in candidates if re.search(rf"(?<![A-Za-z0-9_]){re.escape(p)}(?![A-Za-z0-9_])", msg)),
        "",
    )
    if not matched:
        return None
    if matched in ("max_tokens", "max_completion_tokens"):
        if _TOO_LARGE_HINT.search(msg) or provider not in ("openai", ""):
            return None
        return (
            ("swap_max_completion_tokens", "max_tokens")
            if matched == "max_tokens"
            else ("swap_max_tokens", "max_completion_tokens")
        )
    return ("drop", matched)


def check_context_window(call: Any, prompt: Any, *, input_tokens: int | None = None) -> str:
    """確認済み context_window を超える見積りなら切り詰めず拒否理由を返す（純粋）。"""
    est_in = max(1, (len(prompt) + 3) // 4) if isinstance(prompt, str) and prompt else 0
    if input_tokens is not None:
        est_in = input_tokens
    input_limit = getattr(call, "input_limit", None)
    if input_limit is not None and est_in > input_limit:
        return "context_window_exceeded"
    caps = getattr(call, "capabilities", None)
    if not isinstance(caps, dict):
        return ""
    cw = caps.get("context_window") or {}
    limit = cw.get("value") if cw.get("state") == "supported" else None
    if not isinstance(limit, int) or limit <= 0:
        return ""
    if est_in + max(0, int(getattr(call, "max_output", 0) or 0)) > limit:
        return "context_window_exceeded"
    return ""


def retry_kind(failure: Any) -> str:
    """再試行可能性とは分けて、回数を数える失敗の種類を返す（純粋）。"""
    status = failure if isinstance(failure, int) else getattr(failure, "status_code", None)
    if status is None:
        status = getattr(getattr(failure, "response", None), "status_code", None)
    if status == 429:
        return "rate_limit"
    if isinstance(status, int) and 500 <= status < 600:
        return "server_error"
    if (status == 408 or isinstance(failure, (*_RETRYABLE_TRANSPORT_ERRORS, asyncio.TimeoutError))
            or failure.__class__.__name__ in {"APIConnectionError", "APITimeoutError"}):
        return "connection_error"
    return ""


def retryable_for(call: Any, failure: Any) -> bool:
    """種類を指定した 5xx はまとめて扱い、未設定時の分類は変えない。"""
    return is_retryable(failure) or (
        retry_kind(failure) in (getattr(call, "retry_limits", None) or {}) and retry_kind(failure) in ("server_error", "connection_error"))


def retry_allowed(call: Any, failure: Any, attempt: int, counts: dict[str, int]) -> bool:
    """未指定は従来の合計回数、指定した種類だけ独立に数える。"""
    kind = retry_kind(failure)
    limits = getattr(call, "retry_limits", None) or {}
    if kind not in limits:
        return counts.get("", 0) < call.max_retries
    return counts.get(kind, 0) < limits[kind]


def record_retry(call: Any, failure: Any, counts: dict[str, int]) -> None:
    """指定種別は独立、未指定種別は共通のバケットへ再試行を1回記録する。"""
    kind = retry_kind(failure)
    bucket = kind if kind in (getattr(call, "retry_limits", None) or {}) else ""
    counts[bucket] = counts.get(bucket, 0) + 1


def build_provider_payload(
    provider: str,
    model: str,
    prompt: str,
    *,
    max_output: int | None,
    temperature: float | None,
    reasoning_effort: str | None = None,
    stream: bool = False,
    include_max_output: bool = True,
    dropped: frozenset[str] | set[str] = frozenset(),
    use_max_completion_tokens: bool | None = None,
    is_official_openai: bool = False,
) -> tuple[dict[str, Any], set[str]]:
    """provider ごとの要求本文と送信したパラメータ集合を組み立てる（純粋）。

    未指定のパラメータは付けず、非対応 provider には reasoning_effort を一切送らない。
    モデル名だけで ``max_completion_tokens`` に切り替えるのは公式 OpenAI 宛てのみ。
    """
    sent: set[str] = set()
    if provider == "openai":
        body: dict[str, Any] = {"model": model, "messages": [{"role": "user", "content": prompt}]}
        use_re = bool(reasoning_effort) and "reasoning_effort" not in dropped
        if use_max_completion_tokens is not None:
            use_mct = bool(use_max_completion_tokens)
        else:
            use_mct = bool(is_official_openai and (is_reasoning_model(model) or use_re))
        if include_max_output and max_output is not None:
            mkey = "max_completion_tokens" if use_mct else "max_tokens"
            body[mkey] = max_output
            sent.add(mkey)
        if temperature is not None and "temperature" not in dropped:
            body["temperature"] = temperature
            sent.add("temperature")
        if use_re:
            body["reasoning_effort"] = reasoning_effort
            sent.add("reasoning_effort")
        if stream:
            body["stream"] = True
            # 逐次の usage は明示しないと返らない。予約がある（＝上限を設定した）ときだけ付ける。
            from . import llm_budget

            if llm_budget.current_ticket() is not None and "stream_options" not in dropped:
                body["stream_options"] = {"include_usage": True}
                sent.add("stream_options")
        return body, sent
    if provider == "claude":
        kwargs: dict[str, Any] = {
            "model": model,
            "max_tokens": max_output,
            "messages": [{"role": "user", "content": prompt}],
        }
        sent.add("max_tokens")
        if temperature is not None and "temperature" not in dropped:
            # anthropic 1.x の create は temperature 引数を持たない（本文には同じく載る）。
            kwargs["extra_body"] = {"temperature": temperature}
            sent.add("temperature")
        return kwargs, sent
    if provider == "gemini":
        body = {"contents": [{"parts": [{"text": prompt}]}]}
        gen_cfg: dict[str, Any] = {}
        if include_max_output and max_output is not None:
            gen_cfg["maxOutputTokens"] = max_output
            sent.add("max_tokens")
        if temperature is not None and "temperature" not in dropped:
            gen_cfg["temperature"] = temperature
            sent.add("temperature")
        if gen_cfg:
            body["generationConfig"] = gen_cfg
        return body, sent
    # ollama
    opts: dict[str, Any] = {}
    if temperature is not None and "temperature" not in dropped:
        opts["temperature"] = temperature
        sent.add("temperature")
    if include_max_output and max_output is not None:
        opts["num_predict"] = max_output
        sent.add("max_tokens")
    body = {"model": model, "prompt": prompt, "stream": bool(stream)}
    if opts:
        body["options"] = opts
    return body, sent


def record_runtime_auth_error(call: Any, status_code: Any) -> None:
    """実推論で 401/403 を観測したときキャッシュ状態を更新する。"""
    if status_code not in (401, 403) or call is None:
        return
    from . import llm_cache
    llm_cache.record_runtime_auth_status(
        getattr(call, "conn_id", "default"),
        getattr(call, "conn_revision", 0),
        int(status_code),
        is_saved=bool(getattr(call, "is_saved", False)),
        fingerprint=str(getattr(call, "conn_fingerprint", "") or ""),
    )


async def run_stream_attempts(
    pg: Any,
    owner: Any,
    prompt: str,
    *,
    purpose: str,
    role: str,
    max_tokens: int,
    invoke,
):
    """逐次表示経路（planner / mutate）の共通実行ループ。

    - 確認済み context_window 超過時は送らず denied を返す。
    - 本文を受け取り始める前（``_last_call_received_body`` が False）に限り、
      429 / 529 を ``max_retries`` 回まで再試行し、400 のパラメータ非対応を 1 回だけ外して送り直す。
    - 本文を受け取り始めた後は一切再試行しない。

    戻り値の最後は、送り直しが予算で止まったときの ``BudgetBlocked``（無ければ None）。
    呼び出し側は送った分を監査に残してから送出する。最初の送信が止まったときはそのまま送出する。
    """
    from . import llm_budget
    from .payload_gen import resolve_active_call_params

    provider = pg.provider
    model = getattr(pg, f"{provider}_model", "") or ""
    call = resolve_active_call_params(pg, stream=True, max_tokens=max_tokens, model=model)
    if cw_reason := check_context_window(call, prompt):
        return None, None, 0, call, cw_reason, None
    max_retries = max(0, int(call.max_retries))
    dropped: set[str] = set()
    use_mct: bool | None = None
    token_swapped = False
    param_dropped = False
    attempt = 0
    raw = None
    bound = None
    sent = False
    blocked = None
    retry_counts: dict[str, int] = {}
    while True:
        new_call_state()
        try:
            with llm_gate.bind_pg(pg, purpose=purpose, provider=provider) as bound:
                async with call.slot(), llm_budget.reserve_for(pg, call, prompt):
                    sent = True
                    raw = await invoke(dropped, use_mct)
        except llm_budget.BudgetBlocked as exc:
            if not sent:
                raise
            blocked = exc
            break
        # 転送は追わず、これまでどおり状態コードで分類する。
        if bound.redirect_status:
            owner._last_call_bad_status = bound.redirect_status
        bad = getattr(owner, "_last_call_bad_status", None)
        record_runtime_auth_error(call, bad)
        if bound.denied or bound.redirect_status:
            break
        received_body = bool(getattr(owner, "_last_call_received_body", False))
        if not received_body and bad == 400:
            sent_params = getattr(owner, "_last_call_sent_params", frozenset())
            bad_body = getattr(owner, "_last_call_bad_body", "")
            if "stream_options" in sent_params and re.search(r"stream_options|include_usage", str(bad_body or "")):
                dropped.add("stream_options")  # 次の送信には付かないので 1 回だけ
                llm_gate.note(pg, f"llm_param_dropped:stream_options:{role or provider}")
                continue
            drop_action = detect_unsupported_param_400(400, bad_body, sent_params, provider=provider)
            if drop_action is not None:
                act, pname = drop_action
                if act == "swap_max_completion_tokens" and not token_swapped:
                    token_swapped = True
                    use_mct = True
                    llm_gate.note(pg, f"llm_param_swapped:{pname}:{role or provider}")
                    continue
                if act == "swap_max_tokens" and not token_swapped:
                    token_swapped = True
                    use_mct = False
                    llm_gate.note(pg, f"llm_param_swapped:{pname}:{role or provider}")
                    continue
                if act == "drop" and not param_dropped:
                    param_dropped = True
                    dropped.add(pname)
                    llm_gate.note(pg, f"llm_param_dropped:{pname}:{role or provider}")
                    continue
        # 指定なしの逐次表示は従来の 429/529 のみ。種類別の指定があるときは他の一時障害も扱う。
        failure = bad if bad is not None else getattr(owner, "_last_call_exception", None)
        configured = bool(getattr(call, "retry_limits", None))
        if (configured and bad is None and getattr(owner, "_last_call_error", False)
                and getattr(getattr(bound, "response", None), "status_code", None) == 200
                and retry_kind(failure) != "connection_error"):
            failure = _RetryableResponseError("invalid_stream_response")
        failed = bad is not None or bool(getattr(owner, "_last_call_error", False)) or bool(getattr(owner, "_last_call_timeout", False))
        refused = bool(getattr(owner, "_last_call_refused", False))
        if (not received_body and not refused and failed and (bad in (429, 529) or configured)
                and retryable_for(call, failure) and retry_allowed(call, failure, attempt, retry_counts)):
            ra = getattr(owner, "_last_call_retry_after", None)
            if ra is None and bound.response is not None:
                ra = _retry_after_seconds(bound.response)
            await asyncio.sleep(ra if ra is not None else backoff_seconds(attempt))
            await llm_gate.wait_phase()
            _pf = llm_gate.phase_fence.get()
            if _pf is not None and _pf():
                if bound is not None:
                    bound.denied = "phase_fenced"
                break
            attempt += 1
            record_retry(call, failure, retry_counts)
            continue
        break
    return raw, bound, attempt, call, "", blocked


def template_version(name: str, template: str = "") -> str:
    """prompt template の版名（純粋）。template 本文の hash 由来なので編集で自動的に変わる。"""
    if not template:
        return str(name)
    return f"{name}@{hashlib.sha256(template.encode('utf-8', 'replace')).hexdigest()[:12]}"


def audit_digest(value) -> str:
    """監査用 sha256（純粋）。本文は保存せず、redact 済みの直列化に対する digest だけを返す。"""
    if value is None or value == "":
        return ""
    from .request_logger import redact_text

    text = value if isinstance(value, str) else json.dumps(
        value, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(str(redact_text(text)).encode("utf-8", "replace")).hexdigest()


def record_llm_call(
    pg, *, provider, role, model, timeout_seconds, elapsed_seconds, status,
    retries=0, prompt_chars=None, response_chars=None,
    input_tokens=None, output_tokens=None, caller="", exception_type=None,
    injection_signals=(), injection_signals_discarded_count=0,
    prompt_template_version="", input_evidence=None, output=None,
    run_id="", episode_id="", correlation_id="",
    destination="", sent_categories=None, redaction_counts=None,
    privacy_decision="", privacy_reason="",
    connection_id="", fallback_from="", fallback_reason="",
) -> None:
    """LLM 呼び出しメタデータを ``pg.request_logger`` へ記録する。

    本文は渡さず文字数のみ。request_logger 未配線・記録失敗では no-op（ベストエフォート）。
    complete_text と、complete_text を経由しない自前ストリーミング経路（planner 等）の共通入口。
    """
    logger = getattr(pg, "request_logger", None)
    if logger is None and hasattr(pg, "log_llm_call"):
        logger = pg
    if logger is None:
        return
    kwargs = dict(
        provider=provider, role=role, model=model,
        timeout_seconds=timeout_seconds, elapsed_seconds=elapsed_seconds,
        status=status, retries=retries, prompt_chars=prompt_chars,
        response_chars=response_chars, caller=caller, exception_type=exception_type,
        injection_signals=injection_signals,
        injection_signals_discarded_count=injection_signals_discarded_count,
        prompt_template_version=prompt_template_version or caller,
        input_evidence_sha256=audit_digest(input_evidence),
        output_sha256=audit_digest(output),
        run_id=str(run_id or ""), episode_id=str(episode_id or ""),
        correlation_id=str(correlation_id or ""),
    )
    if input_tokens is not None:
        kwargs["input_tokens"] = int(input_tokens)
    if output_tokens is not None:
        kwargs["output_tokens"] = int(output_tokens)
    if destination:
        kwargs["destination"] = destination
    if sent_categories:
        kwargs["sent_categories"] = list(sent_categories)
    if redaction_counts:
        kwargs["redaction_counts"] = dict(redaction_counts)
    if privacy_decision:
        kwargs["privacy_decision"] = privacy_decision
    if privacy_reason:
        kwargs["privacy_reason"] = privacy_reason
    active_id = getattr(pg, "active_connection_id", None)
    if not connection_id and callable(active_id):
        connection_id = str(active_id())
    if connection_id:
        kwargs["connection_id"] = connection_id
    if not fallback_from:
        fallback_from, fallback_reason = _fallback_trace.get() or ("", "")
    if fallback_from:
        kwargs["fallback_from"], kwargs["fallback_reason"] = fallback_from, fallback_reason
    try:
        logger.log_llm_call(**kwargs)
    except TypeError:
        # 旧署名のカスタムテストロガーとの後方互換
        for extra in (
            "input_tokens", "output_tokens",
            "destination", "sent_categories", "redaction_counts",
            "privacy_decision", "privacy_reason",
            "connection_id", "fallback_from", "fallback_reason",
        ):
            kwargs.pop(extra, None)
        try:
            logger.log_llm_call(**kwargs)
        except TypeError:
            for extra in ("run_id", "episode_id", "correlation_id"):
                kwargs.pop(extra, None)
            try:
                logger.log_llm_call(**kwargs)
            except Exception:
                pass
        except Exception:
            pass
    except Exception:
        pass


def availability_key(pg, model=None) -> tuple[str, str, str]:
    """LLM 可用性の鍵 (provider, base URL, model) を作る（純粋）。

    恒久失敗の影響範囲を区別するための単一の鍵生成点。``model`` を省略した場合は
    role 解決済みの ``<provider>_model`` property（``_active_role`` 依存）を読む —
    ``use_role`` コンテキスト内で呼ぶこと。streaming 経路（planner/mutate）は
    context 抜き後に flip するため、context 内で捕捉した model を明示的に渡す。
    """
    provider = getattr(pg, "provider", "none") or "none"
    if provider == "openai":
        base = str(getattr(pg, "openai_base_url", "") or "")
    elif provider == "ollama":
        base = str(getattr(pg, "ollama_url", "") or "")
    else:
        base = ""
    if model is None:
        model = str(getattr(pg, f"{provider}_model", "") or "")
    return (str(provider), base + str(getattr(pg, "key_env_scope", "") or ""), str(model))


def _mark_pg_unavailable(pg, status: CompletionStatus, caller: str = "", key=None) -> None:
    """恒久失敗を pg の可用性へ反映する（存在すれば。テスト用 pg 等は no-op）。

    ``unavailable``（キー無し）は provider 全体、``permanent`` は鍵 (provider,
    base, model) 単位。鍵が渡せない古い pg では status のみで倒れる。
    """
    if status not in ("permanent", "unavailable"):
        return
    mark = getattr(pg, "mark_llm_unavailable", None)
    if callable(mark):
        try:
            mark(status, caller=caller, key=key)
        except TypeError:
            # 鍵引数を持たない旧署名の mark 実装への後方互換。
            try:
                mark(status, caller=caller)
            except Exception:
                pass
        except Exception:
            pass


def _completion_result(
    text: str | None,
    status: CompletionStatus,
    return_status: bool,
) -> str | None | tuple[str | None, CompletionStatus]:
    """既定の戻り値を保ち、要求時だけ失敗種別を付与する。"""
    if return_status:
        # empty は呼び出し側が空文字の表現差を意識せず判定できるよう None に正規化する。
        return (text if status == "ok" else None, status)
    return text


async def complete_text(
    pg,
    prompt,
    *,
    max_tokens=400,
    temperature=None,
    default_temperature=0.3,
    timeout=None,
    retries=None,
    return_status=False,
    caller="complete_text",
    prompt_template_version="",
    evidence=None,
) -> str | None | tuple[str | None, CompletionStatus]:
    """設定済みプロバイダへ問い合わせ、生テキストと任意の失敗種別を返す。

    役割にフォールバック候補があれば順に試し、どれかが成功すれば ``ok``。
    ``prompt_template_version``/``evidence``（prompt へ入れた EvidenceSummary）は llm_calls
    監査へ hash として残すだけで、送信内容・戻り値・失敗種別には影響しない。
    """
    async def _attempt():
        # 毎回元の prompt から送信判定と機密最小化をやり直す。
        return await _complete_once(
            pg, prompt, max_tokens=max_tokens, temperature=temperature,
            default_temperature=default_temperature, timeout=timeout,
            retries=retries, caller=caller,
            prompt_template_version=prompt_template_version, evidence=evidence,
        )

    text, status = await run_with_fallback(pg, _attempt)
    return _completion_result(text, status, return_status)


async def _complete_once(
    pg, prompt, *, max_tokens, temperature, default_temperature, timeout, retries, caller,
    prompt_template_version, evidence,
) -> tuple[str | None, CompletionStatus, str]:
    """現在の接続で 1 回分（再試行込み）を実行し ``(text, status, reason)`` を返す。"""
    provider = getattr(pg, "provider", "none")
    # 恒久不備（provider none・provider 全体の恒久失敗・.corrupt 退避）は即 unavailable。
    _snap = getattr(pg, "config_snapshot", None)
    if getattr(_snap, "corrupt_blocked", False):
        _reason = (_snap.unusable_reasons or ("settings_corrupt",))[0]
        llm_gate.note(pg, f"llm_corrupt_settings:{_reason}")
        return None, "unavailable", "settings_corrupt"
    _role_pre = pg.current_role() if hasattr(pg, "current_role") else ""
    if _role_pre and _snap is not None and _snap.is_role_disabled(_role_pre):
        llm_gate.note(pg, f"llm_role_disabled:{_role_pre}")
        return None, "unavailable", "role_disabled"
    if _role_pre and _snap is not None and (rerr := _snap.role_error(_role_pre)):
        llm_gate.note(pg, rerr)
        return None, "unavailable", rerr
    if provider == "none":
        return None, "unavailable", "provider_none"
    if getattr(pg, "_llm_available", None) is False:
        return None, "unavailable", "unavailable"
    _is_unavail = getattr(pg, "is_llm_unavailable", None)
    if callable(_is_unavail) and _is_unavail():
        return None, "unavailable", "unavailable"

    # 送信前の機密最小化・送信ポリシー検証（単一チョークポイント）
    from . import llm_privacy
    _role = pg.current_role() if hasattr(pg, "current_role") else ""
    _model = getattr(pg, f"{provider}_model", "") or ""
    _key = availability_key(pg, model=_model)
    if callable(_is_unavail) and _is_unavail(_key):
        return None, "unavailable", "unavailable"
    egress = llm_privacy.prepare_llm_egress(
        pg,
        prompt,
        caller=caller,
        source_categories=("prompt",),
    )
    if not egress.allowed:
        is_unclassifiable = egress.reason.startswith("unclassifiable_")
        block_status: CompletionStatus = "blocked" if is_unclassifiable else "unavailable"
        record_llm_call(
            pg, provider=provider, role=_role, model=_model,
            timeout_seconds=0.0, elapsed_seconds=0.0,
            status="blocked", retries=0,
            prompt_chars=len(prompt) if isinstance(prompt, str) else None,
            response_chars=0, caller=caller,
            prompt_template_version=prompt_template_version, input_evidence=evidence,
            destination=egress.destination,
            sent_categories=egress.sent_categories,
            redaction_counts=egress.redaction_counts,
            privacy_decision="blocked",
            privacy_reason=egress.reason,
        )
        return None, block_status, egress.reason
    prompt = egress.sanitized_prompt

    from .payload_gen import resolve_active_call_params
    call = resolve_active_call_params(
        pg, timeout=timeout, retries=retries, max_tokens=max_tokens,
        temperature=temperature, default_temperature=default_temperature, model=_model,
    )
    try:
        request_timeout = float(call.timeout)
        max_retries = max(0, int(call.max_retries))
    except (TypeError, ValueError):
        _mark_pg_unavailable(pg, "unavailable", caller, key=_key)
        return None, "unavailable", "unavailable"
    eff_max_tokens = call.max_output
    if cw_reason := check_context_window(call, prompt):
        llm_gate.note(pg, f"llm_denied:{cw_reason}:{_role or provider}")
        return None, "context_exceeded", cw_reason

    api_key = None
    anthropic_client = None
    try:
        if provider == "claude":
            anthropic_client = pg._get_anthropic_client()
            if not anthropic_client:
                _mark_pg_unavailable(pg, "unavailable", caller, key=_key)
                return None, "unavailable", "unavailable"
        elif provider == "openai":
            if not call.has_credentials("openai"):
                _mark_pg_unavailable(pg, "unavailable", caller, key=_key)
                return None, "unavailable", "unavailable"
            api_key = getattr(pg, "openai_api_key", None)
        elif provider == "gemini":
            if not call.has_credentials("gemini"):
                _mark_pg_unavailable(pg, "unavailable", caller, key=_key)
                return None, "unavailable", "unavailable"
        elif provider != "ollama":
            _mark_pg_unavailable(pg, "unavailable", caller, key=_key)
            return None, "unavailable", "unavailable"
    except Exception:
        _mark_pg_unavailable(pg, "unavailable", caller, key=_key)
        return None, "unavailable", "unavailable"

    # LLM 呼び出しの観測性：実際に問い合わせる経路の結果を記録する。本文は保存せず
    # 文字数のみ。request_logger 未配線（triage の使い捨て pg 等）や記録失敗では no-op。
    import time as _time
    _t0 = _time.monotonic()

    bound = None

    def _finish(text, status, attempt=0, exc=None):
        # 失敗の種別名だけを監査行に残す（str(exc) は URL/APIキーを含み得るので保存しない）。
        # response 処理失敗は内部ラッパーではなく元例外（TypeError/KeyError 等）の型を記録し、
        # transport と応答処理の失敗を区別できるようにする。
        exc_type = None
        if isinstance(exc, BaseException):
            root = exc.__cause__ if isinstance(exc, _RetryableResponseError) and exc.__cause__ else exc
            exc_type = type(root).__name__

        is_timeout = (
            isinstance(exc, (httpx.TimeoutException, asyncio.TimeoutError))
            or (exc is not None and exc.__class__.__name__ in {"APITimeoutError"})
        )
        injection_signals, injection_signals_discarded_count = (
            _prompt_injection_signal_metadata(prompt)
        )
        record_llm_call(
            pg, provider=provider, role=_role, model=_model,
            timeout_seconds=request_timeout, elapsed_seconds=_time.monotonic() - _t0,
            status=("timeout" if is_timeout else status), retries=attempt,
            prompt_chars=len(prompt) if isinstance(prompt, str) else None,
            response_chars=len(text) if isinstance(text, str) else 0,
            caller=caller, exception_type=exc_type,
            injection_signals=injection_signals,
            injection_signals_discarded_count=injection_signals_discarded_count,
            prompt_template_version=prompt_template_version, input_evidence=evidence,
            output=text if status == "ok" else None,
            destination=egress.destination,
            sent_categories=egress.sent_categories,
            redaction_counts=egress.redaction_counts,
            privacy_decision="allowed",
        )
        # 恒久失敗（4xx・キー/クライアント不在）は可用性を倒し、以降の同一鍵（provider
        # 全体もしくは role 解決済みモデル）の呼び出しが入口で打ち切られる。
        # empty/transient/blocked は倒さない（resume 回収・LLM 全体生存を壊さない）。
        _mark_pg_unavailable(pg, status, caller, key=_key)
        if is_timeout:
            wave_errors = getattr(pg, "wave_errors", None)
            if wave_errors is not None:
                wave_errors.append(f"llm_timeout:{caller}:{_role or provider}")
        return text, status, bound.denied if status == "denied" else status

    from . import llm_budget

    dropped_params: set[str] = set()
    use_mct: bool | None = None
    token_swapped = False
    param_dropped = False
    attempt = 0
    retry_counts: dict[str, int] = {}
    while True:
        retry_after = None
        sent_params: set[str] = set()
        err_status: int | None = None
        err_body: str = ""
        # bind は試行ごとに作り直す。
        with llm_gate.bind_pg(pg, purpose=caller, provider=provider) as bound:
            try:
                async with call.slot(), llm_budget.reserve_for(pg, call, prompt):
                    if provider == "claude":
                        # complete_text は自前で retry ループを持つので、SDK 内蔵の retry は使わず
                        # 監査行の retries を正本にする。
                        _claude = (
                            anthropic_client.with_options(max_retries=0)
                            if hasattr(anthropic_client, "with_options")
                            else anthropic_client
                        )
                        claude_kw, sent_params = build_provider_payload(
                            "claude", pg.claude_model, prompt,
                            max_output=eff_max_tokens, temperature=call.temperature,
                            dropped=dropped_params,
                        )
                        response = await asyncio.to_thread(
                            llm_gate.run_bound, bound, _claude.messages.create,
                            timeout=request_timeout,
                            **claude_kw,
                        )
                        llm_budget.note_usage("claude", response)
                        if getattr(response, "stop_reason", None) == "refusal":
                            return _finish(None, "blocked", attempt)
                        try:
                            text = response.content[0].text if response.content else None
                            if text is not None and not isinstance(text, str):
                                raise TypeError("LLM response text is not a string")
                        except (TypeError, AttributeError, IndexError) as exc:
                            raise _RetryableResponseError(str(exc)) from exc
                        if text is None or not text.strip():
                            return _finish(text, "empty", attempt)
                        return _finish(text, "ok", attempt)

                    async with llm_gate.async_client(timeout=request_timeout, **call.client_kwargs) as client:
                        req_body, sent_params = build_provider_payload(
                            provider, _model, prompt,
                            max_output=eff_max_tokens, temperature=call.temperature,
                            reasoning_effort=call.reasoning_effort, stream=False,
                            dropped=dropped_params, use_max_completion_tokens=use_mct,
                            is_official_openai=is_official_openai_base(getattr(pg, "openai_base_url", "")),
                        )
                        if provider == "openai":
                            _u = llm_endpoint.chat_completions_url(pg.openai_base_url)
                            response = await client.post(_u, **call.headers_kwargs(_u), json=req_body)
                        elif provider == "gemini":
                            url = call.gemini_url(pg.gemini_model)
                            response = await client.post(url, **call.headers_kwargs(url), json=req_body)
                        else:
                            _u = f"{pg.ollama_url}/api/generate"
                            response = await client.post(_u, **call.headers_kwargs(_u), json=req_body)

                    if response.status_code == 200:
                        try:
                            data = response.json()
                            llm_budget.note_usage(provider, data)
                            if provider == "openai":
                                choice = data["choices"][0]
                                message = choice["message"]
                                text = message.get("content")
                                if not text and is_refusal_choice(choice):
                                    return _finish(None, "blocked", attempt)
                            elif provider == "gemini":
                                block = _gemini_block_reason(data)
                                if block is not None:
                                    # 安全ブロック等。再試行しても無駄なので blocked(収束)扱い。
                                    # LLM 全体は生きているため availability は倒さない。
                                    return _finish(None, "blocked", attempt)
                                text = data["candidates"][0]["content"]["parts"][0]["text"]
                            else:
                                text = data["response"]
                            if not isinstance(text, str):
                                raise TypeError("LLM response text is not a string")
                            if not text.strip():
                                return _finish(text, "empty", attempt)
                            return _finish(text, "ok", attempt)
                        except (ValueError, TypeError, KeyError, IndexError) as exc:
                            raise _RetryableResponseError(str(exc)) from exc

                    err_status = response.status_code
                    err_body = getattr(response, "text", "") or ""
                    if is_content_refusal(err_status, err_body):
                        return _finish(None, "blocked", attempt)
                    failure: Any = err_status
                    retry_after = _retry_after_seconds(response)
            except llm_budget.BudgetBlocked:
                if attempt or token_swapped or param_dropped:  # それまでの送信は監査に残す
                    _finish(None, "budget", attempt)
                raise
            except Exception as exc:
                err_status = getattr(exc, "status_code", None)
                err_body = str(getattr(exc, "body", "") or exc)
                if is_content_refusal(err_status, exc):
                    return _finish(None, "blocked", attempt)
                retry_after = _retry_after_seconds(getattr(exc, "response", None) or bound.response)
                failure = exc
        # SDK は hook の例外を接続エラーに包むので、bind に残った理由を先に見る。
        if bound.denied:
            return _finish(None, "denied", attempt, failure)
        if bound.redirect_status:
            failure = bound.redirect_status
        record_runtime_auth_error(call, err_status)

        # 送信パラメータが原因の 400 は、出力上限付け替え 1 回 + 非対応パラメータ外し 1 回まで送り直す。
        if err_status == 400:
            drop_action = detect_unsupported_param_400(400, err_body, sent_params, provider=provider)
            if drop_action is not None:
                act, pname = drop_action
                if act == "swap_max_completion_tokens" and not token_swapped:
                    token_swapped = True
                    use_mct = True
                    llm_gate.note(pg, f"llm_param_swapped:{pname}:{_role or provider}")
                    continue
                if act == "swap_max_tokens" and not token_swapped:
                    token_swapped = True
                    use_mct = False
                    llm_gate.note(pg, f"llm_param_swapped:{pname}:{_role or provider}")
                    continue
                if act == "drop" and not param_dropped:
                    param_dropped = True
                    dropped_params.add(pname)
                    llm_gate.note(pg, f"llm_param_dropped:{pname}:{_role or provider}")
                    if pname == "reasoning_effort":
                        try:
                            from . import llm_cache
                            llm_cache.update_model_capabilities(
                                call.conn_id, call.conn_revision, _model,
                                {"reasoning_effort": {"state": "unsupported", "source": "provider_response"}},
                                fingerprint=str(getattr(call, "conn_fingerprint", "") or ""),
                            )
                        except Exception:
                            pass
                    continue

        retryable = retryable_for(call, failure)
        if not retryable or not retry_allowed(call, failure, attempt, retry_counts):
            status: CompletionStatus = "transient" if retryable else "permanent"
            return _finish(None, status, attempt, failure)
        delay = retry_after if retry_after is not None else backoff_seconds(attempt)
        await asyncio.sleep(delay)
        await llm_gate.wait_phase()
        _pf = llm_gate.phase_fence.get()
        if _pf is not None and _pf():
            bound.denied = "phase_fenced"
            return _finish(None, "denied", attempt)
        attempt += 1
        record_retry(call, failure, retry_counts)
