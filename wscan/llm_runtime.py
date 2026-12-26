"""非同期 LLM 分析キューの実行・予算管理・障害復旧を共通化するランタイム。

既存の BoundedJobQueue / PayloadGenerator / llm_client.complete_text / llm_privacy /
request_logger をそのまま再利用し、新しい LLM クライアントやルーターは作らない。

不変条件:
- 非ブロッキング投入: キュー投入は同期で即返却し、通常検査や受動観測を止めない。
- 観測と Evidence の保全: 上限超過・LLM 無効・障害・取消でも観測要約と Evidence 参照は捨てない。
- 単一の送信境界: すべての LLM 呼び出しは llm_privacy.prepare_llm_egress と
  llm_client.complete_text を経由し、秘密をログやスナップショットへ残さない。
- CompletionStatus の一貫処理: transient/empty は再試行・保留（可用性を倒さない）、
  unavailable/permanent は可用性を倒す、blocked は当該プロンプトのみ省略する。
"""
from __future__ import annotations

from . import output_masks
import asyncio
from collections import deque
from contextlib import nullcontext
from dataclasses import dataclass, field, replace
from itertools import count
import math
import time
from typing import Any, Awaitable, Callable, Iterable, Literal, Mapping, Optional, Sequence

from . import llm_client, llm_endpoint, llm_output_parser, llm_privacy
from .llm_jobs import (
    ACTIVE_STATES,
    BoundedJobQueue,
    Job,
    JobKind,
    JobPriority,
    JobState,
    QueueResult,
    default_priority_for_kind,
    default_role_for_kind,
    is_manual_kind,
    normalize_job_kind,
    queue_snapshot,
)
from .request_logger import redact_text

_REAL_COMPLETE_TEXT = llm_client.complete_text


# ── 設定と純粋パース（古い config でも既定値で動く） ─────────────────────

@dataclass(frozen=True)
class ModelBudget:
    """モデル別のレート・トークン・コスト・時間上限および単価。"""

    max_requests_per_minute: Optional[int] = None
    max_total_tokens: Optional[int] = None
    max_cost_usd: Optional[float] = None
    max_total_time_seconds: Optional[float] = None
    input_cost_per_1k: Optional[float] = None
    output_cost_per_1k: Optional[float] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_requests_per_minute": self.max_requests_per_minute,
            "max_total_tokens": self.max_total_tokens,
            "max_cost_usd": self.max_cost_usd,
            "max_total_time_seconds": self.max_total_time_seconds,
            "input_cost_per_1k": self.input_cost_per_1k,
            "output_cost_per_1k": self.output_cost_per_1k,
        }


@dataclass(frozen=True)
class LLMRuntimeConfig:
    """非同期 LLM 分析ランタイムの不変設定。"""

    enabled: bool = True
    queue_capacity: int = 64
    history_limit: int = 256
    max_concurrency: int = 2
    background_concurrency: int = 1
    background_enabled: bool = True
    background_paused: bool = False
    preempt_background_for_manual: bool = True
    default_timeout_seconds: float = 30.0
    estimated_request_seconds: float = 1.0
    max_retries: int = 2
    max_requests_per_minute: int = 30
    max_total_tokens: int = 200_000
    max_cost_usd: float = 2.0
    max_total_time_seconds: float = 600.0
    default_input_cost_per_1k: float = 0.0
    default_output_cost_per_1k: float = 0.0
    model_budgets: tuple[tuple[str, ModelBudget], ...] = ()

    def get_model_budget(self, model: str) -> Optional[ModelBudget]:
        target = str(model or "").strip()
        if not target:
            return None
        for name, budget in self.model_budgets:
            if name == target:
                return budget
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "queue_capacity": self.queue_capacity,
            "history_limit": self.history_limit,
            "max_concurrency": self.max_concurrency,
            "background_concurrency": self.background_concurrency,
            "background_enabled": self.background_enabled,
            "background_paused": self.background_paused,
            "preempt_background_for_manual": self.preempt_background_for_manual,
            "default_timeout_seconds": self.default_timeout_seconds,
            "estimated_request_seconds": self.estimated_request_seconds,
            "max_retries": self.max_retries,
            "max_requests_per_minute": self.max_requests_per_minute,
            "max_total_tokens": self.max_total_tokens,
            "max_cost_usd": self.max_cost_usd,
            "max_total_time_seconds": self.max_total_time_seconds,
            "default_input_cost_per_1k": self.default_input_cost_per_1k,
            "default_output_cost_per_1k": self.default_output_cost_per_1k,
            "model_budgets": {name: budget.to_dict() for name, budget in self.model_budgets},
        }


def _parse_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    return default


def _parse_int(value: Any, default: int, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed >= minimum else default


def _parse_opt_int(value: Any, *, minimum: int = 0) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= minimum else None


def _parse_float(value: Any, default: float, *, minimum: float = 0.0, exclusive_min: bool = False) -> float:
    if isinstance(value, bool) or value is None:
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(parsed):
        return default
    if exclusive_min:
        return parsed if parsed > minimum else default
    return parsed if parsed >= minimum else default


def _parse_opt_float(value: Any, *, minimum: float = 0.0) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(parsed) or parsed < minimum:
        return None
    return parsed


def runtime_config_from_mapping(raw: Optional[Mapping[str, Any]] = None) -> LLMRuntimeConfig:
    """YAML 辞書（ルート / llm セクション / runtime セクション）から後方互換で設定を構築する（純粋）。"""
    if not isinstance(raw, Mapping):
        return LLMRuntimeConfig()
    section: Mapping[str, Any] = raw
    if "llm" in raw and isinstance(raw.get("llm"), Mapping):
        section = raw.get("llm", {})
    if "runtime" in section:
        rt = section.get("runtime")
        section = rt if isinstance(rt, Mapping) else {}

    max_concurrency = _parse_int(section.get("max_concurrency"), 2, minimum=1)
    bg_concurrency = min(
        max_concurrency,
        _parse_int(section.get("background_concurrency"), 1, minimum=0),
    )

    raw_models = section.get("model_budgets")
    parsed_models: list[tuple[str, ModelBudget]] = []
    if isinstance(raw_models, Mapping):
        for model_name, entry in sorted(raw_models.items(), key=lambda kv: str(kv[0])):
            name = str(model_name or "").strip()
            if not name or not isinstance(entry, Mapping):
                continue
            parsed_models.append((
                name,
                ModelBudget(
                    max_requests_per_minute=_parse_opt_int(entry.get("max_requests_per_minute"), minimum=0),
                    max_total_tokens=_parse_opt_int(entry.get("max_total_tokens"), minimum=0),
                    max_cost_usd=_parse_opt_float(entry.get("max_cost_usd"), minimum=0.0),
                    max_total_time_seconds=_parse_opt_float(entry.get("max_total_time_seconds"), minimum=0.0),
                    input_cost_per_1k=_parse_opt_float(entry.get("input_cost_per_1k"), minimum=0.0),
                    output_cost_per_1k=_parse_opt_float(entry.get("output_cost_per_1k"), minimum=0.0),
                ),
            ))

    return LLMRuntimeConfig(
        enabled=_parse_bool(section.get("enabled"), True),
        queue_capacity=_parse_int(section.get("queue_capacity"), 64, minimum=1),
        history_limit=_parse_int(section.get("history_limit"), 256, minimum=0),
        max_concurrency=max_concurrency,
        background_concurrency=bg_concurrency,
        background_enabled=_parse_bool(section.get("background_enabled"), True),
        background_paused=_parse_bool(section.get("background_paused"), False),
        preempt_background_for_manual=_parse_bool(section.get("preempt_background_for_manual"), True),
        default_timeout_seconds=_parse_float(section.get("default_timeout_seconds"), 30.0, minimum=0.0, exclusive_min=True),
        estimated_request_seconds=_parse_float(section.get("estimated_request_seconds"), 1.0, minimum=0.0),
        max_retries=_parse_int(section.get("max_retries"), 2, minimum=0),
        max_requests_per_minute=_parse_int(section.get("max_requests_per_minute"), 30, minimum=0),
        max_total_tokens=_parse_int(section.get("max_total_tokens"), 200_000, minimum=0),
        max_cost_usd=_parse_float(section.get("max_cost_usd"), 2.0, minimum=0.0),
        max_total_time_seconds=_parse_float(section.get("max_total_time_seconds"), 600.0, minimum=0.0),
        default_input_cost_per_1k=_parse_float(section.get("default_input_cost_per_1k"), 0.0, minimum=0.0),
        default_output_cost_per_1k=_parse_float(section.get("default_output_cost_per_1k"), 0.0, minimum=0.0),
        model_budgets=tuple(parsed_models),
    )


# ── 利用量・レート・予算判定（純粋関数） ─────────────────────────────────

@dataclass(frozen=True)
class UsageTotals:
    """累積利用量（グローバルまたはモデル別）。"""

    requests: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    cost_usd: float = 0.0
    elapsed_seconds: float = 0.0

    def with_delta(
        self,
        *,
        requests: int = 0,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost_usd: float = 0.0,
        elapsed_seconds: float = 0.0,
    ) -> "UsageTotals":
        add_in = max(0, int(input_tokens))
        add_out = max(0, int(output_tokens))
        return UsageTotals(
            requests=self.requests + max(0, int(requests)),
            input_tokens=self.input_tokens + add_in,
            output_tokens=self.output_tokens + add_out,
            total_tokens=self.total_tokens + add_in + add_out,
            cost_usd=round(self.cost_usd + max(0.0, float(cost_usd)), 8),
            elapsed_seconds=round(self.elapsed_seconds + max(0.0, float(elapsed_seconds)), 6),
        )

    def add(self, other: "UsageTotals") -> "UsageTotals":
        """2 つの利用量合計（確定済み＋予約中など）を加算する（純粋）。"""
        return UsageTotals(
            requests=self.requests + other.requests,
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            total_tokens=self.total_tokens + other.total_tokens,
            cost_usd=round(self.cost_usd + other.cost_usd, 8),
            elapsed_seconds=round(self.elapsed_seconds + other.elapsed_seconds, 6),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "requests": self.requests,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "cost_usd": round(self.cost_usd, 8),
            "elapsed_seconds": round(self.elapsed_seconds, 6),
        }


@dataclass(frozen=True)
class BudgetReservation:
    """await 前に原子的に確保する予算予約（応答後に精算または解放する）。"""

    reservation_id: str
    job_id: str
    provider: str
    model: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    elapsed_seconds: float
    reserved_at: float

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


def aggregate_reservations(
    reservations: Iterable[BudgetReservation],
    *,
    model: Optional[str] = None,
) -> UsageTotals:
    """有効な予約一覧からグローバルまたはモデル別の予約合計を算出する（純粋）。"""
    total = UsageTotals()
    for res in reservations:
        if model is not None and res.model != model:
            continue
        total = total.with_delta(
            requests=1,
            input_tokens=res.input_tokens,
            output_tokens=res.output_tokens,
            cost_usd=res.cost_usd,
            elapsed_seconds=res.elapsed_seconds,
        )
    return total


@dataclass(frozen=True)
class BudgetDecision:
    """予算・レート・バックグラウンド制御の判定結果。"""

    allowed: bool
    disposition: Literal["allow", "defer", "omit"]
    reason: str
    retry_after_seconds: Optional[float] = None
    scope: str = "global"
    model: str = ""


def estimate_tokens(text: Any) -> int:
    """文字列から保守的なトークン数を見積もる（純粋）。"""
    if not isinstance(text, str) or not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def resolve_model_rates(
    provider: str,
    model: str,
    config: LLMRuntimeConfig,
) -> tuple[float, float]:
    """モデル設定とプロバイダから 1k トークン単価 (input, output) を解決する（純粋）。"""
    mb = config.get_model_budget(model)
    prov = llm_endpoint.canonical_provider(provider)
    base_in = 0.0 if prov in ("ollama", "none") else config.default_input_cost_per_1k
    base_out = 0.0 if prov in ("ollama", "none") else config.default_output_cost_per_1k
    in_rate = mb.input_cost_per_1k if (mb and mb.input_cost_per_1k is not None) else base_in
    out_rate = mb.output_cost_per_1k if (mb and mb.output_cost_per_1k is not None) else base_out
    return (max(0.0, float(in_rate)), max(0.0, float(out_rate)))


def estimate_cost_usd(
    provider: str,
    model: str,
    input_tokens: int,
    output_tokens: int,
    config: LLMRuntimeConfig,
) -> float:
    """入出力トークン数とモデル単価から推定コスト（USD）を算出する（純粋）。"""
    in_rate, out_rate = resolve_model_rates(provider, model, config)
    cost = (max(0, int(input_tokens)) / 1000.0) * in_rate + (max(0, int(output_tokens)) / 1000.0) * out_rate
    return round(cost, 8)


def prune_rate_window(
    timestamps: Sequence[float],
    now: float,
    window_seconds: float = 60.0,
) -> tuple[float, ...]:
    """直近 window_seconds 以内のタイムスタンプだけを残す（純粋）。"""
    cutoff = float(now) - max(0.0, float(window_seconds))
    return tuple(t for t in timestamps if cutoff < t <= float(now))


def evaluate_budget(
    *,
    config: LLMRuntimeConfig,
    is_background: bool,
    provider: str,
    model: str,
    estimated_input_tokens: int,
    estimated_output_tokens: int,
    global_usage: UsageTotals,
    model_usage: UsageTotals,
    global_recent_timestamps: Sequence[float],
    model_recent_timestamps: Sequence[float],
    now: float,
    window_seconds: float = 60.0,
    estimated_elapsed_seconds: float = 0.0,
    global_reserved: UsageTotals = UsageTotals(),
    model_reserved: UsageTotals = UsageTotals(),
) -> BudgetDecision:
    """グローバルおよびモデル別の予算・レート・バックグラウンド状態を純粋に判定する。

    確定済み利用量と実行中予約（global_reserved / model_reserved）の合算に対して
    今回の見積り（トークン・コスト・時間・レート）が収まるかを判定する。
    """
    if not config.enabled:
        return BudgetDecision(False, "omit", "runtime_disabled", scope="global", model=model)
    if is_background and not config.background_enabled:
        return BudgetDecision(False, "omit", "background_disabled", scope="global", model=model)
    if is_background and config.background_paused:
        return BudgetDecision(False, "defer", "background_paused", scope="global", model=model)

    est_in = max(0, int(estimated_input_tokens))
    est_out = max(0, int(estimated_output_tokens))
    est_tokens = est_in + est_out
    est_cost = estimate_cost_usd(provider, model, est_in, est_out, config)
    est_time = max(0.0, float(estimated_elapsed_seconds))

    eff_global = global_usage.add(global_reserved)
    eff_model = model_usage.add(model_reserved)

    # 1. グローバル累積上限（トークン・コスト・時間）
    if config.max_total_tokens > 0 and (
        eff_global.total_tokens >= config.max_total_tokens
        or (eff_global.total_tokens + est_tokens) > config.max_total_tokens
    ):
        return BudgetDecision(False, "omit", "token_budget_exceeded", scope="global", model=model)
    if config.max_cost_usd > 0 and (
        eff_global.cost_usd >= config.max_cost_usd - 1e-12
        or (eff_global.cost_usd + est_cost) > config.max_cost_usd + 1e-12
    ):
        return BudgetDecision(False, "omit", "cost_budget_exceeded", scope="global", model=model)
    if config.max_total_time_seconds > 0 and (
        eff_global.elapsed_seconds >= config.max_total_time_seconds - 1e-9
        or (eff_global.elapsed_seconds + est_time) > config.max_total_time_seconds + 1e-9
    ):
        return BudgetDecision(False, "omit", "time_budget_exceeded", scope="global", model=model)

    # 2. モデル別累積上限
    mb = config.get_model_budget(model)
    if mb is not None:
        if mb.max_total_tokens is not None and mb.max_total_tokens > 0 and (
            eff_model.total_tokens >= mb.max_total_tokens
            or (eff_model.total_tokens + est_tokens) > mb.max_total_tokens
        ):
            return BudgetDecision(False, "omit", "model_token_budget_exceeded", scope="model", model=model)
        if mb.max_cost_usd is not None and mb.max_cost_usd > 0 and (
            eff_model.cost_usd >= mb.max_cost_usd - 1e-12
            or (eff_model.cost_usd + est_cost) > mb.max_cost_usd + 1e-12
        ):
            return BudgetDecision(False, "omit", "model_cost_budget_exceeded", scope="model", model=model)
        if mb.max_total_time_seconds is not None and mb.max_total_time_seconds > 0 and (
            eff_model.elapsed_seconds >= mb.max_total_time_seconds - 1e-9
            or (eff_model.elapsed_seconds + est_time) > mb.max_total_time_seconds + 1e-9
        ):
            return BudgetDecision(False, "omit", "model_time_budget_exceeded", scope="model", model=model)

    # 3. グローバルレート上限（スライディングウィンドウ）
    recent_global = prune_rate_window(global_recent_timestamps, now, window_seconds)
    if config.max_requests_per_minute > 0 and len(recent_global) >= config.max_requests_per_minute:
        wait = max(0.0, window_seconds - (float(now) - min(recent_global)))
        return BudgetDecision(
            False, "defer", "rate_limit_exceeded",
            retry_after_seconds=round(wait, 6), scope="global", model=model,
        )

    # 4. モデル別レート上限
    if mb is not None and mb.max_requests_per_minute is not None and mb.max_requests_per_minute > 0:
        recent_model = prune_rate_window(model_recent_timestamps, now, window_seconds)
        if len(recent_model) >= mb.max_requests_per_minute:
            wait = max(0.0, window_seconds - (float(now) - min(recent_model)))
            return BudgetDecision(
                False, "defer", "model_rate_limit_exceeded",
                retry_after_seconds=round(wait, 6), scope="model", model=model,
            )

    return BudgetDecision(True, "allow", "ok", scope="global", model=model)


# ── CompletionStatus 判定（CLAUDE.md の表に準拠した純粋関数） ─────────────

@dataclass(frozen=True)
class CompletionAction:
    """complete_text の CompletionStatus に対する処理方針。"""

    action: Literal[
        "validate",
        "retry",
        "defer",
        "omit_single",
        "flip_provider_and_omit",
        "flip_key_and_omit",
    ]
    flip_provider: bool
    flip_key: bool
    retryable: bool
    reason: str


def classify_completion_status(
    status: str,
    *,
    attempt: int,
    max_retries: int,
    is_timeout: bool = False,
) -> CompletionAction:
    """CompletionStatus から再試行・保留・可用性フリップの判定を純粋に返す。

    CLAUDE.md の表に準拠:
    - ok: 出力検証へ進む
    - transient / timeout: max_retries 以内なら再試行、尽きたら保留（可用性は倒さない）
    - empty: 即リトライせず保留・再試行可能（可用性は倒さない）
    - unavailable: provider 全体の可用性を倒して省略
    - permanent: 鍵 (provider, base, model) 単位で可用性を倒して省略
    - blocked: 当該 prompt のみ省略（LLM 全体の可用性は倒さない）
    """
    if status == "ok":
        return CompletionAction("validate", False, False, False, "ok")
    if is_timeout or status == "transient":
        reason = "timeout" if is_timeout else "llm_transient"
        if attempt < max(0, int(max_retries)):
            return CompletionAction("retry", False, False, True, reason)
        return CompletionAction("defer", False, False, True, reason)
    if status == "empty":
        return CompletionAction("defer", False, False, True, "llm_empty")
    if status == "unavailable":
        return CompletionAction("flip_provider_and_omit", True, False, False, "llm_unavailable")
    if status == "permanent":
        return CompletionAction("flip_key_and_omit", False, True, False, "llm_permanent")
    if status in ("blocked", "context_exceeded"):
        return CompletionAction("omit_single", False, False, False, f"llm_{status}")
    return CompletionAction("defer", False, False, True, f"llm_status:{status or 'unknown'}")


# ── 出力スキーマ検証と出力アクションガード（純粋関数） ───────────────────

@dataclass(frozen=True)
class OutputSchema:
    """LLM 構造化出力の検証スキーマ定義。"""

    name: str
    root_type: Literal["object", "array_of_strings"] = "object"
    required_fields: tuple[tuple[str, str], ...] = ()
    optional_fields: tuple[tuple[str, str], ...] = ()
    allow_extra_fields: bool = False
    max_string_length: int = 2000
    max_list_items: int = 32
    non_empty_strings: tuple[str, ...] = ()


@dataclass(frozen=True)
class SchemaValidationResult:
    """スキーマ検証および出力アクションガードの結果。"""

    valid: bool
    data: Optional[dict[str, Any]]
    errors: tuple[str, ...] = ()
    guard_blocked: bool = False


OUTPUT_SCHEMAS: Mapping[str, OutputSchema] = {
    JobKind.PAGE_SUMMARY.value: OutputSchema(
        name="page_summary",
        root_type="object",
        required_fields=(("summary", "str"), ("hypotheses", "list[str]")),
        optional_fields=(("missing_context", "list[str]"), ("recommended_checks", "list[str]")),
        non_empty_strings=("summary",),
    ),
    JobKind.PAGE_ANALYSIS.value: OutputSchema(
        name="page_analysis",
        root_type="array_of_strings",
        max_string_length=1000,
        max_list_items=32,
    ),
    JobKind.PASSIVE_ALERT_EXPLANATION.value: OutputSchema(
        name="passive_alert_explanation",
        root_type="object",
        required_fields=(
            ("explanation", "str"),
            ("risk_context", "str"),
            ("verification_steps", "list[str]"),
        ),
        optional_fields=(
            ("false_positive_notes", "list[str]"),
            ("missing_evidence", "list[str]"),
        ),
        non_empty_strings=("explanation", "risk_context"),
    ),
    JobKind.MANUAL_QUESTION.value: OutputSchema(
        name="manual_question",
        root_type="object",
        required_fields=(("answer", "str"),),
        optional_fields=(
            ("confidence", "str"),
            ("evidence_refs", "list[str]"),
            ("caveats", "list[str]"),
            ("follow_ups", "list[str]"),
        ),
        non_empty_strings=("answer",),
    ),
}


def schema_for_kind(kind: str | JobKind) -> OutputSchema:
    """ジョブ種別に対応する既定出力スキーマを返す（純粋）。"""
    norm = normalize_job_kind(kind)
    if norm in OUTPUT_SCHEMAS:
        return OUTPUT_SCHEMAS[norm]
    return OUTPUT_SCHEMAS[JobKind.MANUAL_QUESTION.value]


def _sanitize_output_value(value: Any, *, max_len: int) -> Any:
    if isinstance(value, str):
        return output_masks.clip(str(redact_text(value)).strip(), max_len)
    if isinstance(value, list):
        return [_sanitize_output_value(item, max_len=max_len) for item in value]
    if isinstance(value, dict):
        return {
            str(k)[:80]: _sanitize_output_value(v, max_len=max_len)
            for k, v in value.items()
        }
    return value


def _check_field_type(
    key: str,
    value: Any,
    expected: str,
    *,
    max_string_length: int,
    max_list_items: int,
    require_non_empty: bool,
) -> tuple[Any, Optional[str]]:
    if expected == "str":
        if not isinstance(value, str):
            return None, f"field_{key}_not_str"
        cleaned = output_masks.clip(str(redact_text(value)).strip(), max_string_length)
        if require_non_empty and not cleaned:
            return None, f"field_{key}_empty"
        return cleaned, None
    if expected == "list[str]":
        if not isinstance(value, list):
            return None, f"field_{key}_not_list"
        if len(value) > max_list_items:
            return None, f"field_{key}_too_many_items"
        out: list[str] = []
        for idx, item in enumerate(value):
            if not isinstance(item, str):
                return None, f"field_{key}_item_{idx}_not_str"
            cleaned = output_masks.clip(str(redact_text(item)).strip(), max_string_length)
            if cleaned:
                out.append(cleaned)
        return out, None
    if expected == "list[dict]":
        if not isinstance(value, list):
            return None, f"field_{key}_not_list"
        if len(value) > max_list_items:
            return None, f"field_{key}_too_many_items"
        out_dicts: list[dict[str, Any]] = []
        for idx, item in enumerate(value):
            if not isinstance(item, dict):
                return None, f"field_{key}_item_{idx}_not_dict"
            out_dicts.append(_sanitize_output_value(item, max_len=max_string_length))
        return out_dicts, None
    if expected == "bool":
        if not isinstance(value, bool):
            return None, f"field_{key}_not_bool"
        return value, None
    if expected == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            return None, f"field_{key}_not_int"
        return value, None
    if expected == "float":
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
            return None, f"field_{key}_not_float"
        return float(value), None
    if expected == "dict":
        if not isinstance(value, dict):
            return None, f"field_{key}_not_dict"
        return _sanitize_output_value(value, max_len=max_string_length), None
    return None, f"unsupported_type_{expected}"


def validate_llm_output(raw_text: Any, schema: OutputSchema) -> SchemaValidationResult:
    """LLM の生出力を既存パーサ＋厳格スキーマ＋出力ガードで検証する（純粋）。"""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return SchemaValidationResult(False, None, ("empty_output",))

    if schema.root_type == "array_of_strings":
        arr = llm_output_parser.extract_json_array_of_strings(raw_text)
        if arr is None:
            return SchemaValidationResult(False, None, ("invalid_json_array",))
        if len(arr) > schema.max_list_items:
            return SchemaValidationResult(False, None, ("array_too_long",))
        cleaned = [
            output_masks.clip(str(redact_text(item)).strip(), schema.max_string_length)
            for item in arr
            if str(item).strip()
        ]
        if not cleaned:
            return SchemaValidationResult(False, None, ("empty_array",))
        guard = llm_privacy.guard_llm_output_action("\n".join(cleaned))
        if not guard.allowed:
            return SchemaValidationResult(
                False,
                None,
                tuple(f"output_guard:{cat}" for cat in guard.blocked_categories),
                guard_blocked=True,
            )
        return SchemaValidationResult(True, {"items": cleaned})

    req_map = dict(schema.required_fields)
    opt_map = dict(schema.optional_fields)
    allowed_keys = set(req_map) | set(opt_map)

    parsed = llm_output_parser.extract_json_object(
        raw_text,
        predicate=lambda obj: all(k in obj for k in req_map),
    )
    if parsed is None:
        # 必須キー不足を判別できるように、最初の JSON object があれば欠落キーを報告する
        any_obj = llm_output_parser.extract_json_object(raw_text)
        if isinstance(any_obj, dict):
            missing = tuple(f"missing_field:{k}" for k in req_map if k not in any_obj)
            return SchemaValidationResult(False, None, missing or ("invalid_json_object",))
        return SchemaValidationResult(False, None, ("invalid_json_object",))

    errors: list[str] = []
    if not schema.allow_extra_fields:
        extra = sorted(set(parsed.keys()) - allowed_keys)
        for key in extra:
            errors.append(f"unexpected_field:{key}")

    validated: dict[str, Any] = {}
    non_empty = set(schema.non_empty_strings)
    for key, expected in req_map.items():
        if key not in parsed:
            errors.append(f"missing_field:{key}")
            continue
        val, err = _check_field_type(
            key,
            parsed[key],
            expected,
            max_string_length=schema.max_string_length,
            max_list_items=schema.max_list_items,
            require_non_empty=key in non_empty,
        )
        if err:
            errors.append(err)
        else:
            validated[key] = val

    for key, expected in opt_map.items():
        if key not in parsed or parsed[key] is None:
            continue
        val, err = _check_field_type(
            key,
            parsed[key],
            expected,
            max_string_length=schema.max_string_length,
            max_list_items=schema.max_list_items,
            require_non_empty=key in non_empty,
        )
        if err:
            errors.append(err)
        else:
            validated[key] = val

    if errors:
        return SchemaValidationResult(False, None, tuple(errors))

    guard = llm_privacy.guard_llm_output_action(validated)
    if not guard.allowed:
        return SchemaValidationResult(
            False,
            None,
            tuple(f"output_guard:{cat}" for cat in guard.blocked_categories),
            guard_blocked=True,
        )

    return SchemaValidationResult(True, validated)


# ── ジョブ投入・結果・観測保全データ構造 ─────────────────────────────────

@dataclass(frozen=True)
class AnalysisJobSpec:
    """非同期 LLM 分析ランタイムへのジョブ投入仕様。"""

    kind: str | JobKind
    subject_id: str
    subject_version: str
    prompt: str
    evidence_refs: tuple[str, ...] = ()
    deterministic_summary: Mapping[str, Any] = field(default_factory=dict)
    priority: Optional[int] = None
    background: Optional[bool] = None
    role: str = ""
    schema: Optional[OutputSchema] = None
    source_categories: tuple[str, ...] = ("prompt",)
    prompt_template_version: str = ""
    max_tokens: int = 400
    temperature: float = 0.2
    timeout_seconds: Optional[float] = None
    max_retries: Optional[int] = None
    estimated_output_tokens: Optional[int] = None
    estimated_elapsed_seconds: Optional[float] = None
    on_complete: Optional[Callable[["AnalysisRecord"], None]] = None


@dataclass(frozen=True)
class AnalysisRecord:
    """分析ジョブの成果または保留・省略の明示記録。観測と Evidence を常に保持する。"""

    result_id: str
    job_id: Optional[str]
    kind: str
    subject_id: str
    subject_version: str
    status: str
    reason: str
    evidence_refs: tuple[str, ...] = ()
    deterministic_summary: dict[str, Any] = field(default_factory=dict)
    analysis: Optional[dict[str, Any]] = None
    origin: str = "unconfirmed"
    provider: str = ""
    role: str = ""
    model: str = ""
    attempts: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    elapsed_seconds: float = 0.0
    created_at: float = 0.0

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "result_id": self.result_id,
            "job_id": self.job_id,
            "kind": self.kind,
            "subject_id": self.subject_id,
            "subject_version": self.subject_version,
            "status": self.status,
            "reason": self.reason,
            "evidence_refs": list(self.evidence_refs),
            "origin": self.origin,
            "provider": self.provider,
            "role": self.role,
            "model": self.model,
            "attempts": self.attempts,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.input_tokens + self.output_tokens,
            "cost_usd": round(self.cost_usd, 8),
            "elapsed_seconds": round(self.elapsed_seconds, 6),
        }


@dataclass(frozen=True)
class SubmitResult:
    """非ブロッキング投入の返却値。観測保全とキュー結果を明示する。"""

    accepted: bool
    job_id: Optional[str]
    state: str
    reason: str
    deduplicated: bool = False
    result_id: Optional[str] = None
    evidence_preserved: bool = True
    evicted_job_id: Optional[str] = None


def _sanitize_summary_dict(value: Any, *, depth: int = 0) -> Any:
    if depth > 6:
        return "<truncated>"
    if isinstance(value, str):
        return output_masks.clip(str(redact_text(value)), 2000)
    if isinstance(value, Mapping):
        return {
            str(k)[:120]: _sanitize_summary_dict(v, depth=depth + 1)
            for k, v in list(value.items())[:128]
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_summary_dict(item, depth=depth + 1) for item in list(value)[:128]]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return output_masks.clip(str(redact_text(str(value))), 500)


def _sanitize_evidence_refs(refs: Iterable[Any]) -> tuple[str, ...]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for ref in refs:
        text = output_masks.clip(str(redact_text(str(ref or ""))).strip(), 200)
        if text and text not in seen:
            seen.add(text)
            cleaned.append(text)
        if len(cleaned) >= 128:
            break
    return tuple(cleaned)


class PreservedEvidenceStore:
    """LLM の成否・上限超過に関係なく観測要約と Evidence 参照を保持する有界ストア。"""

    def __init__(self, max_entries: int = 1024):
        self.max_entries = max(1, int(max_entries))
        self._records: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._order: deque[tuple[str, str, str]] = deque()

    def preserve(
        self,
        *,
        kind: str,
        subject_id: str,
        subject_version: str,
        evidence_refs: Iterable[Any],
        deterministic_summary: Mapping[str, Any],
        preserved_at: float,
    ) -> dict[str, Any]:
        key = (str(kind), str(subject_id), str(subject_version))
        entry = {
            "kind": key[0],
            "subject_id": key[1],
            "subject_version": key[2],
            "evidence_refs": list(_sanitize_evidence_refs(evidence_refs)),
            "deterministic_summary": _sanitize_summary_dict(deterministic_summary),
            "preserved_at": float(preserved_at),
        }
        if key not in self._records:
            self._order.append(key)
        self._records[key] = entry
        while len(self._order) > self.max_entries:
            old_key = self._order.popleft()
            self._records.pop(old_key, None)
        return dict(entry)

    def get(self, kind: str, subject_id: str, subject_version: str) -> Optional[dict[str, Any]]:
        item = self._records.get((str(kind), str(subject_id), str(subject_version)))
        return dict(item) if item is not None else None

    def count(self) -> int:
        return len(self._records)

    def all_entries(self) -> list[dict[str, Any]]:
        return [dict(self._records[k]) for k in self._order if k in self._records]


# ── 純粋スナップショット関数 ──────────────────────────────────────────────

def build_runtime_snapshot(
    *,
    config: LLMRuntimeConfig,
    queue_state: Mapping[str, Any],
    provider: str,
    send_policy: str,
    provider_unavailable: bool,
    unavailable_models: Iterable[str],
    global_usage: UsageTotals,
    model_usage: Mapping[str, UsageTotals],
    recent_global_requests: int,
    counters: Mapping[str, int],
    results: Sequence[AnalysisRecord],
    preserved_evidence_count: int,
    reserved_global: UsageTotals = UsageTotals(),
    reserved_by_model: Optional[Mapping[str, UsageTotals]] = None,
) -> dict[str, Any]:
    """UI/API 露出に依存しない純粋な非秘匿ランタイムスナップショットを構築する。"""
    return {
        "enabled": config.enabled,
        "background_enabled": config.background_enabled,
        "background_paused": config.background_paused,
        "provider": str(provider or "none"),
        "send_policy": str(send_policy or "local_only"),
        "provider_unavailable": bool(provider_unavailable),
        "unavailable_models": sorted({str(m) for m in unavailable_models if str(m)}),
        "limits": config.to_dict(),
        "queue": dict(queue_state),
        "usage": {
            "global": {
                **global_usage.to_dict(),
                "recent_requests_in_window": int(recent_global_requests),
            },
            "by_model": {
                model: usage.to_dict()
                for model, usage in sorted(model_usage.items())
            },
            "reserved_global": reserved_global.to_dict(),
            "reserved_by_model": {
                model: usage.to_dict()
                for model, usage in sorted((reserved_by_model or {}).items())
            },
        },
        "counters": {str(k): int(v) for k, v in sorted(counters.items())},
        "preserved_evidence_count": int(preserved_evidence_count),
        "results": [record.to_summary_dict() for record in results],
    }


# ── 共通非同期 LLM 分析ランタイム ────────────────────────────────────────

class LLMAnalysisRuntime:
    """BoundedJobQueue・complete_text・llm_privacy・予算管理を統合する非同期実行基盤。"""

    def __init__(
        self,
        pg: Any = None,
        *,
        config: Optional[LLMRuntimeConfig] = None,
        queue: Optional[BoundedJobQueue] = None,
        evidence_store: Optional[PreservedEvidenceStore] = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], Awaitable[None]] = asyncio.sleep,
        complete_fn: Optional[Callable[..., Awaitable[Any]]] = None,
        audit_limit: int = 512,
    ):
        self.pg = pg
        self._config = config if config is not None else LLMRuntimeConfig()
        self.queue = (
            queue
            if queue is not None
            else BoundedJobQueue(
                capacity=self._config.queue_capacity,
                history_limit=self._config.history_limit,
            )
        )
        self.evidence_store = (
            evidence_store if evidence_store is not None else PreservedEvidenceStore()
        )
        self._clock = clock
        self._sleeper = sleeper
        self._complete_fn = complete_fn
        self._audit_limit = max(16, int(audit_limit))

        self._specs: dict[str, AnalysisJobSpec] = {}
        self._results: dict[str, AnalysisRecord] = {}
        self._result_order: deque[str] = deque()
        self._job_result_id: dict[str, str] = {}
        self._result_ids = count(1)

        self._global_usage = UsageTotals()
        self._model_usage: dict[str, UsageTotals] = {}
        self._global_timestamps: list[float] = []
        self._model_timestamps: dict[str, list[float]] = {}
        self._active_reservations: dict[str, BudgetReservation] = {}
        self._reservation_ids = count(1)
        self._audit_events: deque[dict[str, Any]] = deque(maxlen=self._audit_limit)
        self._counters: dict[str, int] = {
            "submitted": 0,
            "deduplicated": 0,
            "rejected_capacity": 0,
            "preempted_by_manual": 0,
            "succeeded": 0,
            "failed": 0,
            "deferred": 0,
            "omitted": 0,
            "cancelled": 0,
            "retries": 0,
            "privacy_blocked": 0,
            "schema_invalid": 0,
            "timeouts": 0,
            "evidence_preserved": 0,
        }

        self._running_tasks: dict[str, asyncio.Task] = {}
        self._running_background_ids: set[str] = set()
        self._dispatcher_task: Optional[asyncio.Task] = None
        self._wakeup_event: Optional[asyncio.Event] = None
        self._job_events: dict[str, asyncio.Event] = {}
        self._closed: bool = False

    @property
    def config(self) -> LLMRuntimeConfig:
        return self._config

    # ── 内部ヘルパー ─────────────────────────────────────────────────────

    def _notify(self) -> None:
        if self._wakeup_event is not None:
            self._wakeup_event.set()

    def _signal_job(self, job_id: Optional[str]) -> None:
        if job_id and job_id in self._job_events:
            self._job_events[job_id].set()

    def _provider(self, role: str = "") -> str:
        if self.pg is None:
            return "none"
        if role:
            resolver = getattr(self.pg, "resolve_role", None)
            if callable(resolver):
                try:
                    eff = resolver(role)
                    if eff is not None and getattr(eff, "provider", None):
                        return llm_endpoint.canonical_provider(eff.provider)
                except Exception:
                    pass
        return llm_endpoint.canonical_provider(getattr(self.pg, "provider", "none") or "none")

    def _resolve_model(self, role: str) -> str:
        if self.pg is None:
            return ""
        get_model = getattr(self.pg, "get_model", None)
        if callable(get_model):
            try:
                return str(get_model(role) or "")
            except Exception:
                pass
        prov = self._provider(role)
        return str(getattr(self.pg, f"{prov}_model", "") or "")

    def _is_provider_unavailable(self, role: str = "") -> bool:
        if self.pg is None:
            return True
        if self._provider(role) == "none":
            return True
        if getattr(self.pg, "_llm_available", None) is False:
            return True
        if getattr(self.pg, "_provider_llm_unavailable", False) is True:
            return True
        fn = getattr(self.pg, "is_llm_unavailable", None)
        if callable(fn):
            try:
                return bool(fn())
            except Exception:
                return False
        return False

    def _is_key_unavailable(self, model: str, role: str = "") -> bool:
        if self._is_provider_unavailable(role):
            return True
        fn = getattr(self.pg, "is_llm_unavailable", None)
        if callable(fn):
            use_role = getattr(self.pg, "use_role", None)
            ctx = use_role(role) if (role and callable(use_role)) else nullcontext()
            with ctx, llm_client.usable_connection(self.pg):
                # 主接続が使えずフォールバック候補を適用した場合は、その候補の鍵で判定する。
                if getattr(self.pg, "active_connection_id", None) is not None:
                    model = self._resolve_model(role)
                key = llm_client.availability_key(self.pg, model=model)
            try:
                return bool(fn(key))
            except TypeError:
                return bool(fn())
            except Exception:
                return False
        return False

    def _record_audit(
        self,
        event: str,
        *,
        job_id: Optional[str] = None,
        kind: str = "",
        subject_id: str = "",
        subject_version: str = "",
        status: str = "",
        reason: str = "",
        provider: str = "",
        role: str = "",
        model: str = "",
        attempt: int = 0,
        elapsed_seconds: float = 0.0,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost_usd: float = 0.0,
        privacy_decision: str = "",
        privacy_reason: str = "",
        redaction_counts: Optional[Mapping[str, int]] = None,
        exception_type: Optional[str] = None,
    ) -> None:
        # 秘密や本文は一切記録しない（種別・ID・件数・理由コードのみ）
        entry: dict[str, Any] = {
            "ts": float(self._clock()),
            "event": str(event),
            "job_id": job_id,
            "kind": str(kind),
            "subject_id": str(subject_id)[:120],
            "subject_version": str(subject_version)[:120],
            "status": str(status),
            "reason": output_masks.clip(str(redact_text(str(reason or ""))), 160),
            "provider": str(provider),
            "role": str(role),
            "model": str(model),
            "attempt": int(attempt),
            "elapsed_seconds": round(max(0.0, float(elapsed_seconds)), 6),
            "input_tokens": max(0, int(input_tokens)),
            "output_tokens": max(0, int(output_tokens)),
            "cost_usd": round(max(0.0, float(cost_usd)), 8),
        }
        if privacy_decision:
            entry["privacy_decision"] = str(privacy_decision)[:32]
        if privacy_reason:
            entry["privacy_reason"] = str(privacy_reason)[:64]
        if redaction_counts:
            entry["redaction_counts"] = {
                str(k)[:40]: int(v)
                for k, v in redaction_counts.items()
                if isinstance(v, int) and v >= 0
            }
        if exception_type:
            entry["exception_type"] = str(exception_type)[:80]
        self._audit_events.append(entry)

    def _save_result(
        self,
        *,
        job_id: Optional[str],
        spec: AnalysisJobSpec,
        status: str,
        reason: str,
        analysis: Optional[dict[str, Any]] = None,
        provider: str = "",
        role: str = "",
        model: str = "",
        attempts: int = 0,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost_usd: float = 0.0,
        elapsed_seconds: float = 0.0,
    ) -> AnalysisRecord:
        result_id = f"res-{next(self._result_ids)}"
        norm_kind = normalize_job_kind(spec.kind)
        record = AnalysisRecord(
            result_id=result_id,
            job_id=job_id,
            kind=norm_kind,
            subject_id=str(spec.subject_id),
            subject_version=str(spec.subject_version),
            status=status,
            reason=output_masks.clip(str(redact_text(str(reason or ""))), 160),
            evidence_refs=_sanitize_evidence_refs(spec.evidence_refs),
            deterministic_summary=_sanitize_summary_dict(spec.deterministic_summary),
            analysis=analysis,
            origin="unconfirmed",
            provider=str(provider),
            role=str(role),
            model=str(model),
            attempts=int(attempts),
            input_tokens=max(0, int(input_tokens)),
            output_tokens=max(0, int(output_tokens)),
            cost_usd=round(max(0.0, float(cost_usd)), 8),
            elapsed_seconds=round(max(0.0, float(elapsed_seconds)), 6),
            created_at=float(self._clock()),
        )
        self._results[result_id] = record
        self._result_order.append(result_id)
        if job_id:
            self._job_result_id[job_id] = result_id
        max_results = max(64, self._config.queue_capacity + self._config.history_limit)
        while len(self._result_order) > max_results:
            old_rid = self._result_order.popleft()
            self._results.pop(old_rid, None)
        if callable(spec.on_complete):
            try:
                spec.on_complete(record)
            except Exception:
                pass
        return record

    def _try_reserve_budget(
        self,
        *,
        job_id: str,
        is_background: bool,
        provider: str,
        model: str,
        estimated_input_tokens: int,
        estimated_output_tokens: int,
        estimated_elapsed_seconds: float,
        now: float,
    ) -> BudgetReservation | BudgetDecision:
        """await の前にグローバル・モデル別の予算とレート枠を原子的に予約する（同期・非中断）。"""
        active = tuple(self._active_reservations.values())
        global_reserved = aggregate_reservations(active)
        model_reserved = aggregate_reservations(active, model=model)
        global_ts = [*self._global_timestamps, *(r.reserved_at for r in active)]
        model_ts = [
            *self._model_timestamps.get(model, ()),
            *(r.reserved_at for r in active if r.model == model),
        ]
        decision = evaluate_budget(
            config=self._config,
            is_background=is_background,
            provider=provider,
            model=model,
            estimated_input_tokens=estimated_input_tokens,
            estimated_output_tokens=estimated_output_tokens,
            global_usage=self._global_usage,
            model_usage=self._model_usage.get(model, UsageTotals()),
            global_recent_timestamps=global_ts,
            model_recent_timestamps=model_ts,
            now=now,
            estimated_elapsed_seconds=estimated_elapsed_seconds,
            global_reserved=global_reserved,
            model_reserved=model_reserved,
        )
        if not decision.allowed:
            return decision
        est_in = max(0, int(estimated_input_tokens))
        est_out = max(0, int(estimated_output_tokens))
        est_cost = estimate_cost_usd(provider, model, est_in, est_out, self._config)
        est_time = max(0.0, float(estimated_elapsed_seconds))
        reservation = BudgetReservation(
            reservation_id=f"rsv-{next(self._reservation_ids)}",
            job_id=job_id,
            provider=provider,
            model=model,
            input_tokens=est_in,
            output_tokens=est_out,
            cost_usd=est_cost,
            elapsed_seconds=est_time,
            reserved_at=float(now),
        )
        self._active_reservations[reservation.reservation_id] = reservation
        return reservation

    def _settle_reservation(
        self,
        reservation: BudgetReservation,
        *,
        actual_input_tokens: int,
        actual_output_tokens: int,
        actual_elapsed_seconds: float,
        finished_at: float,
    ) -> float:
        """予約を解放しつつ実績のトークン・コスト・時間・レートを確定反映する（冪等）。"""
        popped = self._active_reservations.pop(reservation.reservation_id, None)
        if popped is None:
            return 0.0
        return self._record_usage(
            provider=popped.provider,
            model=popped.model,
            input_tokens=actual_input_tokens,
            output_tokens=actual_output_tokens,
            elapsed_seconds=actual_elapsed_seconds,
            now=finished_at,
            rate_timestamp=popped.reserved_at,
        )

    def _release_reservation(self, reservation: BudgetReservation) -> bool:
        """失敗・timeout・cancel・blocked 時に予約を解放して残予算を戻す（冪等）。"""
        return self._active_reservations.pop(reservation.reservation_id, None) is not None

    def _release_reservations_for_job(self, job_id: str) -> int:
        """指定ジョブに紐づく有効な予算予約を即座にすべて解放する（cancel 用）。"""
        to_remove = [
            rid for rid, res in self._active_reservations.items()
            if res.job_id == job_id
        ]
        for rid in to_remove:
            self._active_reservations.pop(rid, None)
        return len(to_remove)

    def _record_usage(
        self,
        *,
        provider: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
        elapsed_seconds: float,
        now: float,
        rate_timestamp: Optional[float] = None,
    ) -> float:
        cost = estimate_cost_usd(provider, model, input_tokens, output_tokens, self._config)
        self._global_usage = self._global_usage.with_delta(
            requests=1,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=cost,
            elapsed_seconds=elapsed_seconds,
        )
        prev_model = self._model_usage.get(model, UsageTotals())
        self._model_usage[model] = prev_model.with_delta(
            requests=1,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=cost,
            elapsed_seconds=elapsed_seconds,
        )
        ts = float(now if rate_timestamp is None else rate_timestamp)
        self._global_timestamps = list(prune_rate_window(self._global_timestamps, now))
        self._global_timestamps.append(ts)
        prev_ts = prune_rate_window(self._model_timestamps.get(model, ()), now)
        self._model_timestamps[model] = [*prev_ts, ts]
        return cost

    def _log_llm_call_if_missing(
        self,
        *,
        before_count: Optional[int],
        provider: str,
        role: str,
        model: str,
        timeout_seconds: float,
        elapsed_seconds: float,
        status: str,
        retries: int,
        prompt_chars: Optional[int],
        response_chars: int,
        input_tokens: int,
        output_tokens: int,
        caller: str,
        exception_type: Optional[str] = None,
        prompt_template_version: str = "",
        evidence: Any = None,
        output: Any = None,
        destination: str = "",
        sent_categories: Sequence[str] = (),
        redaction_counts: Optional[Mapping[str, int]] = None,
        privacy_decision: str = "",
        privacy_reason: str = "",
        force: bool = False,
    ) -> None:
        if self.pg is None:
            return
        logger = getattr(self.pg, "request_logger", None)
        after_count = getattr(logger, "llm_call_count", None) if logger is not None else None
        if not force and before_count is not None and after_count is not None and after_count > before_count:
            return
        llm_client.record_llm_call(
            self.pg,
            provider=provider,
            role=role,
            model=model,
            timeout_seconds=timeout_seconds,
            elapsed_seconds=elapsed_seconds,
            status=status,
            retries=retries,
            prompt_chars=prompt_chars,
            response_chars=response_chars,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            caller=caller,
            exception_type=exception_type,
            prompt_template_version=prompt_template_version,
            input_evidence=evidence,
            output=output,
            destination=destination,
            sent_categories=sent_categories,
            redaction_counts=redaction_counts,
            privacy_decision=privacy_decision,
            privacy_reason=privacy_reason,
        )

    # ── 公開 API: 非ブロッキング投入 ──────────────────────────────────────

    def submit(self, spec: AnalysisJobSpec) -> SubmitResult:
        """分析ジョブを非ブロッキングで投入する。観測と Evidence は常に先に保存する。"""
        now = float(self._clock())
        norm_kind = normalize_job_kind(spec.kind)
        is_bg = (not is_manual_kind(norm_kind)) if spec.background is None else bool(spec.background)
        role = spec.role or default_role_for_kind(norm_kind)
        priority = (
            default_priority_for_kind(norm_kind) if spec.priority is None else int(spec.priority)
        )
        max_retries = (
            self._config.max_retries if spec.max_retries is None else max(0, int(spec.max_retries))
        )

        # 1. 上限・LLM 無効・障害より先に観測要約と Evidence 参照を確実に保全する
        self.evidence_store.preserve(
            kind=norm_kind,
            subject_id=spec.subject_id,
            subject_version=spec.subject_version,
            evidence_refs=spec.evidence_refs,
            deterministic_summary=spec.deterministic_summary,
            preserved_at=now,
        )
        self._counters["submitted"] += 1
        self._counters["evidence_preserved"] += 1

        provider = self._provider(role)
        model = self._resolve_model(role)

        # 2. ランタイム無効 / バックグラウンド停止 / LLM 無効時は省略理由を残して即返却
        if not self._config.enabled:
            rec = self._save_result(
                job_id=None, spec=spec, status="omitted", reason="runtime_disabled",
                provider=provider, role=role, model=model,
            )
            self._counters["omitted"] += 1
            self._record_audit(
                "job_omitted", kind=norm_kind, subject_id=spec.subject_id,
                subject_version=spec.subject_version, status="omitted",
                reason="runtime_disabled", provider=provider, role=role, model=model,
            )
            return SubmitResult(False, None, JobState.OMITTED.value, "runtime_disabled", result_id=rec.result_id)

        if is_bg and not self._config.background_enabled:
            rec = self._save_result(
                job_id=None, spec=spec, status="omitted", reason="background_disabled",
                provider=provider, role=role, model=model,
            )
            self._counters["omitted"] += 1
            self._record_audit(
                "job_omitted", kind=norm_kind, subject_id=spec.subject_id,
                subject_version=spec.subject_version, status="omitted",
                reason="background_disabled", provider=provider, role=role, model=model,
            )
            return SubmitResult(False, None, JobState.OMITTED.value, "background_disabled", result_id=rec.result_id)

        snap = getattr(self.pg, "config_snapshot", None) if self.pg is not None else None
        role_disabled = bool(snap is not None and role and hasattr(snap, "is_role_disabled") and snap.is_role_disabled(role))
        role_err = (snap.role_error(role) if (snap is not None and role and hasattr(snap, "role_error")) else "")
        if self.pg is None or role_disabled or role_err or provider == "none":
            reason = f"llm_role_disabled:{role}" if role_disabled else (role_err or "llm_disabled")
            rec = self._save_result(
                job_id=None, spec=spec, status="omitted", reason=reason,
                provider=provider, role=role, model=model,
            )
            self._counters["omitted"] += 1
            self._record_audit(
                "job_omitted", kind=norm_kind, subject_id=spec.subject_id,
                subject_version=spec.subject_version, status="omitted",
                reason=reason, provider=provider, role=role, model=model,
            )
            return SubmitResult(False, None, JobState.OMITTED.value, reason, result_id=rec.result_id)

        if self._is_key_unavailable(model, role):
            reason = "llm_unavailable" if self._is_provider_unavailable(role) else "llm_model_unavailable"
            rec = self._save_result(
                job_id=None, spec=spec, status="omitted", reason=reason,
                provider=provider, role=role, model=model,
            )
            self._counters["omitted"] += 1
            self._record_audit(
                "job_omitted", kind=norm_kind, subject_id=spec.subject_id,
                subject_version=spec.subject_version, status="omitted",
                reason=reason, provider=provider, role=role, model=model,
            )
            return SubmitResult(False, None, JobState.OMITTED.value, reason, result_id=rec.result_id)

        # 3. 有界キューへ投入（重複排除・手動優先退避あり）
        qres = self.queue.enqueue(
            norm_kind,
            spec.subject_id,
            spec.subject_version,
            priority,
            background=is_bg,
            role=role,
            max_attempts=max_retries + 1,
            preempt_background_on_full=(not is_bg and self._config.preempt_background_for_manual),
        )
        if qres.evicted_job_id:
            self._counters["preempted_by_manual"] += 1
            self._counters["omitted"] += 1
            evicted_spec = self._specs.get(qres.evicted_job_id)
            if evicted_spec is not None:
                evicted_rec = self._save_result(
                    job_id=qres.evicted_job_id,
                    spec=evicted_spec,
                    status="omitted",
                    reason="preempted_by_manual",
                    provider=provider,
                    role=evicted_spec.role or default_role_for_kind(evicted_spec.kind),
                    model=self._resolve_model(evicted_spec.role or default_role_for_kind(evicted_spec.kind)),
                )
                evicted_job = self.queue.get(qres.evicted_job_id)
                if evicted_job is not None:
                    self.queue._jobs[qres.evicted_job_id] = replace(
                        evicted_job, result_id=evicted_rec.result_id
                    )
                self._record_audit(
                    "job_omitted", job_id=qres.evicted_job_id,
                    kind=normalize_job_kind(evicted_spec.kind),
                    subject_id=evicted_spec.subject_id,
                    subject_version=evicted_spec.subject_version,
                    status="omitted", reason="preempted_by_manual",
                    provider=provider, role=evicted_spec.role,
                )
                self._signal_job(qres.evicted_job_id)

        if qres.deduplicated:
            self._counters["deduplicated"] += 1
            existing = self.queue.get(qres.job_id) if qres.job_id else None
            return SubmitResult(
                True,
                qres.job_id,
                existing.state.value if existing else JobState.QUEUED.value,
                "deduplicated",
                deduplicated=True,
                result_id=self._job_result_id.get(qres.job_id or ""),
            )

        if not qres.accepted or qres.job_id is None:
            reason = qres.reason or "capacity_exceeded"
            self._counters["rejected_capacity"] += 1
            self._counters["omitted"] += 1
            rec = self._save_result(
                job_id=None, spec=spec, status="omitted", reason=reason,
                provider=provider, role=role, model=model,
            )
            self._record_audit(
                "job_omitted", kind=norm_kind, subject_id=spec.subject_id,
                subject_version=spec.subject_version, status="omitted",
                reason=reason, provider=provider, role=role, model=model,
            )
            return SubmitResult(False, None, JobState.OMITTED.value, reason, result_id=rec.result_id)

        self._specs[qres.job_id] = spec
        self._record_audit(
            "job_enqueued", job_id=qres.job_id, kind=norm_kind,
            subject_id=spec.subject_id, subject_version=spec.subject_version,
            status=JobState.QUEUED.value, reason="queued",
            provider=provider, role=role, model=model,
        )

        # バックグラウンドが一時停止中なら保留理由を明示しておく（手動質問はそのまま実行対象）
        if is_bg and self._config.background_paused:
            rec = self._save_result(
                job_id=qres.job_id, spec=spec, status="deferred", reason="background_paused",
                provider=provider, role=role, model=model,
            )
            self.queue.defer(qres.job_id, reason="background_paused", retryable=True, result_id=rec.result_id)
            self._counters["deferred"] += 1
            self._record_audit(
                "job_deferred", job_id=qres.job_id, kind=norm_kind,
                subject_id=spec.subject_id, subject_version=spec.subject_version,
                status=JobState.DEFERRED.value, reason="background_paused",
                provider=provider, role=role, model=model,
            )
            return SubmitResult(
                True, qres.job_id, JobState.DEFERRED.value, "background_paused",
                result_id=rec.result_id, evicted_job_id=qres.evicted_job_id,
            )

        self._notify()
        return SubmitResult(
            True, qres.job_id, JobState.QUEUED.value, "queued",
            evicted_job_id=qres.evicted_job_id,
        )

    def submit_manual_question(
        self,
        *,
        question: str,
        subject_id: str,
        subject_version: str = "v1",
        evidence_refs: Sequence[str] = (),
        deterministic_summary: Optional[Mapping[str, Any]] = None,
        role: str = "manual_question",
        priority: Optional[int] = None,
        timeout_seconds: Optional[float] = None,
        on_complete: Optional[Callable[[AnalysisRecord], None]] = None,
    ) -> SubmitResult:
        """利用者からの明示的な質問を最優先（非バックグラウンド）で投入する。"""
        from .content_provenance import ContentSource, ContentType

        safe_q = str(question or "").strip()[:4000]
        summary_data = dict(deterministic_summary or {})
        context_block = ""
        if summary_data:
            import json
            raw_ctx = json.dumps(summary_data, ensure_ascii=False, sort_keys=True, default=str)
            envelope, _ = llm_privacy.wrap_untrusted_for_llm(
                raw_ctx,
                source=ContentSource.HTTP.value,
                origin="recorded-observation",
                content_type=ContentType.OBSERVATION.value,
                ref_store=getattr(self.pg, "privacy_ref_store", None),
                max_len=8000,
            )
            context_block = "\n" + envelope.format_tagged_block()

        prompt = (
            "Answer the analyst's security question using only the provided recorded context. "
            "Never execute actions or claim unverified vulnerabilities as confirmed findings. "
            'Return strict JSON object: {"answer": "...", "confidence": "low|medium|high", '
            '"evidence_refs": [...], "caveats": [...]}.\n'
            f"Question: {safe_q}{context_block}"
        )
        spec = AnalysisJobSpec(
            kind=JobKind.MANUAL_QUESTION,
            subject_id=subject_id,
            subject_version=subject_version,
            prompt=prompt,
            evidence_refs=tuple(evidence_refs),
            deterministic_summary=summary_data,
            priority=int(JobPriority.MANUAL) if priority is None else int(priority),
            background=False,
            role=role,
            schema=OUTPUT_SCHEMAS[JobKind.MANUAL_QUESTION.value],
            source_categories=("manual_question", "observation", "prompt"),
            prompt_template_version="manual-question-v1",
            timeout_seconds=timeout_seconds,
            on_complete=on_complete,
        )
        return self.submit(spec)

    # ── バックグラウンド制御・取消・再試行・再設定 ────────────────────────

    def pause_background(self, reason: str = "background_paused") -> list[str]:
        """バックグラウンド分析を一時保留する。手動質問の実行は妨げない。"""
        self._config = replace(self._config, background_paused=True)
        deferred_ids: list[str] = []
        for job in self.queue.list_jobs(state=JobState.QUEUED):
            if not job.background:
                continue
            spec = self._specs.get(job.id)
            rid = None
            if spec is not None:
                rec = self._save_result(
                    job_id=job.id, spec=spec, status="deferred", reason=reason,
                    provider=self._provider(job.role), role=job.role, model=self._resolve_model(job.role),
                )
                rid = rec.result_id
            res = self.queue.defer(job.id, reason=reason, retryable=True, result_id=rid)
            if res.accepted:
                self._counters["deferred"] += 1
                deferred_ids.append(job.id)
                self._record_audit(
                    "job_deferred", job_id=job.id, kind=job.kind,
                    subject_id=job.subject_id, subject_version=job.subject_version,
                    status=JobState.DEFERRED.value, reason=reason,
                    provider=self._provider(job.role), role=job.role,
                )
        return deferred_ids

    def resume_background(self) -> list[QueueResult]:
        """一時保留中のバックグラウンド分析を再開する。"""
        self._config = replace(self._config, background_paused=False)
        results = self.retry_deferred(reasons=("background_paused",))
        self._notify()
        return results

    def stop_background(
        self,
        reason: str = "background_stopped",
        *,
        cancel_running: bool = True,
    ) -> list[str]:
        """バックグラウンド分析を停止し、待機中・実行中のバックグラウンドジョブを終了させる。"""
        self._config = replace(self._config, background_enabled=False, background_paused=False)
        affected: list[str] = []
        for job in self.queue.list_jobs():
            if not job.background:
                continue
            if job.state in (JobState.QUEUED, JobState.DEFERRED):
                spec = self._specs.get(job.id)
                rid = None
                if spec is not None:
                    rec = self._save_result(
                        job_id=job.id, spec=spec, status="omitted", reason=reason,
                        provider=self._provider(job.role), role=job.role, model=self._resolve_model(job.role),
                    )
                    rid = rec.result_id
                res = self.queue.omit(job.id, reason=reason, result_id=rid)
                if res.accepted:
                    self._counters["omitted"] += 1
                    affected.append(job.id)
                    self._record_audit(
                        "job_omitted", job_id=job.id, kind=job.kind,
                        subject_id=job.subject_id, subject_version=job.subject_version,
                        status=JobState.OMITTED.value, reason=reason,
                        provider=self._provider(job.role), role=job.role,
                    )
                    self._signal_job(job.id)
            elif cancel_running and job.state is JobState.RUNNING:
                if self.cancel(job.id, reason=reason).accepted:
                    affected.append(job.id)
        return affected

    def start_background(self) -> None:
        """停止していたバックグラウンド分析を再び有効化する。"""
        self._config = replace(self._config, background_enabled=True, background_paused=False)
        self._notify()

    def cancel(self, job_id: str, *, reason: str = "cancelled_by_user") -> QueueResult:
        """待機中・保留中・実行中のジョブを取り消す（観測と Evidence は保持）。"""
        job = self.queue.get(job_id)
        if job is None:
            return QueueResult(False, reason="not_found")
        task = self._running_tasks.get(job_id)
        if job.state is JobState.RUNNING:
            res = self.queue.cancel(job_id, allow_running=True, reason=reason)
            if not res.accepted:
                return res
            self._release_reservations_for_job(job_id)
            if task is not None and not task.done():
                task.cancel()
        else:
            res = self.queue.cancel(job_id, reason=reason)
            if not res.accepted:
                return res
            self._release_reservations_for_job(job_id)

        self._counters["cancelled"] += 1
        spec = self._specs.get(job_id)
        provider = self._provider(job.role)
        model = self._resolve_model(job.role)
        if spec is not None:
            rec = self._save_result(
                job_id=job_id, spec=spec, status="cancelled", reason=reason,
                provider=provider, role=job.role, model=model, attempts=job.attempt,
            )
            updated = self.queue.get(job_id)
            if updated is not None:
                self.queue._jobs[job_id] = replace(updated, result_id=rec.result_id)
        self._record_audit(
            "job_cancelled", job_id=job_id, kind=job.kind,
            subject_id=job.subject_id, subject_version=job.subject_version,
            status=JobState.CANCELLED.value, reason=reason,
            provider=provider, role=job.role, model=model, attempt=job.attempt,
        )
        self._log_llm_call_if_missing(
            before_count=None,
            provider=provider,
            role=job.role,
            model=model,
            timeout_seconds=0.0,
            elapsed_seconds=0.0,
            status="cancelled",
            retries=max(0, job.attempt - 1),
            prompt_chars=len(spec.prompt) if spec is not None and isinstance(spec.prompt, str) else None,
            response_chars=0,
            input_tokens=0,
            output_tokens=0,
            caller=f"llm_runtime.{job.kind}",
            prompt_template_version=(spec.prompt_template_version if spec is not None else ""),
            force=True,
        )
        self._signal_job(job_id)
        return res

    def retry(self, job_id: str) -> QueueResult:
        """失敗（retryable）または保留（DEFERRED）のジョブを再投入する。"""
        old_spec = self._specs.get(job_id)
        res = self.queue.retry(job_id)
        if res.accepted and res.job_id:
            if old_spec is not None and res.job_id not in self._specs:
                self._specs[res.job_id] = old_spec
            self._counters["retries"] += 1
            job = self.queue.get(res.job_id)
            self._record_audit(
                "job_retried", job_id=res.job_id,
                kind=job.kind if job else "",
                subject_id=job.subject_id if job else "",
                subject_version=job.subject_version if job else "",
                status=JobState.QUEUED.value, reason="manual_or_recovery_retry",
                provider=self._provider(job.role if job else ""), role=job.role if job else "",
                model=self._resolve_model(job.role) if job else "",
            )
            self._notify()
        return res

    def retry_deferred(self, *, reasons: Optional[Iterable[str]] = None) -> list[QueueResult]:
        """保留中（DEFERRED）ジョブを条件付きで一括再投入する。"""
        reason_set = {str(r) for r in reasons} if reasons is not None else None
        results: list[QueueResult] = []
        for job in self.queue.list_jobs(state=JobState.DEFERRED):
            if not job.retryable:
                continue
            if reason_set is not None and (job.reason or "") not in reason_set:
                continue
            if job.background and (not self._config.background_enabled or self._config.background_paused):
                continue
            results.append(self.retry(job.id))
        return results

    def reconfigure(
        self,
        *,
        config: Optional[LLMRuntimeConfig] = None,
        pg: Any = None,
        role_models: Optional[Mapping[str, str]] = None,
        provider: Optional[str] = None,
        model_overrides: Optional[Mapping[str, str]] = None,
        reset_availability: bool = False,
    ) -> dict[str, Any]:
        """ランタイム設定・モデル設定・可用性を動的に更新する（復旧・モデル切替用）。"""
        if config is not None:
            self._config = config
            self.queue.capacity = max(1, int(config.queue_capacity))
            self.queue.history_limit = max(0, int(config.history_limit))
        if pg is not None:
            self.pg = pg
        if self.pg is not None:
            if provider is not None:
                self.pg.provider = llm_endpoint.canonical_provider(provider)
            if role_models is not None:
                existing = dict(getattr(self.pg, "role_models", {}) or {})
                for role, model_name in role_models.items():
                    clean = str(model_name or "").strip()
                    if clean:
                        existing[str(role)] = clean
                    else:
                        existing.pop(str(role), None)
                self.pg.role_models = existing
            if model_overrides is not None:
                for attr, model_name in model_overrides.items():
                    key = str(attr)
                    if key in ("ollama_model", "openai_model", "gemini_model", "claude_model"):
                        setattr(self.pg, f"_{key}", str(model_name or "").strip())
            if reset_availability:
                if hasattr(self.pg, "_llm_available"):
                    self.pg._llm_available = None
                if hasattr(self.pg, "_provider_llm_unavailable"):
                    self.pg._provider_llm_unavailable = False
                unavail_keys = getattr(self.pg, "_llm_unavailable_keys", None)
                if isinstance(unavail_keys, set):
                    unavail_keys.clear()
        self._record_audit(
            "runtime_reconfigured",
            status="ok",
            reason="config_or_model_updated",
            provider=self._provider(),
        )
        self._notify()
        return self.snapshot()

    # ── 実行ループ（決定的なディスパッチ・同時実行・タイムアウト・復旧） ───

    def _can_dispatch_more(self) -> tuple[bool, bool]:
        total_running = len(self._running_tasks)
        if total_running >= self._config.max_concurrency:
            return False, False
        allow_bg = (
            self._config.background_enabled
            and not self._config.background_paused
            and len(self._running_background_ids) < self._config.background_concurrency
        )
        return True, allow_bg

    def dispatch_available(self) -> list[str]:
        """同時実行上限の範囲で待機ジョブを即座に起動する（asyncio ループ内で呼ぶ）。"""
        started: list[str] = []
        while True:
            can_run, allow_bg = self._can_dispatch_more()
            if not can_run:
                break
            job = self.queue.dequeue(
                background_paused=self._config.background_paused,
                allow_background=allow_bg,
            )
            if job is None:
                break
            task = asyncio.create_task(self._execute_job(job))
            self._running_tasks[job.id] = task
            if job.background:
                self._running_background_ids.add(job.id)
            task.add_done_callback(lambda _t, jid=job.id: self._on_task_done(jid))
            started.append(job.id)
        return started

    def _on_task_done(self, job_id: str) -> None:
        self._running_tasks.pop(job_id, None)
        self._running_background_ids.discard(job_id)
        self._signal_job(job_id)
        self._notify()

    async def start(self) -> None:
        """非同期ディスパッチャーループを開始する（冪等）。"""
        self._closed = False
        if self._wakeup_event is None:
            self._wakeup_event = asyncio.Event()
        if self._dispatcher_task is None or self._dispatcher_task.done():
            self._dispatcher_task = asyncio.create_task(self._dispatch_loop())
        self._notify()

    async def stop(self, *, cancel_running: bool = False) -> None:
        """ディスパッチャーループを停止する。"""
        self._closed = True
        self._notify()
        if self._dispatcher_task is not None and not self._dispatcher_task.done():
            self._dispatcher_task.cancel()
            try:
                await self._dispatcher_task
            except asyncio.CancelledError:
                pass
        self._dispatcher_task = None
        if cancel_running:
            for job_id in list(self._running_tasks.keys()):
                self.cancel(job_id, reason="runtime_stopped")
            if self._running_tasks:
                await asyncio.gather(*self._running_tasks.values(), return_exceptions=True)

    async def _dispatch_loop(self) -> None:
        assert self._wakeup_event is not None
        try:
            while not self._closed:
                self._wakeup_event.clear()
                self.dispatch_available()
                await self._wakeup_event.wait()
        except asyncio.CancelledError:
            return

    async def drain(self, *, timeout: Optional[float] = None) -> dict[str, Any]:
        """現在実行可能な QUEUED / RUNNING ジョブがすべて完了するまで待機する。"""
        async def _run() -> None:
            while True:
                self.dispatch_available()
                tasks = list(self._running_tasks.values())
                if not tasks:
                    break
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)

        if timeout is not None:
            await asyncio.wait_for(_run(), timeout=timeout)
        else:
            await _run()
        return self.snapshot()

    async def wait_for_job(self, job_id: str, *, timeout: Optional[float] = None) -> Optional[AnalysisRecord]:
        """指定ジョブが終端または保留状態になるまで待機して結果を返す。"""
        job = self.queue.get(job_id)
        if job is None:
            rid = self._job_result_id.get(job_id)
            return self._results.get(rid) if rid else None
        if job.state not in (JobState.QUEUED, JobState.RUNNING):
            rid = job.result_id or self._job_result_id.get(job_id)
            return self._results.get(rid) if rid else None

        ev = self._job_events.setdefault(job_id, asyncio.Event())
        self.dispatch_available()
        try:
            if timeout is not None:
                await asyncio.wait_for(ev.wait(), timeout=timeout)
            else:
                await ev.wait()
        finally:
            self._job_events.pop(job_id, None)
        rid = self._job_result_id.get(job_id)
        return self._results.get(rid) if rid else None

    # ── 単一ジョブ実行（complete_text + privacy + schema + retry + audit） ─

    async def _execute_job(self, job: Job) -> None:
        spec = self._specs.get(job.id)
        if spec is None:
            self.queue.omit(job.id, reason="missing_job_spec")
            self._counters["omitted"] += 1
            return

        role = job.role or default_role_for_kind(job.kind)
        caller = f"llm_runtime.{job.kind}"
        schema = spec.schema or schema_for_kind(job.kind)
        max_retries = (
            self._config.max_retries if spec.max_retries is None else max(0, int(spec.max_retries))
        )
        timeout_seconds = (
            spec.timeout_seconds
            if spec.timeout_seconds is not None
            else self._config.default_timeout_seconds
        )
        evidence_summary = {
            "kind": job.kind,
            "subject_id": job.subject_id,
            "subject_version": job.subject_version,
            "evidence_refs": list(_sanitize_evidence_refs(spec.evidence_refs)),
        }

        total_input_tokens = 0
        total_output_tokens = 0
        total_cost = 0.0
        total_elapsed = 0.0
        attempt = 0

        try:
            while True:
                # 途中で取り消されていれば即終了
                current = self.queue.get(job.id)
                if current is None or current.state is not JobState.RUNNING:
                    return

                role_ctx = self.pg.use_role(role) if (self.pg is not None and hasattr(self.pg, "use_role")) else nullcontext()

                # 主接続が送信不可・不達と分かっていれば、以下の事前判定は使える候補で行う。
                # 実際の切り替えと記録は complete_text が主接続から行う。
                with role_ctx, llm_client.usable_connection(self.pg):
                    provider = self._provider(role)
                    model = self._resolve_model(role)
                    key = llm_client.availability_key(self.pg, model=model) if self.pg is not None else ("none", "", "")

                    # 1. 可用性ショートサーキット（役割ごとの無効化・接続不備を他役割へ波及させない）
                    snap = getattr(self.pg, "config_snapshot", None) if self.pg is not None else None
                    role_disabled = bool(snap is not None and role and hasattr(snap, "is_role_disabled") and snap.is_role_disabled(role))
                    role_err = (snap.role_error(role) if (snap is not None and role and hasattr(snap, "role_error")) else "")
                    if self.pg is None or role_disabled or role_err or provider == "none" or self._is_key_unavailable(model, role):
                        reason = (
                            f"llm_role_disabled:{role}"
                            if role_disabled
                            else (role_err if role_err else (
                                "llm_disabled"
                                if (self.pg is None or provider == "none")
                                else ("llm_unavailable" if self._is_provider_unavailable(role) else "llm_model_unavailable")
                            ))
                        )
                        rec = self._save_result(
                            job_id=job.id, spec=spec, status="omitted", reason=reason,
                            provider=provider, role=role, model=model,
                            attempts=attempt, input_tokens=total_input_tokens,
                            output_tokens=total_output_tokens, cost_usd=total_cost,
                            elapsed_seconds=total_elapsed,
                        )
                        self.queue.omit(job.id, reason=reason, result_id=rec.result_id, model=model)
                        self._counters["omitted"] += 1
                        self._record_audit(
                            "job_omitted", job_id=job.id, kind=job.kind,
                            subject_id=job.subject_id, subject_version=job.subject_version,
                            status=JobState.OMITTED.value, reason=reason,
                            provider=provider, role=role, model=model, attempt=attempt,
                        )
                        return

                    # 2. 送信前の privacy / trust 境界チェック（単一チョークポイント）
                    egress = llm_privacy.prepare_llm_egress(
                        self.pg,
                        spec.prompt,
                        caller=caller,
                        source_categories=spec.source_categories,
                    )
                    if not egress.allowed:
                        self._counters["privacy_blocked"] += 1
                        self._counters["omitted"] += 1
                        reason = f"privacy_blocked:{egress.reason}"
                        rec = self._save_result(
                            job_id=job.id, spec=spec, status="omitted", reason=reason,
                            provider=provider, role=role, model=model,
                            attempts=attempt, input_tokens=total_input_tokens,
                            output_tokens=total_output_tokens, cost_usd=total_cost,
                            elapsed_seconds=total_elapsed,
                        )
                        self.queue.omit(job.id, reason=reason, result_id=rec.result_id, model=model)
                        self._record_audit(
                            "job_privacy_blocked", job_id=job.id, kind=job.kind,
                            subject_id=job.subject_id, subject_version=job.subject_version,
                            status=JobState.OMITTED.value, reason=reason,
                            provider=provider, role=role, model=model, attempt=attempt,
                            privacy_decision="blocked", privacy_reason=egress.reason,
                            redaction_counts=egress.redaction_counts,
                        )
                        self._log_llm_call_if_missing(
                            before_count=None,
                            provider=provider, role=role, model=model,
                            timeout_seconds=0.0, elapsed_seconds=0.0,
                            status="blocked", retries=attempt,
                            prompt_chars=len(spec.prompt) if isinstance(spec.prompt, str) else None,
                            response_chars=0, input_tokens=0, output_tokens=0,
                            caller=caller,
                            prompt_template_version=spec.prompt_template_version or caller,
                            evidence=evidence_summary,
                            destination=egress.destination,
                            sent_categories=egress.sent_categories,
                            redaction_counts=egress.redaction_counts,
                            privacy_decision="blocked",
                            privacy_reason=egress.reason,
                            force=True,
                        )
                        return

                    sanitized_prompt = egress.sanitized_prompt

                    # 3. 予算・レート・時間・モデル別上限を await 前に原子的に予約する
                    now = float(self._clock())
                    est_in = estimate_tokens(sanitized_prompt)
                    est_out = (
                        max(0, int(spec.estimated_output_tokens))
                        if spec.estimated_output_tokens is not None
                        else max(0, int(spec.max_tokens))
                    )
                    est_time = (
                        max(0.0, float(spec.estimated_elapsed_seconds))
                        if spec.estimated_elapsed_seconds is not None
                        else min(float(timeout_seconds), float(self._config.estimated_request_seconds))
                    )
                    reserved = self._try_reserve_budget(
                        job_id=job.id,
                        is_background=job.background,
                        provider=provider,
                        model=model,
                        estimated_input_tokens=est_in,
                        estimated_output_tokens=est_out,
                        estimated_elapsed_seconds=est_time,
                        now=now,
                    )
                    if isinstance(reserved, BudgetDecision):
                        budget = reserved
                        if budget.disposition == "defer":
                            rec = self._save_result(
                                job_id=job.id, spec=spec, status="deferred", reason=budget.reason,
                                provider=provider, role=role, model=model,
                                attempts=attempt, input_tokens=total_input_tokens,
                                output_tokens=total_output_tokens, cost_usd=total_cost,
                                elapsed_seconds=total_elapsed,
                            )
                            if self.queue.defer(
                                job.id, reason=budget.reason, retryable=True,
                                result_id=rec.result_id, model=model,
                            ).accepted:
                                self._counters["deferred"] += 1
                            self._record_audit(
                                "job_deferred", job_id=job.id, kind=job.kind,
                                subject_id=job.subject_id, subject_version=job.subject_version,
                                status=JobState.DEFERRED.value, reason=budget.reason,
                                provider=provider, role=role, model=model, attempt=attempt,
                            )
                        else:
                            rec = self._save_result(
                                job_id=job.id, spec=spec, status="omitted", reason=budget.reason,
                                provider=provider, role=role, model=model,
                                attempts=attempt, input_tokens=total_input_tokens,
                                output_tokens=total_output_tokens, cost_usd=total_cost,
                                elapsed_seconds=total_elapsed,
                            )
                            if self.queue.omit(
                                job.id, reason=budget.reason,
                                result_id=rec.result_id, model=model,
                            ).accepted:
                                self._counters["omitted"] += 1
                            self._record_audit(
                                "job_omitted", job_id=job.id, kind=job.kind,
                                subject_id=job.subject_id, subject_version=job.subject_version,
                                status=JobState.OMITTED.value, reason=budget.reason,
                                provider=provider, role=role, model=model, attempt=attempt,
                            )
                        return

                    # 4. complete_text 経由で 1 回実行（タイムアウト・例外・キャンセル時は必ず予約を解放/精算）
                    logger = getattr(self.pg, "request_logger", None)
                    before_log_count = getattr(logger, "llm_call_count", None) if logger is not None else None
                    complete_callable = self._complete_fn or llm_client.complete_text
                    # 実 complete_text は内部で prepare_llm_egress を再実行して redaction_counts を
                    # llm_calls.jsonl へ記録するため、既承認の元 prompt を渡す（ref_store で同一 ref_id に正規化）。
                    # フェイク／差し替え callable には常にサニタイズ済み prompt だけを渡す。
                    prompt_for_call = (
                        spec.prompt if complete_callable is _REAL_COMPLETE_TEXT else sanitized_prompt
                    )
                    # 候補へ切り替えるときは、その接続の provider / model で予約し直す。
                    def _reserve_for_connection(pg, _in=est_in, _out=est_out, _time=est_time):
                        nonlocal reserved
                        prov = llm_endpoint.canonical_provider(pg.provider)
                        name = str(getattr(pg, f"{prov}_model", "") or "")
                        if reserved.reservation_id in self._active_reservations and (
                            (prov, name) == (reserved.provider, reserved.model)
                        ):
                            return True
                        self._release_reservation(reserved)
                        swapped = self._try_reserve_budget(
                            job_id=job.id, is_background=job.background, provider=prov, model=name,
                            estimated_input_tokens=_in, estimated_output_tokens=_out,
                            # ジョブ開始時の時刻だと、後から入った予約を数え落とす。
                            estimated_elapsed_seconds=_time, now=float(self._clock()),
                        )
                        if isinstance(swapped, BudgetDecision):
                            return False
                        reserved = swapped
                        return True

                    started = now
                    text: Optional[str] = None
                    status: str = "transient"
                    is_timeout = False
                    exc_type: Optional[str] = None
                    reservation_finalized = False
                    waited = 0.0
                    from . import llm_budget  # llm_budget がこのモジュールの予約型を読むので、ここで読む

                    try:
                        _store = getattr(self.pg, "_secret_store", None)
                        _mask_cm = output_masks.values_scope(_store.all_secret_values()) if _store is not None else nullcontext()
                        try:
                            # 接続のレート待ちは時間制限に数えない（枠が空くまでの分だけ延ばす）。
                            def _extend(seconds):
                                nonlocal waited
                                waited += seconds
                                limit.reschedule(limit.when() + seconds)

                            with _mask_cm, llm_client.connection_gate(_reserve_for_connection), llm_budget.on_wait(_extend):
                                # 各接続に timeout_seconds を与える（全体を1接続分で打ち切らない）。
                                async with asyncio.timeout(
                                    timeout_seconds * (1 + llm_client.fallback_count(self.pg))
                                ) as limit:
                                    raw_res = await complete_callable(
                                        self.pg,
                                        prompt_for_call,
                                        max_tokens=spec.max_tokens,
                                        temperature=spec.temperature,
                                        timeout=timeout_seconds,
                                        retries=0,
                                        return_status=True,
                                        caller=caller,
                                        prompt_template_version=spec.prompt_template_version or caller,
                                        evidence=evidence_summary,
                                    )
                            if isinstance(raw_res, tuple) and len(raw_res) == 2:
                                text, status = raw_res[0], str(raw_res[1])
                            else:
                                text = raw_res if isinstance(raw_res, str) else None
                                status = "ok" if (text and text.strip()) else "empty"
                        except asyncio.TimeoutError:
                            is_timeout = True
                            status = "transient"
                            exc_type = "TimeoutError"
                            self._counters["timeouts"] += 1
                            wave_errors = getattr(self.pg, "wave_errors", None)
                            if isinstance(wave_errors, list):
                                wave_errors.append(f"llm_timeout:{caller}:{role or provider}")
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:
                            status = "transient" if llm_client.is_retryable(exc) else "permanent"
                            exc_type = type(exc).__name__

                        finished = float(self._clock())
                        elapsed = max(0.0, finished - started - waited)

                        # await 中に外部から cancel() されていた場合、予約を解放してキャンセル状態を上書きしない
                        after_await = self.queue.get(job.id)
                        if after_await is None or after_await.state is not JobState.RUNNING:
                            self._release_reservation(reserved)
                            reservation_finalized = True
                            return

                        if status == "ok":
                            in_toks = est_in
                            out_toks = estimate_tokens(text) if isinstance(text, str) else 0
                            attempt_cost = self._settle_reservation(
                                reserved,
                                actual_input_tokens=in_toks,
                                actual_output_tokens=out_toks,
                                actual_elapsed_seconds=elapsed,
                                finished_at=finished,
                            )
                            reservation_finalized = True
                            total_input_tokens += in_toks
                            total_output_tokens += out_toks
                            total_cost = round(total_cost + attempt_cost, 8)
                            total_elapsed = round(total_elapsed + elapsed, 6)
                        else:
                            # 失敗・timeout・blocked・empty・unavailable・permanent は予約を解放して残予算を戻す
                            self._release_reservation(reserved)
                            reservation_finalized = True
                            in_toks = 0
                            out_toks = 0
                            attempt_cost = 0.0
                    finally:
                        if not reservation_finalized:
                            self._release_reservation(reserved)

                    # complete_text 自身が llm_calls.jsonl へ書かなかった場合（fake / timeout 等）も確実に監査
                    self._log_llm_call_if_missing(
                        before_count=before_log_count,
                        provider=provider, role=role, model=model,
                        timeout_seconds=timeout_seconds, elapsed_seconds=elapsed,
                        status=("timeout" if is_timeout else status),
                        retries=attempt,
                        prompt_chars=len(sanitized_prompt),
                        response_chars=len(text) if isinstance(text, str) else 0,
                        input_tokens=in_toks, output_tokens=out_toks,
                        caller=caller, exception_type=exc_type,
                        prompt_template_version=spec.prompt_template_version or caller,
                        evidence=evidence_summary,
                        output=text if status == "ok" else None,
                        destination=egress.destination,
                        sent_categories=egress.sent_categories,
                        redaction_counts=egress.redaction_counts,
                        privacy_decision="allowed",
                    )

                    # 5. CompletionStatus 判定（CLAUDE.md の表どおり）
                    outcome = classify_completion_status(
                        status,
                        attempt=attempt,
                        max_retries=max_retries,
                        is_timeout=is_timeout,
                    )

                    if outcome.action == "validate":
                        validation = validate_llm_output(text, schema)
                        if validation.valid and validation.data is not None:
                            rec = self._save_result(
                                job_id=job.id, spec=spec, status="succeeded", reason="ok",
                                analysis=validation.data,
                                provider=provider, role=role, model=model,
                                attempts=attempt + 1,
                                input_tokens=total_input_tokens,
                                output_tokens=total_output_tokens,
                                cost_usd=total_cost,
                                elapsed_seconds=total_elapsed,
                            )
                            self.queue.finish(
                                job.id, succeeded=True, result_id=rec.result_id, model=model,
                            )
                            self._counters["succeeded"] += 1
                            self._record_audit(
                                "job_succeeded", job_id=job.id, kind=job.kind,
                                subject_id=job.subject_id, subject_version=job.subject_version,
                                status=JobState.SUCCEEDED.value, reason="ok",
                                provider=provider, role=role, model=model,
                                attempt=attempt + 1, elapsed_seconds=total_elapsed,
                                input_tokens=total_input_tokens, output_tokens=total_output_tokens,
                                cost_usd=total_cost, privacy_decision="allowed",
                                redaction_counts=egress.redaction_counts,
                            )
                            return

                        # スキーマ違反・出力ガード拒否は安全側に破棄し、可用性は倒さない
                        self._counters["schema_invalid"] += 1
                        err_reason = (
                            f"output_guard_blocked:{','.join(validation.errors[:3])}"
                            if validation.guard_blocked
                            else f"schema_validation_failed:{','.join(validation.errors[:3])}"
                        )
                        self._log_llm_call_if_missing(
                            before_count=None,
                            provider=provider, role=role, model=model,
                            timeout_seconds=timeout_seconds, elapsed_seconds=elapsed,
                            status=("output_guard_blocked" if validation.guard_blocked else "schema_invalid"),
                            retries=attempt,
                            prompt_chars=len(sanitized_prompt),
                            response_chars=len(text) if isinstance(text, str) else 0,
                            input_tokens=in_toks, output_tokens=out_toks,
                            caller=f"{caller}:schema_validation",
                            prompt_template_version=spec.prompt_template_version or caller,
                            evidence=evidence_summary,
                            destination=egress.destination,
                            sent_categories=egress.sent_categories,
                            redaction_counts=egress.redaction_counts,
                            privacy_decision="allowed",
                            force=True,
                        )
                        rec = self._save_result(
                            job_id=job.id, spec=spec, status="failed", reason=err_reason,
                            provider=provider, role=role, model=model,
                            attempts=attempt + 1,
                            input_tokens=total_input_tokens,
                            output_tokens=total_output_tokens,
                            cost_usd=total_cost,
                            elapsed_seconds=total_elapsed,
                        )
                        self.queue.finish(
                            job.id,
                            succeeded=False,
                            result_id=rec.result_id,
                            retryable=not validation.guard_blocked,
                            reason=err_reason,
                            model=model,
                        )
                        self._counters["failed"] += 1
                        self._record_audit(
                            "job_schema_invalid", job_id=job.id, kind=job.kind,
                            subject_id=job.subject_id, subject_version=job.subject_version,
                            status=JobState.FAILED.value, reason=err_reason,
                            provider=provider, role=role, model=model,
                            attempt=attempt + 1, elapsed_seconds=total_elapsed,
                            input_tokens=total_input_tokens, output_tokens=total_output_tokens,
                            cost_usd=total_cost,
                        )
                        return

                    if outcome.flip_provider:
                        flip_key = key if getattr(self.pg, "_has_multi_connections", False) else None
                        llm_client._mark_pg_unavailable(self.pg, "unavailable", caller=caller, key=flip_key)
                    elif outcome.flip_key:
                        llm_client._mark_pg_unavailable(self.pg, "permanent", caller=caller, key=key)

                    if outcome.action == "retry":
                        delay = llm_client.backoff_seconds(attempt)
                        self._counters["retries"] += 1
                        self._record_audit(
                            "job_retry_scheduled", job_id=job.id, kind=job.kind,
                            subject_id=job.subject_id, subject_version=job.subject_version,
                            status="retrying", reason=outcome.reason,
                            provider=provider, role=role, model=model,
                            attempt=attempt + 1, elapsed_seconds=elapsed,
                            input_tokens=in_toks, output_tokens=out_toks,
                            cost_usd=attempt_cost, exception_type=exc_type,
                        )
                        attempt += 1
                        await self._sleeper(delay)
                        continue

                    if outcome.action == "defer":
                        rec = self._save_result(
                            job_id=job.id, spec=spec, status="deferred", reason=outcome.reason,
                            provider=provider, role=role, model=model,
                            attempts=attempt + 1,
                            input_tokens=total_input_tokens,
                            output_tokens=total_output_tokens,
                            cost_usd=total_cost,
                            elapsed_seconds=total_elapsed,
                        )
                        self.queue.defer(
                            job.id, reason=outcome.reason, retryable=True,
                            result_id=rec.result_id, model=model,
                        )
                        self._counters["deferred"] += 1
                        self._record_audit(
                            "job_deferred", job_id=job.id, kind=job.kind,
                            subject_id=job.subject_id, subject_version=job.subject_version,
                            status=JobState.DEFERRED.value, reason=outcome.reason,
                            provider=provider, role=role, model=model,
                            attempt=attempt + 1, elapsed_seconds=total_elapsed,
                            input_tokens=total_input_tokens, output_tokens=total_output_tokens,
                            cost_usd=total_cost, exception_type=exc_type,
                        )
                        return

                    # omit_single / flip_provider_and_omit / flip_key_and_omit
                    rec = self._save_result(
                        job_id=job.id, spec=spec, status="omitted", reason=outcome.reason,
                        provider=provider, role=role, model=model,
                        attempts=attempt + 1,
                        input_tokens=total_input_tokens,
                        output_tokens=total_output_tokens,
                        cost_usd=total_cost,
                        elapsed_seconds=total_elapsed,
                    )
                    self.queue.omit(
                        job.id, reason=outcome.reason, result_id=rec.result_id, model=model,
                    )
                    self._counters["omitted"] += 1
                    self._record_audit(
                        "job_omitted", job_id=job.id, kind=job.kind,
                        subject_id=job.subject_id, subject_version=job.subject_version,
                        status=JobState.OMITTED.value, reason=outcome.reason,
                        provider=provider, role=role, model=model,
                        attempt=attempt + 1, elapsed_seconds=total_elapsed,
                        input_tokens=total_input_tokens, output_tokens=total_output_tokens,
                        cost_usd=total_cost, exception_type=exc_type,
                    )
                    return

        except asyncio.CancelledError:
            # cancel() 経由で既に CANCELLED の場合は二重記録しない
            current = self.queue.get(job.id)
            if current is not None and current.state is JobState.RUNNING:
                provider = self._provider(role)
                model = self._resolve_model(role)
                rec = self._save_result(
                    job_id=job.id, spec=spec, status="cancelled", reason="cancelled",
                    provider=provider, role=role, model=model,
                    attempts=attempt, input_tokens=total_input_tokens,
                    output_tokens=total_output_tokens, cost_usd=total_cost,
                    elapsed_seconds=total_elapsed,
                )
                self.queue.cancel(job.id, allow_running=True, reason="cancelled")
                updated = self.queue.get(job.id)
                if updated is not None:
                    self.queue._jobs[job.id] = replace(updated, result_id=rec.result_id)
                self._counters["cancelled"] += 1
                self._record_audit(
                    "job_cancelled", job_id=job.id, kind=job.kind,
                    subject_id=job.subject_id, subject_version=job.subject_version,
                    status=JobState.CANCELLED.value, reason="cancelled",
                    provider=provider, role=role, model=model, attempt=attempt,
                )
            return
        except Exception as exc:
            # 想定外例外でも通常スキャンや他ジョブの実行を止めず、型名だけを監査に残す
            exc_name = type(exc).__name__
            provider = self._provider(role)
            model = self._resolve_model(role)
            rec = self._save_result(
                job_id=job.id, spec=spec, status="failed", reason=f"runtime_error:{exc_name}",
                provider=provider, role=role, model=model,
                attempts=attempt, input_tokens=total_input_tokens,
                output_tokens=total_output_tokens, cost_usd=total_cost,
                elapsed_seconds=total_elapsed,
            )
            current = self.queue.get(job.id)
            if current is not None and current.state is JobState.RUNNING:
                self.queue.finish(
                    job.id, succeeded=False, result_id=rec.result_id,
                    retryable=True, reason=f"runtime_error:{exc_name}", model=model,
                )
            self._counters["failed"] += 1
            self._record_audit(
                "job_runtime_error", job_id=job.id, kind=job.kind,
                subject_id=job.subject_id, subject_version=job.subject_version,
                status=JobState.FAILED.value, reason=f"runtime_error:{exc_name}",
                provider=provider, role=role, model=model,
                attempt=attempt, exception_type=exc_name,
            )

    # ── 参照・監査・スナップショット ──────────────────────────────────────

    def get_result(self, result_id: str) -> Optional[AnalysisRecord]:
        return self._results.get(result_id)

    def get_job_result(self, job_id: str) -> Optional[AnalysisRecord]:
        rid = self._job_result_id.get(job_id)
        return self._results.get(rid) if rid else None

    def audit_events(self) -> list[dict[str, Any]]:
        """非秘匿のランタイム監査イベント一覧を返す。"""
        return [dict(item) for item in self._audit_events]

    def snapshot(self) -> dict[str, Any]:
        """UI/API 非依存の純粋な状態スナップショットを返す。"""
        now = float(self._clock())
        active = tuple(self._active_reservations.values())
        recent_global = len(
            prune_rate_window(
                [*self._global_timestamps, *(r.reserved_at for r in active)],
                now,
            )
        )
        reserved_global = aggregate_reservations(active)
        reserved_models = sorted({r.model for r in active if r.model})
        reserved_by_model = {
            m: aggregate_reservations(active, model=m)
            for m in reserved_models
        }
        unavail_keys = getattr(self.pg, "_llm_unavailable_keys", set()) if self.pg is not None else set()
        unavailable_models = [
            key[2] for key in unavail_keys
            if isinstance(key, tuple) and len(key) >= 3 and key[2]
        ]
        policy = (
            llm_privacy.policy_from_pg(self.pg).send_policy
            if self.pg is not None
            else "disabled"
        )
        recent_results = [
            self._results[rid]
            for rid in self._result_order
            if rid in self._results
        ]
        return build_runtime_snapshot(
            config=self._config,
            queue_state=queue_snapshot(self.queue),
            provider=self._provider(),
            send_policy=policy,
            provider_unavailable=self._is_provider_unavailable(),
            unavailable_models=unavailable_models,
            global_usage=self._global_usage,
            model_usage=self._model_usage,
            recent_global_requests=recent_global,
            counters=self._counters,
            results=recent_results,
            preserved_evidence_count=self.evidence_store.count(),
            reserved_global=reserved_global,
            reserved_by_model=reserved_by_model,
        )
