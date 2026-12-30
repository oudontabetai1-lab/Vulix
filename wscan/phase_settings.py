"""``execution`` / ``execution_limits`` を実行仕様へ変える唯一の口（純粋関数）。"""
from __future__ import annotations

import hmac
import json
import secrets
from collections.abc import Mapping
from dataclasses import dataclass

from . import llm_budget, phase_contract as pc, phase_depth
from .url_scope import redact_url

_LIMIT_KEYS = frozenset({"target_requests", "active_seconds", "work_steps", "concurrency"})
_APPROVAL_KEY = secrets.token_bytes(32)  # process ごと。再起動後は承認し直し。
CONFIRM_UNSUPPORTED = "confirm_boundary_unsupported"


@dataclass(frozen=True)
class Execution:
    spec: pc.ExecutionSpec
    limits: dict | None  # 指定が無ければ None（Full だけ）
    read_plan: phase_depth.ReadPlan | None  # Quick / Adaptive だけ
    capabilities: pc.SpecCapabilities

    def read_targets(self) -> list[str]:
        """開始前に見せる「GET で送る URL の一覧」（1 件 1 URL、秘密は伏せる）。照合には使わない。"""
        if self.read_plan is None:
            return []
        return [redact_url(r.url) for r in (*self.read_plan.quick, *self.read_plan.adaptive)]

    def read_approval(self) -> str:
        """実 URL の並び（深さと順序を含む）に結び付く承認値。"""
        if self.read_plan is None:
            raise ValueError("read plan required")
        plan = [self.spec.depth.value, [r.url for r in self.read_plan.quick],
                [r.url for r in self.read_plan.adaptive]]
        return hmac.new(_APPROVAL_KEY, json.dumps(plan).encode(), "sha256").hexdigest()

    def approves(self, value) -> bool:
        return (isinstance(value, str) and value.isascii()
                and hmac.compare_digest(value, self.read_approval()))


def _invalid(field: str) -> pc.Rejection:
    return pc.Rejection("invalid_spec", f"invalid execution setting: {field}", details={"field": field})


def _llm_bounds(config: Mapping) -> dict | pc.Rejection:
    """LLM は none、または token・費用の両上限と既知の単価があるときだけ通す。"""
    provider = config.get("llm")
    if provider == "none":
        return {}
    try:
        budget = llm_budget.resolve_scan_budget(
            {key: config.get(f"llm_budget_{key}") for key in llm_budget.ENV_BUDGET})
    except llm_budget.BudgetConfigError:
        return _invalid("llm_budget")
    if (budget.tokens is None or budget.cost_usd is None or not isinstance(provider, str)
            or llm_budget.price_for(None, provider, str(config.get("ollama_url") or "")) is None):
        return _invalid("llm")
    return {"llm_tokens": budget.tokens, "llm_cost_usd": budget.cost_usd}


def _read_plan(config: Mapping, depth: pc.Depth) -> phase_depth.ReadPlan | pc.Rejection:
    """Quick は対象 URL。Adaptive は ``target_urls`` に列挙した URL だけを完全一致で足す。"""
    url = str(config.get("url") or "").strip()
    extra: list[str] = []
    if depth == pc.Depth.ADAPTIVE:
        rows = config.get("target_urls") or []
        if isinstance(rows, str):
            rows = rows.replace(",", "\n").split("\n")
        if not isinstance(rows, (list, tuple)) or not all(isinstance(r, str) for r in rows):
            return _invalid("target_urls")
        extra = list(dict.fromkeys(r.strip() for r in rows if r.strip() and r.strip() != url))
        if not extra:
            return _invalid("target_urls")

    def reads(urls):
        return tuple(phase_depth.ApprovedRead(u, pc.SideEffectClass.OBSERVATION_ONLY) for u in urls)

    plan = phase_depth.ReadPlan(reads([url]), reads(extra))
    return plan if plan.valid() else _invalid("url")


def _unhonored_confirm(config: Mapping, spec: pc.ExecutionSpec) -> str:
    """driver が待たずに進む確認の指定を返す（空なら、指定した確認と停止は全部守られる）。

    実際に通る区切りだけを受ける。巡回レビューは巡回の後の停止を確認へ置き換えるので併用できない。
    """
    full = spec.depth == pc.Depth.FULL
    end = pc.PHASE_INDEX[spec.end_phase]
    reaches_explore = full and end >= pc.PHASE_INDEX[pc.Phase.EXPLORE]
    stopped_after = min((pc.PHASE_INDEX[r.after] for r in spec.boundaries
                         if r.action == pc.BoundaryAction.STOP), default=end)
    for rule in spec.boundaries:
        # 開始フェーズより前の区切りは通らない（フェーズからのやり直し）。
        if rule.action != pc.BoundaryAction.AUTO and pc.PHASE_INDEX[rule.after] < pc.PHASE_INDEX[spec.start_phase]:
            return f"boundaries.{rule.after.value}"
        if rule.action == pc.BoundaryAction.CONFIRM and (
                rule.after not in confirm_phases(spec.depth, spec.end_phase)
                or pc.PHASE_INDEX[rule.after] > stopped_after):
            return f"boundaries.{rule.after.value}"
    if config.get("interactive_crawl_review") and not (
            reaches_explore and stopped_after >= pc.PHASE_INDEX[pc.Phase.EXPLORE]):
        return "interactive_crawl_review"
    # ログインページの検査は計画より先に送るため、この組は開始前に断る。
    plan_key = ("plan_review_required" if spec.plan_review_required
                else "interactive_plan" if config.get("interactive_plan") else "")
    if plan_key and (not reaches_explore or stopped_after < pc.PHASE_INDEX[pc.Phase.EXPLORE]
                     or str(config.get("login_url") or "").strip()):
        return plan_key
    return ""


def confirm_phases(depth: pc.Depth, end: pc.Phase = pc.Phase.FINALIZE) -> tuple[pc.Phase, ...]:
    """driver が必ず確認を待てる出口。開始前・操作 API・画面の能力宣言で共有する。"""
    phases = pc.SUPPORTED_BOUNDARY_PHASES if depth == pc.Depth.FULL else (pc.Phase.PREPARE, pc.Phase.DISCOVER)
    return tuple(p for p in phases if pc.PHASE_INDEX[p] <= pc.PHASE_INDEX[end])


def normalize_execution(config: Mapping) -> Execution | pc.Rejection | None:
    """指定が無ければ None（呼び出し側は何も足さない）。不正な指定は Full や既定値へ直さない。"""
    if "execution" not in config and "execution_limits" not in config:
        return None
    raw = config.get("execution")
    if not isinstance(raw, Mapping):
        return _invalid("execution")
    limits, llm = None, {}
    if "execution_limits" in config:
        limits = config["execution_limits"]
        if not isinstance(limits, Mapping) or set(limits) != _LIMIT_KEYS:
            return _invalid("execution_limits")
    finite = raw.get("depth") in (pc.Depth.QUICK.value, pc.Depth.ADAPTIVE.value)
    if finite:
        if limits is None:
            return _invalid("execution_limits")
        llm = _llm_bounds(config)
        if isinstance(llm, pc.Rejection):
            return llm
    bounds = None
    if limits is not None:
        bounds = pc._validate_depth_bounds({**limits, **llm}, require_llm=bool(llm))
        if isinstance(bounds, pc.Rejection):
            return bounds
    capabilities = pc.SpecCapabilities(depth_bounds=bounds, llm_evidence_assist=bool(llm))
    spec = pc.validate_spec(raw, capabilities)
    if isinstance(spec, pc.Rejection):
        return spec
    if field := _unhonored_confirm(config, spec):
        return pc.Rejection(CONFIRM_UNSUPPORTED, "the scan cannot wait for this confirmation",
                            details={"field": field})
    plan = _read_plan(config, spec.depth) if finite else None
    if isinstance(plan, pc.Rejection):
        return plan
    return Execution(spec, dict(limits) if limits is not None else None, plan, capabilities)
