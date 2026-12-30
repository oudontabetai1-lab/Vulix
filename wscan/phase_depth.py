"""権限付き owner に明示された有限の読み取り計画。利用者向け入口は持たない。"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math

from . import phase_contract as pc, phase_gate
from .intervention import AbortScan
from .phase_runtime import PhaseRunOwner


@dataclass(frozen=True)
class ApprovedRead:
    url: str
    side_effect_class: pc.SideEffectClass


@dataclass(frozen=True)
class ReadPlan:
    quick: tuple[ApprovedRead, ...]
    adaptive: tuple[ApprovedRead, ...] = ()

    def valid(self) -> bool:
        from urllib.parse import urlsplit
        if not isinstance(self.quick, tuple) or not self.quick or not isinstance(self.adaptive, tuple):
            return False
        for read in (*self.quick, *self.adaptive):
            if not isinstance(read, ApprovedRead) or read.side_effect_class != pc.SideEffectClass.OBSERVATION_ONLY:
                return False
            try:
                url = urlsplit(read.url)
                if (url.scheme not in ("http", "https") or not url.hostname or url.username or url.password
                        or any(c.isspace() for c in read.url)):
                    return False
            except (ValueError, TypeError):
                return False
        return True

    def fingerprint(self) -> str:
        material = repr(tuple(tuple(r.url.split("#", 1)[0] for r in rows)
                              for rows in (self.quick, self.adaptive)))
        return hashlib.sha256(material.encode()).hexdigest()


def ready(owner) -> bool:
    plan = getattr(owner, "_read_plan", None)
    bounds = owner.execution_state.budget_ref.limits
    return (isinstance(plan, ReadPlan) and plan.valid()
            and all(isinstance(bounds.get(k), (int, float)) and not isinstance(bounds[k], bool)
                    and math.isfinite(bounds[k]) and bounds[k] > 0
                    for k in ("target_requests", "active_seconds", "work_steps", "concurrency")))


def seed_id(url: str) -> str:
    digest = hashlib.sha256(url.split("#", 1)[0].encode()).hexdigest()[:16]
    return f"seed:security_headers:direct_get:{digest}"


def eligible_reads(owner) -> tuple[str, ...]:
    plan = owner._read_plan
    quick = tuple(dict.fromkeys(r.url.split("#", 1)[0] for r in plan.quick))
    if owner.execution_state.spec.depth == pc.Depth.QUICK:
        return quick
    quick_ids = {seed_id(u) for u in quick}
    expand = any(w.logical_id in quick_ids
                 and w.reason_code in ("read_headers_gap", "read_outcome_unknown")
                 for w in owner.execution_state.work_refs)
    return tuple(dict.fromkeys((*quick, *(r.url.split("#", 1)[0] for r in plan.adaptive)))) if expand else quick


async def observe_seed(engine, url: str):
    """seed の開始・結果を永続化する。要求数は下層の hop だけが数える。"""
    owner = phase_gate.engine_owner(engine)
    if owner is None or not ready(owner):
        raise phase_gate.PhaseUnsupported(["read_plan_unapproved"])
    url = url.split("#", 1)[0]
    if url not in eligible_reads(owner):
        raise phase_gate.PhaseUnsupported(["read_plan_unapproved"])
    return await phase_gate.redo(owner, lambda: _observe_seed_once(engine, owner, url))


async def _observe_seed_once(engine, owner, url: str):
    from .scanners.security_headers import SecurityHeadersScanner, evaluate_security_header_rules
    lid = seed_id(url)
    decision = owner.admit_action(
        owner.make_work_ref(lid, strategy_id="seed:direct_get"),
        guard_facts=pc.GuardFacts(current_owner_epoch=owner.owner_epoch,
                                  side_effect_class=pc.SideEffectClass.OBSERVATION_ONLY),
        persist_intent=True, reject_completed=True)
    if not decision.allowed:
        if decision.reason_code == "unknown_outcome_blocks_auto_replay":
            engine.wave_errors.append("phase_unknown_outcome_skipped")  # 黙って飛ばさない
            return None
        if decision.reason_code == "work_already_completed":
            return None
        raise AbortScan(f"Seed blocked: {decision.reason_code}")
    scanner = engine.scanners.get("security_headers") or SecurityHeadersScanner(engine)
    # 権限付きの GET は送信口だけを通る。配達した券が無ければ送信は 0。
    send_state = {"tickets": []}
    token = phase_gate.seed_send_state.set(send_state)
    try:
        phase_gate.begin_step(engine)
        response = await scanner._get(url)
        raw = {"status": response.status_code, "headers": dict(response.headers),
               "body": response.text, "url": response.url,
               "body_unavailable": response.body_unavailable,
               "_passive_binding": response.probe_binding}
        cache = getattr(engine, "_page_obs_raw_cache", None)
        if cache is None:
            engine._page_obs_raw_cache = cache = {}
        cache[url] = raw
        rules = (evaluate_security_header_rules(raw["headers"], raw["headers"].get("content-type", ""))
                 if 200 <= raw["status"] < 300 else None)
        reason = "read_headers_gap" if rules is None or any(rules.values()) else "read_observed"
    except BaseException:
        unknown = any(t.dispatched for t in send_state["tickets"])
        owner.settle_action(lid, outcome=pc.WorkState.UNKNOWN if unknown else pc.WorkState.PLANNED,
                            reason_code="read_outcome_unknown" if unknown else "read_not_sent")
        raise
    finally:
        phase_gate.seed_send_state.reset(token)
    if not owner.settle_action(lid, outcome=pc.WorkState.COMPLETE, reason_code=reason):
        raise AbortScan("Seed result persistence failed")
    return raw


async def run(engine) -> bool:
    """有限 dispatch。深さが Full に変わったら既存 driver へ戻す。"""
    owner = phase_gate.engine_owner(engine)
    if owner is None or not ready(owner):
        raise phase_gate.PhaseUnsupported(["read_plan_unapproved"])
    await engine._record_phase("discover")
    checked = set()
    while True:
        await engine.controller.checkpoint()
        depth = owner.execution_state.spec.depth
        if depth == pc.Depth.FULL:
            completed = {w.logical_id for w in owner.execution_state.work_refs if w.state == pc.WorkState.COMPLETE}
            inherited = [r.url.split("#", 1)[0] for r in (*owner._read_plan.quick, *owner._read_plan.adaptive)
                         if seed_id(r.url) in completed and engine._is_attack_target_url(r.url)
                         and not engine._is_url_excluded(r.url)]
            engine.seed_urls = engine._normalize_scope_urls([*engine.seed_urls, *inherited])
            return False
        # Quick の永続結果だけを条件に、承認済み候補を承認時の順で追加する。
        candidates = eligible_reads(owner)
        candidate = next((u for u in candidates if u not in checked), None)
        if candidate is None:
            return True
        await observe_seed(engine, candidate)
        checked.add(candidate)
        # 判定は既存 detector に渡す。取得できない応答は追加送信せず抜けとして残す。
        scanner = engine.scanners.get("security_headers")
        raw = getattr(engine, "_page_obs_raw_cache", {}).get(candidate)
        if scanner is not None and raw is not None:
            from .scanners.base import PageDocumentUnavailable
            try:
                await scanner.scan_page(candidate)
            except PageDocumentUnavailable:
                engine.wave_errors.append("phase_read_unobserved")


# checkpoint は crawl/plan の本文を持たないので、続き・やり直しを始められるのはこの 2 つだけ。
RERUN_PHASES = (pc.Phase.PREPARE, pc.Phase.DISCOVER)


def restart_available(state, intent: pc.StartIntent) -> bool:
    """checkpoint は crawl/plan の本文を持たない。前の送信を再実行して補わない。"""
    next_phase = (intent.rerun_phase if intent.kind == pc.StartIntentKind.PHASE_RERUN
                  else state.resume_cursor.phase if state.resume_cursor is not None else intent.execution.start_phase)
    restartable = RERUN_PHASES
    bounded_restart = (state.phase == pc.Phase.FINALIZE and state.spec.depth != pc.Depth.FULL
                       and intent.execution.depth != pc.Depth.FULL)
    return next_phase in restartable and (
        intent.kind != pc.StartIntentKind.CHECKPOINT_RESUME or state.phase in restartable or bounded_restart)


def open_continuation(engine, intent: pc.StartIntent, read_plan: ReadPlan | None = None):
    """新しい権限付き再開は必ず canonical lineage/lease 検査を通す。"""
    if getattr(engine, "phase_owner", None) is not None:
        raise phase_gate.PhaseUnsupported(["continuation_invalid"])
    engine._phase_start_rejected = True
    if (not engine.resume_dir
            or (read_plan is not None and (not isinstance(read_plan, ReadPlan) or not read_plan.valid()))):
        raise phase_gate.PhaseUnsupported(["continuation_invalid"])
    from . import checkpoint as cp
    source = cp.load_checkpoint(engine.resume_dir)
    if source is None or not source.execution:
        raise phase_gate.PhaseUnsupported(["artifact_corrupt"])
    try:
        from .phase_runtime import execution_state_from_dict
        state = execution_state_from_dict(source.execution)
    except Exception as exc:
        raise phase_gate.PhaseUnsupported(["artifact_corrupt"]) from exc
    if not restart_available(state, intent):
        raise phase_gate.PhaseUnsupported(["continuation_artifact_unavailable"])
    # 指紋に有限計画も含める。継承した成果物の方針は書き換えない。
    if read_plan is not None:
        engine._phase_read_plan = read_plan
    policy = phase_gate.policy_fingerprint(engine)
    current = bool(state.artifact_refs) and all(a.policy_revision == policy for a in state.artifact_refs)
    caps = None
    if intent.execution.depth != pc.Depth.FULL:
        bounds = state.budget_ref.limits
        if read_plan is None or any(bounds.get(k) is None for k in
                                   ("target_requests", "active_seconds", "work_steps", "concurrency")):
            raise phase_gate.PhaseUnsupported(["read_plan_unapproved"])
        caps = pc.SpecCapabilities(depth_bounds=pc.DepthBounds(
            **{k: bounds[k] for k in ("target_requests", "active_seconds", "work_steps", "concurrency")}))
    owner, receipt = PhaseRunOwner.open_continuation(
        output_base=engine.output_dir.parent, source_dir=engine.resume_dir,
        new_scan_dir=engine.output_dir, target_url=engine.target_url, checks=engine.checks,
        intent=intent, policy_current=current, capabilities=caps, controller=engine.controller,
        test_value_runtime=engine.test_value_runtime,
        supported_resume_phases=frozenset(RERUN_PHASES))
    if owner is None:
        raise phase_gate.PhaseUnsupported([receipt.reason_code])
    if read_plan is not None:
        owner._read_plan = read_plan
    try:
        engine._bind_phase_owner(owner)
    except BaseException:
        owner.close()
        raise
    engine.checkpoint = owner.checkpoint_state
    engine._phase_start_rejected = False
    return receipt
