"""check レベルの coverage 集計。純粋・副作用なし。

registry の全 scanner のうちどれが scan 対象（selected）で、どれが未実行かを理由付きで
可視化する。状態変更・前提不足・opt-in・明示的絞り込み等で未実行となった scanner が
「実行されていない＝未検査」であることを明示し、「0 findings＝安全」の誤解を防ぐ
（CLAUDE.md 観測性）。

実行時の成否（error/skip）は engine の scan_matrix が別途持つ。本モジュールは *選択* の
会計（in-scope か否か）に限定する。
"""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping


def reconcile_evidence(planned: Mapping[str, dict], recorded: Mapping[str, list[dict]],
                       selected: Iterable[str], *, logging_failed: bool = False,
                       execution_success: bool = True) -> dict:
    """Reconcile durable detector decisions, never HTTP counts or checkpoint bits.

    An empty required-rules list means the detector contract is unknown. Failures
    are evidence, but cannot establish successful negative coverage.
    """
    checks = {}
    for check in sorted(set(selected)):
        units = {}
        for key, plan in planned.items():
            if plan["check"] != check:
                continue
            rules = set(plan["rules"])
            rows = [r for r in recorded.get(key, []) if r.get("check") == check
                    and r.get("role") == plan["role"] and r.get("decision_version") == "1"]
            covered = {r["decision_rule"] for r in rows if r.get("outcome")}
            missing = sorted(rules - covered)
            successful = {r["decision_rule"] for r in rows
                          if r.get("outcome") in {"matched", "no_match"}}
            failed = any(r.get("outcome") not in {"matched", "no_match", None} for r in rows)
            if logging_failed or not rules or missing:
                status = "EVIDENCE_INCOMPLETE"
            elif not plan.get("executed") or failed or successful != rules:
                status = "PARTIAL"
            else:
                status = "COMPLETE"
            units[key] = {"status": status, "missing_rules": missing,
                          "reason": plan.get("reason", ""), "executed": bool(plan.get("executed"))}
        states = {u["status"] for u in units.values()}
        status = ("EVIDENCE_INCOMPLETE" if logging_failed or not units or "EVIDENCE_INCOMPLETE" in states
                  else "PARTIAL" if not execution_success or "PARTIAL" in states else "COMPLETE")
        checks[check] = {"status": status, "planned": len(units), "units": units,
                         "reason": "empty_or_unknown_plan" if not units else ""}
    states = {c["status"] for c in checks.values()}
    status = ("EVIDENCE_INCOMPLETE" if logging_failed or not checks or "EVIDENCE_INCOMPLETE" in states
              else "PARTIAL" if not execution_success or "PARTIAL" in states else "COMPLETE")
    return {"status": status, "checks": checks, "logging_failed": logging_failed,
            "execution_success": execution_success,
            "scope": "deterministic planned units; unknown paths remain incomplete"}


_REASON_USER_NOT_SELECTED = "実行対象として未選択（--checks 指定または設定による除外）"


def _compute_default_exclusions(
    registry: list[str],
    *,
    contracts: Mapping[str, Any] | None,
    scanners: Mapping[str, type] | None,
) -> dict[str, list[str]]:
    """既定チェック除外理由の判定を capability_manifest.classify_default_checks へ一元委譲する。"""
    if contracts is None and scanners is None:
        return {}
    from .capability_manifest import classify_default_checks
    from .scanner_contract import ScannerContract

    proxy_registry: dict[str, Any] = {}
    for check in registry:
        if scanners is not None and check in scanners:
            proxy_registry[check] = scanners[check]
        else:
            contract = (contracts or {}).get(check)
            # contracts のみ渡された呼び出しでは CONTRACT 属性だけを持つ軽量 proxy で委譲する。
            attrs: dict[str, Any] = {}
            if isinstance(contract, ScannerContract):
                attrs["CONTRACT"] = contract
            elif contract is not None:
                attrs["CONTRACT"] = contract
            proxy_registry[check] = type(f"_ContractProxy_{check}", (), attrs)

    _, excluded = classify_default_checks(proxy_registry)
    return excluded


def compute_check_coverage(
    registry_checks: Iterable[str],
    selected_checks: Iterable[str],
    *,
    contracts: Mapping[str, Any] | None = None,
    scanners: Mapping[str, type] | None = None,
) -> dict:
    """registry の各 check の選択状態と未選択理由を集計して返す（純粋）。

    - ``registry_checks``: 利用可能な全 check 名（SCANNERS のキー）。
    - ``selected_checks``: 今回の scan で選択された check 名（engine.checks）。
    - ``contracts``: 任意。check -> ScannerContract。あれば state_change/prerequisites を文脈へ。
    - ``scanners``: 任意。check -> scanner クラス。あれば OPT_IN / ALWAYS_STATE_CHANGING /
      PERSISTENT_WRITE 等の metadata から未選択理由を単一正本（classify_default_checks）経由で導出する。

    返り値の ``coverage_status``:
      - ``COMPLETE``  … registry の全 check が選択された
      - ``INCOMPLETE``… 1つも選択されていない
      - ``PARTIAL``   … 一部のみ選択（既定 scan は状態変更・永続書き込み・opt-in 除外により通常これ）
    selected に registry 外の check があれば ``unknown_selected`` に出す（誤設定の可視化）。
    """
    registry = sorted({str(c) for c in registry_checks})
    registry_set = set(registry)
    selected = sorted({str(c) for c in selected_checks})
    selected_set = set(selected)

    in_scope = sorted(selected_set & registry_set)
    not_selected = sorted(registry_set - selected_set)
    unknown_selected = sorted(selected_set - registry_set)

    if not in_scope:
        status = "INCOMPLETE"
    elif set(in_scope) == registry_set:
        status = "COMPLETE"
    else:
        status = "PARTIAL"

    default_exclusions = _compute_default_exclusions(
        registry,
        contracts=contracts,
        scanners=scanners,
    )

    checks: dict[str, dict] = {}
    not_selected_reasons: dict[str, list[str]] = {}
    for check in registry:
        is_selected = check in selected_set
        entry: dict[str, Any] = {"selected": is_selected}
        contract = (contracts or {}).get(check)
        if contract is None and scanners is not None and check in scanners:
            contract = getattr(scanners[check], "CONTRACT", None)
        if contract is not None:
            entry["state_change"] = getattr(
                getattr(contract, "state_change", None), "value", ""
            )
            entry["prerequisites"] = sorted(
                getattr(p, "value", str(p))
                for p in getattr(contract, "prerequisites", set()) or set()
            )
        if not is_selected:
            reasons = list(default_exclusions.get(check) or [_REASON_USER_NOT_SELECTED])
            entry["not_selected_reasons"] = reasons
            not_selected_reasons[check] = reasons
        checks[check] = entry

    return {
        "registry_total": len(registry),
        "selected": in_scope,
        "selected_count": len(in_scope),
        "not_selected": not_selected,
        "not_selected_count": len(not_selected),
        "not_selected_reasons": not_selected_reasons,
        "unknown_selected": unknown_selected,
        "coverage_status": status,
        "checks": checks,
    }


# Prerequisite 値 → 未充足時の理由（利用者向け・どう設定すれば動くか）。
_PREREQUISITE_REASONS = {
    "auth_session": "認証セッション未設定（--login-url / --auth-user / cookie 等）",
    "oob_sink": "OOB メール受信シンク未設定（WSCAN_OOB_*）",
    "multi_account": "複数アカウント未設定（--accounts に 2 件以上）",
    "api_spec": "API 仕様シード未設定（--api-spec の OpenAPI/Postman）",
    "second_request": "複数リクエスト前提（通常スキャンでは自動的に満たされる）",
    "browser": "実ブラウザ必須（通常スキャンでは常時利用可能）",
}


_STATE_PROFILE_REASON = (
    "state profile '{profile}' は状態変更を伴う検査（state_change=always）を"
    "送信しません＝probe 未投入"
)


def localize_prerequisite_reasons(entry: Mapping[str, Any], lang: str) -> list[str]:
    """prerequisite_missing 1件の理由を lang で返す（純粋・表示専用。未訳は ja 原文）。"""
    from .i18n import translate_or
    codes = entry.get("missing_prerequisites") or []
    reasons = list(entry.get("reasons") or [])
    if len(codes) != len(reasons):
        return reasons
    return [translate_or(f"coverage.reason.prereq.{c}", lang, r) for c, r in zip(codes, reasons)]


def localize_state_profile_reason(reason: str, lang: str) -> str:
    """state_profile_skipped の理由を lang で返す（純粋・表示専用。判別不能/未訳は ja 原文）。"""
    from .i18n import translate_or
    m = re.match(r"state profile '([^']*)'", reason or "")
    if not m or reason != _STATE_PROFILE_REASON.format(profile=m.group(1)):
        return reason
    return translate_or("coverage.reason.state_profile", lang, reason).replace("{profile}", m.group(1))


def compute_prerequisite_coverage(
    selected_checks: Iterable[str],
    contracts: Mapping[str, Any] | None,
    available_prerequisites: Iterable[str],
    *,
    state_profile: str = "unrestricted",
) -> dict:
    """in-scope の各 scanner の実行条件充足を会計する（純粋）。

    選択されていても (a) 前提（OOB シンク・API 仕様・認証・複数アカウント等）が無い、
    (b) state profile が状態変更 check を skip する、のいずれかなら実質検査できない。
    これを *理由付きで* 残し、0 findings＝安全 の誤解を防ぐ（選択の会計＝
    compute_check_coverage とは別軸）。

    - ``selected_checks``: 今回 in-scope の check 名。
    - ``contracts``: check -> ScannerContract。CONTRACT 無し check は判定不能として除外。
    - ``available_prerequisites``: engine 環境が満たす Prerequisite 値の集合
      （通常スキャンでは browser/second_request を常に含める）。
    - ``state_profile``: 実行時の state profile（unrestricted/controlled-write/read-only）。
      ``read-only`` は state_change=always の scanner を確実に skip する（may_submit と一致）。
      ``controlled-write`` は action/label 依存で会計時に確定できないため skip 計上しない
      （過小申告を避けるより誤申告を避ける＝実際に走り得るものを skipped と偽らない）。

    返り値: ``runnable``（実行条件充足）／``prerequisite_missing``（欠落前提と理由）／
    ``state_profile_skipped``（profile により skip される check と理由）。profile skip は
    前提不足より優先（前提が揃っても profile で走らないため）。
    """
    available = {str(p) for p in (available_prerequisites or set())}
    profile = str(state_profile or "unrestricted").strip().lower()
    runnable: list[str] = []
    missing: list[dict] = []
    profile_skipped: list[dict] = []
    for check in sorted({str(c) for c in selected_checks}):
        contract = (contracts or {}).get(check)
        if contract is None:
            continue
        state_change = getattr(
            getattr(contract, "state_change", None), "value", ""
        )
        # (b) profile skip を先に判定（前提が揃っても走らないため優先）。
        if profile == "read-only" and state_change == "always":
            profile_skipped.append(
                {
                    "check": check,
                    "reason": _STATE_PROFILE_REASON.format(profile=profile),
                }
            )
            continue
        prereqs = sorted(
            getattr(p, "value", str(p))
            for p in getattr(contract, "prerequisites", set()) or set()
        )
        need = [p for p in prereqs if p not in available]
        if need:
            missing.append(
                {
                    "check": check,
                    "missing_prerequisites": need,
                    "reasons": [_PREREQUISITE_REASONS.get(p, p) for p in need],
                }
            )
        else:
            runnable.append(check)
    return {
        "runnable": runnable,
        "runnable_count": len(runnable),
        "prerequisite_missing": missing,
        "prerequisite_missing_count": len(missing),
        "state_profile_skipped": profile_skipped,
        "state_profile_skipped_count": len(profile_skipped),
    }
