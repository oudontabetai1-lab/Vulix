"""画面（serve）からの中断した検査の再開。

再開できるかの判定と、元の設定（秘密と伏せ字を除く）の読み出しだけを持つ。進捗の復元そのものは
``ScanEngine`` の ``resume_dir``（CLI の ``--resume`` と同じ）が行う。
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Optional

from wscan import checkpoint as cp
from wscan import output_masks
from wscan.terminal_outcome import terminal_outcome
from wscan.url_scope import apply_url_masks, has_config_mark

_SNAPSHOT_MAX_BYTES = 8 * 1024 * 1024

# 元の設定から常に除く項目（値があれば「入力し直し」として名前だけ返す）。
SECRET_KEYS = frozenset({
    "auth_user", "auth_pass", "cookies", "low_priv_cookies", "headers", "bearer", "mfa_totp_uri",
    "mfa_totp_secret", "mfa_totp_qr", "mfa_email_imap_password", "tls_client_cert_password", "accounts",
})
# 要求ごとの値と、引き継ぐと元の検査の成果物を書き換える出力先。
# 正常入力値は checkpoint の凍結スナップショットをそのまま使うため Setup フォームへ戻さない。
_NOT_CARRIED = frozenset({
    "_client_nonce", "confirm", "resume_scan_id", "output_dir", "assessment_id",
    "test_values", "test_value_profile", "test_value",
})

AGENT_MESSAGE = (
    "Agent の検査は画面から再開できません。CLI で "
    "`python main.py agent <対象URL> --output <元の出力先> --resume` を実行してください。"
)


def _load_json(path: Path) -> dict:
    try:
        if not path.is_file() or path.stat().st_size > _SNAPSHOT_MAX_BYTES:
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def read_snapshot(scan_dir: Path) -> dict:
    """``scan_config.json`` の設定（serve の検査だけが持つ。無い・壊れていれば空）。"""
    config = _load_json(scan_dir / "scan_config.json").get("config")
    return config if isinstance(config, dict) else {}


def evidence_status(scan_dir: Path) -> str:
    """``evidence.json`` の終了状態（無い・読めなければ空）。"""
    path = scan_dir / "evidence.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if not isinstance(data, dict):
        return ""
    status = str(data.get("status") or "")
    if status:
        return "aborted" if data.get("aborted") is True else terminal_outcome(status)["status"]
    # 旧 evidence（status なし）は findings 配列があれば完了扱い（履歴一覧と同じ）。
    return "done" if isinstance(data.get("findings"), list) else ""


def blocked_reason(scan_dir: Path, status: str, snapshot: dict, *,
                   rerun: bool = False) -> Optional[tuple[int, str]]:
    """再開できない理由 ``(HTTP status, 文)``。checkpoint の中身は読まない（履歴の一覧でも使う）。"""
    if status == "scanning":
        return 409, "実行中の検査は再開できません。"
    if (snapshot.get("agent_mode") or scan_dir.name.startswith("agent_")
            or (scan_dir / "agent_state.json").is_file()):
        return 409, AGENT_MESSAGE
    if status == "done" and not rerun:  # フェーズからのやり直しは完了した検査も元にできる
        return 409, "完了した検査は再開する必要がありません。"
    if not cp.checkpoint_path(scan_dir).is_file():
        return 404, "再開用の記録（checkpoint.json）がないため再開できません。"
    return None


def open_source(scan_dir: Path, *, running: bool, rerun: bool = False):
    """``(state, None)``、再開できなければ ``(None, (HTTP status, 理由))``。"""
    status = "scanning" if running else evidence_status(scan_dir)
    blocked = blocked_reason(scan_dir, status, read_snapshot(scan_dir), rerun=rerun)
    if blocked:
        return None, blocked
    state = cp.load_checkpoint(scan_dir)
    if state is None or not state.target_url or not isinstance(state.target_url, str):
        return None, (400, "再開用の記録（checkpoint.json）が壊れているため再開できません。")
    return state, None


def _marked(value) -> bool:
    if isinstance(value, str):
        return "***REDACTED***" in value or has_config_mark(value)
    if isinstance(value, dict):
        return any(_marked(item) for item in value.values())
    if isinstance(value, list):
        return any(_marked(item) for item in value)
    return False


def _without_marks(value):
    """伏せ字の値を落とす。一覧と複数行は該当の要素だけ、flow の入力値は空にする。"""
    if isinstance(value, dict):
        return {key: _without_marks(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_without_marks(item) for item in value if not (isinstance(item, str) and _marked(item))]
    if isinstance(value, str) and _marked(value):
        return "\n".join(line for line in value.split("\n") if not _marked(line))
    return value


def _without_fill_values(flows) -> tuple[object, bool]:
    """flow の入力値は欄の名前で選ばず全部空にする。戻り値は ``(flows, 落としたか)``。

    fill 以外に残る値は検査で使わない（操作を変える前の入力の残り）。wait の数字だけ待ち時間として残す。
    """
    flows, dropped = copy.deepcopy(flows), False
    for flow in flows if isinstance(flows, list) else []:
        steps = flow.get("steps") if isinstance(flow, dict) else None
        for step in steps if isinstance(steps, list) else []:
            if not isinstance(step, dict):
                continue
            waits = step.get("action") == "wait"
            for name in ("value", "input", "ms"):  # 画面は value が無いと ms を値に使う。
                value = step.get(name)
                if value in ("", None) or (waits and str(value).strip().isdecimal()):
                    continue
                step[name], dropped = "", True
    return flows, dropped


def _mask_scope(config: dict):
    """serve の検査が使うのと同じ、設定の URL の秘密を伏せる範囲。"""
    return output_masks.scope(output_masks.config_urls(
        targets=[config.get("url"), config.get("target_urls")], access=config.get("access_urls"),
        exclude=config.get("exclude_urls"), flows=config.get("flows"),
        proxy=config.get("proxy") or "", login_url=config.get("login_url") or ""))


def nonsecret_config(config: dict) -> tuple[dict, list[str]]:
    """保存した設定から ``(秘密と伏せ字を除いた設定, 入力し直しが要る項目名)``。"""
    clean: dict = {}
    needs: list[str] = []
    for key, value in config.items():
        if key in _NOT_CARRIED:
            continue
        if key in SECRET_KEYS:
            if value not in ("", None, [], {}):
                needs.append(key)
            continue
        marked, dropped = _marked(value), False
        if marked:
            value = _without_marks(value)
        if key == "flows":
            value, dropped = _without_fill_values(value)
        if marked or dropped:
            needs.append(key)
        if marked and value in ("", None, [], {}):
            continue
        clean[key] = value
    return clean, needs


EXECUTION_REQUIRED = "execution_required: この検査は execution の指定なしでは再開できません。"


def rejection_code(message: str) -> str:
    return "execution_required" if message == EXECUTION_REQUIRED else "resume_rejected"


def requires_execution(state) -> bool:
    """権限付きの検査の checkpoint か。上限と確認を外した再開を許さない（形が壊れていても断る側）。"""
    execution = getattr(state, "execution", None)
    return bool(execution) and not (isinstance(execution, dict) and (
        execution.get("recording_only") or execution.get("availability") == "unsupported"))


def source_lineage(scan_dir: Optional[Path]) -> str:
    """再開元の系譜 ID。読めなければ空。"""
    state = cp.load_checkpoint(scan_dir) if scan_dir else None
    identity = (getattr(state, "execution", None) or {}).get("identity")
    return str(identity.get("lineage_id") or "") if isinstance(identity, dict) else ""


def resume_info(scan_dir: Path, *, running: bool, execution_ready: bool = False,
                rerun: bool = False) -> dict:
    """``GET /api/v1/scans/{id}/resume`` の本体。"""
    state, blocked = open_source(scan_dir, running=running, rerun=rerun)
    if blocked:
        return {"resumable": False, "reason": blocked[1]}
    if (rerun or requires_execution(state)) and not execution_ready:
        return {"resumable": False, "reason": EXECUTION_REQUIRED}
    snapshot = read_snapshot(scan_dir)
    # 保存の時点で伏せてあるはずの URL も、返す前にもう一度同じ規則を通す。
    with _mask_scope(snapshot):
        config, needs = nonsecret_config(apply_url_masks(snapshot, output_masks.current_rules()))
    target = state.target_url
    if _marked(target) and "url" not in needs:
        needs.append("url")
    from wscan.agent_test_values import summarize_snapshot_for_ui
    return {
        "resumable": True,
        "reason": "",
        "target": target,
        "checks": list(state.checks),
        "completed_units": len(state.completed_units),
        "mode": "hybrid" if snapshot.get("hybrid_mode") else "normal",
        "config": config if snapshot else None,
        "needs_input": needs,
        "test_values_snapshot": summarize_snapshot_for_ui(state.test_values),
    }


def request_error(scan_dir: Path, config: dict, checks: list[str], *,
                  running: bool, checkpoint: bool, rerun: bool = False) -> Optional[tuple[int, str]]:
    """再開の開始要求を断る理由。受け付けられれば ``None``。

    *checks* は engine が実際に使う集合（``resolve_engine_checks``）、*checkpoint* は engine に渡る
    ``enable_checkpoint``（偽だと進捗を復元せず最初から送り直す）。
    """
    state, blocked = open_source(scan_dir, running=running, rerun=rerun)
    if blocked:
        return blocked
    if config.get("agent_mode"):
        return 400, AGENT_MESSAGE
    if "execution" not in config and requires_execution(state):
        return 409, EXECUTION_REQUIRED
    if not checkpoint:
        return 400, "再開するには checkpoint（検査の進捗の保存）を有効にしてください。"
    # engine には前後の空白を除いた値が渡る。大文字小文字を区別しない FS もあるので実体で比べる。
    output_dir = str(config.get("output_dir") or "").strip()
    try:
        target_dir = Path(output_dir).resolve() if output_dir else None
        same = bool(target_dir and target_dir.exists() and target_dir.samefile(scan_dir))
    except (OSError, ValueError):  # 長すぎる名前など
        return 400, "出力先を確認できません。別の名前にするか、空にしてください。"
    if same:
        return 400, "元の検査と同じ出力先は指定できません。出力先を空にしてください。"
    url = str(config.get("url") or "").strip()
    # 伏せた形のままの URL は比較では一致するが、要求には使えない。
    if _marked(url):
        return 400, "対象 URL に伏せた値があります。元の URL を入力し直してください。"
    # 保存した対象は伏せた形なので、serve の検査と同じ規則で伏せてから比べる。
    with _mask_scope(config):
        if not state.is_compatible_with(url, []):
            return 409, "対象 URL が元の検査と一致しないため、続きから再開できません。"
    added = sorted(set(checks) - set(state.checks))
    if added:
        return 409, (f"元の検査にない検査項目があるため、続きから再開できません: {', '.join(added)}。"
                     "外すか、再開を解除して新しい検査にしてください。")
    return None


def phase_source_ingress_check(
    scan_dir: Path,
    intent,
    *,
    output_base: Path,
    target_url: str,
    checks: list[str],
    running: bool = False,
    adapter_supported: bool = True,
    scope_current: bool = True,
    policy_current: bool = True,
    auth_valid: bool = True,
    auth_required: bool = False,
    allow_waiting_for_auth_revalidation: bool = False,
    capabilities=None,
):
    """Evaluate phase source ingress while preserving ordinary done -> 409 semantics.

    - Ordinary `checkpoint_resume` on a `done` source continues to reject with 409
      (`terminal_source_not_resumable`) and never relaxes `blocked_reason`.
    - Explicit `phase_rerun` on a compatible `done` or earlier lineage snapshot is
      evaluated against the reconciled latest lineage head via `PhaseRunOwner`.
    """
    from wscan import phase_contract as pc
    from wscan.phase_runtime import PhaseRunOwner

    validated = pc.validate_start_intent(intent, capabilities=capabilities)
    if isinstance(validated, pc.Rejection):
        return None, (400, validated.reason_code, validated.message)

    # Preserve existing ordinary-resume done/running guard for non-phase-rerun paths.
    if validated.kind == pc.StartIntentKind.CHECKPOINT_RESUME:
        status = "scanning" if running else evidence_status(scan_dir)
        if status == "done":
            return None, (409, "terminal_source_not_resumable", "完了した検査は通常の再開では再開できません。")
        if status == "scanning":
            return None, (409, "lineage_active_conflict", "実行中の検査は再開できません。")

    elig, reconciled, src_cp, src_exec = PhaseRunOwner.evaluate_source_ingress(
        output_base=output_base,
        source_dir=scan_dir,
        intent=validated,
        target_url=target_url,
        checks=checks,
        adapter_supported=adapter_supported,
        scope_current=scope_current,
        policy_current=policy_current,
        auth_valid=auth_valid,
        auth_required=auth_required,
        allow_waiting_for_auth_revalidation=allow_waiting_for_auth_revalidation,
        active_writer_conflict_override=True if running else None,
        capabilities=capabilities,
    )
    if isinstance(elig, pc.Rejection):
        status_code = 409 if elig.reason_code in {
            "terminal_source_not_resumable",
            "stale_executable_source",
            "lineage_active_conflict",
            "command_id_conflict",
            "lineage_head_unreconciled",
            "incompatible_source",
            "scope_changed",
            "policy_changed",
            "budget_exhausted",
            "budget_unknown",
            "approval_required",
            "unknown_outcome_blocks_auto_replay",
        } else 400
        return None, (status_code, elig.reason_code, elig.message)
    return (elig, reconciled, src_cp, src_exec), None
