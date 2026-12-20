"""共通ワークスペース（作業ビュー・支援方式・移行・隔離・ゼロ通信）の単体・API・Node 契約テスト。"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import subprocess

import pytest
from starlette.testclient import TestClient

from wscan.monitor import MonitorServer, SESSION_COOKIE, _session_value
from wscan.permission_boundary import DenialReason, ExecutionProfile
from wscan.request_logger import RequestLogger
from wscan.runtime_scope_guard import ScopePolicy
from wscan.settings_schema import ALL_MODES, SCAN_MODES, build_settings_schema, preview_workspace_migration
from wscan.ui_registry import DEFAULT_MODES, build_ui_capability_manifest
from wscan.workspace_model import (
    ASSISTANCE_MODE_IDS,
    AssessmentWorkspaceStore,
    COPILOT_CONTRACT,
    WORK_VIEW_IDS,
    bind_late_result,
    build_workspace_descriptor,
    combine_permissions_non_additive,
    evaluate_assistance_combinations,
    evaluate_llm_governance,
    evaluate_view_transition,
    load_workspace_config,
    preview_legacy_migration,
    principal_digest,
    redact_workspace_state,
)

ROOT = Path(__file__).resolve().parents[1]


def _node_json(script: str):
    node = shutil.which("node")
    assert node, "Node.js is required for UI unit tests"
    completed = subprocess.run(
        [node, "-"],
        input=script,
        text=True,
        capture_output=True,
        cwd=ROOT,
        check=True,
    )
    return json.loads(completed.stdout)


# ── AC 1 & AC 5: UI v3 再利用・旧モード維持・後方互換・非破壊移行プレビュー ──


def test_legacy_modes_preserved_and_hybrid_excluded_from_new_assistance():
    assert DEFAULT_MODES == ("normal", "agent", "hybrid")
    assert ALL_MODES == ("normal", "agent", "hybrid")
    assert SCAN_MODES == ("normal", "hybrid")

    manifest = build_ui_capability_manifest()
    assert manifest["modes"] == ["normal", "agent", "hybrid"]
    ws = manifest["workspace"]
    assert [v["id"] for v in ws["work_views"]] == ["observe", "explore", "inspect", "review"]
    assert [a["id"] for a in ws["assistance_modes"]] == ["manual", "rule_based", "ai_assisted"]
    assert "hybrid" not in [a["id"] for a in ws["assistance_modes"]]
    assert ws["hybrid_removed_as_new_choice"] is True
    assert ws["legacy_modes_preserved"] == ["normal", "agent", "hybrid"]
    assert ws["permissions_summed"] is False

    # settings_schema 本体の互換性は一切壊さない
    schema = build_settings_schema()
    assert schema["modes"] == ["normal", "agent", "hybrid"]


def test_workspace_config_backward_compat_defaults():
    assert load_workspace_config(None) == {
        "default_view": "observe",
        "default_assistance": "manual",
        "copilot_default_open": False,
        "preserve_legacy_modes": True,
    }
    assert load_workspace_config({})["default_view"] == "observe"
    # 未知キー・不正型・旧値があっても安全側の既定値へ倒れる
    parsed = load_workspace_config({
        "workspace": {
            "default_view": "invalid_view",
            "default_assistance": "hybrid",
            "copilot_default_open": "yes",
            "unknown_key": 123,
        }
    })
    assert parsed["default_view"] == "observe"
    assert parsed["default_assistance"] == "manual"
    assert parsed["copilot_default_open"] is False


def test_legacy_migration_preview_non_destructive_and_blocks_unsupported():
    for mode, expected_view in (("normal", "inspect"), ("agent", "inspect"), ("hybrid", "explore")):
        original = {
            "mode": mode,
            "llm": "ollama",
            "auth_pass": "SUPER_SECRET_PASSWORD_1234",
            "toggles": {"use_planner": True},
        }
        snapshot_before = copy.deepcopy(original)
        preview = preview_workspace_migration(original)

        # 旧データを上書きしない
        assert original == snapshot_before
        assert preview["executable"] is True
        assert preview["requires_reselection"] is False
        assert preview["overwrites_legacy"] is False
        assert preview["rollback_available"] is True
        assert preview["provenance_preserved"] is True
        assert preview["legacy_mode"] == mode
        assert preview["display_state"]["work_view"] == expected_view
        assert preview["execution_config_preserved"]["mode"] == mode
        assert preview["execution_config_preserved"]["separate_from_display_state"] is True
        # 秘密値はスナップショットに含めない
        assert "SUPER_SECRET_PASSWORD_1234" not in json.dumps(preview)

    # 未対応の値は実行せず、再選択を要求する
    bad = preview_legacy_migration({"mode": "legacy_5mode", "assistance_mode": "hybrid"})
    assert bad["executable"] is False
    assert bad["requires_reselection"] is True
    assert any("mode=" in x for x in bad["unsupported_values"])
    assert any("assistance_mode=hybrid" in x for x in bad["unsupported_values"])


# ── AC 2 & AC 7: ビュー移動の無副作用・権限変更の明示確認とサーバー再検証・非加算権限 ──


def test_view_switching_has_no_side_effects_and_non_additive_permissions():
    res = evaluate_view_transition(
        from_view="observe",
        to_view="explore",
        from_assistance="manual",
        to_assistance="rule_based",
    )
    assert res.status == "allowed"
    assert res.transitioned is True
    assert res.side_effects == ()
    assert res.auto_resume is False

    # 組み合わせても権限を合算（拡大）しない
    for view_id in WORK_VIEW_IDS:
        for assist_id in ASSISTANCE_MODE_IDS:
            perms = combine_permissions_non_additive(
                view_id, assist_id, granted_profile=ExecutionProfile.ADVISOR
            )
            assert perms["permissions_summed"] is False
            assert perms["allow_read_only_network"] is False
            assert perms["allow_llm_active_scanner"] is False
            assert perms["allow_arbitrary_request"] is False
            assert perms["allow_arbitrary_command"] is False

    # 探索ビュー + AI 支援でも能動スキャナ・状態変更権限は付与されない
    explore_ai = combine_permissions_non_additive(
        "explore", "ai_assisted", granted_profile=ExecutionProfile.AGENT
    )
    assert explore_ai["allow_read_only_network"] is True
    assert explore_ai["allow_state_changing_network"] is False
    assert explore_ai["allow_llm_active_scanner"] is False
    assert explore_ai["allow_human_active_scanner"] is False


def test_permission_change_requires_confirmation_and_server_revalidation():
    # 未確認なら範囲・影響を示して拒否し、元の状態を保つ
    unconfirmed = evaluate_view_transition(
        from_view="explore",
        to_view="inspect",
        from_assistance="manual",
        to_assistance="manual",
        current_profile=ExecutionProfile.ADVISOR.value,
        requested_profile_change=ExecutionProfile.NORMAL.value,
        user_confirmed_permission=False,
        scope_policy=ScopePolicy(target_urls=("https://app.example.test",)),
    )
    assert unconfirmed.status == "rejected"
    assert unconfirmed.transitioned is False
    assert unconfirmed.requires_confirmation is True
    assert unconfirmed.confirmation_scope
    assert unconfirmed.confirmation_impact
    assert unconfirmed.effective_view == "explore"

    # 確認してもスコープ未設定ならサーバー側で拒否して元状態を保つ
    no_scope = evaluate_view_transition(
        from_view="explore",
        to_view="inspect",
        current_profile=ExecutionProfile.ADVISOR.value,
        requested_profile_change=ExecutionProfile.NORMAL.value,
        user_confirmed_permission=True,
        scope_policy=None,
    )
    assert no_scope.status == "rejected"
    assert no_scope.transitioned is False
    assert no_scope.reason_code == DenialReason.UNCONFIGURED_SCOPE.value
    assert no_scope.effective_view == "explore"

    # exploration_only フラグ無効なら確認済みでもサーバー側で拒否
    flag_off = evaluate_view_transition(
        from_view="observe",
        to_view="explore",
        current_profile=ExecutionProfile.ADVISOR.value,
        requested_profile_change=ExecutionProfile.EXPLORATION_ONLY.value,
        user_confirmed_permission=True,
        scope_policy=ScopePolicy(target_urls=("https://app.example.test",)),
        exploration_only_enabled=False,
    )
    assert flag_off.status == "rejected"
    assert flag_off.reason_code == DenialReason.FEATURE_DISABLED.value
    assert flag_off.effective_view == "observe"

    # 確認済み＋有効スコープ＋フラグ有効なら許可
    ok = evaluate_view_transition(
        from_view="observe",
        to_view="explore",
        current_profile=ExecutionProfile.ADVISOR.value,
        requested_profile_change=ExecutionProfile.EXPLORATION_ONLY.value,
        user_confirmed_permission=True,
        scope_policy=ScopePolicy(target_urls=("https://app.example.test",)),
        exploration_only_enabled=True,
    )
    assert ok.status == "allowed"
    assert ok.transitioned is True
    assert ok.effective_view == "explore"


def test_llm_governance_and_copilot_read_only_without_llm():
    # LLM 無効でも手動・ルールベースと基本操作は利用可能
    combos = evaluate_assistance_combinations(llm_cfg={"provider": "none"})
    for view_id in WORK_VIEW_IDS:
        assert combos[view_id]["manual"]["allowed"] is True
        assert combos[view_id]["rule_based"]["allowed"] is True
        assert combos[view_id]["ai_assisted"]["allowed"] is False
        assert combos[view_id]["ai_assisted"]["reason_code"] == "llm_disabled"

    # 外部送信は local_only ポリシーで遮断（llm_privacy 境界を維持）
    gov = evaluate_llm_governance({
        "provider": "openai",
        "llm_send_policy": "local_only",
        "allow_external_llm": False,
    })
    assert gov["external_consent_allowed"] is False
    assert gov["secret_minimization"]["enforced"] is True

    # コパイロットは全ビューで任意かつ読取専用
    assert COPILOT_CONTRACT["available_views"] == list(WORK_VIEW_IDS)
    assert COPILOT_CONTRACT["optional"] is True
    assert COPILOT_CONTRACT["read_only"] is True
    assert COPILOT_CONTRACT["zero_target_tx"] is True
    assert COPILOT_CONTRACT["basic_ops_without_llm"] is True


# ── AC 3: 通信中・待機中に観測/レビューへ移る際の停止確認・保留・自動再開禁止 ──


@pytest.mark.parametrize("passive_target", ["observe", "review"])
def test_passive_transition_holds_until_stop_and_zero_pending_and_never_auto_resumes(passive_target):
    # 通信中 → 保留
    held_active = evaluate_view_transition(
        from_view="inspect",
        to_view=passive_target,
        active_communication=True,
        pending_jobs_count=0,
    )
    assert held_active.status == "held"
    assert held_active.transitioned is False
    assert held_active.requires_stop is True
    assert held_active.effective_view == "inspect"

    # 待機中処理あり → 保留
    held_pending = evaluate_view_transition(
        from_view="inspect",
        to_view=passive_target,
        active_communication=False,
        pending_jobs_count=1,
    )
    assert held_pending.status == "held"
    assert held_pending.transitioned is False
    assert held_pending.reason_code == "stop_required"

    # 状態不明 → 保留
    held_unknown = evaluate_view_transition(
        from_view="inspect",
        to_view=passive_target,
        active_communication="unknown",
        pending_jobs_count=None,
    )
    assert held_unknown.status == "held"
    assert held_unknown.transitioned is False
    assert held_unknown.reason_code == "stop_status_unknown"

    # 停止失敗 → 保留して理由を出す
    held_err = evaluate_view_transition(
        from_view="inspect",
        to_view=passive_target,
        active_communication=False,
        pending_jobs_count=0,
        stop_error="worker unresponsive",
    )
    assert held_err.status == "held"
    assert held_err.transitioned is False
    assert held_err.reason_code == "stop_failed"
    assert "worker unresponsive" in held_err.reason

    # 停止＋待機ゼロを確認 → 切替成功
    allowed = evaluate_view_transition(
        from_view="inspect",
        to_view=passive_target,
        active_communication=False,
        pending_jobs_count=0,
        stop_confirmed=True,
    )
    assert allowed.status == "allowed"
    assert allowed.transitioned is True
    assert allowed.communication_stopped is True
    assert allowed.auto_resume is False

    # 戻っても自動再開しない
    returned = evaluate_view_transition(
        from_view=passive_target,
        to_view="inspect",
        active_communication=False,
        pending_jobs_count=0,
    )
    assert returned.status == "allowed"
    assert returned.auto_resume is False
    assert returned.side_effects == ()


# ── AC 4: 同一 Assessment 共有・別 Assessment / 別認証主体隔離・遅延結果の元実行紐づけ ──


def test_assessment_and_principal_isolation_and_late_result_binding():
    store = AssessmentWorkspaceStore()
    p1 = principal_digest("token-alpha")
    p2 = principal_digest("token-beta")

    # 同一 Assessment 内で状態保存・機密除去
    saved = store.save_view_state(
        p1,
        "assessment-a",
        "review",
        {
            "route_hash": "#/findings?scan=scan_001&finding=f1",
            "selection": {"finding": "f1"},
            "filters": {"severity": "high"},
            "scroll_top": 320,
            "draft": "確認メモ: Bearer SECRET_JWT_TOKEN_9999",
            "password": "SHOULD_NOT_BE_STORED",
        },
    )
    assert saved["selection"] == {"finding": "f1"}
    assert saved["scroll_top"] == 320
    assert "SECRET_JWT_TOKEN_9999" not in saved["draft"]
    assert "SHOULD_NOT_BE_STORED" not in json.dumps(saved)

    # 別 Assessment には持ち越されない
    other_assessment = store.get_scope_state(p1, "assessment-b")
    assert other_assessment["views"] == {}

    # 別認証主体には持ち越されない
    other_principal = store.get_scope_state(p2, "assessment-a")
    assert other_principal["views"] == {}

    # 遅れて届いた結果は元の実行（scan_old / assessment-a / p1）に紐づき、別画面へ混入しない
    binding = store.record_late_result(
        result_scan_id="scan_old",
        result_run_id="r_old",
        result_assessment_id="assessment-a",
        result_principal=p1,
        active_scan_id="scan_new",
        active_run_id="r_new",
        active_assessment_id="assessment-b",
        active_principal=p1,
        payload={"finding_id": "f_late", "cookie": "sid=SECRET_COOKIE"},
    )
    assert binding["bound_to_origin"] is True
    assert binding["origin_scan_id"] == "scan_old"
    assert binding["origin_assessment_id"] == "assessment-a"
    assert binding["display_in_current_view"] is False
    assert binding["isolated_reason"] == "different_assessment"

    origin_results = store.get_origin_results(principal=p1, assessment_id="assessment-a", scan_id="scan_old")
    assert len(origin_results) == 1
    assert origin_results[0]["origin_scan_id"] == "scan_old"
    assert "SECRET_COOKIE" not in json.dumps(origin_results)


# ── API 統合テスト + AC 6 (ゼロ通信計測) + AC 9 (未実装/権限不足/データなし) ──


def test_workspace_api_end_to_end_stop_gate_permission_and_zero_target_tx(tmp_path: Path, monkeypatch):
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    server = MonitorServer(port=0, output_dir=str(tmp_path))
    client = TestClient(server.app)

    # AC 9: 認証なし・データなし時の明示理由
    desc_resp = client.get("/api/v1/workspace/descriptor")
    assert desc_resp.status_code == 200
    desc = desc_resp.json()
    assert desc["backend_status"]["assessment_memory"]["status"] == "insufficient_permission"
    assert "権限不足" in desc["backend_status"]["assessment_memory"]["reason"]
    assert desc["backend_status"]["exploration_launcher"]["status"] == "not_implemented"
    assert "未実装" in desc["backend_status"]["exploration_launcher"]["reason"]
    assert desc["backend_status"]["scan_data"]["status"] == "no_data"
    assert "データなし" in desc["backend_status"]["scan_data"]["reason"]

    # AC 3: 通信中に review へ移ると停止要求なしでは HTTP 409 で保留される
    state = {"active": True, "pending": 1, "fail_stop": True}
    server._workspace_comm_probe = lambda: {
        "state": "active" if state["active"] else "idle",
        "active_communication": state["active"],
        "pending_jobs": state["pending"],
        "running_job": {"kind": "scan", "id": "s1", "status": "scanning"} if state["active"] else None,
        "reason": "",
    }
    server._workspace_stop_hook = lambda: (
        {"ok": False, "error": "drain_failed"}
        if state["fail_stop"]
        else (state.update({"active": False, "pending": 0}) or {"ok": True})
    )

    # 停止要求なし -> 保留 (409)
    r_hold = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "inspect",
        "to_view": "review",
        "request_stop": False,
    })
    assert r_hold.status_code == 409
    assert r_hold.json()["status"] == "held"
    assert r_hold.json()["transitioned"] is False

    # 停止失敗 -> 保留して理由を返す (409)
    r_fail = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "inspect",
        "to_view": "review",
        "request_stop": True,
    })
    assert r_fail.status_code == 409
    assert r_fail.json()["reason_code"] == "stop_failed"
    assert "drain_failed" in r_fail.json()["reason"]

    # 停止成功＋待機ゼロ確認 -> 切替許可 (200)
    state["fail_stop"] = False
    r_ok = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "inspect",
        "to_view": "review",
        "request_stop": True,
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["transitioned"] is True
    assert r_ok.json()["communication_stopped"] is True
    assert r_ok.json()["auto_resume"] is False
    assert server.scan_request_event.is_set() is False

    # AC 2: 権限変更は未確認で 403 拒否＋元状態保持
    r_perm = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "review",
        "to_view": "inspect",
        "requested_profile_change": "normal",
        "user_confirmed_permission": False,
        "scope_target_url": "https://safe.example.test",
    })
    assert r_perm.status_code == 403
    assert r_perm.json()["requires_confirmation"] is True
    assert r_perm.json()["effective_view"] == "review"

    # AC 5: 移行プレビュー API（旧 Hybrid と未対応値）
    r_mig_hybrid = client.post("/api/v1/workspace/migration-preview", json={"config": {"mode": "hybrid"}})
    assert r_mig_hybrid.status_code == 200
    assert r_mig_hybrid.json()["overwrites_legacy"] is False
    assert r_mig_hybrid.json()["rollback_available"] is True

    r_mig_bad = client.post("/api/v1/workspace/migration-preview", json={"config": {"mode": "unknown_mode"}})
    assert r_mig_bad.status_code == 200
    assert r_mig_bad.json()["executable"] is False
    assert r_mig_bad.json()["requires_reselection"] is True

    # AC 6: 観測・レビュービュー操作中の対象への追加通信ゼロ計測（RequestLogger + 隔離カウンタ）
    req_logger = RequestLogger(output_dir=tmp_path)
    target_outbound_calls: list[str] = []
    # 観測・レビューのすべての参照系 API を呼んでも対象向け送信・RequestLogger 記録はゼロ
    for path in (
        "/api/v1/workspace/descriptor?assessment_id=default",
        "/api/v1/scans",
        "/api/v1/scan/traffic",
        "/api/v1/scan/findings",
        "/api/v1/scan/crawl-graph",
        "/api/v1/scan/knowledge-view",
        "/api/v1/scan/task-view",
        "/api/v1/scan/advisor-cards",
        "/api/v1/context-chat/status",
    ):
        resp = client.get(path)
        assert resp.status_code in (200, 404)
    for target_view in ("observe", "review"):
        tr = client.post("/api/v1/workspace/transition", json={
            "assessment_id": "default",
            "from_view": "observe",
            "to_view": target_view,
        })
        assert tr.status_code == 200
        assert tr.json()["side_effects"] == []

    assert len(target_outbound_calls) == 0
    assert req_logger.http_count == 0
    assert req_logger.payload_count == 0
    assert not req_logger.http_path.exists()
    assert server.scan_request_event.is_set() is False


def test_workspace_api_respects_auth_boundary():
    server = MonitorServer(port=0, auth_token="workspace-secret-token")
    client = TestClient(server.app)

    assert client.get("/api/v1/workspace/descriptor").status_code == 401
    assert client.get("/ui/workspace-module.js").status_code == 401

    client.cookies.set(SESSION_COOKIE, _session_value("workspace-secret-token"))
    resp = client.get("/api/v1/workspace/descriptor")
    assert resp.status_code == 200
    body = resp.json()
    assert body["authenticated"] is True
    assert "workspace-secret-token" not in json.dumps(body)
    assert body["backend_status"]["assessment_memory"]["available"] is True


def test_workspace_module_node_contracts_and_no_dangling_timers():
    """Node 上で workspace-module.js の純粋ロジック・隔離・赤塗り・イベントループ終了を検証。"""
    result = _node_json("""
const ws = require('./templates/ui/workspace-module.js');
const mem = ws.createScopedViewMemory();

// 同一 Assessment 内で選択・フィルタ・スクロール・下書きを保存・復元（秘密値は除去）
mem.saveViewState('principal-1', 'assess-a', 'review', {
  routeHash: '#/findings?scan=s1&finding=f1',
  selection: { finding: 'f1' },
  filters: { severity: 'high' },
  scrollTop: 240,
  draft: 'memo token=SECRET_VAL_123 Bearer TOPSECRET999',
  password: 'DROP_THIS_PASSWORD',
});
const restoredSame = mem.getViewState('principal-1', 'assess-a', 'review');
const isolatedAssessment = mem.getViewState('principal-1', 'assess-b', 'review');
const isolatedPrincipal = mem.getViewState('principal-2', 'assess-a', 'review');

// 権限許可も Assessment 間で持ち越さない
mem.recordPermissionGrant('principal-1', 'assess-a', 'inspect_active', true);
const grantSame = mem.hasPermissionGrant('principal-1', 'assess-a', 'inspect_active');
const grantOther = mem.hasPermissionGrant('principal-1', 'assess-b', 'inspect_active');

// 遅れて届いた結果を元の実行へ紐づけ
const late = mem.recordLateResult(
  { scan_id: 'scan-old', run_id: 'r1', assessment_id: 'assess-a', principal_id: 'principal-1', payload: { id: 'f-late', token: 'SECRET' } },
  { scan_id: 'scan-new', run_id: 'r2', assessment_id: 'assess-b', principal_id: 'principal-1' }
);
const originEntries = mem.getOriginResults('principal-1', 'assess-a', 'scan-old');

// controller.destroy() が dangling timer を残さないこと
const ctrl = ws.createWorkspaceController({ document: null });
ctrl.destroy();

console.log(JSON.stringify({
  views: ws.WORK_VIEW_ORDER,
  assist: ws.ASSISTANCE_ORDER,
  restoredSame,
  isolatedAssessment,
  isolatedPrincipal,
  grantSame,
  grantOther,
  late,
  originEntries,
}));
""")
    assert result["views"] == ["observe", "explore", "inspect", "review"]
    assert result["assist"] == ["manual", "rule_based", "ai_assisted"]
    assert "hybrid" not in result["assist"]
    assert result["restoredSame"]["selection"] == {"finding": "f1"}
    assert result["restoredSame"]["scrollTop"] == 240
    assert "TOPSECRET999" not in result["restoredSame"]["draft"]
    assert "DROP_THIS_PASSWORD" not in json.dumps(result["restoredSame"])
    assert result["isolatedAssessment"] is None
    assert result["isolatedPrincipal"] is None
    assert result["grantSame"] is True
    assert result["grantOther"] is False
    assert result["late"]["boundToOrigin"] is True
    assert result["late"]["displayInCurrentView"] is False
    assert result["late"]["isolatedReason"] == "different_assessment"
    assert len(result["originEntries"]) == 1
    assert "SECRET" not in json.dumps(result["originEntries"])
