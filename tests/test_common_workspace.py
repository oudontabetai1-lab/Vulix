"""共通ワークスペース（作業ビュー・支援方式・権限・停止・移行・隔離・ゼロ通信）の単体・API・Node 契約テスト。"""
from __future__ import annotations

import asyncio
import copy
import json
from pathlib import Path
import shutil
import subprocess
import threading
import time

import httpx
import pytest
from starlette.testclient import TestClient

import main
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
    MAX_ASSESSMENTS_PER_PRINCIPAL,
    WORK_VIEW_IDS,
    bind_late_result,
    combine_permissions_non_additive,
    evaluate_assistance_combinations,
    evaluate_llm_governance,
    evaluate_view_transition,
    is_privilege_downgrade,
    load_workspace_config,
    preview_legacy_migration,
    principal_digest,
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

    schema = build_settings_schema()
    assert schema["modes"] == ["normal", "agent", "hybrid"]


def test_workspace_config_backward_compat_and_main_wiring(tmp_path: Path):
    assert load_workspace_config(None) == {
        "default_view": "observe",
        "default_assistance": "manual",
        "copilot_default_open": False,
        "preserve_legacy_modes": True,
    }
    assert load_workspace_config({})["default_view"] == "observe"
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

    # 本番入口 main._load_config が workspace セクションと既定値を読む
    cfg_file = tmp_path / "wscan.yaml"
    cfg_file.write_text("workspace:\n  default_view: review\n  default_assistance: rule_based\n", encoding="utf-8")
    loaded = main._load_config(cfg_file)
    assert loaded["workspace"]["default_view"] == "review"
    assert loaded["workspace"]["default_assistance"] == "rule_based"


def test_legacy_migration_preview_non_destructive_and_blocks_unsupported():
    for mode, expected_view in (("normal", "inspect"), ("agent", "inspect"), ("hybrid", "explore")):
        original = {
            "mode": mode,
            "llm": "ollama",
            "auth_pass": "SUPER_SECRET_PASSWORD_1234",
            "toggles": {"use_planner": True},
        }
        snapshot_before = copy.deepcopy(original)
        preview = preview_workspace_migration(original, original_source_ref=f"scan:{mode}_01")

        assert original == snapshot_before
        assert preview["executable"] is True
        assert preview["requires_reselection"] is False
        assert preview["overwrites_legacy"] is False
        assert preview["rollback_available"] is True
        assert preview["original_source_ref"] == f"scan:{mode}_01"
        assert preview["provenance_preserved"] is True
        assert preview["legacy_mode"] == mode
        assert preview["display_state"]["work_view"] == expected_view
        assert preview["execution_config_preserved"]["mode"] == mode
        assert preview["execution_config_preserved"]["separate_from_display_state"] is True
        assert "SUPER_SECRET_PASSWORD_1234" not in json.dumps(preview)

    # 元ソース参照のないアドホック入力では rollback_available は False
    adhoc = preview_workspace_migration({"mode": "normal"})
    assert adhoc["rollback_available"] is False

    # 未対応の値は実行せず、再選択を要求する
    bad = preview_legacy_migration({"mode": "legacy_5mode", "assistance_mode": "hybrid"})
    assert bad["executable"] is False
    assert bad["requires_reselection"] is True
    assert any("mode=" in x for x in bad["unsupported_values"])
    assert any("assistance_mode=hybrid" in x for x in bad["unsupported_values"])


# ── AC 2 & AC 7: 無副作用・権限非加算・サーバー側スコープ＋nonce確認・ダウングレード常時許可 ──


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

    explore_ai = combine_permissions_non_additive(
        "explore", "ai_assisted", granted_profile=ExecutionProfile.AGENT
    )
    assert explore_ai["allow_read_only_network"] is True
    assert explore_ai["allow_state_changing_network"] is False
    assert explore_ai["allow_llm_active_scanner"] is False
    assert explore_ai["allow_human_active_scanner"] is False


def test_permission_change_requires_confirmation_server_revalidation_and_allows_downgrade():
    assert is_privilege_downgrade(ExecutionProfile.NORMAL, ExecutionProfile.ADVISOR) is True
    assert is_privilege_downgrade(ExecutionProfile.NORMAL, ExecutionProfile.EXPLORATION_ONLY) is True
    assert is_privilege_downgrade(ExecutionProfile.AGENT, ExecutionProfile.ADVISOR) is True
    assert is_privilege_downgrade(ExecutionProfile.ADVISOR, ExecutionProfile.NORMAL) is False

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

    # スコープ未設定ならサーバー側で拒否して元状態を保つ
    no_scope = evaluate_view_transition(
        from_view="explore",
        to_view="inspect",
        current_profile=ExecutionProfile.ADVISOR.value,
        requested_profile_change=ExecutionProfile.NORMAL.value,
        user_confirmed_permission=True,
        scope_policy=None,
    )
    assert no_scope.status == "rejected"
    assert no_scope.reason_code == DenialReason.UNCONFIGURED_SCOPE.value
    assert no_scope.effective_view == "explore"

    # exploration_only への昇格はフラグ無効で拒否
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

    # 一方、権限を下げる遷移（normal -> exploration_only / advisor）はフラグ OFF でも常に許可
    down_exp = evaluate_view_transition(
        from_view="inspect",
        to_view="explore",
        current_profile=ExecutionProfile.NORMAL.value,
        requested_profile_change=ExecutionProfile.EXPLORATION_ONLY.value,
        user_confirmed_permission=False,
        scope_policy=None,
        exploration_only_enabled=False,
    )
    assert down_exp.status == "allowed"
    assert down_exp.transitioned is True

    down_adv = evaluate_view_transition(
        from_view="explore",
        to_view="review",
        current_profile=ExecutionProfile.EXPLORATION_ONLY.value,
        requested_profile_change=ExecutionProfile.ADVISOR.value,
        user_confirmed_permission=False,
        scope_policy=None,
        exploration_only_enabled=False,
    )
    assert down_adv.status == "allowed"
    assert down_adv.transitioned is True


def test_llm_governance_and_copilot_read_only_without_llm():
    combos = evaluate_assistance_combinations(llm_cfg={"provider": "none"})
    for view_id in WORK_VIEW_IDS:
        assert combos[view_id]["manual"]["allowed"] is True
        assert combos[view_id]["rule_based"]["allowed"] is True
        assert combos[view_id]["ai_assisted"]["allowed"] is False
        assert combos[view_id]["ai_assisted"]["reason_code"] == "llm_disabled"

    gov = evaluate_llm_governance({
        "provider": "openai",
        "llm_send_policy": "local_only",
        "allow_external_llm": False,
    })
    assert gov["external_consent_allowed"] is False
    assert gov["secret_minimization"]["enforced"] is True

    assert COPILOT_CONTRACT["available_views"] == list(WORK_VIEW_IDS)
    assert COPILOT_CONTRACT["optional"] is True
    assert COPILOT_CONTRACT["read_only"] is True
    assert COPILOT_CONTRACT["zero_target_tx"] is True
    assert COPILOT_CONTRACT["basic_ops_without_llm"] is True


# ── AC 3: 通信中・待機中に観測/レビューへ移る際の停止確認・保留・自動再開禁止 ──


@pytest.mark.parametrize("passive_target", ["observe", "review"])
def test_passive_transition_holds_until_stop_and_zero_pending_and_never_auto_resumes(passive_target):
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

    held_pending = evaluate_view_transition(
        from_view="inspect",
        to_view=passive_target,
        active_communication=False,
        pending_jobs_count=1,
    )
    assert held_pending.status == "held"
    assert held_pending.reason_code == "stop_required"

    held_unknown = evaluate_view_transition(
        from_view="inspect",
        to_view=passive_target,
        active_communication="unknown",
        pending_jobs_count=None,
    )
    assert held_unknown.status == "held"
    assert held_unknown.reason_code == "stop_status_unknown"

    held_err = evaluate_view_transition(
        from_view="inspect",
        to_view=passive_target,
        active_communication=False,
        pending_jobs_count=0,
        stop_error="worker unresponsive",
    )
    assert held_err.status == "held"
    assert held_err.reason_code == "stop_failed"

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

    returned = evaluate_view_transition(
        from_view=passive_target,
        to_view="inspect",
        active_communication=False,
        pending_jobs_count=0,
    )
    assert returned.status == "allowed"
    assert returned.auto_resume is False
    assert returned.side_effects == ()


# ── API 統合: 実 _comm_snapshot / abort + 非トートロジーゼロ通信 + サーバー側スコープ/nonce + 実ロールバック + 境界 ──


def test_real_comm_snapshot_stop_abort_manual_crawl_and_zero_tx_with_attached_transport(tmp_path: Path, monkeypatch):
    """実 _comm_snapshot・実 abort/stop 経路と、実 RequestLogger/MockTransport 接続下の停止後ゼロ通信を検証。"""
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    server = MonitorServer(port=0, output_dir=str(tmp_path))
    client = TestClient(server.app)

    # AC 9: 認証なし・データなし時の明示理由
    desc = client.get("/api/v1/workspace/descriptor").json()
    assert desc["backend_status"]["assessment_memory"]["status"] == "insufficient_permission"
    assert desc["backend_status"]["exploration_launcher"]["status"] == "insufficient_permission"
    assert desc["backend_status"]["scan_data"]["status"] == "no_data"
    assert desc["effective_permissions"]["permissions_summed"] is False

    # 実トランポート＋実 RequestLogger に接続したアクティブワーカー（モック lambda 注入なし）
    target_hits: list[str] = []
    req_logger = RequestLogger(output_dir=tmp_path)

    def _transport_handler(request: httpx.Request) -> httpx.Response:
        target_hits.append(f"{request.method} {request.url}")
        return httpx.Response(200, text="ok", request=request)

    transport = httpx.MockTransport(_transport_handler)
    worker_started = threading.Event()
    worker_stopped = threading.Event()

    server.scan_in_progress = True
    server.api_scan_status = "scanning"
    server.current_scan_id = "live_scan_01"
    server.api_target = "https://target.internal.local"

    def active_worker():
        try:
            with httpx.Client(transport=transport) as hc:
                while not server.scan_abort_event.is_set():
                    resp = hc.get("https://target.internal.local/item")
                    req_logger.log_http({"url": str(resp.request.url), "method": "GET", "status": resp.status_code})
                    worker_started.set()
                    time.sleep(0.015)
        finally:
            server.scan_in_progress = False
            server.api_scan_status = "aborted"
            worker_stopped.set()

    worker_thread = threading.Thread(target=active_worker, daemon=True)
    worker_thread.start()
    try:
        assert worker_started.wait(timeout=3.0)
        assert len(target_hits) >= 1
        assert req_logger.http_count >= 1

        # 実 _comm_snapshot が通信中を検出 -> 停止要求なしの review 切替は 409 保留
        r_hold = client.post("/api/v1/workspace/transition", json={
            "assessment_id": "default",
            "from_view": "inspect",
            "to_view": "review",
            "request_stop": False,
        })
        assert r_hold.status_code == 409
        assert r_hold.json()["status"] == "held"
        assert r_hold.json()["requires_stop"] is True

        # 実 stop API が server.request_abort() を呼びワーカーを停止する
        r_stop = client.post("/api/v1/workspace/stop")
        assert r_stop.status_code in (200, 202)
        assert server.scan_abort_event.is_set() is True
        assert worker_stopped.wait(timeout=3.0)

        # 停止確認後は review へ切替成功
        r_ok = client.post("/api/v1/workspace/transition", json={
            "assessment_id": "default",
            "from_view": "inspect",
            "to_view": "review",
            "request_stop": True,
        })
        assert r_ok.status_code == 200
        assert r_ok.json()["transitioned"] is True
        assert r_ok.json()["auto_resume"] is False

        hits_after_stop = len(target_hits)
        logged_after_stop = req_logger.http_count

        # 観測・レビューで各参照 API とビュー移動を実行 -> 追加通信ゼロを実測
        for path in (
            "/api/v1/workspace/descriptor?assessment_id=default",
            "/api/v1/scans",
            "/api/v1/scan/traffic",
            "/api/v1/scan/findings",
            "/api/v1/scan/crawl-graph",
            "/api/v1/scan/advisor-cards",
            "/api/v1/context-chat/status",
        ):
            assert client.get(path).status_code in (200, 404)
        for v in ("observe", "review", "inspect"):
            tr = client.post("/api/v1/workspace/transition", json={
                "assessment_id": "default",
                "from_view": "review",
                "to_view": v,
            })
            assert tr.status_code == 200
            assert tr.json()["auto_resume"] is False

        time.sleep(0.05)
        assert len(target_hits) == hits_after_stop
        assert req_logger.http_count == logged_after_stop
        assert server.scan_request_event.is_set() is False

        # 実キュー待機（scan_request_event のみセット）でも _comm_snapshot が pending_jobs=1 で保留
        server.scan_request_event.set()
        r_queued = client.post("/api/v1/workspace/transition", json={
            "assessment_id": "default",
            "from_view": "inspect",
            "to_view": "observe",
        })
        assert r_queued.status_code == 409
        assert r_queued.json()["communication"]["pending_jobs"] == 1
        server.scan_request_event.clear()

        # 実 manual_crawl_session の停止経路も動作する
        class _FakeManualSession:
            def __init__(self):
                self.running = True
                self.stop_called = False

            def status(self):
                return {"running": self.running}

            async def stop(self):
                self.stop_called = True
                self.running = False
                return {"running": False}

        ms = _FakeManualSession()
        server.manual_crawl_session = ms
        r_mc_hold = client.post("/api/v1/workspace/transition", json={
            "assessment_id": "default",
            "from_view": "explore",
            "to_view": "observe",
            "request_stop": False,
        })
        assert r_mc_hold.status_code == 409
        r_mc_stop = client.post("/api/v1/workspace/transition", json={
            "assessment_id": "default",
            "from_view": "explore",
            "to_view": "observe",
            "request_stop": True,
        })
        assert r_mc_stop.status_code == 200
        assert ms.stop_called is True
        assert r_mc_stop.json()["communication_stopped"] is True
    finally:
        server.scan_abort_event.set()
        worker_thread.join(timeout=2.0)


def test_server_scope_nonce_confirmation_downgrade_and_late_result_routing(tmp_path: Path, monkeypatch):
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    server = MonitorServer(port=0, output_dir=str(tmp_path))
    client = TestClient(server.app)

    # リクエスト本文の自己申告 scope_target_url と boolean では昇格できない
    r_forged = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "observe",
        "to_view": "inspect",
        "requested_profile_change": "normal",
        "user_confirmed_permission": True,
        "scope_target_url": "https://victim.example",
    })
    assert r_forged.status_code == 403
    assert r_forged.json()["transitioned"] is False

    # サーバー側スキャン設定に正当スコープを配置
    scan_dir = tmp_path / "20261220_090000"
    scan_dir.mkdir(parents=True, exist_ok=True)
    (scan_dir / "scan_config.json").write_text(
        json.dumps({"config": {"url": "https://approved.internal.local", "mode": "normal", "assessment_id": "default"}}),
        encoding="utf-8",
    )
    (scan_dir / "evidence.json").write_text(
        json.dumps({"target": "https://approved.internal.local", "status": "done", "findings": [], "assessment_id": "default"}),
        encoding="utf-8",
    )

    # 1回目: トークン発行（403）
    r_challenge = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "observe",
        "to_view": "inspect",
        "requested_profile_change": "normal",
    })
    assert r_challenge.status_code == 403
    token = r_challenge.json()["confirmation_token"]
    assert isinstance(token, str) and len(token) >= 16

    # 別プロファイル（agent）への流用は拒否
    r_misuse = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "observe",
        "to_view": "inspect",
        "requested_profile_change": "agent",
        "confirmation_token": token,
    })
    assert r_misuse.status_code == 403

    # 正しい変更に対してサーバー発行トークンで確定 -> 200（単回消費）
    r_confirm = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "observe",
        "to_view": "inspect",
        "requested_profile_change": "normal",
        "confirmation_token": token,
    })
    assert r_confirm.status_code == 200
    assert r_confirm.json()["scope_state"]["current_profile"] == "normal"
    assert len(r_confirm.json()["scope_state"]["permission_grants"]) == 1

    # ダウングレード（normal -> exploration_only -> advisor）はフラグ OFF でも常に許可
    r_down1 = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "inspect",
        "to_view": "explore",
        "requested_profile_change": "exploration_only",
    })
    assert r_down1.status_code == 200
    assert r_down1.json()["scope_state"]["current_profile"] == "exploration_only"

    r_down2 = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "explore",
        "to_view": "review",
        "requested_profile_change": "advisor",
    })
    assert r_down2.status_code == 200
    assert r_down2.json()["scope_state"]["current_profile"] == "advisor"

    # 本番 MonitorServer.emit 経由で遅れて届いた別スキャン結果（payload に assessment_id 無し）が
    # サーバー側スキャン記録から元の Assessment へ解決され、default へ誤格納されないこと
    alpha_dir = tmp_path / "20261220_alpha_01"
    alpha_dir.mkdir(parents=True, exist_ok=True)
    (alpha_dir / "scan_config.json").write_text(
        json.dumps({"config": {"url": "https://alpha.internal.local", "mode": "normal", "assessment_id": "assessment_alpha"}}),
        encoding="utf-8",
    )
    (alpha_dir / "evidence.json").write_text(
        json.dumps({"target": "https://alpha.internal.local", "status": "done", "findings": [], "assessment_id": "assessment_alpha"}),
        encoding="utf-8",
    )
    server.current_scan_id = "20261220_090000"
    asyncio.run(server.emit("scan_complete", {
        "scan_id": "20261220_alpha_01",
        "status": "done",
        "findings": [{"id": "f_alpha_late", "token": "SECRET_LATE_TOKEN"}],
    }))
    # assessment_alpha に紐づき、default や beta には一切格納されない
    desc_alpha = client.get("/api/v1/workspace/descriptor?assessment_id=assessment_alpha&scan_id=20261220_alpha_01").json()
    assert len(desc_alpha["origin_results"]) == 1
    assert desc_alpha["origin_results"][0]["origin_scan_id"] == "20261220_alpha_01"
    assert "SECRET_LATE_TOKEN" not in json.dumps(desc_alpha["origin_results"])

    desc_default = client.get("/api/v1/workspace/descriptor?assessment_id=default&scan_id=20261220_alpha_01").json()
    assert desc_default["origin_results"] == []

    # Assessment をサーバー側で解決できない scan_id は他 Assessment（default 含む）へ入れず、
    # どの Assessment の descriptor からも payload を一切返さない（同一 principal + 明示 scan_id 時のみ件数と非機密理由）
    asyncio.run(server.emit("finding", {
        "scan_id": "ghost_scan",
        "id": "f_unbound_01",
        "evidence": "GHOST_SECRET_EVIDENCE",
    }))
    for aid in ("assessment_alpha", "assessment_beta", "default", "zzz"):
        # 明示 scan_id=ghost_scan: どの Assessment でも payload を露出しない（件数＋非機密理由のみ）
        desc_with_id = client.get(f"/api/v1/workspace/descriptor?assessment_id={aid}&scan_id=ghost_scan").json()
        assert desc_with_id["origin_results"] == []
        assert "unbound_origin_results" not in desc_with_id
        assert "GHOST_SECRET_EVIDENCE" not in json.dumps(desc_with_id)
        assert desc_with_id["unbound_origin_summary"] == {"count": 1, "reason": "assessment_unresolved"}

        # scan_id 未指定: 空の Assessment（zzz 等）でも全バケットを返さない
        desc_no_id = client.get(f"/api/v1/workspace/descriptor?assessment_id={aid}").json()
        assert "unbound_origin_results" not in desc_no_id
        assert "GHOST_SECRET_EVIDENCE" not in json.dumps(desc_no_id)
        assert desc_no_id["unbound_origin_summary"] == {"count": 0, "reason": ""}

    # 別 principal には未紐づけ件数すら見せない
    other_principal = principal_digest("another-operator-token")
    assert server._workspace_store.get_unbound_summary(principal=other_principal, scan_id="ghost_scan") == {
        "count": 0,
        "reason": "",
    }


def test_scan_complete_with_empty_current_scan_id_and_provisional_api_scan_id(tmp_path: Path, monkeypatch):
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    for provisional_id in ("1766250000", "provisional-run"):
        server = MonitorServer(port=0, output_dir=str(tmp_path))
        server.current_scan_id = ""
        server.api_scan_id = provisional_id
        server._begin_scan_snapshot()
        server.api_findings = [{"check_type": "xss", "verified": True}]

        asyncio.run(server.emit("scan_complete", {
            "total_findings": 1,
            "report_path": "output/20261221_040000/report.html",
            "scan_id": "20261221_040000",
            "findings": server.api_findings,
        }))

        assert server.api_scan_status == "done"
        assert server._scan_complete_data["scan_id"] == "20261221_040000"
        assert server._scan_complete_data["status"] == "done"

        client = TestClient(server.app)
        with client.websocket_connect("/ws") as ws:
            snapshot = ws.receive_json()
        assert snapshot["data"]["status"] == "done"
        assert snapshot["data"]["complete"]["scan_id"] == "20261221_040000"
        assert snapshot["data"]["complete"]["report_path"] == "output/20261221_040000/report.html"

        desc = client.get("/api/v1/workspace/descriptor?assessment_id=default&scan_id=20261221_040000").json()
        assert desc["origin_results"] == []
        assert desc["unbound_origin_summary"] == {"count": 0, "reason": ""}

    # current_scan_id と provisional api_scan_id の両方が設定されている場合でも同一スキャン扱いで通常処理を通す
    server2 = MonitorServer(port=0, output_dir=str(tmp_path))
    server2.current_scan_id = "20261221_040001"
    server2.api_scan_id = "1766250001"
    server2._begin_scan_snapshot()
    asyncio.run(server2.emit("scan_complete", {
        "total_findings": 0,
        "report_path": "output/20261221_040001/report.html",
        "scan_id": "1766250001",
        "findings": [],
    }))
    assert server2.api_scan_status == "done"
    assert server2._scan_complete_data["scan_id"] == "1766250001"


def test_genuine_late_events_leave_active_scan_unchanged_and_unbroadcast(tmp_path: Path, monkeypatch):
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    alpha_dir = tmp_path / "20261220_000000"
    alpha_dir.mkdir(parents=True, exist_ok=True)
    (alpha_dir / "scan_config.json").write_text(
        json.dumps({"config": {"url": "https://alpha.internal.local", "mode": "normal", "assessment_id": "assessment_alpha"}}),
        encoding="utf-8",
    )

    server = MonitorServer(port=0, output_dir=str(tmp_path))
    server.current_scan_id = "20261221_050000"
    server.api_scan_id = "20261221_050000"
    server._begin_scan_snapshot()

    sent_messages: list[str] = []

    class _FakeWS:
        async def send_text(self, text: str) -> None:
            sent_messages.append(text)

    server.clients.add(_FakeWS())

    # 1. 別スキャン (20261220_000000) の遅着 scan_complete は実行中スキャンの状態・履歴・WS 配信を一切変えない
    asyncio.run(server.emit("scan_complete", {
        "scan_id": "20261220_000000",
        "status": "done",
        "total_findings": 3,
        "report_path": "output/20261220_000000/report.html",
        "findings": [{"id": "f_old_1"}],
    }))
    assert server.api_scan_status == "scanning"
    assert server._scan_complete_data == {}
    assert list(server.event_history) == []
    assert sent_messages == []

    # 2. 別スキャンの遅着 finding も event_history 追記や WS 配信を行わず元 Assessment へのみ記録する
    asyncio.run(server.emit("finding", {
        "scan_id": "20261220_000000",
        "id": "f_old_2",
        "url": "https://alpha.internal.local/secret",
    }))
    assert server.api_scan_status == "scanning"
    assert server._scan_complete_data == {}
    assert list(server.event_history) == []
    assert sent_messages == []

    # 3. 別 run_id の遅着イベントも current_scan_id 未設定時を含め現在スキャンを汚染しない
    prev_current = server.current_scan_id
    server.current_scan_id = ""
    asyncio.run(server.emit("finding", {
        "scan_id": "20261220_000000",
        "run_id": "foreign-run-id-001",
        "id": "f_old_3",
    }))
    server.current_scan_id = prev_current
    assert server.api_scan_status == "scanning"
    assert list(server.event_history) == []
    assert sent_messages == []

    client = TestClient(server.app)
    desc_alpha = client.get("/api/v1/workspace/descriptor?assessment_id=assessment_alpha&scan_id=20261220_000000").json()
    assert len(desc_alpha["origin_results"]) == 3
    desc_default = client.get("/api/v1/workspace/descriptor?assessment_id=default&scan_id=20261220_000000").json()
    assert desc_default["origin_results"] == []

    # 4. 現在スキャン自身の scan_complete は正常に完了遷移・配信される
    asyncio.run(server.emit("scan_complete", {
        "scan_id": "20261221_050000",
        "status": "done",
        "total_findings": 0,
        "report_path": "output/20261221_050000/report.html",
        "findings": [],
    }))
    assert server.api_scan_status == "done"
    assert server._scan_complete_data["scan_id"] == "20261221_050000"
    assert any(ev["type"] == "scan_complete" for ev in server.event_history)
    assert len(sent_messages) >= 1


def test_real_migration_sources_apply_rollback_and_view_state_bounds(tmp_path: Path, monkeypatch):
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    scan_dir = tmp_path / "20261220_111111"
    scan_dir.mkdir(parents=True, exist_ok=True)
    original_cfg = {
        "config": {
            "url": "https://legacy.internal.local",
            "mode": "hybrid",
            "llm": "ollama",
            "auth_pass": "REAL_LEGACY_SECRET_DO_NOT_OVERWRITE",
            "toggles": {"use_planner": True},
            "assessment_id": "default",
        }
    }
    cfg_path = scan_dir / "scan_config.json"
    cfg_path.write_text(json.dumps(original_cfg), encoding="utf-8")
    (scan_dir / "evidence.json").write_text(
        json.dumps({"target": "https://legacy.internal.local", "status": "done", "mode": "hybrid", "findings": []}),
        encoding="utf-8",
    )

    server = MonitorServer(port=0, output_dir=str(tmp_path))
    client = TestClient(server.app)

    desc = client.get("/api/v1/workspace/descriptor").json()
    source_ids = [s["source_id"] for s in desc["migration_sources"]]
    assert "current_config" in source_ids
    assert "scan:20261220_111111" in source_ids

    r_prev = client.post("/api/v1/workspace/migration-preview", json={
        "assessment_id": "default",
        "source_id": "scan:20261220_111111",
    })
    assert r_prev.status_code == 200
    prev = r_prev.json()
    assert prev["legacy_mode"] == "hybrid"
    assert prev["rollback_available"] is True
    assert prev["original_source_ref"] == "scan:20261220_111111"
    assert "REAL_LEGACY_SECRET_DO_NOT_OVERWRITE" not in json.dumps(prev)

    # 適用 -> 実ロールバックで元の表示状態へ復帰・元ファイルは不変
    r_apply = client.post("/api/v1/workspace/migration-apply", json={
        "assessment_id": "default",
        "source_id": "scan:20261220_111111",
    })
    assert r_apply.status_code == 200
    assert r_apply.json()["scope_state"]["current_view"] == "explore"

    r_rb = client.post("/api/v1/workspace/migration-rollback", json={"assessment_id": "default"})
    assert r_rb.status_code == 200
    assert r_rb.json()["rolled_back"] is True
    assert r_rb.json()["scope_state"]["current_view"] == "observe"
    assert json.loads(cfg_path.read_text(encoding="utf-8")) == original_cfg

    # 共有ノートが同一 Assessment 内で共有され、別 Assessment へ漏れない
    r_note = client.post("/api/v1/workspace/view-state", json={
        "assessment_id": "assess_x",
        "view_id": "review",
        "state": {"draft": "Assessment X 共有ノート"},
    })
    assert r_note.status_code == 200
    assert client.get("/api/v1/workspace/descriptor?assessment_id=assess_x").json()["scope_state"]["shared_notes"] == "Assessment X 共有ノート"
    assert client.get("/api/v1/workspace/descriptor?assessment_id=assess_y").json()["scope_state"]["shared_notes"] == ""

    # 非有限数値（1e999）を全ワークスペース JSON エンドポイントで 400 拒否（500 にしない）
    for endpoint, raw_body in (
        ("/api/v1/workspace/view-state", '{"assessment_id":"default","view_id":"review","state":{"scroll_top":1e999}}'),
        ("/api/v1/workspace/migration-preview", '{"config":{"mode":"normal","depth":1e999}}'),
        ("/api/v1/workspace/transition", '{"assessment_id":"default","from_view":"observe","to_view":"review","save_view_state":{"scroll_top":1e999}}'),
        ("/api/v1/workspace/migration-apply", '{"assessment_id":"default","source_id":"current_config","extra":1e999}'),
        ("/api/v1/workspace/migration-rollback", '{"assessment_id":"default","extra":1e999}'),
        ("/api/v1/workspace/stop", '{"extra":1e999}'),
    ):
        resp_inf = client.post(endpoint, content=raw_body, headers={"Content-Type": "application/json"})
        assert resp_inf.status_code == 400, f"{endpoint} returned {resp_inf.status_code} for 1e999"

    resp_huge = client.post("/api/v1/workspace/view-state", json={
        "assessment_id": "default",
        "view_id": "review",
        "state": {"selection": {f"k{i}": f"v{i}" for i in range(60)}},
    })
    assert resp_huge.status_code == 400

    for i in range(MAX_ASSESSMENTS_PER_PRINCIPAL + 20):
        assert client.post("/api/v1/workspace/view-state", json={
            "assessment_id": f"bounded_{i}",
            "view_id": "observe",
            "state": {"scroll_top": i},
        }).status_code == 200
    assert len(server._workspace_store._scopes) <= MAX_ASSESSMENTS_PER_PRINCIPAL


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
    result = _node_json("""
const ws = require('./templates/ui/workspace-module.js');
const mem = ws.createScopedViewMemory();

mem.saveViewState('principal-1', 'assess-a', 'review', {
  routeHash: '#/findings?scan=s1&finding=f1',
  selection: { finding: 'f1' },
  filters: { severity: 'high' },
  scrollTop: 240,
  draft: 'memo token=SECRET_VAL_123 Bearer TOPSECRET999',
  password: 'DROP_THIS_PASSWORD',
});
const restoredSame = mem.getViewState('principal-1', 'assess-a', 'review');
const sharedNoteSame = mem.getSharedNotes('principal-1', 'assess-a');
const sharedNoteOther = mem.getSharedNotes('principal-1', 'assess-b');
const isolatedAssessment = mem.getViewState('principal-1', 'assess-b', 'review');
const isolatedPrincipal = mem.getViewState('principal-2', 'assess-a', 'review');

const late = mem.recordLateResult(
  { scan_id: 'scan-old', run_id: 'r1', assessment_id: 'assess-a', principal_id: 'principal-1', payload: { id: 'f-late', token: 'SECRET' } },
  { scan_id: 'scan-new', run_id: 'r2', assessment_id: 'assess-b', principal_id: 'principal-1' }
);
const originEntries = mem.getOriginResults('principal-1', 'assess-a', 'scan-old');

const ctrl = ws.createWorkspaceController({ document: null });
ctrl.destroy();

console.log(JSON.stringify({
  views: ws.WORK_VIEW_ORDER,
  assist: ws.ASSISTANCE_ORDER,
  restoredSame,
  sharedNoteSame,
  sharedNoteOther,
  isolatedAssessment,
  isolatedPrincipal,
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
    assert result["sharedNoteSame"] == result["restoredSame"]["draft"]
    assert result["sharedNoteOther"] == ""
    assert result["isolatedAssessment"] is None
    assert result["isolatedPrincipal"] is None
    assert result["late"]["boundToOrigin"] is True
    assert result["late"]["displayInCurrentView"] is False
    assert result["late"]["isolatedReason"] == "different_assessment"
    assert len(result["originEntries"]) == 1
    assert "SECRET" not in json.dumps(result["originEntries"])


def test_workspace_target_display_url_redacts_secrets_and_keeps_normal_urls():
    """ヘッダー対象 URL 表示（wsTargetValue）が既存伏せ字関数の再利用で秘密を隠し、通常 URL を維持する。"""
    result = _node_json(r"""
const fs = require('fs'), vm = require('vm');
const ctx = { URL, URLSearchParams, console, document: { getElementById: () => null } };
ctx.window = ctx;
for (const f of ['summary-reader.js', 'findings-module.js', 'crawl-module.js', 'workspace-module.js']) {
  vm.runInNewContext(fs.readFileSync(`templates/ui/${f}`, 'utf8'), ctx);
}
const ws = ctx.VulixWorkspaceModule;
const targetEl = { textContent: '', title: '', dataset: {} };
const doc = {
  getElementById: (id) => (id === 'wsTargetValue' ? targetEl : null),
  querySelector: () => null,
  querySelectorAll: () => [],
};
const ctrl = ws.createWorkspaceController({ document: doc, window: ctx, api: null });
const cases = [
  'http://b.invalid',
  'https://example.test/app?page=2',
  'http://u:MARKER_U@a.invalid/p?token=MARKER_T',
  'http://a.invalid/p?session=MARKER_S&key=MARKER_K',
  'http://a.invalid/p;jsessionid=MARKER_J',
  'http://a.invalid/p?next=//u:MARKER_E@b.invalid/',
  'http:////u:MARKER_B1@a.invalid/p',
  'ftp:////u:MARKER_B2@a.invalid/p',
  'ws:////u:MARKER_B3@a.invalid/p',
  '//u:MARKER_B4@a.invalid/p',
];
const rows = cases.map((raw) => {
  ctrl.syncScanContext({ status: 'scanning', scan_id: 's1', target: raw });
  return { raw, fn: ws.redactTargetDisplayUrl(raw), text: targetEl.textContent, title: targetEl.title };
});
ctrl.destroy();
console.log(JSON.stringify(rows));
""")
    by_raw = {r["raw"]: r for r in result}
    assert by_raw["http://b.invalid"]["text"] == "http://b.invalid"
    assert by_raw["https://example.test/app?page=2"]["text"] == "https://example.test/app?page=2"
    assert by_raw["http://u:MARKER_U@a.invalid/p?token=MARKER_T"]["text"] == "http://<redacted>@a.invalid/p?token=<redacted>"
    assert by_raw["http://a.invalid/p?session=MARKER_S&key=MARKER_K"]["text"] == "http://a.invalid/p?session=<redacted>&key=<redacted>"
    assert by_raw["http://a.invalid/p;jsessionid=MARKER_J"]["text"] == "http://a.invalid/p;jsessionid=<redacted>"
    assert by_raw["http:////u:MARKER_B1@a.invalid/p"]["text"] == "[redacted-url]"
    for r in result:
        assert r["text"] == r["title"] == r["fn"]
        assert "MARKER_" not in r["text"] and "MARKER_" not in r["title"]


def test_advisor_panel_and_app_entry_shared_target_redaction_and_fallback():
    """advisor-panel-module.js の active_target 伏せ字と、共通関数未読込時のフォールバックを検証する。"""
    result = _node_json(r"""
const fs = require('fs'), vm = require('vm');
const mk = (t) => ({
  tagName: t, _t: '', className: '', value: '',
  set textContent(v) { this._t = String(v); },
  get textContent() { return this._t; },
  children: [],
  appendChild(c) { this.children.push(c); return c; },
  replaceChildren(...c) { this.children = c; },
  setAttribute() {}, addEventListener() {},
});

async function runAdvisor(withShared, activeTarget) {
  const texts = [];
  const doc = { createElement: (t) => { const el = mk(t); Object.defineProperty(el, 'textContent', { set(v){ el._t = String(v); texts.push(String(v)); }, get(){ return el._t; } }); return el; } };
  const ctx = { URL, URLSearchParams, console, document: doc };
  ctx.window = ctx;
  if (withShared) {
    for (const f of ['summary-reader.js', 'findings-module.js', 'crawl-module.js', 'workspace-module.js']) {
      vm.runInNewContext(fs.readFileSync(`templates/ui/${f}`, 'utf8'), ctx);
    }
  }
  vm.runInNewContext(fs.readFileSync('templates/ui/advisor-panel-module.js', 'utf8'), ctx);
  const host = mk('div');
  await ctx.VulixAdvisorPanel.render({
    api: { get: async (p) => p.includes('descriptor')
      ? { ok: true, data: { active_target: activeTarget, observation_enabled: true, analysis_status: { label: 'OK' } } }
      : { ok: true, data: { notifications: [], total: 0, preferences: { frequency: 'immediate', source_filter: 'all', min_severity: 'all' } } } },
    document: doc, host, assessmentId: 'default', scanId: 's1', attachItem: () => {}, isCurrent: () => true,
  });
  return texts[0] || '';
}

// app-entry.js の redactTargetDisplayUrl が VulixWorkspaceModule 未読込時でも redactText に落ちて生値を出さないこと
function runAppEntryFallback(raw) {
  const aeSrc = fs.readFileSync('templates/ui/app-entry.js', 'utf8');
  const mDisp = aeSrc.match(/function redactDisplayUrl\(raw\) \{[\s\S]*?\n  \}/)[0];
  const mText = aeSrc.match(/function redactText\(text\) \{[\s\S]*?\n  \}/)[0];
  const mTgt = aeSrc.match(/function redactTargetDisplayUrl\(raw\) \{[\s\S]*?\n  \}/)[0];
  const ctx = { URL, URLSearchParams, console };
  ctx.window = ctx;
  vm.runInNewContext(fs.readFileSync('templates/ui/summary-reader.js', 'utf8'), ctx);
  const aeCtx = Object.assign({ global: ctx, URL, URLSearchParams }, ctx);
  vm.runInNewContext(`${mDisp}\n${mText}\n${mTgt}\nthis._out = redactTargetDisplayUrl(${JSON.stringify(raw)});`, aeCtx);
  return aeCtx._out;
}

(async () => {
  const out = {
    advUserinfo: await runAdvisor(true, 'http://u:MARKER_ADV1@a.invalid/p?token=MARKER_ADV2'),
    advBroken: await runAdvisor(true, 'http:////u:MARKER_ADV3@a.invalid/p?session=MARKER_ADV4'),
    advNormal: await runAdvisor(true, 'http://b.invalid/app?page=2'),
    advFallbackNoModules: await runAdvisor(false, 'http://u:MARKER_ADV5@a.invalid/p?token=MARKER_ADV6'),
    aeFallback: runAppEntryFallback('http://u:MARKER_FB1@a.invalid/p?token=MARKER_FB2'),
  };
  console.log(JSON.stringify(out));
})();
""")
    assert "http://<redacted>@a.invalid/p?token=<redacted>" in result["advUserinfo"]
    assert "MARKER_ADV1" not in result["advUserinfo"] and "MARKER_ADV2" not in result["advUserinfo"]
    assert "[redacted-url]" in result["advBroken"]
    assert "MARKER_ADV3" not in result["advBroken"] and "MARKER_ADV4" not in result["advBroken"]
    assert "http://b.invalid/app?page=2" in result["advNormal"]
    assert "[redacted-url]" in result["advFallbackNoModules"]
    assert "MARKER_ADV5" not in result["advFallbackNoModules"] and "MARKER_ADV6" not in result["advFallbackNoModules"]
    assert result["aeFallback"] == "http://<redacted>@a.invalid/p?token=<redacted>"
    assert "MARKER_FB1" not in result["aeFallback"] and "MARKER_FB2" not in result["aeFallback"]


def test_target_display_redaction_idempotent_and_no_hidden_http_prefix():
    """F4: 無効な URL の二重伏せ字で http://（URL非表示）にならず冪等であることを検証する。"""
    result = _node_json(r"""
const fs = require('fs'), vm = require('vm');
const ctx = { URL, URLSearchParams, console, document: { getElementById: () => null } };
ctx.window = ctx;
for (const f of ['summary-reader.js', 'findings-module.js', 'crawl-module.js', 'workspace-module.js']) {
  vm.runInNewContext(fs.readFileSync(`templates/ui/${f}`, 'utf8'), ctx);
}
const ws = ctx.VulixWorkspaceModule;
const inputs = [
  'http://[::1',
  'http://a.invalid:99999/',
  'ftp://a.invalid/p',
  '（URL非表示）',
  '[redacted-url]',
  'http://h.test;r=\\\\u:MARKER@MARKER@x test',
  'http://u:MARKER@a.invalid/p?token=TOK',
  'http://b.invalid/app?q=1',
];
const rows = inputs.map((s) => {
  const o1 = ws.redactTargetDisplayUrl(s);
  const o2 = ws.redactTargetDisplayUrl(o1);
  return { s, o1, o2 };
});
const targetEl = { textContent: '', title: '', dataset: {} };
const doc = {
  getElementById: (id) => (id === 'wsTargetValue' ? targetEl : null),
  querySelector: () => null,
  querySelectorAll: () => [],
};
const ctrl = ws.createWorkspaceController({ document: doc, window: ctx, api: null });
ctrl.syncScanContext({ status: 'scanning', scan_id: 's1', target: 'http://[::1' });
const domVal = targetEl.textContent;
ctrl.destroy();
console.log(JSON.stringify({ rows, domVal }));
""")
    assert result["domVal"] == "（URL非表示）"
    assert not result["domVal"].startswith("http://（URL非表示）")
    for r in result["rows"]:
        assert r["o1"] == r["o2"], r
        assert "http://（URL非表示）" not in r["o1"] and "http://（URL非表示）" not in r["o2"], r
        assert "MARKER" not in r["o1"], r
