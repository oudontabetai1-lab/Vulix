"""大量データ表示・サーバー側検索・監査詳細・差分ダイアログ・Findings同期の検証テスト。

127.0.0.1 の空きポートのみを使用し、外部通信や実スキャンは一切行わない。
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import random
import re
import subprocess
import time

from fastapi.testclient import TestClient
import pytest

from tests.ui_harness import STANDARD_VIEWPORTS, UIHarness, require_browser, ui_harness
from wscan import output_masks, passive_observation, url_scope
from wscan.audit_detail import (
    AUDIT_DETAIL_ACTIONS,
    AUDIT_DETAIL_HIDDEN,
    sanitize_audit_detail,
    sanitize_audit_entry,
)
from wscan.crawl_graph import generate_node_id
from wscan.knowledge_task_views import _endpoint_key, project_knowledge_view
from wscan.monitor import MonitorServer
from wscan.traffic_reader import (
    MAX_PAGE_LIMIT,
    _RE_LINK_SENSITIVE_KEY,
    _redact_authority_userinfo,
    _make_preview,
    project_traffic_entry,
    read_traffic_log,
    traffic_match_url,
)

ROOT = Path(__file__).resolve().parents[1]

SECRET_USERINFO = "SECRET_USER_VAL_9001"
SECRET_QUERY = "SECRET_QUERY_TOKEN_9002"
SECRET_BEARER = "SECRET_BEARER_JWT_9003"
SECRET_COOKIE = "SECRET_COOKIE_SESS_9004"
SECRET_SETCOOKIE = "SECRET_SETCOOKIE_9005"
SECRET_POST = "SECRET_POST_PASS_9006"
SECRET_JSON = "SECRET_JSON_KEY_9007"
SECRET_CFG = "SECRET_CFG_URL_VAL_9008"


def _seed_traffic_file(log_path: Path, count: int, *, start: int = 0, append: bool = False) -> None:
    mode = "a" if append else "w"
    with open(log_path, mode, encoding="utf-8") as fp:
        for i in range(start, start + count):
            is_last = i == start + count - 1
            rec = {
                "id": f"req_{i:05d}",
                "method": "POST" if i % 5 == 0 else "GET",
                "url": (
                    f"http://user:{SECRET_USERINFO}@127.0.0.1:8000/items/{i}"
                    f"?token={SECRET_QUERY}&item=tag_{i:05d}"
                ),
                "status": 200 if i % 4 != 0 else 404,
                "source": "scanner" if i % 2 == 0 else "browser",
                "request_headers": {
                    "Authorization": f"Bearer {SECRET_BEARER}",
                    "Cookie": f"sid={SECRET_COOKIE}",
                    "Content-Type": "application/json",
                },
                "response_headers": {
                    "Set-Cookie": f"s={SECRET_SETCOOKIE}; HttpOnly",
                    "Content-Type": "application/json",
                },
                "post_data": json.dumps({"password": SECRET_POST, "api_token": SECRET_JSON, "idx": i}) if i % 5 == 0 else None,
                "response_body": json.dumps({"marker": f"findme_{i:05d}", "secret_tag": "ok"}) if is_last or i % 100 == 0 else '{"ok":true}',
                "ts": 1700000000.0 + i * 0.1,
            }
            fp.write(json.dumps(rec) + "\n")


# ── 1. Traffic API 境界検証・伏せ字後検索（秘密値非漏えい） ──────────────

@pytest.mark.parametrize(
    "secret_value",
    [SECRET_USERINFO, SECRET_QUERY, SECRET_BEARER, SECRET_COOKIE, SECRET_SETCOOKIE, SECRET_POST, SECRET_JSON, SECRET_CFG],
)
def test_traffic_search_and_entry_id_never_leak_pre_redaction_secrets(tmp_path: Path, secret_value: str):
    """伏せる前の秘密値で検索しても matched_total=0 かつ entry_id 未解決であることを検証する。"""
    scan_id = "scan_secret_redaction"
    scan_dir = tmp_path / scan_id
    scan_dir.mkdir()
    rec = {
        "id": "req_secret_01",
        "method": "POST",
        "url": f"http://u:{SECRET_USERINFO}@127.0.0.1:8000/api?token={SECRET_QUERY}&cfg={SECRET_CFG}&safe=visible_ok",
        "status": 200,
        "source": "scanner",
        "request_headers": {"Authorization": f"Bearer {SECRET_BEARER}", "Cookie": f"sid={SECRET_COOKIE}"},
        "response_headers": {"Set-Cookie": f"auth={SECRET_SETCOOKIE}"},
        "post_data": f"password={SECRET_POST}&api_token={SECRET_JSON}&note=public_body",
        "response_body": f"Bearer {SECRET_BEARER} ok_resp",
        "ts": 1700000001.0,
    }
    (scan_dir / "http_requests.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")

    srv = MonitorServer(output_dir=scan_dir)
    client = TestClient(srv.app)
    with output_masks.scope({"login_url": f"http://127.0.0.1:8000/api?cfg={SECRET_CFG}"}):
        # q 検索・url フィルタ・q+entry_id 解決のいずれでも秘密の存在を推測できない
        for params in (
            {"q": secret_value},
            {"url": secret_value},
            {"q": secret_value, "entry_id": "req_secret_01"},
        ):
            resp = client.get(f"/api/v1/scans/{scan_id}/traffic", params=params)
            assert resp.status_code == 200
            body = resp.json()
            assert body["entries"] == []
            assert body["matched_total"] == 0
            assert body["resolved_entry_index"] is None
            assert secret_value not in json.dumps(body)

        # 非機密の値は検索一致し、応答に秘密値は一切含まれない
        ok_resp = client.get(f"/api/v1/scans/{scan_id}/traffic", params={"q": "visible_ok", "entry_id": "req_secret_01"})
        assert ok_resp.status_code == 200
        ok_body = ok_resp.json()
        assert ok_body["matched_total"] == 1
        assert ok_body["resolved_entry_index"] == 0
        assert secret_value not in json.dumps(ok_body)


@pytest.mark.parametrize(
    "params",
    [
        {"q": "a" * 257},
        {"q": "bad\nline"},
        {"url": "http://a.test/" + "x" * 2048},
        {"method": "GET;1"},
        {"status": "999"},
        {"source": "bad source"},
        {"type": "bad type"},
        {"url_match": "regex"},
        {"entry_id": "../etc/passwd"},
        {"order": "random"},
        {"order": "desc", "offset": 1},
    ],
)
def test_traffic_api_validates_new_query_params_and_clamps_offset_limit(tmp_path: Path, params: dict):
    """新引数の境界違反（order=desc の offset>=1 を含む）は 400、既存の offset/limit は丸めて返す。"""
    scan_dir = tmp_path / "scan_bounds"
    scan_dir.mkdir()
    _seed_traffic_file(scan_dir / "http_requests.jsonl", 5)
    client = TestClient(MonitorServer(output_dir=scan_dir).app)

    for path in ("/api/v1/scan/traffic", "/api/v1/scans/scan_bounds/traffic"):
        bad = client.get(path, params=params)
        assert bad.status_code == 400

    clamped = client.get("/api/v1/scans/scan_bounds/traffic", params={"offset": -50, "limit": 9999})
    assert clamped.status_code == 200
    data = clamped.json()
    assert data["offset"] == 0
    assert data["limit"] == MAX_PAGE_LIMIT
    assert data["total"] == 5

    # M2: order=desc は offset=0 の新しい方から limit 件のみ返す
    desc_ok = client.get("/api/v1/scans/scan_bounds/traffic", params={"order": "desc", "offset": 0, "limit": 2})
    assert desc_ok.status_code == 200
    desc_data = desc_ok.json()
    assert [e["id"] for e in desc_data["entries"]] == ["req_00004", "req_00003"]
    assert desc_data["offset"] == 0 and desc_data["truncated"] is True


def test_crosslink_prefers_exact_match_over_newer_query_variants(tmp_path: Path):
    """M3: 完全一致が 1 件でもあれば後続 79 件の query 違いより完全一致を 1 走査で優先する。"""
    scan_dir = tmp_path / "scan_m3"
    scan_dir.mkdir()
    recs = [{
        "id": "req_00000", "method": "GET", "status": 200, "ts": 1700000000.0,
        "url": "http://127.0.0.1:8000/search?q=PAYLOAD",
    }]
    for i in range(1, 80):
        recs.append({
            "id": f"req_{i:05d}", "method": "GET", "status": 200, "ts": 1700000000.0 + i,
            "url": f"http://127.0.0.1:8000/search?q=other{i}",
        })
    (scan_dir / "http_requests.jsonl").write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")

    exact_res = read_traffic_log(scan_dir, url_filter="http://127.0.0.1:8000/search?q=PAYLOAD", url_match="crosslink", order="desc", limit=50)
    assert [e["id"] for e in exact_res["entries"]] == ["req_00000"]
    assert exact_res["url_match_kind"] == "exact"

    loose_res = read_traffic_log(scan_dir, url_filter="http://127.0.0.1:8000/search?q=MISSING", url_match="crosslink", order="desc", limit=50)
    assert loose_res["entries"][0]["id"] == "req_00079"
    assert loose_res["url_match_kind"] == "base_only"

    # 低4: base_only 側でも entry_id のページ解決を行う（80件中 index 75 -> offset 70）
    base_eid = read_traffic_log(scan_dir, url_filter="http://127.0.0.1:8000/search?q=MISSING", url_match="crosslink", entry_id="req_00075", limit=10)
    assert base_eid["url_match_kind"] == "base_only"
    assert base_eid["resolved_entry_index"] == 75
    assert base_eid["offset"] == 70
    assert any(e["id"] == "req_00075" for e in base_eid["entries"])


def test_traffic_reader_append_stability_and_entry_id_page_resolution(tmp_path: Path):
    """追記中スキャンで昇順ページの重複・欠落がなく、entry_id で末尾ページを直接解決できる。"""
    scan_dir = tmp_path / "scan_live"
    scan_dir.mkdir()
    log = scan_dir / "http_requests.jsonl"
    _seed_traffic_file(log, 150)

    p1 = read_traffic_log(scan_dir, offset=0, limit=100)
    assert len(p1["entries"]) == 100 and p1["total"] == 150

    # 実行中追記（150 -> 220）
    _seed_traffic_file(log, 70, start=150, append=True)
    p2 = read_traffic_log(scan_dir, offset=100, limit=100)
    p3 = read_traffic_log(scan_dir, offset=200, limit=100)
    ids = [e["id"] for e in p1["entries"] + p2["entries"] + p3["entries"]]
    assert len(ids) == 220 and len(set(ids)) == 220

    resolved = read_traffic_log(scan_dir, limit=100, entry_id="req_00219")
    assert resolved["offset"] == 200
    assert resolved["resolved_entry_index"] == 219
    assert any(e["id"] == "req_00219" for e in resolved["entries"])


# ── 2. 監査ログ詳細（純粋関数 + AST 固定 + 認証境界） ────────────────────────

@pytest.mark.parametrize(
    "action,raw,expect_suppressed,expect_sub",
    [
        ("scan_start", "https://u:pw@example.test/p?token=SEC123&ok=1", False, "https://<redacted>@example.test/p?token=<redacted>&ok=1"),
        ("scan_abort", "20261225_120000", False, "20261225_120000"),
        ("scans_prune", "3 件", False, "3 件"),
        ("schedule_add", "https://example.test/a?api_key=SEC (24.0h)", False, "api_key=<redacted> (24.0h)"),
        ("schedule_toggle", "https://example.test/a enabled=True", False, "enabled=True"),
        ("upload", "my-rules_v1.txt", False, "my-rules_v1.txt"),
        ("settings_update", "webhook_set=True enabled=False", False, "webhook_set=True enabled=False"),
        ("retention_update", "days=30 scans=50 bytes=1000 ws_q=256 hist=1000", False, "days=30"),
        ("oob_settings_update", "host=mail.example.test password_set=True", False, "host=mail.example.test"),
        ("oob_settings_update", "host=mail.example.test password_set=<redacted>", False, "host=mail.example.test password_set=<redacted>"),
        ("mfa_email_settings_update", "password_set=<redacted>", False, "password_set=<redacted>"),
        ("mfa_email_settings_test", "ok=True", False, "ok=True"),
        ("server_settings_update", "keys=allowed_target_hosts,ws_queue_limit", False, "keys=allowed_target_hosts"),
        ("llm_connection_test", "provider=ollama destination=http://127.0.0.1:11434/api/tags allowed=True reason=local", False, "provider=ollama"),
        ("context_chat_turn", "conv_01 status=completed items=2", False, "conv_01 status=completed items=2"),
        # 300 字切り詰め行（途中で切れた秘密の漏えい防止）
        ("scan_start", "https://example.test/" + "a" * 279, True, AUDIT_DETAIL_HIDDEN),
        # host/port として解釈できない URL（途中で切れた userinfo や L6 生 / ? # 混入を含む）
        ("scan_start", "https://user:pass", True, AUDIT_DETAIL_HIDDEN),
        ("scan_start", "https://user:", True, AUDIT_DETAIL_HIDDEN),
        ("scan_start", "https://example.test:99999/p", True, AUDIT_DETAIL_HIDDEN),
        ("scan_start", "http://admin:2024/Secret@host/x", True, AUDIT_DETAIL_HIDDEN),
        ("scan_start", "http://admin:12#Secret@host/x", True, AUDIT_DETAIL_HIDDEN),
        ("scan_start", "http://admin:12?Secret@host/x", True, AUDIT_DETAIL_HIDDEN),
        ("scan_start", "http://alice.smith:2024/Secret@host/x", True, AUDIT_DETAIL_HIDDEN),
        ("scan_start", "http://admin/Secret@host/x", True, AUDIT_DETAIL_HIDDEN),
        # 低2: path / query に @ を含む正常 URL は表示する
        ("scan_start", "http://example.test/users/@alice", False, "http://example.test/users/@alice"),
        ("scan_start", "https://example.test/p?email=a@b.example", False, "https://example.test/p?email=a@b.example"),
        ("scan_start", "http://127.0.0.1:8000/users/@alice?email=a@b.example", False, "http://127.0.0.1:8000/users/@alice?email=a@b.example"),
        ("schedule_add", "https://user:pass (12h)", True, AUDIT_DETAIL_HIDDEN),
        ("scan_start", "javascript:alert(1)", True, AUDIT_DETAIL_HIDDEN),
        # 秘密名ファイル・未知アクション・制御文字
        ("upload", "api_secret_key.pem", True, AUDIT_DETAIL_HIDDEN),
        ("unknown_legacy_action", "secret=CANARY", True, AUDIT_DETAIL_HIDDEN),
        ("scan_abort", "bad\nid", True, AUDIT_DETAIL_HIDDEN),
    ],
)
def test_audit_detail_sanitization_cases(action: str, raw: str, expect_suppressed: bool, expect_sub: str):
    """純粋関数 sanitize_audit_detail の許可/抑止（300字・不正URL・L6・秘密名・未知操作）と L7 IP 検証。"""
    detail, suppressed = sanitize_audit_detail(action, raw)
    assert suppressed is expect_suppressed
    assert expect_sub in detail
    for leak in ("SEC123", "CANARY", "user:pass", "api_secret_key", "Secret@"):
        assert leak not in detail

    entry = sanitize_audit_entry({"ts": "2026-12-25T12:00:00", "ip": "127.0.0.1", "action": action, "detail": raw})
    assert entry["detail_suppressed"] is expect_suppressed
    assert entry["ip"] == "127.0.0.1"
    bad_ip = sanitize_audit_entry({"ts": "2026-12-25T12:00:00", "ip": "192.168.1.1<script>, 10.0.0.1", "action": action, "detail": raw})
    assert bad_ip["ip"] == ""


def test_audit_write_read_roundtrip_all_actions(tmp_path: Path, monkeypatch):
    """M1/L9: 全 24 action を実際の呼び出し書式で _audit → read_audit 往復し、非抑止かつ秘密非漏えいを確認。"""
    monkeypatch.setattr("wscan.monitor.OUTPUT_BASE", tmp_path)
    srv = MonitorServer()
    cases = {
        "scan_start": ("https://u:pw@ex.test/p?token=SEC_A&ok=1", "token=<redacted>&ok=1"),
        "scan_abort": ("20261225_120000", "20261225_120000"),
        "scan_delete": ("20261225_120001", "20261225_120001"),
        "scans_prune": ("3 件", "3 件"),
        "workspace_stop": ("20261225_120002", "20261225_120002"),
        "schedule_add": ("https://u:pw@ex.test/s?token=SEC_B (24.0h)", "token=<redacted> (24.0h)"),
        "schedule_toggle": ("https://ex.test/s?token=SEC_C enabled=True", "token=<redacted> enabled=True"),
        "schedule_delete": ("sched_01", "sched_01"),
        "upload": ("rules_v1.txt", "rules_v1.txt"),
        "settings_update": ("webhook_set=True enabled=True", "webhook_set=True enabled=True"),
        "retention_update": ("days=30 scans=50 bytes=1000 ws_q=256 hist=1000", "days=30"),
        "oob_settings_update": ("host=imap.example.test password_set=True", "host=imap.example.test password_set=True"),
        "oob_settings_delete": ("cleared=true", "cleared=true"),
        "oob_settings_test": ("host=imap.example.test ok=True", "host=imap.example.test ok=True"),
        "mfa_email_settings_update": ("password_set=True", "password_set=True"),
        "mfa_email_settings_delete": ("cleared=true", "cleared=true"),
        "mfa_email_settings_test": ("ok=True", "ok=True"),
        "server_settings_update": ("keys=ws_queue_limit", "keys=ws_queue_limit"),
        "server_settings_delete": ("keys=ws_queue_limit", "keys=ws_queue_limit"),
        "server_intel_test": ("service=osv result=success", "service=osv result=success"),
        "llm_connection_create": ("id=conn_1", "id=conn_1"),
        "llm_connection_update": ("id=conn_1", "id=conn_1"),
        "llm_connection_delete": ("id=conn_1", "id=conn_1"),
        "llm_connection_duplicate": ("id=conn_2", "id=conn_2"),
        "llm_connection_secret_delete": ("id=conn_1", "id=conn_1"),
        "llm_connection_test": ("provider=ollama destination=http://127.0.0.1:11434/api/tags allowed=True reason=local", "provider=ollama"),
        "llm_models_fetch": ("provider=ollama destination=http://127.0.0.1:11434/api/tags allowed=True reason=local", "provider=ollama"),
        "llm_infer_test": ("id=conn_1 allowed=True", "id=conn_1"),
        "llm_roles_update": ("rev=1", "rev=1"),
        "llm_limits_update": ("rev=1", "rev=1"),
        "llm_capabilities_update": ("id=conn_1 rev=1", "id=conn_1 rev=1"),
        "context_chat_create": ("conv_1 scan=20261225_120000", "conv_1 scan=20261225_120000"),
        "context_chat_turn": ("conv_1 status=completed items=2", "conv_1 status=completed items=2"),
        "context_chat_delete": ("conv_1", "conv_1"),
        "test_values_save": ("revision=2 rules=3 profiles=1", "revision=2 rules=3 profiles=1"),
        "test_values_reset": ("revision=3 rules=3 profiles=1", "revision=3 rules=3 profiles=1"),
        "test_values_import": ("revision=4 rules=5 profiles=2", "revision=4 rules=5 profiles=2"),
        "payload_catalog_save": ("old_rev=0 new_rev=1 entries=2 sets=1 result=ok", "old_rev=0 new_rev=1"),
        "payload_catalog_import": (
            "old_rev=1 new_rev=2 entries=3 sets=1 format=json mode=replace recovered=False result=ok",
            "format=json mode=replace",
        ),
        "payload_catalog_restore": ("old_rev=2 new_rev=3 restored_from=1 entries=2 sets=1 result=ok", "restored_from=1"),
        "payload_catalog_reject": ("op=save rev=1 reason=revision_conflict result=rejected", "reason=revision_conflict"),
        "execution_command": ("20261225_120000 cancel control-1", "20261225_120000 cancel control-1"),
    }
    assert set(cases) == AUDIT_DETAIL_ACTIONS
    for act, (raw_detail, _) in cases.items():
        srv._audit(act, "127.0.0.1", raw_detail)
    # password=生の秘密 は引き続き必ず伏せることも確認
    srv._audit("scan_start", "127.0.0.1", "https://ex.test/login?password=REAL_SECRET_PW")
    rows = {r["action"]: r for r in srv.read_audit(50) if "login" not in r["detail"]}
    for act, (_, expected_sub) in cases.items():
        assert rows[act]["detail_suppressed"] is False, (act, rows[act])
        assert expected_sub in rows[act]["detail"], (act, rows[act])
    raw_file = (tmp_path / "management_audit.jsonl").read_text(encoding="utf-8")
    for leak in ("SEC_A", "SEC_B", "SEC_C", "REAL_SECRET_PW"):
        assert leak not in raw_file


def test_all_monitor_audit_actions_are_registered_in_allowlist():
    """コード内の全 MonitorServer._audit 呼び出し action が AUDIT_DETAIL_ACTIONS に含まれることを AST で固定する。"""
    found_actions: set[str] = set()
    for py_path in sorted((ROOT / "wscan").glob("*.py")):
        if py_path.name == "exploration_workers.py":
            continue  # ExplorationWorkerPool._audit は別クラス（management_audit.jsonl ではない）
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "_audit":
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    found_actions.add(node.args[0].value)
                elif py_path.name == "server_settings_api.py":
                    # store(request, ..., action, keys) 経由の定数アクションを抽出
                    for sub in ast.walk(tree):
                        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "store":
                            if len(sub.args) >= 3 and isinstance(sub.args[2], ast.Constant) and isinstance(sub.args[2].value, str):
                                found_actions.add(sub.args[2].value)
                else:
                    pytest.fail(f"Non-literal _audit action in {py_path.name}:{node.lineno}")

    assert found_actions, "No _audit calls found"
    missing = found_actions - AUDIT_DETAIL_ACTIONS
    assert not missing, f"_audit actions missing from AUDIT_DETAIL_ACTIONS: {sorted(missing)}"


def test_audit_api_enforces_auth_boundary_and_redacts_legacy_file(tmp_path: Path, monkeypatch):
    """認証トークン設定時は 401 を返し、認証済みでも旧保存ファイルの秘密を出さない。"""
    monkeypatch.setattr("wscan.monitor.OUTPUT_BASE", tmp_path)
    (tmp_path / "management_audit.jsonl").write_text(
        "\n".join(json.dumps(x) for x in [
            {"ts": "2026-12-25T10:00:00", "ip": "127.0.0.1", "action": "scan_start", "detail": "https://user:pass"},
            {"ts": "2026-12-25T10:01:00", "ip": "127.0.0.1", "action": "scan_start", "detail": "https://u:pw@ex.test/?token=OLD_SECRET"},
        ]) + "\n",
        encoding="utf-8",
    )
    client = TestClient(MonitorServer(auth_token="tok-audit-check").app)
    assert client.get("/api/v1/audit").status_code == 401

    res = client.get("/api/v1/audit", headers={"Authorization": "Bearer tok-audit-check"})
    assert res.status_code == 200
    rows = res.json()["audit"]
    assert len(rows) == 2
    assert rows[0]["detail_suppressed"] is False and "token=<redacted>" in rows[0]["detail"]
    assert rows[1]["detail_suppressed"] is True and rows[1]["detail"] == AUDIT_DETAIL_HIDDEN
    assert "OLD_SECRET" not in res.text and "user:pass" not in res.text


def _seed_scan(
    base_dir: Path,
    scan_id: str,
    traffic_count: int = 0,
    *,
    findings=None,
    visited_urls=None,
    target: str = "http://127.0.0.1:8000",
    write_config: bool = False,
) -> Path:
    d = base_dir / scan_id
    d.mkdir(parents=True, exist_ok=True)
    ev: dict[str, object] = {"status": "done", "target": target, "findings": findings or []}
    if visited_urls is not None:
        ev["visited_urls"] = list(visited_urls)
    (d / "evidence.json").write_text(json.dumps(ev), encoding="utf-8")
    if write_config:
        (d / "scan_config.json").write_text(json.dumps({"config": {"url": target}}), encoding="utf-8")
    if traffic_count:
        _seed_traffic_file(d / "http_requests.jsonl", traffic_count)
    return d


def _wait_held(page, held: list) -> None:
    for _ in range(50):
        if held:
            return
        page.wait_for_timeout(20)
    assert held, "Expected traffic route to be intercepted"


def _release_held(held: list) -> None:
    try:
        held[0].continue_()
    except Exception:
        pass


# ── 3. Headless E2E（1000/10000件到達・検索・追記・切替競合・差分・監査・Findings同期） ──

@pytest.mark.parametrize("count", [1000, 10000])
def test_e2e_traffic_large_scale_reach_last_search_and_dom_cap(ui_harness: UIHarness, count: int):
    """1,000 件と 10,000 件で末尾要求への到達・全件検索・応答時間・DOM 行数上限（<=100）を検証する。"""
    require_browser()
    scan_id = f"scan_large_{count}"
    _seed_scan(ui_harness.output_dir, scan_id, count)
    last_id, last_marker = f"req_{count - 1:05d}", f"findme_{count - 1:05d}"

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        t0 = time.perf_counter()
        page.goto(f"{ui_harness.server_url}/app#/traffic?scan={scan_id}", wait_until="domcontentloaded")
        page.locator(".traffic-row").first.wait_for(state="visible")
        assert time.perf_counter() - t0 < 8.0 and page.locator(".traffic-row").count() <= 100
        badge = page.locator(".traffic-count-badge").inner_text()
        assert f"{count:,}" in badge and "1〜100" in badge

        t1 = time.perf_counter()
        page.locator('button[data-page-action="last"]').click()
        page.locator(f'tr[data-entry-id="{last_id}"]').wait_for(state="visible")
        assert time.perf_counter() - t1 < 5.0 and page.locator(".traffic-row").count() <= 100
        assert f"{count:,}" in page.locator(".traffic-count-badge").inner_text()

        t2 = time.perf_counter()
        page.locator(".traffic-search-input").fill(last_marker)
        page.locator(".traffic-search-input").press("Enter")
        page.wait_for_function(f"() => document.querySelectorAll('.traffic-row').length === 1 && !!document.querySelector('tr[data-entry-id=\"{last_id}\"]')")
        assert time.perf_counter() - t2 < 5.0 and "256 字" in page.locator(".traffic-count-badge").inner_text()

        page.locator(".traffic-search-input").fill(SECRET_QUERY)
        page.locator(".traffic-search-input").press("Enter")
        page.wait_for_function("() => document.querySelectorAll('.traffic-row').length === 0")
        assert SECRET_QUERY not in page.locator("#trafficSurface").inner_text()
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_e2e_traffic_live_append_race_and_url_state(ui_harness: UIHarness):
    """M4/L1/L2/L3: 追記重複なし・入力時進行中要求無効化・hash/入力/不正entry処理。"""
    require_browser()
    _seed_scan(ui_harness.output_dir, "scan_a_slow", 1000, target="http://127.0.0.1/scan_a_slow")
    _seed_scan(ui_harness.output_dir, "scan_b_fast", 3, target="http://127.0.0.1/scan_b_fast")

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        # L2: 許可文字外 entry は 400 利用不可にせず一覧を表示
        page.goto(f"{ui_harness.server_url}/app#/traffic?scan=scan_b_fast&entry=obs%2F1", wait_until="domcontentloaded")
        page.wait_for_function("() => document.querySelectorAll('.traffic-row').length === 3")
        assert page.locator(".traffic-unavailable-box").count() == 0

        # L1/L3/低3: 不在 entry=nope 同期・ページ移動 hash 更新・空入力維持・不正ページ番号 -3 丸め戻し
        page.goto(f"{ui_harness.server_url}/app#/traffic?scan=scan_a_slow&entry=nope", wait_until="domcontentloaded")
        page.locator('tr[data-entry-id="req_00000"]').wait_for(state="visible")
        assert "entry=req_00000" in page.evaluate("() => location.hash")
        page.locator('button[data-page-action="next"]').click()
        page.locator('tr[data-entry-id="req_00100"]').wait_for(state="visible")
        assert "entry=req_00100" in page.evaluate("() => location.hash")
        # 低3: 空欄のまま「移動」しても 1 ページ目へ飛ばず現在ページ（2）を維持
        page.locator(".traffic-page-input").fill("")
        page.locator('button[data-page-action="jump"]').click()
        assert page.locator(".traffic-page-input").input_value() == "2"
        assert page.locator('tr[data-entry-id="req_00100"]').is_visible()
        page.locator(".traffic-page-input").fill("-3")
        page.locator('button[data-page-action="jump"]').click()
        page.locator('tr[data-entry-id="req_00000"]').wait_for(state="visible")
        assert page.locator(".traffic-page-input").input_value() == "1"

        # 実行中追記: 1000 -> 1025 件で重複・欠落なし
        _seed_traffic_file(ui_harness.output_dir / "scan_a_slow" / "http_requests.jsonl", 25, start=1000, append=True)
        page.locator('button[data-page-action="last"]').click()
        page.locator('tr[data-entry-id="req_00999"]').wait_for(state="visible")
        page.locator('button[data-page-action="next"]').click()
        page.locator('tr[data-entry-id="req_01024"]').wait_for(state="visible")
        row_ids = page.locator(".traffic-row").evaluate_all("els => els.map(e => e.dataset.entryId)")
        assert len(row_ids) == 25 and len(set(row_ids)) == 25 and row_ids[0] == "req_01000" and row_ids[-1] == "req_01024"

        # M4/低1: 最終ページ→「前へ」応答待ちに検索欄へ入力→古い応答で上書きされず、フォーカスも入力欄に留まり打鍵が失われない
        held_prev: list = []
        hold_prev = lambda r: held_prev.append(r) if ("offset=900" in r.request.url and "q=" not in r.request.url and not held_prev) else r.continue_()
        page.route("**/api/v1/scans/*/traffic*", hold_prev)
        page.locator('button[data-page-action="prev"]').click()
        _wait_held(page, held_prev)
        search_box = page.locator(".traffic-search-input")
        search_box.focus()
        search_box.press_sequentially("/items/")
        _release_held(held_prev)
        search_box.press_sequentially("5")
        page.wait_for_function("() => document.querySelectorAll('.traffic-row').length === 100")
        assert search_box.input_value() == "/items/5"
        assert search_box.evaluate("el => el === document.activeElement"), "Focus must stay in search input after canceling page navigation"
        assert "1〜100 件を表示" in page.locator(".traffic-count-badge").inner_text()
        page.unroute("**/api/v1/scans/*/traffic*", hold_prev)
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_e2e_traffic_scan_switch_stale_response_guard(ui_harness: UIHarness):
    """M6: route を保存してすぐ戻り、別スキャンへ切替えた後に遅い応答を流しても混入しない。"""
    require_browser()
    _seed_scan(ui_harness.output_dir, "scan_a_slow", 20, target="http://127.0.0.1/scan_a_slow")
    _seed_scan(ui_harness.output_dir, "scan_b_fast", 3, target="http://127.0.0.1/scan_b_fast")

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        page.goto(f"{ui_harness.server_url}/app#/traffic?scan=scan_a_slow", wait_until="domcontentloaded")
        page.wait_for_function("() => document.querySelectorAll('.traffic-row').length === 20")
        held_a: list = []
        hold_a = lambda r: held_a.append(r) if ("scan_a_slow" in r.request.url and not held_a) else r.continue_()
        page.route("**/api/v1/scans/*/traffic*", hold_a)
        page.locator(".traffic-refresh-btn").click()
        _wait_held(page, held_a)
        page.locator(".traffic-scan-select").select_option("scan_b_fast")
        page.wait_for_function("() => document.querySelectorAll('.traffic-row').length === 3")
        _release_held(held_a)
        page.wait_for_timeout(250)
        assert page.locator(".traffic-row").count() == 3 and "全 3 件" in page.locator(".traffic-count-badge").inner_text()
        page.unroute("**/api/v1/scans/*/traffic*", hold_a)
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_e2e_findings_beyond_500_crosslink_and_filter_sync(ui_harness: UIHarness):
    """500 件超ログへの遷移・M3 query 違い明示・L5/低5 長大 URL 照合・絞り込み同期を検証する。"""
    require_browser()
    scan_id = "scan_find_sync"
    findings = [
        {"id": "f_low_1", "check_type": "xss", "severity": "low", "url": f"http://127.0.0.1:8000/items/949?token={SECRET_QUERY}&item=tag_00949", "field_name": "q", "method": "GET", "verification_state": "reproduced"},
        {"id": "f_crit_1", "check_type": "sqli", "severity": "critical", "url": "http://127.0.0.1:8000/items/10?item=other_q", "field_name": "id", "method": "POST", "verification_state": "reproduced"},
        {"id": "f_long_1", "check_type": "sqli", "severity": "high", "url": "http://127.0.0.1:8000/items/10?payload=" + ("A" * 2100), "field_name": "payload", "method": "POST", "verification_state": "reproduced"},
        {"id": "f_long_path", "check_type": "xss", "severity": "medium", "url": "http://127.0.0.1:8000/" + ("p" * 2100), "field_name": "path", "method": "GET", "verification_state": "reproduced"},
    ]
    _seed_scan(ui_harness.output_dir, scan_id, 1000, findings=findings)

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding=f_low_1", wait_until="domcontentloaded")
        traffic_link = page.locator("#findingsDetailContent [data-cross-link='traffic'] a.findings-cross-link")
        traffic_link.wait_for(state="visible")
        assert traffic_link.get_attribute("href") == f"#/traffic?scan={scan_id}&entry=req_00949"
        assert page.locator("#findingsDetailContent [data-cross-link='traffic'] .findings-cross-link-note").count() == 0
        traffic_link.click()
        page.locator('tr[data-entry-id="req_00949"].active').wait_for(state="visible")

        for fid in ("f_crit_1", "f_long_1"):
            page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding={fid}", wait_until="domcontentloaded")
            note = page.locator("#findingsDetailContent [data-cross-link='traffic'] .findings-cross-link-note")
            note.wait_for(state="visible")
            assert "URL の query が異なる通信" in note.inner_text()

        # 低5: query を除いても 2,048 字を超える URL は長さ上限の理由を出す
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding=f_long_path", wait_until="domcontentloaded")
        reason = page.locator("#findingsDetailContent [data-cross-link='traffic'] .findings-cross-link-reason")
        reason.wait_for(state="visible")
        assert "2,048" in reason.inner_text() and "長すぎる" in reason.inner_text()

        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding=f_low_1", wait_until="domcontentloaded")
        page.locator("#findingsListContent .findings-list-card.active").wait_for(state="visible")
        page.locator("#filterSeverity").select_option("critical")
        banner = page.locator(".findings-filtered-out-banner")
        banner.wait_for(state="visible")
        assert "絞り込みの対象外" in banner.inner_text() and page.locator("#findingsListContent .findings-list-card.active").count() == 0
        h = page.evaluate("() => location.hash")
        assert "finding=f_low_1" in h and "severity=critical" in h
        page.locator(".findings-clear-selection-btn").click()
        page.locator("#findingsDetailEmpty").wait_for(state="visible")
        assert "finding=" not in page.evaluate("() => location.hash")
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


@pytest.mark.parametrize("param_name", ["q", "key", "session", "sid", "auth", "api-key", "token", "password"])
def test_e2e_findings_traffic_match_url_exact_vs_base_only_and_secret_safety(ui_harness: UIHarness, param_name: str):
    """N1: サーバー計算の traffic_match_url で照合し、完全一致に注記が出ず、query 違いのみ注記し、秘密値が漏れない。"""
    require_browser()
    scan_id = f"scan_n1_{param_name.replace('-', '_')}"
    secret_val = f"SECRET_N1_{param_name.upper().replace('-', '_')}_9911"
    exact_url = f"http://127.0.0.1:8000/search?{param_name}={secret_val}"
    # 既存 evidence.json 互換: traffic_match_url 未保存でも応答生成時にサーバーが計算する
    findings = [
        {"id": "f_exact", "check_type": "xss", "severity": "high", "url": exact_url, "field_name": param_name, "method": "GET", "verification_state": "reproduced"},
        {"id": "f_base", "check_type": "xss", "severity": "medium", "url": "http://127.0.0.1:8000/search?only_missing=1", "field_name": "only_missing", "method": "GET", "verification_state": "reproduced"},
    ]
    d = _seed_scan(ui_harness.output_dir, scan_id, findings=findings)
    recs = [{"id": "req_exact_00", "method": "GET", "status": 200, "ts": 1700000000.0, "url": exact_url}]
    for i in range(1, 66):
        recs.append({"id": f"req_other_{i:02d}", "method": "GET", "status": 200, "ts": 1700000000.0 + i, "url": f"http://127.0.0.1:8000/search?other={i}"})
    (d / "http_requests.jsonl").write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")

    is_secret_param = param_name != "q"
    seen_req_urls: list[str] = []
    seen_traffic_resp_texts: list[str] = []
    seen_findings_payloads: list[dict] = []

    def _on_resp(resp):
        if f"/api/v1/scans/{scan_id}/traffic" in resp.url:
            seen_traffic_resp_texts.append(resp.text())
        elif f"/api/v1/scans/{scan_id}/findings" in resp.url:
            seen_findings_payloads.append(resp.json())

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    page.on("request", lambda req: seen_req_urls.append(req.url))
    page.on("response", _on_resp)
    try:
        # 1. 完全一致 1 件 + query 違い 65 件: 完全一致へリンクし、注記が出ない
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding=f_exact", wait_until="domcontentloaded")
        link = page.locator("#findingsDetailContent [data-cross-link='traffic'] a.findings-cross-link")
        link.wait_for(state="visible")
        assert link.get_attribute("href") == f"#/traffic?scan={scan_id}&entry=req_exact_00"
        assert page.locator("#findingsDetailContent [data-cross-link='traffic'] .findings-cross-link-note").count() == 0
        # リクエスト詳細・クロールグラフボタンも traffic_match_url を使う
        req_btn = page.locator("#findingsDetailContent a.findings-action-btn[href*='#/traffic']")
        req_href = req_btn.get_attribute("href") or ""
        crawl_btn = page.locator("#findingsDetailContent a.findings-action-btn[href*='#/crawl']")
        crawl_href = crawl_btn.get_attribute("href") or ""
        if is_secret_param:
            assert secret_val not in req_href
            assert secret_val not in crawl_href
            assert secret_val not in page.locator("#findingsSurface").inner_text()
            assert all(secret_val not in u for u in seen_req_urls)
            assert all(secret_val not in body for body in seen_traffic_resp_texts)
            assert seen_findings_payloads
            assert all(
                secret_val not in str(f.get("traffic_match_url") or "")
                for payload in seen_findings_payloads
                for f in payload.get("findings", [])
            )
        else:
            assert f"{param_name}%3D{secret_val}" in req_href

        # 2. query 違いしかない Finding: 最新行へリンクし「URL の query が異なる通信」が出る
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding=f_base", wait_until="domcontentloaded")
        link2 = page.locator("#findingsDetailContent [data-cross-link='traffic'] a.findings-cross-link")
        link2.wait_for(state="visible")
        assert link2.get_attribute("href") == f"#/traffic?scan={scan_id}&entry=req_other_65"
        note = page.locator("#findingsDetailContent [data-cross-link='traffic'] .findings-cross-link-note")
        note.wait_for(state="visible")
        assert "URL の query が異なる通信" in note.inner_text()
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


@pytest.mark.parametrize(
    ("case_id", "raw_url", "field_name", "secret_val"),
    [
        ("normal", "http://127.0.0.1:8000/secret-case?q=NORMAL_100", "q", ""),
        ("token", "http://127.0.0.1:8000/secret-case?token=TOK_SECRET_101", "token", "TOK_SECRET_101"),
        ("password", "http://127.0.0.1:8000/secret-case?password=PWD_SECRET_202", "password", "PWD_SECRET_202"),
        ("csrf_q", "http://127.0.0.1:8000/secret-case?csrf_token=CSRF_SECRET_303&q=PAY_303", "q", "CSRF_SECRET_303"),
        ("userinfo", "http://alice:PW_SECRET_404@127.0.0.1:8000/secret-case?q=PAY_404", "q", "PW_SECRET_404"),
    ],
)
def test_e2e_findings_secret_urls_chat_attach_browser_traffic_count_and_crawl_node(
    ui_harness: UIHarness, case_id: str, raw_url: str, field_name: str, secret_val: str
):
    """通常および秘密値を含む Finding URL で添付・ブラウザ・Traffic/Crawl からの Findings 遷移が正しく動く。"""
    require_browser()
    scan_id = f"scan_secret_flow_{case_id}"
    decoy_url = "http://127.0.0.1:8000/secret-case?decoy=1"
    # 実製品と同じ id なしの Finding を使う（getFindingId と canonical_finding_id の一致を検証）
    findings = [
        {
            "check_type": "xss",
            "severity": "high",
            "url": raw_url,
            "field_name": field_name,
            "method": "GET",
            "payload": "PAY",
            "evidence_type": "reflected",
            "evidence": "reflected payload",
            "verification_state": "reproduced",
        },
        {
            "check_type": "sqli",
            "severity": "low",
            "url": "http://127.0.0.1:8000/unrelated-page?z=9",
            "field_name": "z",
            "method": "GET",
            "payload": "1",
            "evidence_type": "error",
            "evidence": "sql error",
            "verification_state": "reproduced",
        },
    ]
    d = _seed_scan(
        ui_harness.output_dir,
        scan_id,
        findings=findings,
        visited_urls=[decoy_url, raw_url],
    )
    recs = [
        {"id": "req_case_01", "method": "GET", "status": 200, "ts": 1700000010.0, "url": raw_url},
    ]
    (d / "http_requests.jsonl").write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    expected_node_id = generate_node_id("page", raw_url)

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        # 1. Findings で対象を選択
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}", wait_until="domcontentloaded")
        card = page.locator("#findingsListContent .findings-list-card", has_text="XSS").first
        card.wait_for(state="visible")
        card.click()

        # 2. 「ブラウザで開く」は userinfo のみ除去し、それ以外の整った URL は元の URL であること
        open_btn = page.locator("#findingsDetailContent a.findings-action-btn[target='_blank']")
        open_btn.wait_for(state="visible")
        expected_open_href = (
            "http://127.0.0.1:8000/secret-case?q=PAY_404" if case_id == "userinfo" else raw_url
        )
        assert open_btn.get_attribute("href") == expected_open_href

        # 3. Crawl への深リンクが正しい node を指すこと（decoy ノードではなく一致ノード）
        crawl_cross = page.locator("#findingsDetailContent [data-cross-link='crawl'] a.findings-cross-link")
        crawl_cross.wait_for(state="visible")
        assert crawl_cross.get_attribute("href") == f"#/crawl?scan={scan_id}&node={expected_node_id}"
        crawl_action = page.locator("#findingsDetailContent a.findings-action-btn[href*='#/crawl']")
        if secret_val:
            assert secret_val not in (crawl_action.get_attribute("href") or "")

        # 4. チャットへの添付が解決すること（missing にならない）
        attach_btn = page.locator("#findingsDetailContent .ctx-attach-btn")
        attach_btn.wait_for(state="visible")
        with page.expect_response(
            lambda r: "/api/v1/context-chat/conversations/" in r.url and r.url.endswith("/context") and r.request.method == "PUT"
        ) as resp_info:
            attach_btn.click()
        attach_resp = resp_info.value
        assert attach_resp.status == 200
        resolved = attach_resp.json()["resolved_context"]
        finding_items = [it for it in resolved["items"] if it["kind"] == "finding"]
        assert len(finding_items) == 1
        assert finding_items[0]["missing"] is False
        assert finding_items[0]["freshness"] != "missing"
        ev_id = finding_items[0]["evidence_id"]
        assert ev_id.startswith("ev:finding:")
        chip = page.locator(".ctx-chat-chip", has_text=ev_id)
        chip.wait_for(state="visible")
        assert "ctx-chip-missing" not in (chip.get_attribute("class") or "")
        page.locator("#ctxChatCloseBtn").click()
        page.locator("#contextChatPanel").wait_for(state="hidden")

        # 5. Traffic の行の「Findings (1 件)」を実際に押し、自分の Finding が一覧に出ること
        page.goto(f"{ui_harness.server_url}/app#/traffic?scan={scan_id}&entry=req_case_01", wait_until="domcontentloaded")
        page.locator('tr[data-entry-id="req_case_01"].active').wait_for(state="visible")
        findings_link = page.locator("#trafficSurface a.traffic-cross-link:has-text('Findings')")
        findings_link.wait_for(state="visible")
        page.wait_for_function(
            "() => [...document.querySelectorAll('#trafficSurface a.traffic-cross-link')]"
            ".some((a) => (a.textContent || '').includes('Findings (1 件)'))"
        )
        assert "Findings (1 件)" in findings_link.inner_text()
        with page.expect_response(lambda r: f"/api/v1/scans/{scan_id}/findings" in r.url and r.status == 200):
            findings_link.click()
        page.wait_for_function(
            "() => location.hash.startsWith('#/findings') && location.hash.includes('url=')"
            " && !document.getElementById('findingsSurface')?.hidden"
            " && !!document.querySelector('#findingsListContent .findings-list-card, #findingsListContent .findings-empty-state')"
        )
        cards_after_traffic = page.locator("#findingsListContent .findings-list-card")
        assert cards_after_traffic.count() == 1
        assert "XSS" in cards_after_traffic.first.inner_text()

        # 6. Crawl の node から Findings へ移る場合も自分の Finding が一覧に出ること（token / password / csrf）
        if case_id in ("token", "password", "csrf_q"):
            page.goto(f"{ui_harness.server_url}/app#/crawl?scan={scan_id}&node={expected_node_id}", wait_until="domcontentloaded")
            crawl_to_findings = page.locator("a.crawl-findings-deep-link")
            crawl_to_findings.wait_for(state="visible")
            with page.expect_response(lambda r: f"/api/v1/scans/{scan_id}/findings" in r.url and r.status == 200):
                crawl_to_findings.click()
            page.wait_for_function(
                "() => location.hash.startsWith('#/findings') && location.hash.includes('url=')"
                " && !document.getElementById('findingsSurface')?.hidden"
                " && !!document.querySelector('#findingsListContent .findings-list-card, #findingsListContent .findings-empty-state')"
            )
            cards_after_crawl = page.locator("#findingsListContent .findings-list-card")
            assert cards_after_crawl.count() == 1
            assert "XSS" in cards_after_crawl.first.inner_text()

        # filterFindings の空 URL・traffic_match_url なし・URL末尾+空白+field名検索の挙動を併せて確認
        if case_id == "normal":
            edge = page.evaluate("""() => {
                const fm = window.VulixFindingsModule;
                const emptyRes = fm.filterFindings([{ check_type: 'xss', url: '' }], { url: 'http://127.0.0.1:8000/a' });
                const noMatchRes = fm.filterFindings([{ check_type: 'xss', url: 'http://127.0.0.1:8000/other' }], { url: 'http://127.0.0.1:8000/a' });
                const urlFieldWithout = fm.filterFindings([{ check_type: 'xss', url: 'http://127.0.0.1:8000/a', field_name: 'q' }], { search: '/a q' });
                const urlFieldWith = fm.filterFindings([{ check_type: 'xss', url: 'http://127.0.0.1:8000/a?token=raw_1', traffic_match_url: 'http://127.0.0.1:8000/a?token=<redacted>', field_name: 'q' }], { search: 'token=raw_1 q' });
                return {
                    emptyLen: emptyRes.length,
                    noMatchLen: noMatchRes.length,
                    urlFieldWithoutLen: urlFieldWithout.length,
                    urlFieldWithLen: urlFieldWith.length,
                };
            }""")
            assert edge == {"emptyLen": 1, "noMatchLen": 0, "urlFieldWithoutLen": 1, "urlFieldWithLen": 1}
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_e2e_history_diff_dialog_and_audit_safe_details(ui_harness: UIHarness):
    """履歴差分ダイアログ（showModal・Tab/Shift+Tab閉じ込め・Escape復帰・0件・404）と監査詳細・401表示。"""
    require_browser()
    _seed_scan(ui_harness.output_dir, "20261225_100000", write_config=True)
    _seed_scan(ui_harness.output_dir, "20261225_110000", write_config=True)
    (ui_harness.output_dir / "management_audit.jsonl").write_text(
        "\n".join(json.dumps(x) for x in [
            {"ts": "2026-12-25T10:00:00", "ip": "127.0.0.1", "action": "scan_start", "detail": "https://u:pw@example.test/?token=CANARY_AUDIT"},
            {"ts": "2026-12-25T10:01:00", "ip": "127.0.0.1", "action": "scan_start", "detail": "https://user:pass"},
            {"ts": "2026-12-25T10:02:00", "ip": "127.0.0.1", "action": "scan_start", "detail": "https://example.test/" + "a" * 280},
            {"ts": "2026-12-25T10:03:00", "ip": "127.0.0.1", "action": "unknown_op", "detail": "secret=CANARY_UNKNOWN"},
        ]) + "\n",
        encoding="utf-8",
    )

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        page.goto(f"{ui_harness.server_url}/app#/history", wait_until="domcontentloaded")
        diff_btns = page.locator("#summarySurface button:has-text('差分')")
        diff_btns.first.wait_for(state="visible")
        diff_btns.nth(0).click()
        dlg = page.locator("dialog.diff-dialog[open]")
        dlg.wait_for(state="visible")
        page.locator(".diff-dialog-empty").wait_for(state="visible")
        assert "差分はありません" in dlg.inner_text()
        for key in ("Tab", "Tab", "Tab", "Shift+Tab", "Shift+Tab"):
            page.keyboard.press(key)
            assert page.evaluate("() => !!document.activeElement?.closest('dialog.diff-dialog')"), f"Focus escaped on {key}"
        page.keyboard.press("Escape")
        dlg.wait_for(state="hidden")
        assert page.evaluate("() => document.activeElement?.textContent === '差分'")

        diff_btns.nth(1).click()
        dlg.wait_for(state="visible")
        err = dlg.locator('[role="alert"]')
        err.wait_for(state="visible")
        assert "見つかりません" in err.inner_text()
        dlg.locator(".ui-dialog-header button").click()
        dlg.wait_for(state="hidden")

        page.goto(f"{ui_harness.server_url}/app#/audit", wait_until="domcontentloaded")
        page.locator("#summarySurface tbody tr").first.wait_for(state="visible")
        audit_text = page.locator("#summarySurface").inner_text()
        assert "https://<redacted>@example.test/?token=<redacted>" in audit_text and AUDIT_DETAIL_HIDDEN in audit_text
        for leak in ("CANARY_AUDIT", "CANARY_UNKNOWN", "user:pass"):
            assert leak not in audit_text

        page.route("**/api/v1/audit", lambda r: r.fulfill(status=401, content_type="application/json", body='{"error":"auth"}'))
        page.locator("#summarySurface button:has-text('更新')").click()
        auth_alert = page.locator("#summarySurface [role='alert']")
        auth_alert.wait_for(state="visible")
        assert "401" in auth_alert.inner_text()
        page.unroute("**/api/v1/audit")
        unexpected = [e for e in ui_harness.get_errors(page) if "status of 404" not in e and "status of 401" not in e]
        assert not unexpected, f"Unexpected page errors: {unexpected}"
    finally:
        page.close()


_LINK_SECRET_KEYS = (
    "key", "api-key", "access_key", "access-key", "auth_key", "session", "sid",
    "sessid", "jsessionid", "phpsessid", "auth", "authentication", "authorization",
    "jwt", "bearer", "sig", "signature", "otp", "ticket", "cookie",
    "credential", "credentials", "samlresponse", "token", "password",
)


def test_link_sensitive_key_regex_sync_and_traffic_match_url_edge_cases():
    """画面 3 モジュールの SENSITIVE_KEY_REGEX とサーバー規則の一致、および URL 伏せ字の境界挙動を検証する。"""
    js_pat_re = re.compile(r"const SENSITIVE_KEY_REGEX = /(.+)/i;")
    for rel in ("templates/ui/findings-module.js", "templates/ui/traffic-module.js", "templates/ui/crawl-module.js"):
        m = js_pat_re.search((ROOT / rel).read_text(encoding="utf-8"))
        assert m, f"SENSITIVE_KEY_REGEX missing in {rel}"
        assert m.group(1) == _RE_LINK_SENSITIVE_KEY.pattern, f"Regex drift in {rel}"

    for name in _LINK_SECRET_KEYS:
        assert _RE_LINK_SENSITIVE_KEY.search(name), name
    for safe in ("q", "page", "keyword", "author", "signal", "sidebar", "sessions"):
        assert not _RE_LINK_SENSITIVE_KEY.search(safe), safe

    # url_scope.redact_url 自体は変更していないことを確認
    assert "session=RAW_KEEP" in url_scope.redact_url("http://127.0.0.1:8000/p?session=RAW_KEEP")

    # サーバーと画面 3 モジュールで同じ入力表を通し、4 つすべて完全一致・冪等であることを検証する
    cases = [
        (
            "http://h/a;jsessionid=V/sub;phpsessid=V2?q=1&session=V",
            "http://h/a;jsessionid=<redacted>/sub;phpsessid=<redacted>?q=1&session=<redacted>",
        ),
        (
            "http://h/a?x=1#/r?session=V",
            "http://h/a?x=1#/r?session=<redacted>",
        ),
        (
            "http://h/a;jsessionid=V?q=1",
            "http://h/a;jsessionid=<redacted>?q=1",
        ),
        (
            "http://h/a;jsessionid=V;keep=K1/sub;sid=S2?q=1",
            "http://h/a;jsessionid=<redacted>;keep=K1/sub;sid=<redacted>?q=1",
        ),
        (
            "http://127.0.0.1:8000/p?session=S1;q=Safe;sig=G1=#ticket=T1;ok=V1",
            "http://127.0.0.1:8000/p?session=<redacted>;q=Safe;sig=<redacted>#ticket=<redacted>;ok=V1",
        ),
        (
            "http://h/p?q=a/b?c=1&session=x/y?z=2&keep=ok",
            "http://h/p?q=a/b?c=1&session=<redacted>&keep=ok",
        ),
        (
            "http://127.0.0.1:8000/p?api%2Dkey=S1&%73%65%73%73%69%6f%6e=S2&q=Safe",
            "http://127.0.0.1:8000/p?api%2Dkey=<redacted>&%73%65%73%73%69%6f%6e=<redacted>&q=Safe",
        ),
        (
            "http://127.0.0.1:8000/p?SESSION=AbC123&Keep=MiXeD&session=XyZ#jwt=JwT1&Note=KeepFrag",
            "http://127.0.0.1:8000/p?SESSION=<redacted>&Keep=MiXeD&session=<redacted>#jwt=<redacted>&Note=KeepFrag",
        ),
        (
            "http://127.0.0.1:8000/p?session=&q=Safe&key=",
            "http://127.0.0.1:8000/p?session=<redacted>&q=Safe&key=<redacted>",
        ),
        (
            "http://h/p#jwt=J1&Note=Keep",
            "http://h/p#jwt=<redacted>&Note=Keep",
        ),
        (
            "http://h/p#/r?jwt=V&keep=1",
            "http://h/p#/r?jwt=<redacted>&keep=1",
        ),
        (
            "http://alice:PW123@h/a;jsessionid=V?q=1",
            "http://h/a;jsessionid=<redacted>?q=1".replace("http://", "http://<redacted>@", 1),
        ),
        (
            "http://h/a;jsessionid=V/sub/?session=S1&q=1",
            "http://h/a;jsessionid=<redacted>/sub/?session=<redacted>&q=1",
        ),
        (
            "http://h/cb&token=SEKRET",
            "http://h/cb&token=<redacted>",
        ),
        (
            "http://h/b.c&cookie=SEKRET",
            "http://h/b.c&cookie=<redacted>",
        ),
        (
            "http://h/a;jsessionid=V&session=V2/sub?q=1",
            "http://h/a;jsessionid=<redacted>&session=<redacted>/sub?q=1",
        ),
        (
            "http://127.0.0.1:8000/r?next=http://user:pass@evil.example/",
            "http://127.0.0.1:8000/r?next=http://<redacted>@evil.example/",
        ),
    ]
    node_script = """
    const fm = require('./templates/ui/findings-module.js');
    const tm = require('./templates/ui/traffic-module.js');
    const cm = require('./templates/ui/crawl-module.js');
    const urls = JSON.parse(process.argv[1]);
    const out = urls.map((u) => {
      const f1 = fm.redactDisplayUrl(u), t1 = tm.redactDisplayUrl(u), c1 = cm.redactLinkUrl(u);
      return {
        f1, t1, c1,
        f2: fm.redactDisplayUrl(f1), t2: tm.redactDisplayUrl(t1), c2: cm.redactLinkUrl(c1),
      };
    });
    // Crawl ノード照合（生一致優先 + 伏せ字フォールバック）も同時に検証
    const nodes = [
      { id: 'page_decoy', url: 'http://127.0.0.1:8000/p?decoy=1' },
      { id: 'page_aaa', url: 'http://127.0.0.1:8000/p?session=AAA' },
      { id: 'page_bbb', url: 'http://127.0.0.1:8000/p?session=BBB' },
    ];
    const matchChecks = {
      crawlFindRedacted: cm.findCrawlNode(nodes, { url: 'http://127.0.0.1:8000/p?session=<redacted>' }).node?.id || null,
      crawlFindRawAgainstRedacted: cm.findCrawlNode(
        [{ id: 'page_decoy', url: 'http://127.0.0.1:8000/p?decoy=1' }, { id: 'page_red', url: 'http://127.0.0.1:8000/p?session=<redacted>' }],
        { url: 'http://127.0.0.1:8000/p?session=RAW_SECRET' },
      ).node?.id || null,
      crawlFindRawB: cm.findCrawlNode(nodes, { url: 'http://127.0.0.1:8000/p?session=BBB' }).node?.id || null,
      findingCrawlA: fm.resolveFindingCrossLinks(
        { url: 'http://127.0.0.1:8000/p?session=AAA', traffic_match_url: 'http://127.0.0.1:8000/p?session=<redacted>' },
        { scanId: 's1', crawl: { state: 'ok', nodes }, traffic: { state: 'ok', entries: [] } },
      ).crawl.href,
      findingCrawlB: fm.resolveFindingCrossLinks(
        { url: 'http://127.0.0.1:8000/p?session=BBB', traffic_match_url: 'http://127.0.0.1:8000/p?session=<redacted>' },
        { scanId: 's1', crawl: { state: 'ok', nodes }, traffic: { state: 'ok', entries: [] } },
      ).crawl.href,
      findingCrawlRedactedOnly: fm.resolveFindingCrossLinks(
        { url: 'http://127.0.0.1:8000/p?session=<redacted>', traffic_match_url: 'http://127.0.0.1:8000/p?session=<redacted>' },
        { scanId: 's1', crawl: { state: 'ok', nodes }, traffic: { state: 'ok', entries: [] } },
      ).crawl.href,
    };
    process.stdout.write(JSON.stringify({ out, matchChecks }));
    """
    proc = subprocess.run(
        ["node", "-e", node_script, json.dumps([raw for raw, _ in cases])],
        cwd=str(ROOT),
        check=True,
        capture_output=True,
        text=True,
    )
    payload = json.loads(proc.stdout)
    js_results = payload["out"]
    for (raw, expected), js_row in zip(cases, js_results):
        py1 = traffic_match_url(raw)
        py2 = traffic_match_url(py1)
        assert py1 == expected == py2, f"Server mismatch for {raw}: {py1}"
        assert js_row["f1"] == expected == js_row["f2"], f"Findings JS mismatch for {raw}: {js_row}"
        assert js_row["t1"] == expected == js_row["t2"], f"Traffic JS mismatch for {raw}: {js_row}"
        assert js_row["c1"] == expected == js_row["c2"], f"Crawl JS mismatch for {raw}: {js_row}"

    mc = payload["matchChecks"]
    assert mc["crawlFindRedacted"] == "page_aaa"
    assert mc["crawlFindRawAgainstRedacted"] == "page_red"
    assert mc["crawlFindRawB"] == "page_bbb"
    assert mc["findingCrawlA"] == "#/crawl?scan=s1&node=page_aaa"
    assert mc["findingCrawlB"] == "#/crawl?scan=s1&node=page_bbb"
    assert mc["findingCrawlRedactedOnly"] == "#/crawl?scan=s1&node=page_aaa"
    assert "AAA" not in mc["findingCrawlA"] and "BBB" not in mc["findingCrawlB"]


@pytest.mark.parametrize("kind", [*_LINK_SECRET_KEYS, "userinfo", "path_jsessionid", "frag_route_session", "path_amp_cookie", "nested_userinfo"])
def test_traffic_api_redacts_all_link_secret_keys_and_blocks_search_oracle(tmp_path: Path, kind: str):
    """正規表現が当たる全名称＋path ;/&＋fragment 内 ?session=＋userinfo/入れ子 userinfo が URL/API/検索から漏れない。"""
    secret = f"PRIV_{kind.upper().replace('-', '_')}_7711"
    if kind == "userinfo":
        raw_url = f"http://alice:{secret}@127.0.0.1:8000/ep?q=KeepOk"
    elif kind == "path_jsessionid":
        raw_url = f"http://127.0.0.1:8000/ep;jsessionid={secret}/sub?q=KeepOk"
    elif kind == "path_amp_cookie":
        raw_url = f"http://127.0.0.1:8000/b.c&cookie={secret}"
    elif kind == "frag_route_session":
        raw_url = f"http://127.0.0.1:8000/a?q=KeepOk#/r?session={secret}"
    elif kind == "nested_userinfo":
        raw_url = f"http://127.0.0.1:8000/r?next=http://user:{secret}@evil.example/&q=KeepOk"
    else:
        raw_url = f"http://127.0.0.1:8000/ep?{kind}={secret}&q=KeepOk#{kind}={secret}"

    matched = traffic_match_url(raw_url)
    assert secret not in matched
    if kind != "path_amp_cookie":
        assert "q=KeepOk" in matched

    scan_id = f"scan_lk_{kind.replace('-', '_')}"
    scan_dir = tmp_path / scan_id
    scan_dir.mkdir()
    rec = {
        "id": "req_lk_01",
        "method": "POST",
        "url": raw_url,
        "status": 302,
        "source": "scanner",
        "post_data": json.dumps({"key": "color", "session": "morning", "note": "public"}),
        "response_body": "ok_body",
        "observation": {"capture_status": {"state": "captured"}, "redirect_location": raw_url},
        "ts": 1700000100.0,
    }
    (scan_dir / "http_requests.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
    client = TestClient(MonitorServer(output_dir=scan_dir).app)

    full = client.get(f"/api/v1/scans/{scan_id}/traffic")
    assert full.status_code == 200 and secret not in full.text and full.json()["matched_total"] == 1
    # 本文の通常 JSON 値（"key": "color", "session": "morning"）は過剰に伏せない
    preview = full.json()["entries"][0]["post_data_preview"]
    assert '"key": "color"' in preview and '"session": "morning"' in preview

    for params in ({"q": secret}, {"url": secret}, {"url": raw_url, "url_match": "contains"}):
        r = client.get(f"/api/v1/scans/{scan_id}/traffic", params=params)
        assert r.status_code == 200 and r.json()["matched_total"] == 0 and secret not in r.text

    xl = client.get(f"/api/v1/scans/{scan_id}/traffic", params={"url": raw_url, "url_match": "crosslink"})
    assert xl.status_code == 200 and secret not in xl.text
    if kind not in ("userinfo", "path_jsessionid", "path_amp_cookie", "frag_route_session"):
        assert xl.json()["url_match_kind"] == "base_only"


def test_redirect_location_both_paths_and_performance_bounds():
    """redirect_location の 2 経路の伏せ字と、数 MB 本文＋10 万字 URL での処理時間上限を検証する。"""
    e_obs = project_traffic_entry({
        "id": "r_obs",
        "url": "http://127.0.0.1:8000/a",
        "status": 302,
        "observation": {
            "capture_status": {"state": "captured"},
            "redirect_location": "http://127.0.0.1:8000/next?session=REDIR_OBS_SECRET&q=1",
        },
    })
    assert e_obs["redirect_location"] == "http://127.0.0.1:8000/next?session=<redacted>&q=1"

    e_hdr = project_traffic_entry({
        "id": "r_hdr",
        "url": "http://127.0.0.1:8000/a",
        "status": 302,
        "response_headers": {"Location": "http://127.0.0.1:8000/next?session=REDIR_HDR_SECRET&q=1"},
    })
    assert e_hdr["redirect_location"] == "http://127.0.0.1:8000/next?session=<redacted>&q=1"

    # 数 MB 本文（JSON 数値配列・minify JS 風）と 10 万字の区切り文字連続 URL が短時間で終わること
    big_json = "[" + ",".join(str(i) for i in range(400_000)) + "]"
    big_js = "var a=1," + ",".join(f"x{i}=1" for i in range(200_000)) + ";"
    long_url = "http://127.0.0.1:8000/p;" + ("a=1;b=2&c=3,d=4;" * 6500) + "?q=1&session=END_SEC"
    assert len(big_json) > 2_000_000 and len(long_url) > 100_000

    t0 = time.perf_counter()
    res1 = project_traffic_entry({"id": "perf1", "method": "POST", "url": long_url, "status": 200, "post_data": big_json, "response_body": big_js})
    elapsed = time.perf_counter() - t0
    assert elapsed < 5.0, f"project_traffic_entry too slow: {elapsed:.3f}s"
    assert "END_SEC" not in res1["url"]

    # userinfo 伏せ字の単一 @ 等価性（固定シード無作為入力）と 10 万字 a: 繰り返しでの線形時間検証
    old_re = re.compile(r"\b(https?://)[^\s/?#@]+(?::[^\s/?#@]*)?@", re.IGNORECASE)
    rng = random.Random(20261225)
    alphabet = "ab:01/?# \t\n.-_%"
    for _ in range(5_000):
        scheme = rng.choice(("http://", "https://", "HTTP://", "xhttp://", ""))
        body = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 20)))
        if rng.random() < 0.5:
            body += "@" + "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))
        sample = rng.choice(("", "prefix ", "next=")) + scheme + body
        if "//" not in body:
            assert old_re.sub(r"\1<redacted>@", sample) == _redact_authority_userinfo(sample)

    adversarial = "http://" + ("a:" * 50_000)
    assert len(adversarial) > 100_000
    t1 = time.perf_counter()
    assert traffic_match_url(adversarial) == adversarial
    assert _make_preview(adversarial) is not None
    assert passive_observation._redact_preview(adversarial)[0] is not None
    assert passive_observation._redact_observed_text_for_queue(
        adversarial, {}, {}, request_body=None, url="http://127.0.0.1:8000/",
    ) is not None
    adv_elapsed = time.perf_counter() - t1
    assert adv_elapsed < 5.0, f"userinfo redaction quadratic on adversarial input: {adv_elapsed:.3f}s"


def test_knowledge_view_has_traffic_and_single_endpoint_for_redacted_urls(tmp_path: Path):
    """知識の画面で 6 URL すべて has_traffic が結び付き、;jsessionid= URL の endpoint が 1 つにまとまる。"""
    urls = [
        "http://127.0.0.1:8000/plain?q=1",
        "http://127.0.0.1:8000/tok?token=TOK_1",
        "http://127.0.0.1:8000/sess?session=SESS_1",
        "http://127.0.0.1:8000/sid?sid=SID_1",
        "http://127.0.0.1:8000/key?key=KEY_1",
        "http://127.0.0.1:8000/app;jsessionid=JSESS_1?q=1",
    ]
    # 秘密を含まない URL（および path に秘密が無い URL）の endpoint ID が変わらないこと
    for u in ("http://127.0.0.1:8000/plain?q=1", "http://127.0.0.1:8000/sess?session=SESS_1"):
        ep_new, _, base_new = _endpoint_key("GET", u)
        ep_plain, _, base_plain = _endpoint_key("GET", u.split("?", 1)[0])
        assert ep_new == ep_plain and base_new == base_plain

    scan_dir = tmp_path / "scan_kv"
    scan_dir.mkdir()
    (scan_dir / "http_requests.jsonl").write_text(
        "\n".join(json.dumps({"id": f"t_{i}", "method": "GET", "url": u, "status": 200, "ts": 1700000300.0 + i}) for i, u in enumerate(urls)) + "\n",
        encoding="utf-8",
    )
    traffic_entries = read_traffic_log(scan_dir, scan_id="scan_kv")["entries"]
    kv = project_knowledge_view({
        "scan_id": "scan_kv",
        "status": "done",
        "target_url": "http://127.0.0.1:8000",
        "visited_urls": urls,
        "traffic_entries": traffic_entries,
    })
    has_traffic_edges = [e for e in kv["edges"] if e.get("kind") == "has_traffic"]
    assert len(has_traffic_edges) == 6
    jsess_endpoints = [ent for ent in kv["entities"] if ent["kind"] == "endpoint" and "/app;jsessionid=" in ent.get("url", "")]
    assert len(jsess_endpoints) == 1
    assert "JSESS_1" not in jsess_endpoints[0]["url"]


@pytest.mark.parametrize("param_name", ["session", "jwt", "sig", "api-key", "path_jsessionid", "nested_userinfo"])
def test_e2e_findings_traffic_crawl_roundtrip_hides_link_secrets(ui_harness: UIHarness, param_name: str):
    """Findings→Traffic→Findings と Findings→Crawl→Findings で自 Finding に戻り、hash・href・要求 URL に秘密が出ない。"""
    require_browser()
    scan_id = f"scan_rt_{param_name.replace('-', '_')}"
    secret_val = f"LINKSEC_{param_name.upper().replace('-', '_')}_8822"
    if param_name == "path_jsessionid":
        raw_url = f"http://127.0.0.1:8000/a;jsessionid={secret_val}/sub?q=1"
        decoy_url = "http://127.0.0.1:8000/a/sub?decoy=1"
        field_name = "q"
    elif param_name == "nested_userinfo":
        raw_url = f"http://127.0.0.1:8000/r?next=http://user:{secret_val}@evil.example/"
        decoy_url = "http://127.0.0.1:8000/r?decoy=1"
        field_name = "next"
    else:
        raw_url = f"http://127.0.0.1:8000/secret-link?{param_name}={secret_val}&keep=StayCase"
        decoy_url = "http://127.0.0.1:8000/secret-link?decoy=1"
        field_name = param_name
    extra_url = f"http://127.0.0.1:8000/secret-link?session=LINKSEC_SESSION_BBB_9999&keep=StayCase" if param_name == "session" else None
    findings = [
        {
            "id": "f_target",
            "check_type": "xss",
            "severity": "high",
            "url": raw_url,
            "field_name": field_name,
            "method": "GET",
            "payload": "PAY",
            "evidence_type": "reflected",
            "evidence": "reflected",
            "verification_state": "reproduced",
        },
        {
            "id": "f_other",
            "check_type": "sqli",
            "severity": "low",
            "url": "http://127.0.0.1:8000/other-path?z=1",
            "field_name": "z",
            "method": "GET",
            "verification_state": "reproduced",
        },
    ]
    visited = [decoy_url, raw_url]
    if extra_url:
        findings.append({
            "id": "f_session_b",
            "check_type": "xss",
            "severity": "medium",
            "url": extra_url,
            "field_name": "session",
            "method": "GET",
            "payload": "PAY_B",
            "evidence_type": "reflected",
            "evidence": "reflected_b",
            "verification_state": "reproduced",
        })
        visited.append(extra_url)
    d = _seed_scan(ui_harness.output_dir, scan_id, findings=findings, visited_urls=visited)
    traffic_recs = []
    if param_name == "path_jsessionid":
        traffic_recs.append({"id": "req_rt_decoy", "method": "GET", "status": 200, "ts": 1700000199.0, "url": "http://127.0.0.1:8000/a;jsessionid=OTHER/other?q=2"})
    traffic_recs.append({"id": "req_rt_01", "method": "GET", "status": 200, "ts": 1700000200.0, "url": raw_url})
    (d / "http_requests.jsonl").write_text("\n".join(json.dumps(r) for r in traffic_recs) + "\n", encoding="utf-8")
    expected_node_id = generate_node_id("page", raw_url)
    expected_node_b_id = generate_node_id("page", extra_url) if extra_url else None
    seen_req_urls: list[str] = []
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    page.on("request", lambda req: seen_req_urls.append(req.url))

    def _assert_no_secret_in_hash_and_links(surface_sel: str):
        assert secret_val not in page.evaluate("() => location.hash")
        hrefs = page.evaluate(
            f"() => [...document.querySelectorAll('{surface_sel} a[href]')]"
            ".filter((a) => a.getAttribute('target') !== '_blank').map((a) => a.getAttribute('href') || '')"
        )
        assert all(secret_val not in h for h in hrefs), f"Leaked in {surface_sel} hrefs: {hrefs}"

    try:
        # 1. Findings で対象を開き、リンク・hash に秘密が出ないこと（「ブラウザで開く」は元 URL）
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding=f_target", wait_until="domcontentloaded")
        traffic_cross = page.locator("#findingsDetailContent [data-cross-link='traffic'] a.findings-cross-link")
        traffic_cross.wait_for(state="visible")
        crawl_cross = page.locator("#findingsDetailContent [data-cross-link='crawl'] a.findings-cross-link")
        crawl_cross.wait_for(state="visible")
        assert crawl_cross.get_attribute("href") == f"#/crawl?scan={scan_id}&node={expected_node_id}"
        assert page.locator("#findingsDetailContent a.findings-action-btn[target='_blank']").get_attribute("href") == raw_url
        _assert_no_secret_in_hash_and_links("#findingsSurface")

        # 2. Findings → Traffic → Findings（path_jsessionid / nested_userinfo は url 経由の「リクエスト詳細」も検証）
        expected_findings_count = 2 if extra_url else 1
        if param_name in ("path_jsessionid", "nested_userinfo"):
            page.locator("#findingsDetailContent a.findings-action-btn[href*='#/traffic']").click()
            page.locator('tr[data-entry-id="req_rt_01"].active').wait_for(state="visible", timeout=5000)
            assert page.locator("#trafficSurface .traffic-row").count() == 1
        else:
            traffic_cross.click()
            page.locator('tr[data-entry-id="req_rt_01"].active').wait_for(state="visible")
        page.wait_for_function(
            f"() => [...document.querySelectorAll('#trafficSurface a.traffic-cross-link')]"
            f".some((a) => (a.textContent || '').includes('Findings ({expected_findings_count} 件)'))"
        )
        _assert_no_secret_in_hash_and_links("#trafficSurface")
        with page.expect_response(lambda r: f"/api/v1/scans/{scan_id}/findings" in r.url and r.status == 200):
            page.locator(f"#trafficSurface a.traffic-cross-link:has-text('Findings ({expected_findings_count} 件)')").click()
        page.wait_for_function(
            "() => location.hash.startsWith('#/findings') && location.hash.includes('url=')"
            " && !document.getElementById('findingsSurface')?.hidden"
            " && !!document.querySelector('#findingsListContent .findings-list-card, #findingsListContent .findings-empty-state')"
        )
        assert page.locator("#findingsListContent .findings-list-card").count() == expected_findings_count
        assert "XSS" in page.locator("#findingsListContent .findings-list-card").first.inner_text()
        _assert_no_secret_in_hash_and_links("#findingsSurface")

        # 3. Findings → Crawl → Findings（session では AAA と BBB がそれぞれ自分の node へ行くことも確認）
        if extra_url and expected_node_b_id:
            page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding=f_session_b", wait_until="domcontentloaded")
            crawl_cross.wait_for(state="visible")
            assert crawl_cross.get_attribute("href") == f"#/crawl?scan={scan_id}&node={expected_node_b_id}"
            assert expected_node_b_id != expected_node_id
            assert "LINKSEC_SESSION_BBB_9999" not in (crawl_cross.get_attribute("href") or "")
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding=f_target", wait_until="domcontentloaded")
        crawl_cross.wait_for(state="visible")
        crawl_cross.click()
        crawl_to_findings = page.locator("a.crawl-findings-deep-link")
        crawl_to_findings.wait_for(state="visible")
        _assert_no_secret_in_hash_and_links("#crawlSurface")
        with page.expect_response(lambda r: f"/api/v1/scans/{scan_id}/findings" in r.url and r.status == 200):
            crawl_to_findings.click()
        page.wait_for_function(
            "() => location.hash.startsWith('#/findings') && location.hash.includes('url=')"
            " && !document.getElementById('findingsSurface')?.hidden"
            " && !!document.querySelector('#findingsListContent .findings-list-card, #findingsListContent .findings-empty-state')"
        )
        assert page.locator("#findingsListContent .findings-list-card").count() == expected_findings_count
        assert "XSS" in page.locator("#findingsListContent .findings-list-card").first.inner_text()
        _assert_no_secret_in_hash_and_links("#findingsSurface")

        # 全リンク生成関数（生の url を直接渡したケース含む）の秘密伏せ字も確認
        if param_name == "session":
            links = page.evaluate(
                """([scanId, u]) => ({
                    fCrawlRaw: window.VulixFindingsModule.buildCrawlLink(scanId, { url: u }),
                    fHashUrl: window.VulixFindingsModule.buildFindingHash(scanId, 'f_target', { url: u }),
                    tCrawl: window.VulixTrafficModule.buildCrawlLink(scanId, u),
                    tFind: window.VulixTrafficModule.buildFindingsLink(scanId, u),
                    cFind: window.VulixCrawlModule.buildFindingsLink(scanId, u),
                    cTraf: window.VulixCrawlModule.buildTrafficLink(scanId, u, 'GET'),
                })""",
                [scan_id, raw_url],
            )
            assert all(secret_val not in v for v in links.values()), links

        assert all(secret_val not in u for u in seen_req_urls), seen_req_urls
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_broken_urls_redacted_to_same_text_do_not_match_each_other():
    """伏せて [redacted-url] になった別々の URL を、同じ画面・通信として結び付けない。"""
    import subprocess

    script = r"""
const fs = require('fs'), vm = require('vm');
const load = (f, s) => { const c = { document: {}, URL, URLSearchParams, console }; c.window = c;
  c.VulixWorkspaceLayout = { validId: () => true, buildWorkspaceDeepLink: () => '#/x' };
  vm.runInNewContext(fs.readFileSync('templates/ui/' + f, 'utf8'), c); return c[s]; };
const C = load('crawl-module.js', 'VulixCrawlModule'), F = load('findings-module.js', 'VulixFindingsModule');
const other = [{ id: 'n1', url: 'http://b.test //u:MARKER&x=1@y.test' }];
const url = 'http://a.test //u:MARKER&x=1@x.test';
const links = F.resolveFindingCrossLinks({ url }, { scanId: 's', crawl: { state: 'ok', nodes: other },
  traffic: { state: 'ok', entries: other } });
console.log(JSON.stringify([C.findCrawlNode(other, { url }).found, links.crawl.href, links.traffic.href]));
"""
    proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    assert json.loads(proc.stdout) == [False, None, None]


def test_traffic_findings_count_and_links_ignore_hidden_urls():
    """通信画面は、伏せて [redacted-url] になる URL を件数にもリンクの url にも使わない。整った URL は従来どおり。"""
    import subprocess

    script = r"""
const fs = require('fs'), vm = require('vm');
const c = { document: {}, URL, URLSearchParams, console }; c.window = c;
vm.runInNewContext(fs.readFileSync('templates/ui/traffic-module.js', 'utf8'), c);
const T = c.VulixTrafficModule;
const counts = { '[redacted-url]': 12, 'http://a.test/p': 2 };
const look = (u) => [T.formatFindingsCount(counts, u).count, T.buildFindingsLink('s', u), T.buildCrawlLink('s', u)];
console.log(JSON.stringify(['[redacted-url]', 'http://b.test //u:MARKER&x=1@y.test', 'ws://u:MARKER@h.test/a',
  'http://a.test/p'].map(look)));
"""
    proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    hidden = [None, "#/findings?scan=s", "#/crawl?scan=s"]
    url = "url=http%3A%2F%2Fa.test%2Fp"
    assert json.loads(proc.stdout) == [hidden, hidden, hidden, [2, f"#/findings?scan=s&{url}", f"#/crawl?scan=s&{url}"]]


def test_server_redacts_userinfo_after_long_s_scheme():
    """IGNORECASE で http と一致する長い s の scheme も、http と同じ区切り方で伏せる。"""
    from wscan.traffic_reader import traffic_match_url

    assert traffic_match_url("/proxy/http\u017f://u:MARKER;x=1@") == "/proxy/http\u017f://<redacted>@"


def test_ws_backslash_space_userinfo_redacted_in_server_and_three_ui_modules():
    """ws://\\u x:MARKER@h.test の逆スラッシュ＋空白 userinfo をサーバーと画面 3 実装のすべてで隠す。"""
    import subprocess
    from wscan.traffic_reader import _redact_link_url_params, traffic_match_url

    raw = r"ws://\u x:MARKER@h.test"
    assert _redact_link_url_params(raw) == "[redacted-url]"
    assert "MARKER" not in traffic_match_url(raw)
    script = r"""
const F = require('./templates/ui/findings-module.js');
const C = require('./templates/ui/crawl-module.js');
const T = require('./templates/ui/traffic-module.js');
const raw = process.argv[1];
console.log(JSON.stringify([
  F.buildFindingHash('s', 'f', { url: raw }),
  C.redactLinkUrl(raw),
  T.buildFindingsLink('s', raw),
]));
"""
    proc = subprocess.run(["node", "-e", script, raw], cwd=str(ROOT), capture_output=True, text=True, check=True)
    out = json.loads(proc.stdout)
    assert out[1] == "[redacted-url]"
    assert out[2] == "#/findings?scan=s"
    assert all("MARKER" not in s for s in out)


def test_knowledge_view_does_not_link_pages_and_traffic_across_hidden_urls():
    """伏せて同じ文字列になった別々の壊れた URL は、ページと通信を対応付けないが、Finding は自分の page へ結び付く。"""
    from wscan.crawl_graph import generate_node_id

    urls = [f"http://{h}.test //u:MARKER&x=1@x.test" for h in ("a", "b")]
    view = project_knowledge_view({
        "scan_id": "s", "status": "done", "visited_urls": urls,
        "traffic_entries": [{"id": "t_a", "method": "GET", "url": urls[0], "status": 200}],
        "findings": [{"id": "f_a", "url": urls[0], "check_type": "xss", "severity": "high"}],
    })
    assert [n for n in view["entities"] if n["kind"] == "page"]
    assert not [e for e in view["edges"] if e["kind"] == "has_traffic"]
    finding_edges = [e for e in view["edges"] if e["kind"] == "has_finding"]
    assert len(finding_edges) == 1
    assert finding_edges[0]["source"] == generate_node_id("page", urls[0])
    assert finding_edges[0]["target"] == "f_a"


@pytest.mark.parametrize("source", ["evidence", "checkpoint_only", "empty_evidence", "running_resume"])
def test_knowledge_links_a_finding_only_when_findings_api_can_open_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str
):
    """Findings API が返さない保存分の Finding には、直接のリンクを出さず URL の絞り込みにする。"""
    finding = {"id": "f_saved", "url": "http://127.0.0.1:8000/a", "check_type": "xss", "field_name": "q"}
    scan_dir = tmp_path / "scan_b"
    scan_dir.mkdir()
    (scan_dir / "checkpoint.json").write_text(json.dumps({"findings": [finding]}), encoding="utf-8")
    if source != "checkpoint_only":
        saved = [] if source == "empty_evidence" else [finding]
        _seed_scan(tmp_path, "scan_b", findings=saved)
    monkeypatch.setattr("wscan.monitor.OUTPUT_BASE", tmp_path)
    srv = MonitorServer(output_dir=scan_dir)
    if source == "running_resume":
        srv.scan_in_progress, srv.current_scan_id = True, "scan_b"
    client = TestClient(srv.app)

    view = client.get("/api/v1/scans/scan_b/knowledge-view").json()
    links = [r["ui_link"] for n in view["entities"] for r in n.get("evidence_refs") or [] if r["kind"] == "finding"]
    api = client.get("/api/v1/scans/scan_b/findings").json().get("findings") or []

    assert links and all(link.startswith("#/findings?scan=scan_b&") and "url=" in link for link in links)
    assert all(("finding=f_saved" in link) == bool(api) for link in links), (api, links)
    assert bool(api) == (source == "evidence")


def test_knowledge_ui_link_and_finding_key_redact_session_token_and_relative_urls():
    """単一入力表（JSON）で Python と画面 3 実装（Findings/Crawl/Traffic）の URL 伏せ字一致、および finding_ref / 互換別名 / 衝突拒否を検証。"""
    import subprocess
    from wscan.knowledge_task_views import _make_evidence_ref
    from wscan.context_chat import ContextScope, _index_scan_catalog, list_attachable_catalog, resolve_context, _finding_dedup_key
    from wscan.traffic_reader import _redact_link_url_params, assign_finding_refs, attach_traffic_match_urls

    cases_path = Path(__file__).parent / "fixtures" / "link_redaction_cases.json"
    cases = json.loads(cases_path.read_text(encoding="utf-8"))
    assert len(cases) >= 12

    # 1. Python 側（_redact_link_url_params と _make_evidence_ref）が全ケースで期待値に一致。
    for case in cases:
        raw = case["input"]
        expected = case["expected"]
        assert _redact_link_url_params(raw) == expected, case
        ev = _make_evidence_ref("traffic", "ev1", "scan1", url=raw, method="GET")
        assert ev["url"] == expected, (case, ev)
        if "MARKER" not in expected:
            assert "MARKER" not in ev["ui_link"], (case, ev)

    # 2. JS 3 実装（Findings / Crawl / Traffic）が同じ JSON 入力表で Python と完全一致。
    node_script = r"""
const fs = require('fs');
const vm = require('vm');
const cases = JSON.parse(fs.readFileSync('tests/fixtures/link_redaction_cases.json', 'utf8'));
function load(file, symbol) {
  const c = { window: {}, document: {}, URL, URLSearchParams, console };
  c.window = c;
  vm.runInNewContext(fs.readFileSync('templates/ui/' + file, 'utf8'), c);
  return c[symbol];
}
const F = load('findings-module.js', 'VulixFindingsModule');
const C = load('crawl-module.js', 'VulixCrawlModule');
const T = load('traffic-module.js', 'VulixTrafficModule');
const results = cases.map((tc) => ({
  id: tc.id,
  findings: F.redactLinkUrl(tc.input),
  crawl: C.redactLinkUrl(tc.input),
  // 通信画面は伏せ切れない URL を url に付けない。
  traffic: decodeURIComponent(T.buildCrawlLink('s', tc.input).split('&url=')[1] ?? '%5Bredacted-url%5D'),
}));
const fA = { url: 'http://example.test/page?token=MARKER_A', field_name: 'q', check_type: 'xss', evidence_type: 'dom', payload: 'P' };
const fB = { url: 'http://example.test/page?token=MARKER_B', field_name: 'q', check_type: 'xss', evidence_type: 'dom', payload: 'P' };
const list = [fA, fB];
const idA = F.getFindingId(fA, 0, list);
const idB = F.getFindingId(fB, 1, list);
console.log(JSON.stringify({
  results,
  fallbackDistinct: idA !== idB,
  fallbackNoSecret: !idA.includes('MARKER_A') && !idB.includes('MARKER_B'),
  fallbackSecondResolves: F.findFindingById(list, idB) === fB,
}));
"""
    proc = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, check=True)
    js_out = json.loads(proc.stdout)
    assert js_out["fallbackDistinct"] is True
    assert js_out["fallbackNoSecret"] is True
    assert js_out["fallbackSecondResolves"] is True
    for case, got in zip(cases, js_out["results"]):
        assert got["findings"] == case["expected"], (case, got)
        assert got["crawl"] == case["expected"], (case, got)
        assert got["traffic"] == case["expected"], (case, got)

    # 3. 秘密値だけ異なる 2 件の finding_ref 割り当て・明示 ID 重複・catalog/resolve の秘密非漏洩・曖昧別名拒否。
    rows = [
        {"url": "http://example.test/page?token=MARKER_A", "field_name": "q", "check_type": "xss", "evidence_type": "dom", "payload": "P", "severity": "high"},
        {"url": "http://example.test/page?token=MARKER_B", "field_name": "q", "check_type": "xss", "evidence_type": "dom", "payload": "P", "severity": "low"},
    ]
    attached = attach_traffic_match_urls(rows)
    ref_a, ref_b = attached[0]["finding_ref"], attached[1]["finding_ref"]
    assert ref_a != ref_b and ref_b == f"{ref_a}-2"
    assert "MARKER_A" not in ref_a and "MARKER_B" not in ref_b
    # 明示 id 重複と -2 衝突でも一意
    dup_refs = assign_finding_refs([{"id": "dup"}, {"id": "dup"}, {"id": "dup-2"}, {"id": "dup"}])
    assert len(set(dup_refs)) == 4

    scope = ContextScope(assessment_id="a1", scan_id="scan1")
    scan_data = {
        "scan_id": "scan1",
        "context": {"assessment_id": "a1", "scan_id": "scan1", "project_id": "default"},
        "findings": rows,
    }
    catalog = list_attachable_catalog(scope=scope, scan_data=scan_data)
    assert [f["item_id"] for f in catalog["findings"]] == [ref_a, ref_b]
    for item in catalog["findings"]:
        assert "MARKER_A" not in item["ui_link"] and "MARKER_B" not in item["ui_link"]

    res_a = resolve_context(scope=scope, selected_items=[{"kind": "finding", "item_id": ref_a, "scan_id": "scan1", "assessment_id": "a1"}], scan_data=scan_data)
    res_b = resolve_context(scope=scope, selected_items=[{"kind": "finding", "item_id": ref_b, "scan_id": "scan1", "assessment_id": "a1"}], scan_data=scan_data)
    assert res_a.items[0].evidence_id == f"ev:finding:{ref_a}"
    assert res_b.items[0].evidence_id == f"ev:finding:{ref_b}"
    assert "MARKER_A" not in res_a.items[0].ui_link and "MARKER_B" not in res_b.items[0].ui_link

    # 曖昧な別名（2 件に当たる伏字 dedup キー）は黙って片方を選ばず ambiguous になる。
    ambig_alias = _finding_dedup_key({**rows[0], "url": "http://example.test/page?token=<redacted>"})
    res_ambig = resolve_context(scope=scope, selected_items=[{"kind": "finding", "item_id": ambig_alias, "scan_id": "scan1", "assessment_id": "a1"}], scan_data=scan_data)
    assert res_ambig.items[0].missing is True
    assert "ambiguous_finding_id" in res_ambig.items[0].missing_fields
    assert "MARKER_A" not in res_ambig.items[0].label and "MARKER_B" not in res_ambig.items[0].label


def test_e2e_secret_collision_findings_selection_attach_filter_reload_and_legacy_links(ui_harness: UIHarness):
    """秘密値だけが異なる 2 件の Finding で選択・詳細・Advisor 添付・絞り込み・再読込・旧リンク・曖昧参照を Chromium で検証。"""
    require_browser()
    import urllib.parse
    from wscan.traffic_reader import assign_finding_refs

    scan_id = "scan_secret_collision_e2e"
    rows = [
        {
            "url": "http://127.0.0.1:8000/page?token=MARKER_A",
            "field_name": "q",
            "check_type": "xss",
            "evidence_type": "dom",
            "payload": "MARKER_PAYLOAD",
            "evidence": "EVIDENCE_ONLY_A",
            "severity": "high",
            "verification_state": "reproduced",
        },
        {
            "url": "http://127.0.0.1:8000/page?token=MARKER_B",
            "field_name": "q",
            "check_type": "xss",
            "evidence_type": "dom",
            "payload": "MARKER_PAYLOAD",
            "evidence": "EVIDENCE_ONLY_B",
            "severity": "low",
            "verification_state": "reproduced",
        },
    ]
    ref_a, ref_b = assign_finding_refs(rows)
    _seed_scan(ui_harness.output_dir, scan_id, findings=rows)
    old_raw_b = "||".join(str(rows[1].get(k, "")) for k in ("url", "field_name", "check_type", "evidence_type", "payload"))
    ambig_redacted = "||".join(["http://127.0.0.1:8000/page?token=<redacted>", "q", "xss", "dom", "MARKER_PAYLOAD"])

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        # 1. 一覧表示: 2 件が別 ID、初期 active は 1 件のみ
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}", wait_until="domcontentloaded")
        cards = page.locator("#findingsListContent .findings-list-card")
        cards.nth(1).wait_for(state="visible")
        assert cards.count() == 2
        ids = cards.evaluate_all("(els) => els.map((e) => e.dataset.findingId)")
        assert ids == [ref_a, ref_b]
        assert page.locator("#findingsListContent .findings-list-card.active").count() == 1

        # 2. 2 件目を選択: 詳細が B、hash が ref_b で秘密を含まない
        cards.nth(1).click()
        assert "EVIDENCE_ONLY_B" in page.locator("#findingsDetailContent").inner_text()
        current_hash = urllib.parse.unquote(page.evaluate("location.hash"))
        assert f"finding={ref_b}" in current_hash
        assert "MARKER_B" not in current_hash and "MARKER_A" not in current_hash

        # 3. Advisor 添付: 2 件目の ref_b が解決し、応答に秘密なし
        attach_btn = page.locator("#findingsDetailContent .ctx-attach-btn")
        attach_btn.wait_for(state="visible")
        with page.expect_response(
            lambda r: "/api/v1/context-chat/conversations/" in r.url and r.url.endswith("/context") and r.request.method == "PUT"
        ) as resp_info:
            attach_btn.click()
        assert resp_info.value.status == 200
        resolved_items = [it for it in resp_info.value.json()["resolved_context"]["items"] if it["kind"] == "finding"]
        assert len(resolved_items) == 1
        assert resolved_items[0]["missing"] is False
        assert resolved_items[0]["evidence_id"] == f"ev:finding:{ref_b}"
        assert "MARKER_B" not in (resolved_items[0].get("ui_link") or "")
        page.locator("#ctxChatCloseBtn").click()

        # 4. 絞り込み（high）: low の 2 件目選択中に対象外バナーが出る
        page.locator("#filterSeverity").select_option("high")
        page.locator(".findings-filtered-out-banner").wait_for(state="visible")
        assert "EVIDENCE_ONLY_B" in page.locator("#findingsDetailContent").inner_text()

        # 5. 再読み込み: ref_b のまま 2 件目が復元される
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding={urllib.parse.quote(ref_b, safe='')}", wait_until="domcontentloaded")
        page.locator("#findingsDetailContent").wait_for(state="visible")
        assert "EVIDENCE_ONLY_B" in page.locator("#findingsDetailContent").inner_text()

        # 6. 旧 raw リンク: 2 件目を開き、hash を新 ref_b へ置き換える（秘密が hash から消える）
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding={urllib.parse.quote(old_raw_b, safe='')}", wait_until="domcontentloaded")
        page.wait_for_function("(ref) => location.hash.includes('finding=' + ref)", arg=ref_b)
        assert "EVIDENCE_ONLY_B" in page.locator("#findingsDetailContent").inner_text()
        assert "MARKER_B" not in urllib.parse.unquote(page.evaluate("location.hash"))

        # 7. 曖昧な別名（2 件に一致）: 黙って選ばず「特定できない」表示
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding={urllib.parse.quote(ambig_redacted, safe='')}", wait_until="domcontentloaded")
        page.locator(".finding-not-found").wait_for(state="visible")
        assert "特定できません" in page.locator(".finding-not-found").inner_text()

        # 8. 存在しない raw 秘密 ID: 見つからない表示に秘密を出さない
        missing_raw = "http://127.0.0.1:8000/nope?token=SECRET_NEVER_ECHO||q||xss||dom||P"
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding={urllib.parse.quote(missing_raw, safe='')}", wait_until="domcontentloaded")
        page.locator(".finding-not-found").wait_for(state="visible")
        assert "SECRET_NEVER_ECHO" not in page.locator(".finding-not-found").inner_text()

        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_finding_ui_links_use_the_findings_screen_ref():
    """Knowledge・Crawl・資料カタログの参照が findings API の finding_ref と一致する。"""
    from wscan.context_chat import ContextScope, list_attachable_catalog
    from wscan.crawl_graph import project_crawl_graph
    from wscan.knowledge_task_views import project_knowledge_view
    from wscan.traffic_reader import attach_traffic_match_urls

    same = {"url": "http://t.test/a", "field_name": "q", "check_type": "xss", "payload": "p"}
    # 辞書でない要素は API 側の番号にも数えられる。2 件目は基準 ID が重複し -2 になる。
    findings = [None, {}, dict(same), dict(same)]
    refs = [f["finding_ref"] for f in attach_traffic_match_urls(findings) if f]
    scan = {
        "scan_id": "s", "findings": findings, "visited_urls": ["http://t.test/a"],
        "agent_state": {"hypotheses": [{"hypothesis_id": "hyp_1", "url": "http://t.test/a"}]},
    }

    links = [
        ref["ui_link"]
        for entity in project_knowledge_view(scan)["entities"] if entity["kind"] == "finding"
        for ref in entity["evidence_refs"] if ref["kind"] == "finding"
    ]
    linked = [link.split("finding=")[1].split("&")[0] for link in links if "finding=" in link]
    assert sorted(linked) == sorted(refs)
    # Finding 一覧に無い仮説は、開けない ID ではなく URL の絞り込みにする。
    assert "#/findings?scan=s&url=http%3A%2F%2Ft.test%2Fa" in links

    nodes = project_crawl_graph(scan)["nodes"]
    assert {f["finding_ref"] for n in nodes for f in n["findings"]} == set(refs) - {refs[0]}
    catalog = list_attachable_catalog(ContextScope("default", "s"), scan)
    assert [item["item_id"] for item in catalog["findings"]] == refs


def test_e2e_crawl_screen_hides_broken_urls_and_keeps_distinct_nodes_and_selection(ui_harness: UIHarness):
    """Crawl 画面の SVG・ノード名・詳細・一覧・ツリー・?node= で壊れた URL の userinfo を出さず、別ノードのまま選択できる。"""
    require_browser()
    import urllib.parse
    from wscan.crawl_graph import generate_node_id

    scan_id = "scan_crawl_broken_e2e"
    url_a = "http://a.test //u:MARKER_CRW_A&x=1@x.test"
    url_b = "http://b.test //u:MARKER_CRW_B&x=1@y.test"
    url_ws = "ws:///u:MARKER_CRW_WS&x=1@h.test"
    url_ok = "http://127.0.0.1:8000/crawl-ok?session=KEEP_OPEN_HREF"
    id_a = generate_node_id("page", url_a)
    id_b = generate_node_id("page", url_b)
    id_ws = generate_node_id("page", url_ws)
    id_ok = generate_node_id("page", url_ok)

    d = ui_harness.output_dir / scan_id
    d.mkdir(parents=True, exist_ok=True)
    evidence = {
        "scan_id": scan_id,
        "status": "done",
        "target": url_a,
        "page_graph": {
            url_a: {"depth": 0, "forms": 0, "inputs": 0, "params": 0},
            url_b: {"depth": 1, "parent": url_a, "forms": 0, "inputs": 0, "params": 0},
            url_ws: {"depth": 1, "parent": url_a, "forms": 0, "inputs": 0, "params": 0},
            url_ok: {"depth": 1, "parent": url_a, "forms": 0, "inputs": 0, "params": 0},
        },
        "findings": [
            {"id": "f_crw_a", "url": url_a, "field_name": "qa", "check_type": "xss", "severity": "high"},
            {"id": "f_crw_b", "url": url_b, "field_name": "qb", "check_type": "sqli", "severity": "medium"},
        ],
    }
    (d / "evidence.json").write_text(json.dumps(evidence, ensure_ascii=False), encoding="utf-8")

    markers = ("MARKER_CRW_A", "MARKER_CRW_B", "MARKER_CRW_WS")
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        # 1. Graph (SVG) モード: 2 つの壊れたノードが別々の SVG ノードとして描画され、目印が出ない
        page.goto(f"{ui_harness.server_url}/app#/crawl?scan={scan_id}", wait_until="domcontentloaded")
        page.locator(f'#crawlSurface .crawl-svg-node[data-id="{id_a}"]').wait_for(state="visible")
        page.locator(f'#crawlSurface .crawl-svg-node[data-id="{id_b}"]').wait_for(state="visible")
        page.locator(f'#crawlSurface .crawl-svg-node[data-id="{id_ws}"]').wait_for(state="visible")

        graph_dump = page.evaluate("""() => {
            const root = document.getElementById('crawlSurface');
            return {
                text: root ? root.innerText : '',
                svgTexts: [...document.querySelectorAll('#crawlSurface svg text')].map(el => el.textContent || ''),
                ariaLabels: [...document.querySelectorAll('#crawlSurface [aria-label]')].map(el => el.getAttribute('aria-label') || ''),
                hrefs: [...document.querySelectorAll('#crawlSurface a[href]')].map(el => el.getAttribute('href') || ''),
            };
        }""")
        joined = json.dumps(graph_dump, ensure_ascii=False)
        for m in markers:
            assert m not in joined

        # 2. ノード B をクリック: B の詳細が開き、Finding B だけが出て hash に目印も url=[redacted-url] も付かない
        #    また壊れた URL では「開く」リンクを出さず、「検出事項を表示」は全件リンクにせず無効化する（R2 / F-5）。
        page.locator(f'#crawlSurface .crawl-svg-node[data-id="{id_b}"]').click()
        page.wait_for_function("(nid) => location.hash.includes('node=' + nid)", arg=id_b)
        drawer_text = page.locator("#crawlSurface .crawl-detail-drawer").inner_text()
        assert "f_crw_b" in drawer_text and "f_crw_a" not in drawer_text
        for m in markers:
            assert m not in drawer_text
        assert page.locator("#crawlSurface .crawl-detail-drawer a.crawl-external-link").count() == 0
        disabled_findings = page.locator("#crawlSurface .crawl-detail-drawer button.crawl-findings-deep-link[disabled]")
        assert disabled_findings.count() == 1
        assert "絞り込めません" in disabled_findings.inner_text()
        current_hash = urllib.parse.unquote(page.evaluate("location.hash"))
        assert f"node={id_b}" in current_hash and "url=" not in current_hash
        for m in markers:
            assert m not in current_hash

        # 2b. 整った ?session= ノード: 表示文字は伏せるが「開く」href は実 URL のまま（<redacted> を混ぜない）
        page.locator(f'#crawlSurface .crawl-svg-node[data-id="{id_ok}"]').click()
        page.wait_for_function("(nid) => location.hash.includes('node=' + nid)", arg=id_ok)
        assert "session=<redacted>" in page.locator("#crawlSurface .crawl-detail-drawer .crawl-url-code").inner_text()
        assert page.locator("#crawlSurface .crawl-detail-drawer a.crawl-external-link").get_attribute("href") == url_ok

        # 3. Explorer と List モードでも目印が出ない
        page.locator('#crawlSurface button[data-mode="explorer"]').click()
        page.locator(f'#crawlSurface .crawl-tree-row[data-node-id="{id_a}"]').wait_for(state="visible")
        exp_text = page.locator("#crawlSurface").inner_text()
        for m in markers:
            assert m not in exp_text

        page.locator('#crawlSurface button[data-mode="list"]').click()
        page.locator(f'#crawlSurface tr.crawl-clickable[data-node-id="{id_a}"]').wait_for(state="visible")
        list_text = page.locator("#crawlSurface").inner_text()
        for m in markers:
            assert m not in list_text

        # 4. ?node= の直接リンクでノード A が選ばれ、Finding A だけが表示される
        page.goto(f"{ui_harness.server_url}/app#/crawl?scan={scan_id}&node={id_a}", wait_until="domcontentloaded")
        page.locator("#crawlSurface .crawl-detail-drawer").wait_for(state="visible")
        drawer_a = page.locator("#crawlSurface .crawl-detail-drawer").inner_text()
        assert "f_crw_a" in drawer_a and "f_crw_b" not in drawer_a
        for m in markers:
            assert m not in drawer_a

        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_crawl_node_actions_separate_display_from_open_href_and_disable_broken_findings():
    """R2: Crawl 画面のアクション解決で表示用伏せ字を href に使わず、壊れた URL の検出事項リンクは無効にする。"""
    import subprocess

    script = r"""
const C = require('./templates/ui/crawl-module.js');
const okNode = { id: 'p1', kind: 'page', url: 'http://127.0.0.1:9/a?session=abc' };
const brNode = { id: 'p2', kind: 'page', url: '[redacted-url]' };
const rawBrNode = { id: 'p3', kind: 'page', url: 'http:////u:M@h.test/x' };
const proseLabels = ['//TODO: ask bob@x', '//redacted @ comment', 'Login?session=1', 'tab?sid=abc'];
const brokenLabels = ['http:////u:M1@h.test/x', 'ftp:///u:M2 x@h.test', 'ws:M3@h.test/p', '\\\\M4@h.test/p', '////u:M5@x.test', 'ｈttp://u:M6@x.test', '/p?next=//u:M7@x.test'];
console.log(JSON.stringify({
  okDetail: C.formatNodeDetail(okNode),
  okActions: C.resolveCrawlNodeActions(okNode, { scanId: 's1' }),
  brDetail: C.formatNodeDetail(brNode),
  brActions: C.resolveCrawlNodeActions(brNode, { scanId: 's1' }),
  rawBrActions: C.resolveCrawlNodeActions(rawBrNode, { scanId: 's1' }),
  prose: proseLabels.map((l) => C.formatNodeDetail({ id: 'p', kind: 'page', url: 'http://h.test/', label: l }).label),
  brokenLbl: brokenLabels.map((l) => C.formatNodeDetail({ id: 'p', kind: 'page', url: 'http://h.test/', label: l }).label),
}));
"""
    out = json.loads(subprocess.run(["node", "-e", script], cwd=str(ROOT), capture_output=True, text=True, check=True).stdout)
    assert out["okDetail"]["url"] == "http://127.0.0.1:9/a?session=<redacted>"
    assert out["okDetail"]["openHref"] == "http://127.0.0.1:9/a?session=abc"
    assert out["prose"] == ["//TODO: ask bob@x", "//redacted @ comment", "Login?session=1", "tab?sid=abc"]
    for idx, val in enumerate(out["brokenLbl"], start=1):
        assert f"M{idx}" not in val, (idx, val)
    ok_open = next(a for a in out["okActions"] if a["id"] == "open_browser")
    assert ok_open["enabled"] is True and ok_open["url"] == "http://127.0.0.1:9/a?session=abc"
    for key in ("brActions", "rawBrActions"):
        ob = next(a for a in out[key] if a["id"] == "open_browser")
        vf = next(a for a in out[key] if a["id"] == "view_findings")
        assert ob["enabled"] is False and ob["url"] is None
        assert vf["enabled"] is False and vf["href"] is None and vf["reason"]
    assert out["brDetail"]["openHref"] is None and out["brDetail"]["canFilterFindings"] is False


def test_e2e_report_sitemap_draws_colliding_and_cyclic_graphs(tmp_path: Path):
    """R1: HTML レポートの図が、伏せ字衝突する親子・兄弟・壊れた URL・循環親でも Chromium で全ノードを描画する。"""
    require_browser()
    from playwright.sync_api import sync_playwright
    from wscan.report import ReportGenerator

    rg = ReportGenerator(tmp_path)
    base = "http://h.test"
    cases = {
        "token_parent_child": {
            f"{base}/": {"parent": "", "depth": 0},
            f"{base}/a?token=1": {"parent": f"{base}/", "depth": 1},
            f"{base}/a?token=2": {"parent": f"{base}/a?token=1", "depth": 2},
        },
        "userinfo_parent_child": {
            f"{base}/": {"parent": "", "depth": 0},
            "http://u:p1@h.test/x": {"parent": f"{base}/", "depth": 1},
            "http://u:p2@h.test/x": {"parent": "http://u:p1@h.test/x", "depth": 2},
        },
        "broken_parent_child": {
            f"{base}/": {"parent": "", "depth": 0},
            "http:////u:M1@h.test/x": {"parent": f"{base}/", "depth": 1},
            "http:////u:M2@h.test/y": {"parent": "http:////u:M1@h.test/x", "depth": 2},
        },
        "cyclic_parent": {
            f"{base}/a": {"parent": f"{base}/b", "depth": 0},
            f"{base}/b": {"parent": f"{base}/a", "depth": 1},
        },
    }
    with sync_playwright() as p:
        br = p.chromium.launch()
        try:
            for name, graph in cases.items():
                html = rg._build_page_flow_html(graph, {})
                f = tmp_path / f"rpt-{name}.html"
                f.write_text("<!doctype html><meta charset=utf-8>" + html, encoding="utf-8")
                ctx = br.new_context()
                page = ctx.new_page()
                errs: list[str] = []
                page.on("pageerror", lambda e: errs.append(str(e)))
                ctx.route("http://**", lambda r: r.abort())
                page.goto(f.as_uri(), wait_until="load")
                page.wait_for_function(
                    "(n) => document.querySelectorAll('#rpt-sm-svg rect').length === n",
                    arg=len(graph),
                    timeout=5000,
                )
                assert errs == [], (name, errs)
                if name == "token_parent_child":
                    page.locator("#rpt-sm-vp > g").nth(1).click()
                    href = page.locator("#rpt-sm-pop a").get_attribute("href")
                    assert href == f"{base}/a?token=<redacted>", href
                    page.locator("#rpt-sm-vp > g").nth(2).click()
                    href2 = page.locator("#rpt-sm-pop a").get_attribute("href")
                    assert href2 == f"{base}/a?token=<redacted>", href2
                    # Explorer 詳細（@@open_this_page@@）も番号無しの伏せ字 URL を使うこと
                    page.locator("#rpt-sm-m-explorer").click()
                    page.locator("#rpt-sm-explorer .rsm-trow").nth(1).click()
                    exp_href = page.locator("#rpt-sm-explorer a").get_attribute("href")
                    assert exp_href == f"{base}/a?token=<redacted>", exp_href
                elif name == "broken_parent_child":
                    page.locator("#rpt-sm-vp > g").nth(1).click()
                    assert page.locator("#rpt-sm-pop").is_visible()
                    assert page.locator("#rpt-sm-pop a").count() == 0
                    page.locator("#rpt-sm-vp > g").nth(2).click()
                    assert page.locator("#rpt-sm-pop a").count() == 0
                    # Explorer 詳細（@@open_this_page@@）も壊れた URL はリンクを出さないこと
                    page.locator("#rpt-sm-m-explorer").click()
                    page.locator("#rpt-sm-explorer .rsm-trow").nth(1).click()
                    assert page.locator("#rpt-sm-explorer a").count() == 0
                ctx.close()
        finally:
            br.close()


def test_finding_display_url_and_external_open_href_rules():
    """F9: Finding の表示 URL は redactLinkUrl に揃え、外部リンクは整った URL を維持・userinfo 除去・壊れた URL 無効にする。"""
    import subprocess

    script = r"""
const F = require('./templates/ui/findings-module.js');
const C = require('./templates/ui/crawl-module.js');
const wellFormedNoUserinfo = [
  'http://example.com/api/items?id=1',
  'http://127.0.0.1:8000/secret-link?session=SES_VAL&keep=StayCase',
  'http://127.0.0.1:8000/a;jsessionid=JS_VAL/sub?q=1',
  'http://example.test/p?email=a@b.test&key=KEY_VAL#frag',
  'http://[::1]:8000/日本語?q=1',
];
const withUserinfo = [
  ['http://alice:MARKER_U1@example.test:8080/p?session=SES&q=1#top', 'http://example.test:8080/p?session=SES&q=1#top'],
  ['http://user@example.test/p', 'http://example.test/p'],
  ['http://user:first@second:MARKER_U2@example.test/p', 'http://example.test/p'],
  ['http://:@example.test/p', 'http://example.test/p'],
];
const broken = [
  'http:////u:MARKER_B1&x=1@x.test',
  'http://h.test //u:MARKER_B2&x=1@x.test',
  'http://h.test\u3000ftp://u:MARKER_B3@x.test',
  'http://u MARKER_B4@h.test/p',
  'http://u:MARKER_B5#x@h.test/',
  'http://h.test/?n=http:///u:MARKER_B6@x',
  'http://h.test/a?n=ftp://u:MARKER_B7@x.test',
  'ftp:///u:MARKER_B8 x@h.test',
  'javascript:alert(1)',
];
const nonHttpAt = ['u:MARKER_NH1@host', 'MARKER_NH2@host', 'ssh:MARKER_NH3@h', 'file:MARKER_NH4@h', 'http:u:MARKER_NH5@h'];
const relAt = ['/users/a@b.test', '/p?email=a@b.test'];
const openOf = (u) => F.resolveFindingActions({ url: u }, { scanId: 's1' }).find((a) => a.id === 'open_browser');
console.log(JSON.stringify({
  wf: wellFormedNoUserinfo.map((u) => ({ u, disp: F.redactDisplayUrl(u), link: C.redactLinkUrl(u), ob: openOf(u) })),
  ui: withUserinfo.map(([u, exp]) => ({ u, exp, disp: F.redactDisplayUrl(u), link: C.redactLinkUrl(u), ob: openOf(u) })),
  br: broken.map((u) => ({ u, disp: F.redactDisplayUrl(u), link: C.redactLinkUrl(u), ob: openOf(u) })),
  nh: nonHttpAt.map((u) => ({ u, disp: F.redactDisplayUrl(u), ob: openOf(u) })),
  rel: relAt.map((u) => ({ u, disp: F.redactDisplayUrl(u) })),
}));
"""
    out = json.loads(subprocess.run(["node", "-e", script], cwd=str(ROOT), capture_output=True, text=True, check=True).stdout)
    for row in out["wf"]:
        assert row["disp"] == row["link"]
        assert row["ob"]["enabled"] is True and row["ob"]["url"] == row["u"]
    for row in out["ui"]:
        assert row["disp"] == row["link"]
        assert "MARKER_" not in row["disp"]
        assert row["ob"]["enabled"] is True and row["ob"]["url"] == row["exp"]
        assert "MARKER_" not in row["ob"]["url"] and "<redacted>" not in row["ob"]["url"]
    for row in out["br"]:
        assert row["disp"] == row["link"]
        assert "MARKER_" not in row["disp"]
        assert row["ob"]["enabled"] is False and row["ob"]["url"] is None
    for row in out["nh"]:
        assert row["disp"] == "[redacted-url]", row
        assert row["ob"]["enabled"] is False and row["ob"]["url"] is None
    for row in out["rel"]:
        assert row["disp"] == row["u"], row


def test_e2e_findings_card_detail_and_external_open_link_f9(ui_harness: UIHarness):
    """F9: Findings 画面のカード・詳細表示と「↗ ブラウザで開く」href を Chromium で検証する。"""
    require_browser()
    scan_id = "scan_f9_e2e"
    url_ok = "http://127.0.0.1:8000/items?session=KEEP_HREF_OK&q=1"
    url_ui = "http://alice:MARKER_UI_F9@127.0.0.1:8000/priv?session=KEEP_HREF_UI&q=2"
    url_br = "http:////u:MARKER_BR_F9&x=1@x.test/p"
    rows = [
        {"id": "f_ok", "url": url_ok, "field_name": "q", "check_type": "xss", "severity": "high", "verification_state": "reproduced"},
        {"id": "f_ui", "url": url_ui, "field_name": "q", "check_type": "sqli", "severity": "medium", "verification_state": "reproduced"},
        {"id": "f_br", "url": url_br, "field_name": "q", "check_type": "xss", "severity": "low", "verification_state": "reproduced"},
    ]
    _seed_scan(ui_harness.output_dir, scan_id, findings=rows, visited_urls=[url_ok, url_ui, url_br])
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}", wait_until="domcontentloaded")
        cards = page.locator("#findingsListContent .findings-list-card")
        cards.nth(2).wait_for(state="visible")

        # カード一覧に userinfo や壊れた URL の目印が出ない
        list_text = page.locator("#findingsListContent").inner_text()
        assert "MARKER_UI_F9" not in list_text and "MARKER_BR_F9" not in list_text
        assert "KEEP_HREF_OK" not in list_text and "KEEP_HREF_UI" not in list_text
        assert "[redacted-url]" in list_text

        # 1. 整った URL（userinfo なし）: 表示は伏せ字、外部リンク href は元 URL と完全一致
        cards.nth(0).click()
        page.locator("#findingsDetailContent a.findings-action-btn[target='_blank']").wait_for(state="visible")
        assert page.locator("#findingsDetailContent a.findings-action-btn[target='_blank']").get_attribute("href") == url_ok
        assert "session=<redacted>" in page.locator("#findingsDetailContent").inner_text()

        # 2. userinfo 付き URL: 表示は <redacted>@、外部リンク href は userinfo のみ除去
        cards.nth(1).click()
        page.wait_for_function(
            "() => (document.querySelector('#findingsDetailContent a.findings-action-btn[target=\"_blank\"]')?.getAttribute('href') || '').includes('/priv')"
        )
        href_ui = page.locator("#findingsDetailContent a.findings-action-btn[target='_blank']").get_attribute("href")
        assert href_ui == "http://127.0.0.1:8000/priv?session=KEEP_HREF_UI&q=2"
        assert "MARKER_UI_F9" not in page.evaluate("() => document.getElementById('findingsSurface').outerHTML")

        # 3. 壊れた 4 本スラッシュ URL: 表示は [redacted-url]、外部リンクは無効、目印は DOM に出ない
        cards.nth(2).click()
        page.wait_for_function(
            "() => document.querySelectorAll('#findingsDetailContent a.findings-action-btn[target=\"_blank\"]').length === 0"
        )
        assert "[redacted-url]" in page.locator("#findingsDetailContent").inner_text()
        assert "MARKER_BR_F9" not in page.evaluate("() => document.getElementById('findingsSurface').outerHTML")

        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_audit_actions_js_matches_audit_detail_allowlist():
    """監査画面の auditActions と wscan.audit_detail.AUDIT_DETAIL_ACTIONS の一覧が完全一致すること。"""
    import subprocess
    from wscan.audit_detail import AUDIT_DETAIL_ACTIONS

    script = r"""
const fs = require('fs'), vm = require('vm');
const ctx = { console, document: { createElement: (t) => ({ tagName: t, children: [], append(...a){ this.children.push(...a); }, appendChild(a){ this.children.push(a); return a; }, replaceChildren(...a){ this.children = a; }, addEventListener(){}, setAttribute(){} }) } };
ctx.window = ctx;
for (const f of ['summary-reader.js', 'history-labels.js', 'summary-modules.js']) {
  vm.runInNewContext(fs.readFileSync(`templates/ui/${f}`, 'utf8'), ctx);
}
const actions = ctx.VulixSummaryModules.auditActions;
console.log(JSON.stringify(actions));
"""
    res = subprocess.run(["node", "-e", script], cwd=ROOT, capture_output=True, text=True, check=True)
    actions = json.loads(res.stdout)
    assert set(actions.keys()) == set(AUDIT_DETAIL_ACTIONS), (
        sorted(AUDIT_DETAIL_ACTIONS - set(actions.keys())),
        sorted(set(actions.keys()) - AUDIT_DETAIL_ACTIONS),
    )
    for k, label in actions.items():
        assert isinstance(label, str) and label.strip() and label != "その他操作", (k, label)
    assert actions["server_intel_test"] != "その他操作"


def test_e2e_header_target_urls_redact_secrets_without_altering_normal_urls(ui_harness: UIHarness):
    """ヘッダーの wsTargetValue と .scan-target-url（textContent/title）が秘密を隠し通常 URL を維持する。"""
    require_browser()
    scan_broken = "scan_hdr_broken"
    scan_userinfo = "scan_hdr_userinfo"
    scan_normal = "scan_hdr_normal"
    url_broken = "http:////u:MARKER_HDR_BR@a.invalid/p?session=MARKER_HDR_S"
    url_userinfo = "http://u:MARKER_HDR_UI@a.invalid/p?token=MARKER_HDR_TOK"
    url_embedded = "http://a.invalid/p?session=MARKER_HDR_EMB1&next=//u:MARKER_HDR_EMB2@b.invalid/"
    url_normal = "http://b.invalid/app?page=2"
    _seed_scan(ui_harness.output_dir, scan_broken, target=url_broken)
    _seed_scan(ui_harness.output_dir, scan_userinfo, target=url_userinfo)
    _seed_scan(ui_harness.output_dir, scan_normal, target=url_normal)

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        # 1. 壊れた URL: wsTargetValue と .scan-target-url の双方（textContent/title）で [redacted-url]
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_broken}", wait_until="domcontentloaded")
        page.wait_for_function(
            "() => (document.querySelector('#scanContext .scan-target-url')?.textContent || '') === '[redacted-url]'"
        )
        page.wait_for_function(
            "() => (document.getElementById('wsTargetValue')?.textContent || '') === '[redacted-url]'"
        )
        hdr_html = page.locator("header[role='banner']").evaluate("el => el.outerHTML")
        assert "MARKER_HDR_BR" not in hdr_html and "MARKER_HDR_S" not in hdr_html
        assert page.locator("#scanContext .scan-target-url").get_attribute("title") == "[redacted-url]"
        assert page.locator("#wsTargetValue").get_attribute("title") == "[redacted-url]"
        assert page.locator("#breadcrumbScan").inner_text() == f"Scan {scan_broken}"

        # 2. userinfo 付き URL: 既存の http://<redacted>@a.invalid 表示を維持しつつ秘密を隠す
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_userinfo}", wait_until="domcontentloaded")
        page.wait_for_function(
            "() => (document.querySelector('#scanContext .scan-target-url')?.textContent || '').startsWith('http://<redacted>@a.invalid')"
        )
        page.wait_for_function(
            "() => (document.getElementById('wsTargetValue')?.textContent || '').startsWith('http://<redacted>@a.invalid')"
        )
        hdr_html2 = page.locator("header[role='banner']").evaluate("el => el.outerHTML")
        assert "MARKER_HDR_UI" not in hdr_html2 and "MARKER_HDR_TOK" not in hdr_html2

        # 3. 埋め込み //user@ と機密クエリをライブ更新経由で渡しても両方から漏れない
        page.evaluate(
            """(u) => {
              window.VulixAppEntry.renderScanStatusBar({
                scan_id: 'scan_hdr_live', status: 'scanning', target: u, server_id: 's1'
              });
            }""",
            url_embedded,
        )
        page.wait_for_function(
            "() => (document.querySelector('#scanContext .scan-target-url')?.textContent || '').includes('session=<redacted>')"
        )
        hdr_html3 = page.locator("header[role='banner']").evaluate("el => el.outerHTML")
        assert "MARKER_HDR_EMB1" not in hdr_html3 and "MARKER_HDR_EMB2" not in hdr_html3
        assert "session=<redacted>" in page.locator("#wsTargetValue").inner_text()

        # 4. 普通の URL は今と同じ表示を維持
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_normal}", wait_until="domcontentloaded")
        page.wait_for_function(
            "(u) => (document.querySelector('#scanContext .scan-target-url')?.textContent || '') === u",
            arg=url_normal,
        )
        page.wait_for_function(
            "(u) => (document.getElementById('wsTargetValue')?.textContent || '') === u",
            arg=url_normal,
        )

        # 5. Portal / History 画面（summary-modules.js）の scan.target も壊れた URL の秘密を出さず通常 URL を維持
        page.goto(f"{ui_harness.server_url}/app#/history", wait_until="domcontentloaded")
        page.wait_for_function(
            "(u) => (document.getElementById('summarySurface')?.textContent || '').includes(u)",
            arg=url_normal,
        )
        sum_html = page.locator("#summarySurface").evaluate("el => el.outerHTML")
        assert "MARKER_HDR_BR" not in sum_html and "MARKER_HDR_S" not in sum_html
        assert "MARKER_HDR_UI" not in sum_html and "MARKER_HDR_TOK" not in sum_html
        assert "[redacted-url]" in sum_html
        assert "http://&lt;redacted&gt;@a.invalid/p?token=&lt;redacted&gt;" in sum_html

        # 6. コパイロット（advisor-panel-module.js）の active_target も壊れた URL の秘密を出さない
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_broken}", wait_until="domcontentloaded")
        page.wait_for_function(
            "() => (document.getElementById('wsTargetValue')?.textContent || '') === '[redacted-url]'"
        )
        page.locator("#contextChatToggleBtn").click()
        page.wait_for_function(
            "() => (document.getElementById('contextChatPanel')?.textContent || '').includes('対象: [redacted-url]')"
        )
        panel_html = page.locator("#contextChatPanel").evaluate("el => el.outerHTML")
        assert "MARKER_HDR_BR" not in panel_html and "MARKER_HDR_S" not in panel_html
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_summary_modules_diff_portal_and_history_search_redact_malformed_targets():
    """F6: Diff モーダル・Portal の状態カード・History 検索で壊れた対象 URL の秘密が露出・検索一致しないこと。"""
    import subprocess

    script = r"""
const fs = require('fs'), vm = require('vm');
class El {
  constructor(tag) {
    this.tagName = tag; this.children = []; this.events = {}; this.attributes = {};
    this.hidden = false; this.value = ''; this.title = ''; this.className = '';
  }
  append(...items) { this.children.push(...items); }
  prepend(item) { this.children.unshift(item); }
  appendChild(item) { this.children.push(item); return item; }
  replaceChildren(...items) { this.children = items; }
  addEventListener(name, fn) { this.events[name] = fn; }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  removeAttribute(k) { delete this.attributes[k]; }
  showModal() { this.open = true; }
  close() { this.open = false; }
  remove() { this.removed = true; }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text || this.children.map((c) => (typeof c === 'string' ? c : c.textContent)).join(''); }
}
const body = new El('body');
const doc = {
  body,
  createElement: (t) => new El(t),
  getElementById: () => null,
};
const ctx = { URL, URLSearchParams, console, document: doc };
ctx.window = ctx;
for (const f of ['summary-reader.js', 'history-labels.js', 'findings-module.js', 'crawl-module.js', 'workspace-module.js', 'summary-modules.js']) {
  vm.runInNewContext(fs.readFileSync(`templates/ui/${f}`, 'utf8'), ctx);
}
const api = {
  get: async (path) => {
    if (path.startsWith('/api/v1/scans?')) {
      return { ok: true, data: { scans: [
        { id: 'scan_hist_sec', target: 'http:////u:MARKER_SEARCH@a.invalid/p', status: 'done', findings_count: 1 },
        { id: 'scan_hist_ok', target: 'http://ok.invalid/app', status: 'done', findings_count: 0 },
      ], total: 2, offset: 0, limit: 25, has_more: false, storage: { total_bytes: 0 } } };
    }
    if (path === '/api/v1/scans') {
      return { ok: true, data: { scans: [
        { id: 'scan_diff_1', target: 'http://ok.invalid/app', status: 'done', findings_count: 1 },
      ], storage: { total_bytes: 0, retention_days: 3 } } };
    }
    if (path === '/api/v1/scan/status') {
      return { ok: true, data: { status: 'scanning', target: 'http:////u:MARKER_PORTAL@a.invalid/p' } };
    }
    if (path === '/api/v1/schedules') return { ok: true, data: { schedules: [] } };
    if (path === '/api/v1/scans/scan_diff_1/diff') {
      return { ok: true, data: { scan_id: 'scan_diff_1', target: 'http:////u:MARKER_DIFF@a.invalid/p', new: [], fixed: [], persistent: [] } };
    }
    throw new Error(path);
  },
};
const surface = new El('div'), title = new El('h1'), context = new El('span');
const modules = ctx.VulixSummaryModules.createSummaryModules({
  api, surfaceEl: surface, titleEl: title, contextEl: context, hideOthers() {}, clearMessage() {},
});
const collect = (node, acc = []) => { acc.push(node); (node.children || []).forEach((c) => { if (c && typeof c === 'object') collect(c, acc); }); return acc; };
(async () => {
  // 1. Portal status card + Diff modal
  await modules[0].mount();
  const portalText = surface.textContent;
  const diffBtn = collect(surface).find((n) => n.tagName === 'button' && n.textContent === '差分');
  await diffBtn.events.click();
  const dialog = collect(surface).find((n) => n.tagName === 'dialog');
  const diffText = dialog ? dialog.textContent : '';

  // 2. History search filter
  await modules[1].mount();
  const searchInput = collect(surface).find((n) => n.tagName === 'input');
  searchInput.value = 'MARKER_SEARCH';
  searchInput.events.input();
  const afterSecretQuery = surface.textContent;
  searchInput.value = 'scan_hist_sec';
  searchInput.events.input();
  const afterIdQuery = surface.textContent;

  console.log(JSON.stringify({ portalText, diffText, afterSecretQuery, afterIdQuery }));
})().catch((e) => { console.error(e); process.exitCode = 1; });
"""
    res = subprocess.run(["node", "-e", script], cwd=ROOT, capture_output=True, text=True, check=True)
    out = json.loads(res.stdout)
    assert "MARKER_PORTAL" not in out["portalText"] and "[redacted-url]" in out["portalText"]
    assert "MARKER_DIFF" not in out["diffText"] and "[redacted-url]" in out["diffText"]
    assert "MARKER_SEARCH" not in out["afterSecretQuery"] and "scan_hist_sec" not in out["afterSecretQuery"]
    assert "scan_hist_sec" in out["afterIdQuery"] and "[redacted-url]" in out["afterIdQuery"]


def test_crawl_scan_selector_redacts_schemeless_userinfo_and_preserves_http(ui_harness: UIHarness):
    """F3: Crawl の検査選択欄が scheme の無い u:pass@host を伏せ、http(s) の表示を保つこと。"""
    require_browser()
    scan_sl = "scan_crawl_sl"
    scan_ui = "scan_crawl_ui"
    scan_ok = "scan_crawl_ok"
    _seed_scan(ui_harness.output_dir, scan_sl, target="u:MARKER_SL@host.invalid/p")
    _seed_scan(ui_harness.output_dir, scan_ui, target="http://u:MARKER_UI@a.invalid/p?token=MARKER_TOK")
    _seed_scan(ui_harness.output_dir, scan_ok, target="http://b.invalid/app?page=2")

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        page.goto(f"{ui_harness.server_url}/app#/crawl?scan={scan_ok}", wait_until="domcontentloaded")
        page.wait_for_function(
            "(id) => Array.from(document.querySelectorAll('#crawlSurface select[aria-label=\"Scan selection\"] option')).some((o) => o.value === id)",
            arg=scan_sl,
        )
        opts = page.evaluate(
            "() => Object.fromEntries(Array.from(document.querySelectorAll('#crawlSurface select[aria-label=\"Scan selection\"] option')).map((o) => [o.value, o.textContent]))"
        )
        assert opts[scan_sl] == f"{scan_sl} ([redacted-url])", opts[scan_sl]
        assert "MARKER_SL" not in opts[scan_sl]
        assert opts[scan_ui] == f"{scan_ui} (http://<redacted>@a.invalid/p?token=<redacted>)", opts[scan_ui]
        assert "MARKER_UI" not in opts[scan_ui] and "MARKER_TOK" not in opts[scan_ui]
        assert opts[scan_ok] == f"{scan_ok} (http://b.invalid/app?page=2)", opts[scan_ok]
        ui_harness.assert_no_errors(page)
    finally:
        page.close()
