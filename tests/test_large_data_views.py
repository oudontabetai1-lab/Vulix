"""大量データ表示・サーバー側検索・監査詳細・差分ダイアログ・Findings同期の検証テスト。

127.0.0.1 の空きポートのみを使用し、外部通信や実スキャンは一切行わない。
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import threading
import time

from fastapi.testclient import TestClient
import pytest

from tests.ui_harness import STANDARD_VIEWPORTS, UIHarness, require_browser, ui_harness
from wscan import output_masks
from wscan.audit_detail import (
    AUDIT_DETAIL_ACTIONS,
    AUDIT_DETAIL_HIDDEN,
    sanitize_audit_detail,
    sanitize_audit_entry,
)
from wscan.monitor import MonitorServer
from wscan.traffic_reader import MAX_PAGE_LIMIT, read_traffic_log

ROOT = Path(__file__).resolve().parents[1]

SENTINEL_USERINFO = "SENTINEL_USER_SECRET_9001"
SENTINEL_QUERY = "SENTINEL_QUERY_TOKEN_9002"
SENTINEL_BEARER = "SENTINEL_BEARER_JWT_9003"
SENTINEL_COOKIE = "SENTINEL_COOKIE_SESS_9004"
SENTINEL_SETCOOKIE = "SENTINEL_SETCOOKIE_9005"
SENTINEL_POST = "SENTINEL_POST_PASS_9006"
SENTINEL_JSON = "SENTINEL_JSON_KEY_9007"
SENTINEL_CFG = "SENTINEL_CFG_URL_SECRET_9008"


def _seed_traffic_file(log_path: Path, count: int, *, start: int = 0, append: bool = False) -> None:
    mode = "a" if append else "w"
    with open(log_path, mode, encoding="utf-8") as fp:
        for i in range(start, start + count):
            is_last = i == start + count - 1
            rec = {
                "id": f"req_{i:05d}",
                "method": "POST" if i % 5 == 0 else "GET",
                "url": (
                    f"http://user:{SENTINEL_USERINFO}@127.0.0.1:8000/items/{i}"
                    f"?token={SENTINEL_QUERY}&item=tag_{i:05d}"
                ),
                "status": 200 if i % 4 != 0 else 404,
                "source": "scanner" if i % 2 == 0 else "browser",
                "request_headers": {
                    "Authorization": f"Bearer {SENTINEL_BEARER}",
                    "Cookie": f"sid={SENTINEL_COOKIE}",
                    "Content-Type": "application/json",
                },
                "response_headers": {
                    "Set-Cookie": f"s={SENTINEL_SETCOOKIE}; HttpOnly",
                    "Content-Type": "application/json",
                },
                "post_data": json.dumps({"password": SENTINEL_POST, "api_token": SENTINEL_JSON, "idx": i}) if i % 5 == 0 else None,
                "response_body": json.dumps({"marker": f"findme_{i:05d}", "secret_tag": "ok"}) if is_last or i % 100 == 0 else '{"ok":true}',
                "ts": 1700000000.0 + i * 0.1,
            }
            fp.write(json.dumps(rec) + "\n")


# ── 1. Traffic API 境界検証・伏せ字後検索（センチネル非漏えい） ──────────────

@pytest.mark.parametrize(
    "sentinel",
    [SENTINEL_USERINFO, SENTINEL_QUERY, SENTINEL_BEARER, SENTINEL_COOKIE, SENTINEL_SETCOOKIE, SENTINEL_POST, SENTINEL_JSON, SENTINEL_CFG],
)
def test_traffic_search_and_entry_id_never_leak_pre_redaction_secrets(tmp_path: Path, sentinel: str):
    """伏せる前の秘密値で検索しても matched_total=0 かつ entry_id 未解決であることを検証する。"""
    scan_id = "scan_sentinel"
    scan_dir = tmp_path / scan_id
    scan_dir.mkdir()
    rec = {
        "id": "req_secret_01",
        "method": "POST",
        "url": f"http://u:{SENTINEL_USERINFO}@127.0.0.1:8000/api?token={SENTINEL_QUERY}&cfg={SENTINEL_CFG}&safe=visible_ok",
        "status": 200,
        "source": "scanner",
        "request_headers": {"Authorization": f"Bearer {SENTINEL_BEARER}", "Cookie": f"sid={SENTINEL_COOKIE}"},
        "response_headers": {"Set-Cookie": f"auth={SENTINEL_SETCOOKIE}"},
        "post_data": f"password={SENTINEL_POST}&api_token={SENTINEL_JSON}&note=public_body",
        "response_body": f"Bearer {SENTINEL_BEARER} ok_resp",
        "ts": 1700000001.0,
    }
    (scan_dir / "http_requests.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")

    srv = MonitorServer(output_dir=scan_dir)
    client = TestClient(srv.app)
    with output_masks.scope({"login_url": f"http://127.0.0.1:8000/api?cfg={SENTINEL_CFG}"}):
        # q 検索・url フィルタ・q+entry_id 解決のいずれでも秘密の存在を推測できない
        for params in (
            {"q": sentinel},
            {"url": sentinel},
            {"q": sentinel, "entry_id": "req_secret_01"},
        ):
            resp = client.get(f"/api/v1/scans/{scan_id}/traffic", params=params)
            assert resp.status_code == 200
            body = resp.json()
            assert body["entries"] == []
            assert body["matched_total"] == 0
            assert body["resolved_entry_index"] is None
            assert sentinel not in json.dumps(body)

        # 非機密の値は検索一致し、応答に秘密値は一切含まれない
        ok_resp = client.get(f"/api/v1/scans/{scan_id}/traffic", params={"q": "visible_ok", "entry_id": "req_secret_01"})
        assert ok_resp.status_code == 200
        ok_body = ok_resp.json()
        assert ok_body["matched_total"] == 1
        assert ok_body["resolved_entry_index"] == 0
        assert sentinel not in json.dumps(ok_body)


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
    ],
)
def test_traffic_api_validates_new_query_params_and_clamps_offset_limit(tmp_path: Path, params: dict):
    """新引数の境界違反は 400、既存の offset/limit は範囲内へ丸めて実使用値を返す。"""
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
        ("mfa_email_settings_test", "ok=True", False, "ok=True"),
        ("server_settings_update", "keys=allowed_target_hosts,ws_queue_limit", False, "keys=allowed_target_hosts"),
        ("llm_connection_test", "provider=ollama destination=http://127.0.0.1:11434/api/tags allowed=True reason=local", False, "provider=ollama"),
        ("context_chat_turn", "conv_01 status=completed items=2", False, "conv_01 status=completed items=2"),
        # 300 字切り詰め行（途中で切れた秘密の漏えい防止）
        ("scan_start", "https://example.test/" + "a" * 279, True, AUDIT_DETAIL_HIDDEN),
        # host/port として解釈できない URL（途中で切れた userinfo を含む）
        ("scan_start", "https://user:pass", True, AUDIT_DETAIL_HIDDEN),
        ("scan_start", "https://user:", True, AUDIT_DETAIL_HIDDEN),
        ("scan_start", "https://example.test:99999/p", True, AUDIT_DETAIL_HIDDEN),
        ("schedule_add", "https://user:pass (12h)", True, AUDIT_DETAIL_HIDDEN),
        ("scan_start", "javascript:alert(1)", True, AUDIT_DETAIL_HIDDEN),
        # 秘密名ファイル・未知アクション・制御文字
        ("upload", "api_secret_key.pem", True, AUDIT_DETAIL_HIDDEN),
        ("unknown_legacy_action", "secret=CANARY", True, AUDIT_DETAIL_HIDDEN),
        ("scan_abort", "bad\nid", True, AUDIT_DETAIL_HIDDEN),
    ],
)
def test_audit_detail_sanitization_cases(action: str, raw: str, expect_suppressed: bool, expect_sub: str):
    """純粋関数 sanitize_audit_detail の許可/抑止（300字・不正URL・秘密名・未知操作）を検証する。"""
    detail, suppressed = sanitize_audit_detail(action, raw)
    assert suppressed is expect_suppressed
    assert expect_sub in detail
    for leak in ("SEC123", "CANARY", "user:pass", "api_secret_key"):
        assert leak not in detail

    entry = sanitize_audit_entry({"ts": "2026-12-25T12:00:00", "ip": "127.0.0.1", "action": action, "detail": raw})
    assert entry["detail_suppressed"] is expect_suppressed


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


# ── 3. Headless E2E（1000/10000件到達・検索・追記・切替競合・差分・監査・Findings同期） ──

@pytest.mark.parametrize("count", [1000, 10000])
def test_e2e_traffic_large_scale_reach_last_search_and_dom_cap(ui_harness: UIHarness, count: int):
    """1,000 件と 10,000 件で末尾要求への到達・全件検索・応答時間・DOM 行数上限（<=100）を検証する。"""
    require_browser()
    scan_id = f"scan_large_{count}"
    scan_dir = ui_harness.output_dir / scan_id
    scan_dir.mkdir(parents=True, exist_ok=True)
    (scan_dir / "evidence.json").write_text(json.dumps({"status": "done", "target": "http://127.0.0.1:8000", "findings": []}), encoding="utf-8")
    _seed_traffic_file(scan_dir / "http_requests.jsonl", count)

    last_id = f"req_{count - 1:05d}"
    last_marker = f"findme_{count - 1:05d}"

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        t0 = time.perf_counter()
        page.goto(f"{ui_harness.server_url}/app#/traffic?scan={scan_id}", wait_until="domcontentloaded")
        page.locator(".traffic-row").first.wait_for(state="visible")
        first_load_sec = time.perf_counter() - t0
        assert first_load_sec < 8.0
        assert page.locator(".traffic-row").count() <= 100
        badge = page.locator(".traffic-count-badge").inner_text()
        assert f"{count:,}" in badge and "1〜100" in badge

        # 末尾ページへ移動して最後の要求へ到達
        t1 = time.perf_counter()
        page.locator('button[data-page-action="last"]').click()
        page.locator(f'tr[data-entry-id="{last_id}"]').wait_for(state="visible")
        jump_sec = time.perf_counter() - t1
        assert jump_sec < 5.0
        assert page.locator(".traffic-row").count() <= 100
        assert f"{count:,}" in page.locator(".traffic-count-badge").inner_text()

        # 全件の URL・メソッド・本文先頭 256 字を検索して末尾要求へ到達
        t2 = time.perf_counter()
        page.locator(".traffic-search-input").fill(last_marker)
        page.locator(".traffic-search-input").press("Enter")
        page.wait_for_function(
            f"() => document.querySelectorAll('.traffic-row').length === 1 && !!document.querySelector('tr[data-entry-id=\"{last_id}\"]')"
        )
        search_sec = time.perf_counter() - t2
        assert search_sec < 5.0
        assert "256 字" in page.locator(".traffic-count-badge").inner_text()

        # 伏せ字前の秘密語検索は 0 件
        page.locator(".traffic-search-input").fill(SENTINEL_QUERY)
        page.locator(".traffic-search-input").press("Enter")
        page.wait_for_function("() => document.querySelectorAll('.traffic-row').length === 0")
        assert SENTINEL_QUERY not in page.locator("#trafficSurface").inner_text()
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_e2e_traffic_live_append_and_scan_switch_stale_response_guard(ui_harness: UIHarness):
    """実行中追記での重複/欠落ゼロと、スキャン切替時の遅延古い応答の破棄を検証する。"""
    require_browser()
    for sid, n in (("scan_a_slow", 120), ("scan_b_fast", 3)):
        d = ui_harness.output_dir / sid
        d.mkdir(parents=True, exist_ok=True)
        (d / "evidence.json").write_text(json.dumps({"status": "done", "target": f"http://127.0.0.1/{sid}", "findings": []}), encoding="utf-8")
        _seed_traffic_file(d / "http_requests.jsonl", n)

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        # 1. 実行中追記: 120 件 -> 145 件
        page.goto(f"{ui_harness.server_url}/app#/traffic?scan=scan_a_slow", wait_until="domcontentloaded")
        page.locator(".traffic-row").first.wait_for(state="visible")
        _seed_traffic_file(ui_harness.output_dir / "scan_a_slow" / "http_requests.jsonl", 25, start=120, append=True)
        page.locator('button[data-page-action="next"]').click()
        page.locator('tr[data-entry-id="req_00144"]').wait_for(state="visible")
        row_ids = page.locator(".traffic-row").evaluate_all("els => els.map(e => e.dataset.entryId)")
        assert len(row_ids) == 45 and len(set(row_ids)) == 45
        assert row_ids[0] == "req_00100" and row_ids[-1] == "req_00144"

        # 2. スキャン切替時の古い応答混入防止: scan_a_slow を遅延中に scan_b_fast へ切替
        release = threading.Event()
        delayed = threading.Event()

        def handle_slow(route):
            if "scan_a_slow" in route.request.url and not delayed.is_set():
                delayed.set()
                release.wait(timeout=3.0)
            route.continue_()

        page.route("**/api/v1/scans/*/traffic*", handle_slow)
        page.locator(".traffic-refresh-btn").click()
        assert delayed.wait(timeout=3.0)
        page.locator(".traffic-scan-select").select_option("scan_b_fast")
        page.wait_for_function("() => document.querySelectorAll('.traffic-row').length === 3")
        release.set()
        page.wait_for_timeout(250)
        assert page.locator(".traffic-row").count() == 3
        assert "全 3 件" in page.locator(".traffic-count-badge").inner_text()
        page.unroute("**/api/v1/scans/*/traffic*", handle_slow)
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_e2e_findings_beyond_500_crosslink_and_filter_sync(ui_harness: UIHarness):
    """500 件超ログへの Findings→Traffic 遷移と、絞り込み外バナー・選択解除・URL 同期を検証する。"""
    require_browser()
    scan_id = "scan_find_sync"
    d = ui_harness.output_dir / scan_id
    d.mkdir(parents=True, exist_ok=True)
    _seed_traffic_file(d / "http_requests.jsonl", 1000)
    findings = [
        {"id": "f_low_1", "check_type": "xss", "severity": "low", "url": "http://127.0.0.1:8000/items/949?item=tag_00949", "field_name": "q", "method": "GET", "verification_state": "reproduced"},
        {"id": "f_crit_1", "check_type": "sqli", "severity": "critical", "url": "http://127.0.0.1:8000/items/10?item=tag_00010", "field_name": "id", "method": "POST", "verification_state": "reproduced"},
    ]
    (d / "evidence.json").write_text(json.dumps({"status": "done", "target": "http://127.0.0.1:8000", "findings": findings}), encoding="utf-8")

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        # 1. 950 件目の要求への深リンク解決と遷移
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding=f_low_1", wait_until="domcontentloaded")
        traffic_link = page.locator("#findingsDetailContent [data-cross-link='traffic'] a.findings-cross-link")
        traffic_link.wait_for(state="visible")
        assert traffic_link.get_attribute("href") == f"#/traffic?scan={scan_id}&entry=req_00949"
        traffic_link.click()
        page.locator('tr[data-entry-id="req_00949"].active').wait_for(state="visible")

        # 2. 絞り込みで選択中 Finding が外れたときの明示・選択解除・URL 同期
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}&finding=f_low_1", wait_until="domcontentloaded")
        page.locator("#findingsListContent .findings-list-card.active").wait_for(state="visible")
        page.locator("#filterSeverity").select_option("critical")
        banner = page.locator(".findings-filtered-out-banner")
        banner.wait_for(state="visible")
        assert "絞り込みの対象外" in banner.inner_text()
        assert page.locator("#findingsListContent .findings-list-card.active").count() == 0
        assert "finding=f_low_1" in page.evaluate("() => location.hash")
        assert "severity=critical" in page.evaluate("() => location.hash")

        # 選択解除で詳細と URL から finding を外す
        page.locator(".findings-clear-selection-btn").click()
        page.locator("#findingsDetailEmpty").wait_for(state="visible")
        assert "finding=" not in page.evaluate("() => location.hash")
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_e2e_history_diff_dialog_and_audit_safe_details(ui_harness: UIHarness):
    """履歴差分ダイアログ（フォーカス・Escape復帰・0件・404失敗）と監査詳細・401表示を検証する。"""
    require_browser()
    for sid, findings in (("20261225_100000", []), ("20261225_110000", [])):
        d = ui_harness.output_dir / sid
        d.mkdir(parents=True, exist_ok=True)
        (d / "evidence.json").write_text(json.dumps({"status": "done", "target": "http://127.0.0.1:8000", "findings": findings}), encoding="utf-8")
        (d / "scan_config.json").write_text(json.dumps({"config": {"url": "http://127.0.0.1:8000"}}), encoding="utf-8")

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
        # 1. 履歴差分ダイアログ: 0 件・フォーカス移動・Escape で元ボタンへ復帰
        page.goto(f"{ui_harness.server_url}/app#/history", wait_until="domcontentloaded")
        diff_btns = page.locator("#summarySurface button:has-text('差分')")
        diff_btns.first.wait_for(state="visible")
        diff_btns.nth(0).click()  # 最新 110000 vs 100000 -> 0 件
        dlg = page.locator('.diff-dialog[role="dialog"][aria-modal="true"]')
        dlg.wait_for(state="visible")
        assert page.evaluate("() => !!document.activeElement?.closest('.diff-dialog')")
        page.locator(".diff-dialog-empty").wait_for(state="visible")
        assert "差分はありません" in dlg.inner_text()
        page.keyboard.press("Escape")
        dlg.wait_for(state="hidden")
        assert page.evaluate("() => document.activeElement?.textContent === '差分'")

        # 2. 失敗表示（比較対象なし 404）
        diff_btns.nth(1).click()  # 最古 100000 -> 404
        dlg.wait_for(state="visible")
        err = dlg.locator('[role="alert"]')
        err.wait_for(state="visible")
        assert "見つかりません" in err.inner_text()
        dlg.locator(".ui-dialog-header button").click()
        dlg.wait_for(state="hidden")

        # 3. 監査ログの安全詳細表示と秘密抑止
        page.goto(f"{ui_harness.server_url}/app#/audit", wait_until="domcontentloaded")
        page.locator("#summarySurface tbody tr").first.wait_for(state="visible")
        audit_text = page.locator("#summarySurface").inner_text()
        assert "https://<redacted>@example.test/?token=<redacted>" in audit_text
        assert AUDIT_DETAIL_HIDDEN in audit_text
        for leak in ("CANARY_AUDIT", "CANARY_UNKNOWN", "user:pass"):
            assert leak not in audit_text

        # 4. 401 認証エラー表示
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
