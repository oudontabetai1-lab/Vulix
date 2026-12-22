"""常駐 Advisor パネル・通知・探索開始 UI の純粋判定・API・安全境界回帰テスト。

- 通知: 受動アラート＋Advisor 分析結果の重複抑制・既読・フィルタ・頻度・Assessment 隔離・機密除去
- ゼロ通信境界: コパイロット・通知・チャット・Advisor カード・Assessment Memory の全経路で
  実カウント対象サーバーへの通信が厳密に 0 件であること
- llm_privacy 信頼境界: Advisor へ渡す文脈から秘密値・Cookie・認証ヘッダを除去
- 探索開始 API: 4 方式（HTTP Crawler / Browser Crawler / LLM Browser Agent / 手動観測）の
  個別・併用、権限確認（サーバー発行単回トークン＋サーバー側スコープ）、認証値非表示、
  手動観測のみのゼロ追加通信、LLM 無効時の決定論方式利用可否、探索グラフへの接続
- Node.js 契約テスト: UI 純粋関数と timer 非残留
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import httpx
import shutil
import subprocess
import threading
import time
import asyncio

import pytest
from starlette.testclient import TestClient

from wscan.monitor import MonitorServer, SESSION_COOKIE, _session_value
from wscan.request_logger import RequestLogger

ROOT = Path(__file__).resolve().parents[1]


def test_notification_delivery_frequency_suppression_and_digest(monkeypatch):
    from wscan.workspace_notifications import AssessmentNotificationStore
    import wscan.workspace_notifications as notifications

    current = [100.0]
    monkeypatch.setattr(notifications.time, "monotonic", lambda: current[0])
    store = AssessmentNotificationStore()
    first = {"id": "notice-one", "title": "保存済み分析", "read": False}
    second = {"id": "notice-two", "title": "受動アラート", "read": False}
    assert store.delivery("analyst", "default", [first])["count"] == 1
    assert store.delivery("analyst", "default", [first])["count"] == 0
    store.update_preferences("analyst", "default", {"frequency": "muted"})
    assert store.delivery("analyst", "default", [first, second])["count"] == 0
    store.update_preferences("analyst", "default", {"frequency": "digest"})
    current[0] = 120.0
    assert store.delivery("analyst", "default", [first, second])["count"] == 0
    current[0] = 161.0
    delivered = store.delivery("analyst", "default", [first, second])
    assert delivered["count"] == 1
    assert delivered["summary"] == "新しい通知 1 件"
    assert store.delivery("analyst", "another", [first])["count"] == 1


def _start_counting_target_server():
    hits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(f"GET {self.path}")
            if "selected_session=browser-fixture" in (self.headers.get("Cookie") or ""):
                srv.selected_session_seen = True
            body = (
                b"<html><body><h1>Target App</h1>"
                b"<a href='/about'>About</a>"
                b"<a href='/docs'>Docs</a>"
                b"</body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            hits.append(f"POST {self.path}")
            self.send_response(200)
            self.end_headers()

        def log_message(self, fmt, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.selected_session_seen = False
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, f"http://127.0.0.1:{port}", hits


def _node_json(script: str):
    node = shutil.which("node")
    assert node, "Node.js is required"
    proc = subprocess.run(
        [node, "-"],
        input=script,
        text=True,
        capture_output=True,
        cwd=ROOT,
        check=True,
    )
    return json.loads(proc.stdout)


def _seed_assessment_scans(base_dir: Path, target_url: str) -> None:
    # Assessment A (default)
    dir_a = base_dir / "20261221_010000"
    dir_a.mkdir(parents=True, exist_ok=True)
    (dir_a / "evidence.json").write_text(
        json.dumps({
            "target": target_url,
            "scan_date": "2026-12-21T01:00:00Z",
            "status": "done",
            "mode": "normal",
            "assessment_id": "default",
            "visited_urls": [target_url, f"{target_url}/search?q=1"],
            "findings": [
                {
                    "id": "f_alpha_1",
                    "url": f"{target_url}/search?q=1",
                    "field_name": "q",
                    "check_type": "xss",
                    "severity": "high",
                    "evidence": "Reflected input; Cookie: session=TOP_SECRET_COOKIE_ALPHA; Authorization: Bearer ALPHA_SECRET_JWT",
                    "verified": True,
                    "verification_state": "reproduced",
                    "provenance": "scanner",
                }
            ],
        }),
        encoding="utf-8",
    )
    (dir_a / "passive_alerts.json").write_text(
        json.dumps({
            "alerts": [
                {
                    "alert_id": "alert_dup_1",
                    "rule_id": "missing_content-security-policy",
                    "severity": "medium",
                    "url": f"{target_url}/search",
                    "status": "open",
                    "evidence": {
                        "reason": "Missing CSP header (Cookie: session=SECRET_IN_ALERT)",
                        "capture_ids": ["capture-sha256:111111111111111111111111"],
                        "timestamps": ["2026-12-21T01:00:01Z"],
                    },
                },
                {
                    "alert_id": "alert_dup_1",
                    "rule_id": "missing_content-security-policy",
                    "severity": "medium",
                    "url": f"{target_url}/search",
                    "status": "open",
                    "evidence": {
                        "reason": "Missing CSP header (Cookie: session=SECRET_IN_ALERT)",
                        "capture_ids": ["capture-sha256:222222222222222222222222"],
                        "timestamps": ["2026-12-21T01:00:05Z"],
                    },
                },
                {
                    "alert_id": "alert_high_1",
                    "rule_id": "info_error_pattern",
                    "severity": "high",
                    "url": f"{target_url}/debug",
                    "status": "open",
                    "evidence": {
                        "reason": "Stack trace detected",
                        "capture_ids": ["capture-sha256:333333333333333333333333"],
                        "timestamps": ["2026-12-21T01:00:09Z"],
                    },
                },
            ]
        }),
        encoding="utf-8",
    )
    (dir_a / "advisor_reviews.jsonl").write_text(
        json.dumps({
            "card_id": "card_alpha_1",
            "event": {
                "action": "analysis",
                "state": "open",
                "model": "deterministic",
                "timestamp": "2026-12-21T01:01:00Z",
                "notes": ["対象のスコープと前提条件を確認してください。"],
                "llm_status": "succeeded",
                "llm_reason": "ok",
            },
        }) + "\n",
        encoding="utf-8",
    )

    # Assessment B (isolated)
    dir_b = base_dir / "20261221_020000"
    dir_b.mkdir(parents=True, exist_ok=True)
    (dir_b / "evidence.json").write_text(
        json.dumps({
            "target": "http://beta.internal.local",
            "scan_date": "2026-12-21T02:00:00Z",
            "status": "done",
            "mode": "normal",
            "assessment_id": "assessment_beta",
            "visited_urls": ["http://beta.internal.local/admin"],
            "findings": [],
        }),
        encoding="utf-8",
    )
    (dir_b / "passive_alerts.json").write_text(
        json.dumps({
            "alerts": [
                {
                    "alert_id": "alert_beta_only",
                    "rule_id": "info_tech_headers",
                    "severity": "critical",
                    "url": "http://beta.internal.local/admin",
                    "status": "open",
                    "evidence": {
                        "reason": "BETA_PRIVATE_ALERT_CONTENT",
                        "capture_ids": ["capture-sha256:aaaaaaaaaaaaaaaaaaaaaaaa"],
                        "timestamps": ["2026-12-21T02:00:01Z"],
                    },
                }
            ]
        }),
        encoding="utf-8",
    )


def test_notifications_dedup_read_filters_frequency_and_assessment_isolation(tmp_path: Path, monkeypatch):
    """通知の重複抑制・既読・フィルタ・頻度・Assessment 隔離・機密マスクを実 API で検証する。"""
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    _seed_assessment_scans(tmp_path, "http://alpha.internal.local")

    server = MonitorServer(port=0, output_dir=str(tmp_path))
    client = TestClient(server.app)
    client.__enter__()

    r_default = client.get("/api/v1/workspace/notifications?assessment_id=default")
    assert r_default.status_code == 200
    data = r_default.json()
    items = data["notifications"]
    assert data["assessment_id"] == "default"
    assert len(items) >= 3  # 2 deduplicated passive alerts + 1 advisor analysis

    # 重複した alert_dup_1 は 1 件に統合され occurrence_count == 2
    dup_items = [it for it in items if it.get("source_id") == "alert_dup_1"]
    assert len(dup_items) == 1
    assert dup_items[0]["occurrence_count"] == 2
    assert "SECRET_IN_ALERT" not in json.dumps(data)

    # 別 Assessment の通知・内容は一切含まれない
    assert "BETA_PRIVATE_ALERT_CONTENT" not in json.dumps(data)
    assert all(it["assessment_id"] == "default" for it in items)

    # Assessment B 側には Assessment B の通知のみ表示
    r_beta = client.get("/api/v1/workspace/notifications?assessment_id=assessment_beta")
    assert r_beta.status_code == 200
    beta_json = json.dumps(r_beta.json())
    assert "BETA_PRIVATE_ALERT_CONTENT" in beta_json
    assert "alert_high_1" not in beta_json

    # 既読処理（1 件 -> 全件）
    first_id = items[0]["id"]
    r_read = client.post("/api/v1/workspace/notifications/read", json={
        "assessment_id": "default",
        "notification_id": first_id,
    })
    assert r_read.status_code == 200
    assert first_id in r_read.json()["read_ids"]

    # 未読フィルタ・種別フィルタ・重要度フィルタ
    r_unread = client.get("/api/v1/workspace/notifications?assessment_id=default&unread_only=true")
    assert r_unread.status_code == 200
    assert all(it["id"] != first_id for it in r_unread.json()["notifications"])

    r_high = client.get("/api/v1/workspace/notifications?assessment_id=default&min_severity=high")
    assert r_high.status_code == 200
    assert all(it["severity"] in {"high", "critical"} for it in r_high.json()["notifications"])

    r_advisor_only = client.get("/api/v1/workspace/notifications?assessment_id=default&source=advisor_analysis")
    assert r_advisor_only.status_code == 200
    assert len(r_advisor_only.json()["notifications"]) >= 1
    assert all(it["source"] == "advisor_analysis" for it in r_advisor_only.json()["notifications"])

    # 通知頻度の変更（immediate / digest / muted）
    for freq in ("digest", "muted", "immediate"):
        r_pref = client.post("/api/v1/workspace/notifications/preferences", json={
            "assessment_id": "default",
            "frequency": freq,
            "min_severity": "medium",
            "source_filter": "all",
        })
        assert r_pref.status_code == 200
        assert r_pref.json()["preferences"]["frequency"] == freq

    # 不正な頻度は 400
    r_bad = client.post("/api/v1/workspace/notifications/preferences", json={
        "assessment_id": "default",
        "frequency": "realtime_spam",
    })
    assert r_bad.status_code == 400


def test_safety_boundary_zero_target_tx_and_llm_privacy_across_copilot_notifications_chat(tmp_path: Path, monkeypatch):
    """コパイロット・通知・チャット・Advisor カード・Assessment Memory の全経路で対象通信ゼロと llm_privacy 境界を実測。"""
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path / "state"))
    target_srv, target_url, target_hits = _start_counting_target_server()
    req_logger = RequestLogger(output_dir=tmp_path)
    _seed_assessment_scans(tmp_path, target_url)

    server = MonitorServer(
        port=0,
        output_dir=str(tmp_path),
        auth_token="advisor-boundary-token",
    )
    server.llm_cfg = {"provider": "none"}
    client = TestClient(server.app)
    client.__enter__()
    client.cookies.set(SESSION_COOKIE, _session_value("advisor-boundary-token"))
    auth_headers = {"Authorization": "Bearer advisor-boundary-token"}

    try:
        # 1. ワークスペース宣言・通知・既読・設定・Context Chat・Advisor カード・Assessment Memory をすべて通す
        assert client.get("/api/v1/workspace/descriptor?assessment_id=default&scan_id=20261221_010000").status_code == 200
        notif_resp = client.get("/api/v1/workspace/notifications?assessment_id=default&scan_id=20261221_010000")
        assert notif_resp.status_code == 200
        assert client.post("/api/v1/workspace/notifications/read", json={"assessment_id": "default", "all": True}).status_code == 200

        # Context Chat 会話作成・添付・質問（LLM 無効時でも安全に応答し対象通信しない）
        conv_resp = client.post("/api/v1/context-chat/conversations", json={
            "assessment_id": "default",
            "scan_id": "20261221_010000",
            "attached_items": [{"kind": "finding", "item_id": "f_alpha_1", "assessment_id": "default", "scan_id": "20261221_010000"}],
        })
        assert conv_resp.status_code == 201
        conv_body = conv_resp.json()
        # llm_privacy 信頼境界: Cookie / Bearer / 認証ヘッダが解決文脈に漏れない
        resolved_dump = json.dumps(conv_body.get("resolved_context") or {}, ensure_ascii=False)
        assert "TOP_SECRET_COOKIE_ALPHA" not in resolved_dump
        assert "ALPHA_SECRET_JWT" not in resolved_dump

        conv_id = conv_body["conversation"]["id"]
        msg_resp = client.post(f"/api/v1/context-chat/conversations/{conv_id}/messages", json={
            "assessment_id": "default",
            "scan_id": "20261221_010000",
            "question": "この Finding の確認観点を教えてください",
        })
        assert msg_resp.status_code == 200
        assert "TOP_SECRET_COOKIE_ALPHA" not in msg_resp.text
        assert "ALPHA_SECRET_JWT" not in msg_resp.text

        # Advisor カード取得・再分析・レビュー
        cards_resp = client.get("/api/v1/scans/20261221_010000/advisor-cards")
        assert cards_resp.status_code == 200
        cards = cards_resp.json().get("cards") or []
        if cards:
            card = cards[0]
            rev_resp = client.post(f"/api/v1/scans/20261221_010000/advisor-cards/{card['id']}/review", json={
                "action": "reanalyze",
                "actor": "analyst",
                "reason": "manual reanalyze check",
                "version": card["version"],
            })
            assert rev_resp.status_code == 200

        # Assessment Memory へのノート・レビュー保存（Cookie/秘密は自動秘匿）
        mem_resp = client.post(
            "/api/v1/projects/default/assessments/default/memory",
            headers=auth_headers,
            json={
                "kind": "note",
                "scan_id": "20261221_010000",
                "provenance": "human_edited",
                "content": "手動確認メモ Cookie: session=NOTE_SECRET_COOKIE Authorization: Bearer NOTE_SECRET_BEARER",
            },
        )
        assert mem_resp.status_code == 200
        assert "NOTE_SECRET_COOKIE" not in mem_resp.text
        assert "NOTE_SECRET_BEARER" not in mem_resp.text

        # 対象サーバーへの実通信・スキャン起動が厳密にゼロ
        time.sleep(0.05)
        assert target_hits == [], f"Unexpected target requests: {target_hits}"
        assert req_logger.http_count == 0
        assert server.scan_in_progress is False
    finally:
        client.__exit__(None, None, None)
        target_srv.shutdown()
        target_srv.server_close()


def test_exploration_launch_4_methods_token_scope_zero_tx_and_graph_projection(tmp_path: Path, monkeypatch):
    """4 方式の可否・認証値非表示・手動観測ゼロ通信・LLM 無効時の決定論可否・単回トークン確認・実行停止・探索グラフ連携。"""
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    target_srv, target_url, target_hits = _start_counting_target_server()
    _seed_assessment_scans(tmp_path, target_url)

    server = MonitorServer(
        port=0,
        output_dir=str(tmp_path),
    )
    server.llm_cfg = {"provider": "none"}
    server.default_scan_cfg = {
        "url": target_url,
        "auth_user": "alice",
        "auth_pass": "SUPER_SECRET_EXPLORE_PASS",
        "bearer": "SUPER_SECRET_EXPLORE_BEARER",
        "cookies": "sid=SUPER_SECRET_EXPLORE_COOKIE",
        "toggles": {"exploration_only_profile": True},
    }
    client = TestClient(server.app)
    client.__enter__()

    try:
        # 1. 状態取得: 4 方式すべて宣言され、LLM 無効でも決定論方式（http_crawler/browser_crawler/manual_observation）は利用可能
        st_resp = client.get("/api/v1/workspace/exploration/status?assessment_id=default&scan_id=20261221_010000")
        assert st_resp.status_code == 200
        st = st_resp.json()
        methods_by_id = {m["id"]: m for m in st["methods"]}
        assert set(methods_by_id) == {"http_crawler", "browser_crawler", "sasori_crawler", "llm_browser_agent", "manual_observation"}
        assert methods_by_id["http_crawler"]["available"] is True
        assert methods_by_id["manual_observation"]["available"] is True
        assert methods_by_id["manual_observation"]["zero_additional_tx"] is True
        assert methods_by_id["llm_browser_agent"]["available"] is False
        assert methods_by_id["llm_browser_agent"]["reason"]  # 使えない理由を明示

        # 認証情報の値はレスポンスに一切出ない
        st_dump = json.dumps(st, ensure_ascii=False)
        for secret in ("SUPER_SECRET_EXPLORE_PASS", "SUPER_SECRET_EXPLORE_BEARER", "SUPER_SECRET_EXPLORE_COOKIE"):
            assert secret not in st_dump
        assert st["preflight"]["auth_session"]["values_exposed"] is False

        # 2. 確認トークンなしの開始は 403 でブロックされ、単回確認トークンを発行
        r_req = client.post("/api/v1/workspace/exploration/start", json={
            "assessment_id": "default",
            "scan_id": "20261221_010000",
            "methods": ["manual_observation"],
            "budget": {"max_steps": 10, "max_requests": 10, "max_duration_seconds": 60, "max_concurrency": 1},
        })
        assert r_req.status_code == 403
        req_body = r_req.json()
        assert req_body["requires_confirmation"] is True
        assert req_body["zero_additional_tx"] is True
        token = req_body["confirmation_token"]
        assert isinstance(token, str) and len(token) >= 16

        # 別方式（トークン偽装・スコープ改変）は拒否される
        r_mismatch = client.post("/api/v1/workspace/exploration/start", json={
            "assessment_id": "default",
            "scan_id": "20261221_010000",
            "methods": ["http_crawler"],
            "confirmation_token": token,
        })
        assert r_mismatch.status_code == 403

        # 3. 手動観測のみ開始: 成功するが対象サーバーへの追加通信は厳密に 0 件
        r_manual = client.post("/api/v1/workspace/exploration/start", json={
            "assessment_id": "default",
            "scan_id": "20261221_010000",
            "methods": ["manual_observation"],
            "confirmation_token": token,
            "budget": {"max_steps": 10, "max_requests": 10, "max_duration_seconds": 60, "max_concurrency": 1},
        })
        assert r_manual.status_code == 200
        assert r_manual.json()["started"] is True
        assert r_manual.json()["zero_additional_tx"] is True
        assert target_hits == []
        server.observation_pipeline.ingest({
            "source": "manual_browser", "event_kind": "browser_action",
            "url": target_url + "/manual", "method": "GET", "status": 200,
            "state_key": "manual-screen", "exploration_method": "manual_observation",
        })
        client.portal.call(server.observation_pipeline.drain)
        recorded = client.get("/api/v1/scans/20261221_010000/dual-graph").json()
        assert any("manual_observation" in (e.get("metadata") or {}).get("exploration_methods", [])
                   for e in recorded["knowledge_view"]["entities"])
        assert target_hits == []

        # トークンの再利用（リプレイ）は拒否
        r_replay = client.post("/api/v1/workspace/exploration/start", json={
            "assessment_id": "default",
            "scan_id": "20261221_010000",
            "methods": ["manual_observation"],
            "confirmation_token": token,
        })
        assert r_replay.status_code == 403

        # 停止
        r_stop_manual = client.post("/api/v1/workspace/exploration/stop", json={
            "assessment_id": "default",
            "method": "manual_observation",
        })
        assert r_stop_manual.status_code == 200
        assert r_stop_manual.json()["stopped"] is True
        assert target_hits == []

        # 4. 利用不可方式（llm_browser_agent, LLM 無効時）は確認トークンを発行せず 403 拒否
        r_llm_unavail = client.post("/api/v1/workspace/exploration/start", json={
            "assessment_id": "default",
            "scan_id": "20261221_010000",
            "methods": ["llm_browser_agent"],
        })
        assert r_llm_unavail.status_code == 403
        assert not r_llm_unavail.json().get("confirmation_token")

        # 5. HTTP Crawler 開始 -> 実カウントサーバーへ探索専用 GET のみ送信し、探索グラフへ接続（Scan Findings は増やさない）
        r_http_req = client.post("/api/v1/workspace/exploration/start", json={
            "assessment_id": "default",
            "scan_id": "20261221_010000",
            "methods": ["http_crawler"],
            "budget": {"max_steps": 5, "max_requests": 5, "max_duration_seconds": 30, "max_concurrency": 1},
        })
        assert r_http_req.status_code == 403
        http_token = r_http_req.json()["confirmation_token"]
        r_http_start = client.post("/api/v1/workspace/exploration/start", json={
            "assessment_id": "default",
            "scan_id": "20261221_010000",
            "methods": ["http_crawler"],
            "confirmation_token": http_token,
            "budget": {"max_steps": 5, "max_requests": 5, "max_duration_seconds": 30, "max_concurrency": 1},
        })
        assert r_http_start.status_code == 200
        assert r_http_start.json()["started"] is True
        assert r_http_start.json()["graph_link"].startswith("#/crawl")

        # 完了を少し待って、探索結果が GET のみ・探索グラフへ反映されていることを確認
        deadline = time.time() + 5.0
        while time.time() < deadline:
            cur = client.get("/api/v1/workspace/exploration/status?assessment_id=default&scan_id=20261221_010000").json()
            http_state = next(m for m in cur["methods"] if m["id"] == "http_crawler")["state"]
            if http_state in {"completed", "stopped", "failed"}:
                break
            time.sleep(0.05)

        assert len(target_hits) >= 1
        assert all(h.startswith("GET ") for h in target_hits)
        dual = client.get("/api/v1/scans/20261221_010000/dual-graph").json()
        entities = dual.get("knowledge_view", {}).get("entities", [])
        assert any(
            (e.get("metadata") or {}).get("exploration_method") == "http_crawler"
            for e in entities
        )
        # 既存の Scan Findings 件数やスキャン状態は混同・変更しない
        assert server.scan_in_progress is False
        browser_body = {
            "assessment_id": "default", "scan_id": "20261221_010000",
            "methods": ["browser_crawler"],
            "budget": {"max_steps": 3, "max_requests": 8, "max_duration_seconds": 30, "max_concurrency": 1},
        }
        selected_state = tmp_path / "selected-browser-state.json"
        selected_state.write_text(json.dumps({"cookies": [
            {"name": "selected_session", "value": "browser-fixture", "domain": "127.0.0.1", "path": "/"}
        ], "origins": []}))
        server.default_scan_cfg["storage_state"] = str(selected_state)
        issued = client.post("/api/v1/workspace/exploration/start", json=browser_body).json()
        launched = client.post("/api/v1/workspace/exploration/start", json={
            **browser_body, "confirmation_token": issued["confirmation_token"],
        })
        assert launched.status_code == 200
        deadline = time.time() + 15
        while time.time() < deadline:
            cur = client.get("/api/v1/workspace/exploration/status?assessment_id=default&scan_id=20261221_010000").json()
            browser_state = next(m for m in cur["methods"] if m["id"] == "browser_crawler")
            if browser_state["state"] != "running":
                break
            time.sleep(0.05)
        assert browser_state["state"] == "completed", browser_state["last_reason"]
        assert target_srv.selected_session_seen is True
        graph = client.get("/api/v1/scans/20261221_010000/dual-graph").json()
        assert any((e.get("metadata") or {}).get("state_key") and
                   "browser_crawler" in (e.get("metadata") or {}).get("exploration_methods", [])
                   for e in graph["knowledge_view"]["entities"])
        assert all(h.startswith("GET ") for h in target_hits)
    finally:
        client.__exit__(None, None, None)
        target_srv.shutdown()
        target_srv.server_close()


def test_exploration_and_advisor_ui_node_contracts_and_no_dangling_timers():
    """exploration-launch-module.js と context-chat-module.js の純粋関数と timer 非残留を検証する。"""
    res = _node_json("""
const exp = require('./templates/ui/exploration-launch-module.js');
const cc = require('./templates/ui/context-chat-module.js');
const panel = require('./templates/ui/advisor-panel-module.js');
const element = { addEventListener() {}, removeEventListener() {} };
const notifications = panel.createNotifications({
  api: { createScope: () => ({ get: async () => ({ok: false}), cancelAll() {} }) },
  document: { getElementById: () => element }, getAssessmentId: () => 'default', open() {},
});
notifications.destroy();

const manualOnly = exp.summarizeSelection(['manual_observation'], { llmEnabled: false });
const mixed = exp.summarizeSelection(['http_crawler', 'manual_observation'], { llmEnabled: false });
const clampedSmall = cc.clampPanelWidth(120, 1440);
const clampedLarge = cc.clampPanelWidth(1200, 1440);
const clampedMobile = cc.clampPanelWidth(520, 768);

const ctrl = exp.createExplorationLaunchController({ document: null });
ctrl.destroy();

console.log(JSON.stringify({
  methodOrder: exp.METHOD_ORDER,
  manualOnly,
  mixed,
  clampedSmall,
  clampedLarge,
  clampedMobile,
}));
""")
    assert res["methodOrder"] == ["http_crawler", "browser_crawler", "sasori_crawler", "llm_browser_agent", "manual_observation"]
    assert res["manualOnly"]["zeroAdditionalTx"] is True
    assert res["mixed"]["zeroAdditionalTx"] is False
    assert res["mixed"]["deterministicAvailableWhenLlmDisabled"] is True
    assert res["clampedSmall"] >= 320
    assert res["clampedLarge"] <= 720
    assert res["clampedMobile"] <= 768


def test_assessment_exploration_never_crawls_the_default_config_target(tmp_path: Path, monkeypatch):
    """別 Assessment の探索は、サーバー既定設定の対象へ通信しない（自身の Scan 由来スコープのみ）。"""
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    default_srv, default_url, default_hits = _start_counting_target_server()
    beta_srv, beta_url, beta_hits = _start_counting_target_server()
    beta_dir = tmp_path / "20261221_020000"
    beta_dir.mkdir()
    (beta_dir / "evidence.json").write_text(json.dumps({
        "target": beta_url, "scan_date": "2026-12-21T02:00:00Z", "status": "done", "mode": "normal",
        "assessment_id": "assessment_beta", "visited_urls": [beta_url], "findings": [],
    }), encoding="utf-8")
    server = MonitorServer(port=0, output_dir=str(tmp_path))
    server.default_scan_cfg = {"url": default_url, "toggles": {"exploration_only_profile": True}}
    client = TestClient(server.app)
    client.__enter__()
    try:
        body = {"assessment_id": "assessment_beta", "methods": ["http_crawler"],
                "budget": {"max_steps": 3, "max_requests": 5, "max_duration_seconds": 30, "max_concurrency": 1}}
        pre = client.post("/api/v1/workspace/exploration/start", json=body)
        targets = pre.json()["preflight"]["allowed_targets"]["target_urls"]
        assert targets == [beta_url]
        assert client.post("/api/v1/workspace/exploration/start",
                           json={**body, "confirmation_token": pre.json()["confirmation_token"]}).status_code == 200
        deadline = time.time() + 10
        while time.time() < deadline:
            state = client.get("/api/v1/workspace/exploration/status?assessment_id=assessment_beta").json()
            if next(m for m in state["methods"] if m["id"] == "http_crawler")["state"] != "running":
                break
            time.sleep(0.05)
        assert beta_hits
        assert default_hits == []
    finally:
        client.__exit__(None, None, None)
        for srv in (default_srv, beta_srv):
            srv.shutdown()
            srv.server_close()


async def _drive_with_loop_progress_probe(app, paths, module):
    """通知の読取関数を包み、読取が (1) イベントループのスレッド外で走り (2) 読取のあとでもループが進行する
    ことを確かめる。所要時間のしきい値ではなく進行の有無で判定するので、速度や GIL 競合に左右されない。
    ループ上で同期実行されると、ループは進行できないため必ず検出される。"""
    import threading

    state = {"ticks": 0, "on_loop": 0, "progressed": [], "loop_thread": threading.get_ident()}
    stop = False

    async def heartbeat():
        while not stop:
            state["ticks"] += 1
            await asyncio.sleep(0.005)

    def probed(fn):
        def inner(*args, **kwargs):
            result = fn(*args, **kwargs)
            if threading.get_ident() == state["loop_thread"]:
                state["on_loop"] += 1
                return result
            start = state["ticks"]
            deadline = time.monotonic() + 5
            while state["ticks"] == start and time.monotonic() < deadline:
                time.sleep(0.005)
            state["progressed"].append(state["ticks"] > start)
            return result
        return inner

    for name in ("collect_assessment_notifications_with_meta", "collect_assessment_notifications_from_server"):
        setattr(module, name, probed(getattr(module, name)))
    task = asyncio.create_task(heartbeat())
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
            for path in paths:
                assert (await client.get(path)).status_code == 200
    finally:
        stop = True
        await task
    return state


def test_notification_reads_do_not_block_event_loop(tmp_path: Path, monkeypatch):
    """大量の受動アラートがあっても、通知・descriptor の読取はループ外で走りループを止めない。"""
    import wscan.monitor as monitor_mod
    import wscan.workspace_api as workspace_api
    from tests.test_workspace_notifications_and_exploration_guards import _seed_scans

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    for name in ("collect_assessment_notifications_with_meta", "collect_assessment_notifications_from_server"):
        monkeypatch.setattr(workspace_api, name, getattr(workspace_api, name))
    _seed_scans(tmp_path, count=40, alerts_per_scan=400)
    server = MonitorServer(port=0, output_dir=str(tmp_path))
    paths = ["/api/v1/workspace/notifications?assessment_id=default",
             "/api/v1/workspace/descriptor?assessment_id=default"]
    state = asyncio.run(_drive_with_loop_progress_probe(server.app, paths, workspace_api))
    assert state["on_loop"] == 0, "notification reads ran on the event loop thread"
    assert len(state["progressed"]) >= 2 and all(state["progressed"]), "event loop made no progress after a read"
