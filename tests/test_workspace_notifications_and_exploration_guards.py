"""通知読取のイベントループ非ブロック・増分・上限、探索プレフライトの資格情報非表示、
手動観測の Assessment 間競合の扱いを検証する。"""
from __future__ import annotations

import json
from pathlib import Path

from starlette.testclient import TestClient

import wscan.monitor as monitor_mod
import wscan.workspace_notifications as notifications
from wscan.monitor import MonitorServer


def _seed_scans(base: Path, count: int, alerts_per_scan: int) -> None:
    for i in range(count):
        directory = base / f"20261221_{i:06d}"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "evidence.json").write_text(json.dumps({
            "target": "http://alpha.invalid", "scan_date": "2026-12-21T01:00:00Z",
            "status": "done", "mode": "normal", "assessment_id": "default",
            "visited_urls": [], "findings": [],
        }), encoding="utf-8")
        (directory / "passive_alerts.json").write_text(json.dumps({"alerts": [
            {"alert_id": f"a{i}-{j}", "rule_id": f"rule-{j}", "severity": "medium",
             "url": f"http://alpha.invalid/p/{i}/{j}?token=SECRETVALUE{j}",
             "evidence": {"reason": f"Missing header {j} Cookie: session=LEAK{j}",
                          "timestamps": [f"2026-12-21T01:{j % 60:02d}:00Z"]}}
            for j in range(alerts_per_scan)]}), encoding="utf-8")


def test_notification_reads_are_cached_by_file_signature(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    _seed_scans(tmp_path, count=40, alerts_per_scan=400)
    server = MonitorServer(port=0, output_dir=str(tmp_path))
    calls = []
    original = notifications.aggregate_notifications_counted
    monkeypatch.setattr(notifications, "aggregate_notifications_counted",
                        lambda **kw: calls.append(1) or original(**kw))
    with TestClient(server.app) as client:
        first = client.get("/api/v1/workspace/notifications?assessment_id=default")
        client.get("/api/v1/workspace/notifications?assessment_id=default")
        client.get("/api/v1/workspace/descriptor?assessment_id=default")
        assert len(calls) <= 1, "unchanged files must be served from the cache"
        # ファイルが変わったら再計算する
        alerts = tmp_path / "20261221_000000" / "passive_alerts.json"
        alerts.write_text(json.dumps({"alerts": [{"alert_id": "new", "rule_id": "new-rule", "severity": "high",
                                                  "url": "http://alpha.invalid/new", "evidence": {"reason": "new"}}]}))
        before = len(calls)
        refreshed = client.get("/api/v1/workspace/notifications?assessment_id=default").json()
        assert len(calls) == before + 1
        assert any(item["rule_id"] == "new-rule" for item in refreshed["notifications"])
        dumped = json.dumps(first.json())
        assert "SECRETVALUE" not in dumped and "LEAK" not in dumped


def test_notifications_are_paginated_and_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    _seed_scans(tmp_path, count=3, alerts_per_scan=30)
    server = MonitorServer(port=0, output_dir=str(tmp_path))
    with TestClient(server.app) as client:
        page1 = client.get("/api/v1/workspace/notifications?assessment_id=default&limit=10").json()
        page2 = client.get("/api/v1/workspace/notifications?assessment_id=default&limit=10&offset=10").json()
        assert len(page1["notifications"]) == 10 and page1["has_more"] is True
        assert page1["total"] == 90
        assert not {n["id"] for n in page1["notifications"]} & {n["id"] for n in page2["notifications"]}
        assert client.get("/api/v1/workspace/notifications?assessment_id=default&limit=100000").status_code == 200
        huge = client.post("/api/v1/workspace/notifications/read",
                           json={"assessment_id": "default", "notification_ids": ["x" * 1_000_000]}).json()
        assert all(len(item) <= 80 for item in huge["read_ids"])


def test_exploration_preflight_redacts_query_and_userinfo_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    server = MonitorServer(port=0, output_dir=str(tmp_path))
    server.default_scan_cfg = {
        "url": "http://user:PASSWORDVALUE@127.0.0.1:9/app?token=URLTOKEN123&api_key=KEYVAL99#access_token=FRAGSECRET1",
        "toggles": {"exploration_only_profile": True},
    }
    with TestClient(server.app) as client:
        status = client.get("/api/v1/workspace/exploration/status?assessment_id=default").json()
        start = client.post("/api/v1/workspace/exploration/start",
                            json={"assessment_id": "default", "methods": ["http_crawler"]})
        shown = json.dumps(status) + start.text
        for secret in ("URLTOKEN123", "KEYVAL99", "PASSWORDVALUE", "FRAGSECRET1"):
            assert secret not in shown
        assert start.json()["preflight"]["allowed_targets"]["target_urls"]


def test_manual_observation_owned_elsewhere_returns_409_and_keeps_token(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    server = MonitorServer(port=0, output_dir=str(tmp_path))
    server.default_scan_cfg = {"toggles": {"exploration_only_profile": True}}

    def start(assessment, token=None):
        body = {"assessment_id": assessment, "methods": ["manual_observation"]}
        if token:
            body["confirmation_token"] = token
        return client.post("/api/v1/workspace/exploration/start", json=body)

    with TestClient(server.app) as client:
        # beta の確認トークンを先に取り、その後 default が手動観測を開始する（競合）
        token = start("assessment_beta").json()["confirmation_token"]
        owner = start("default")
        assert start("default", owner.json()["confirmation_token"]).status_code == 200

        # 事前確認の段階で、別 Assessment が使用中であることを理由つきで知らせる
        early = start("assessment_beta")
        assert early.status_code == 409 and "confirmation_token" not in early.json()

        conflict = start("assessment_beta", token)
        assert conflict.status_code == 409
        assert "別の Assessment" in conflict.json()["error"]
        assert conflict.json()["reason_code"] == "manual_observation_owned_by_another_assessment"

        client.post("/api/v1/workspace/exploration/stop", json={"assessment_id": "default", "method": "manual_observation"})
        retried = start("assessment_beta", token)
        assert retried.status_code == 200, "the token must survive a failed precondition"
        client.post("/api/v1/workspace/exploration/stop", json={"assessment_id": "assessment_beta"})


def _write_alerts(directory: Path, count: int, prefix: str = "a") -> None:
    (directory / "passive_alerts.json").write_text(json.dumps({"alerts": [
        {"alert_id": f"{prefix}-{j}", "rule_id": f"rule-{prefix}-{j}", "severity": "low",
         "url": f"http://alpha.invalid/{prefix}/{j}", "evidence": {"reason": f"reason {j}"}}
        for j in range(count)]}), encoding="utf-8")


def _single_scan(tmp_path, monkeypatch, alerts: int):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    _seed_scans(tmp_path, count=1, alerts_per_scan=0)
    _write_alerts(tmp_path / "20261221_000000", alerts)
    return MonitorServer(port=0, output_dir=str(tmp_path))


def test_notification_total_and_remaining_are_reported_without_dropping(tmp_path, monkeypatch):
    server = _single_scan(tmp_path, monkeypatch, 450)
    with TestClient(server.app) as client:
        first = client.get("/api/v1/workspace/notifications?assessment_id=default&limit=50").json()
        assert first["total"] == 450 and first["unread_count"] == 450
        assert first["not_shown"] == 400 and first["has_more"] is True
        assert first["source_truncated"] is False
        seen, offset = set(), 0
        while True:
            page = client.get(f"/api/v1/workspace/notifications?assessment_id=default&limit=200&offset={offset}").json()
            seen.update(n["id"] for n in page["notifications"])
            if page["next_offset"] is None:
                break
            offset = page["next_offset"]
        assert len(seen) == 450


def test_notification_source_row_cut_is_counted_and_flagged(tmp_path, monkeypatch):
    server = _single_scan(tmp_path, monkeypatch, 1200)
    with TestClient(server.app) as client:
        body = client.get("/api/v1/workspace/notifications?assessment_id=default").json()
        assert body["source_truncated"] is True
        assert body["source_rows_not_read"] == 700 and body["total"] == 500
        assert "上限" in body["reason"]


def test_notification_cap_overflow_is_counted_and_flagged(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    _seed_scans(tmp_path, count=4, alerts_per_scan=0)
    for i in range(4):
        _write_alerts(tmp_path / f"20261221_{i:06d}", 500, prefix=f"s{i}")
    server = MonitorServer(port=0, output_dir=str(tmp_path))
    with TestClient(server.app) as client:
        body = client.get("/api/v1/workspace/notifications?assessment_id=default&limit=10").json()
        assert body["total"] == 2000 and body["omitted_by_cap"] == 1000
        assert body["unread_count"] == 1000
        assert body["unread_count_is_lower_bound"] is True
        item = body["notifications"][0]
        assert client.post("/api/v1/workspace/notifications/read", json={
            "assessment_id": "default", "notification_id": item["id"],
        }).status_code == 200
        after = client.get("/api/v1/workspace/notifications?assessment_id=default").json()
        assert after["unread_count"] == 999
        assert after["unread_count_is_lower_bound"] is True
        assert body["source_truncated"] is True and body["not_shown"] >= 1000


def test_advisor_review_lines_beyond_the_read_limit_are_counted(tmp_path, monkeypatch):
    server = _single_scan(tmp_path, monkeypatch, 0)
    reviews = tmp_path / "20261221_000000" / "advisor_reviews.jsonl"
    reviews.write_text("\n".join(json.dumps({"card_id": f"card-{i}", "action": "hold", "state": "open",
                                             "timestamp": f"2026-12-21T01:{i % 60:02d}:00Z"})
                                 for i in range(300)), encoding="utf-8")
    with TestClient(server.app) as client:
        body = client.get("/api/v1/workspace/notifications?assessment_id=default").json()
        assert body["source_rows_not_read"] == 100 and body["source_truncated"] is True
        assert body["total"] == 200
