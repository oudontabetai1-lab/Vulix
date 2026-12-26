"""画面からの再開（resume_scan_id）の受付・元の設定の返却・engine への受け渡し。"""
from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

import wscan.monitor as monitor_mod
from wscan.checkpoint import CheckpointState, save_checkpoint
from wscan.engine import resolve_engine_checks
from wscan.monitor import MonitorServer

BASE = "http://127.0.0.1:8765"
TARGET = "http://127.0.0.1:9/app"
AUTH = {"Origin": BASE, "Authorization": "Bearer dummy-tok"}
SOURCE = "20260101_000000"
DUMMY = "Dummy-Secret-Value-91"


@pytest.fixture()
def server(monkeypatch, tmp_path):
    work = tmp_path / "work"
    (work / "output").mkdir(parents=True)
    monkeypatch.chdir(work)
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", work / "output")
    srv = MonitorServer(port=0, auth_token="dummy-tok")
    return srv, TestClient(srv.app, base_url=BASE), work / "output"


def make_source(output, name=SOURCE, *, target=TARGET, checks=("xss", "sqli"), config=None, status=None):
    d = output / name
    d.mkdir()
    save_checkpoint(d, CheckpointState(
        target_url=target, checks=list(checks), completed_units={"a\x1fq\x1f0\x1fform\x1fxss"}))
    if config is not None:
        (d / "scan_config.json").write_text(
            json.dumps({"config": config, "submitted_at": "2026-01-01T00:00:00"}), encoding="utf-8")
    if status:
        (d / "evidence.json").write_text(
            json.dumps({"status": status, "target": target, "findings": []}), encoding="utf-8")
    return d


def start(client, **config):
    body = {"url": TARGET, "checks": ["xss"], "resume_scan_id": SOURCE, **config}
    return client.post("/api/v1/scan", json={"config": body}, headers=AUTH)


@pytest.mark.parametrize("scan_id, status", [
    ("../x", 400), ("output/" + SOURCE, 400), ("..", 400), (123, 400), ("a\\b", 400),
    ("uploads", 404), ("wscan_settings.json", 404), ("no_such_scan", 404), ("a\0b", 404),
])
def test_resume_id_must_name_an_existing_scan(server, scan_id, status):
    srv, client, output = server
    make_source(output)
    (output / "uploads").mkdir()
    response = start(client, resume_scan_id=scan_id)
    assert response.status_code == status
    assert response.json()["reason_code"] == "resume_rejected"
    assert not srv.scan_request_event.is_set()


@pytest.mark.parametrize("source, request_config, status, word", [
    ({}, {"url": "http://127.0.0.1:9/other"}, 409, "対象 URL"),
    ({}, {"checks": ["xss", "os"]}, 409, "os"),
    # 空欄は既定の検査一式になり、元の検査に無いものが混ざる。
    ({}, {"checks": []}, 409, "検査項目"),
    # engine が後から足す検査も比較に入る。
    ({}, {"ctf_mode": True}, 409, "ssti"),
    ({}, {"agent_mode": True}, 400, "Agent"),
    ({}, {"checkpoint": False}, 400, "checkpoint"),
    # engine が偽と扱う値は、どれも進捗を復元しない。
    ({}, {"checkpoint": 0}, 400, "checkpoint"),
    ({}, {"checkpoint": ""}, 400, "checkpoint"),
    ({}, {"output_dir": f"output/{SOURCE}"}, 400, "出力先"),
    ({"status": "done"}, {}, 409, "完了"),
    ({"config": {"agent_mode": True}}, {}, 409, "Agent"),
])
def test_incompatible_or_finished_source_is_rejected_before_acceptance(
        server, source, request_config, status, word):
    srv, client, output = server
    make_source(output, **source)
    response = start(client, **request_config)
    assert response.status_code == status, response.text
    assert word in response.json()["error"]
    assert not srv.scan_request_event.is_set()


@pytest.mark.parametrize("content, status", [(None, 404), ("{broken", 400), ("[]", 400)])
def test_missing_or_broken_checkpoint_is_rejected(server, content, status):
    srv, client, output = server
    path = make_source(output) / "checkpoint.json"
    path.unlink() if content is None else path.write_text(content, encoding="utf-8")
    assert start(client).status_code == status
    assert not srv.scan_request_event.is_set()


def test_running_source_is_rejected(server):
    srv, client, output = server
    make_source(output)
    srv.scan_in_progress, srv.current_scan_id = True, SOURCE
    response = start(client)
    assert response.status_code == 409 and "実行中" in response.json()["error"]
    info = client.get(f"/api/v1/scans/{SOURCE}/resume", headers=AUTH).json()
    assert info["resumable"] is False and "実行中" in info["reason"]


def test_previous_scan_id_left_in_current_does_not_block_resume_revalidation(server):
    """受付で新しい ID を決めた後、engine が出力先を開くまで current_scan_id は前の検査のまま。"""
    srv, client, output = server
    make_source(output)
    # 1 回目の検査が終わり、current_scan_id だけがその出力先を残している。
    srv.current_scan_id = SOURCE
    srv.api_scan_id = SOURCE
    assert start(client).status_code == 200
    # 受付で新しい ID に変わる。run_one_scan の再検証と同じ条件で通ること。
    assert srv.api_scan_id != SOURCE
    srv.scan_in_progress = True
    assert srv.resume_error(srv.scan_request_data) is None
    # 実行中の検査そのものは従来どおり断る。
    active = srv.api_scan_id
    srv.current_scan_id = active
    (output / active).mkdir()
    assert srv.resume_error({"resume_scan_id": active, "url": TARGET, "checks": ["xss"]})[0] == 409


def test_compatible_resume_is_accepted_over_http_and_websocket(server):
    srv, client, output = server
    make_source(output)
    assert start(client).status_code == 200
    assert srv.scan_request_data["resume_scan_id"] == SOURCE
    assert srv.resume_dir(srv.scan_request_data) == str(output / SOURCE)

    srv.scan_request_event.clear()
    srv._handle_client_message(json.dumps({"action": "start_scan", "config": {
        "url": TARGET, "checks": ["sqli"], "resume_scan_id": SOURCE}}))
    assert srv.scan_request_event.is_set() and srv.scan_request_data["checks"] == ["sqli"]


def test_unsent_checkpoint_keeps_the_engine_default(server):
    """null は engine に渡らず、既定の有効のまま動くので受け付ける。"""
    _srv, client, output = server
    make_source(output)
    assert start(client, checkpoint=None).status_code == 200


def test_websocket_rejects_with_reason(server):
    srv, _client, output = server
    make_source(output)
    events = []

    async def run():
        async def emit(kind, data):
            events.append((kind, data))
        srv.emit = emit
        srv._handle_client_message(json.dumps({"action": "start_scan", "config": {
            "url": TARGET, "checks": ["os"], "resume_scan_id": SOURCE}}))
        await asyncio.sleep(0)

    asyncio.run(run())
    assert events[0][0] == "scan_rejected" and events[0][1]["reason_code"] == "resume_rejected"
    assert not srv.scan_request_event.is_set()


def test_masked_target_must_be_typed_again(server):
    """秘密を含む対象は伏せて保存される。返さず、実値の入力し直しで続きから再開できる。"""
    _srv, client, output = server
    real = f"http://127.0.0.1:9/app?token={DUMMY}"
    make_source(output, target="http://127.0.0.1:9/app?token=__redacted__")
    info = client.get(f"/api/v1/scans/{SOURCE}/resume", headers=AUTH).json()
    assert "url" in info["needs_input"]
    assert start(client, url="http://127.0.0.1:9/app?token=__redacted__").status_code == 400
    assert start(client, url=real).status_code == 200


def test_resume_info_returns_settings_without_secrets(server):
    _srv, client, output = server
    secrets = {
        "auth_user": DUMMY, "auth_pass": DUMMY, "cookies": f"sid={DUMMY}", "bearer": DUMMY,
        "headers": {"X-Api": DUMMY}, "mfa_totp_secret": DUMMY, "mfa_email_imap_password": DUMMY,
        "tls_client_cert_password": DUMMY, "accounts": [{"username": DUMMY, "password": DUMMY}],
    }
    make_source(output, config={
        "url": TARGET, "checks": ["xss"], "depth": 3, "hybrid_mode": True, **secrets,
        # 伏せてある値と、伏せずに保存されてしまった URL の秘密。
        "proxy": f"http://user:{DUMMY}@127.0.0.1:8",
        "target_urls": [TARGET, "http://__redacted__@127.0.0.1:9/b"],
        "flows": [{"name": "login", "steps": [{"action": "fill", "selector": "#pw", "value": "***REDACTED***"}]}],
        "output_dir": "output/custom", "resume_scan_id": "older", "_client_nonce": "n",
    })
    response = client.get(f"/api/v1/scans/{SOURCE}/resume", headers=AUTH)
    assert DUMMY not in response.text and "REDACTED" not in response.text
    info = response.json()
    assert info["resumable"] and info["mode"] == "hybrid" and info["completed_units"] == 1
    assert info["target"] == TARGET and info["checks"] == ["xss", "sqli"]
    assert info["config"]["depth"] == 3 and info["config"]["target_urls"] == [TARGET]
    assert info["config"]["flows"][0]["steps"][0]["value"] == ""
    assert not {"output_dir", "resume_scan_id", "_client_nonce", *secrets} & set(info["config"])
    assert set(info["needs_input"]) == {*secrets, "proxy", "target_urls", "flows"}


def test_resume_info_returns_no_flow_fill_values(server):
    """欄の名前では秘密かを判断せず、fill の値は全部落として入力し直しを求める。"""
    _srv, client, output = server
    steps = [{"action": "navigate", "url": TARGET},
             *({"action": "fill", "selector": s, "value": DUMMY} for s in ("#pin", "#otp", "#username")),
             {"action": "fill", "selector": "#code", "ms": DUMMY},
             {"action": "wait", "ms": 100},
             {"action": "click", "selector": "#password", "value": DUMMY},
             {"action": "submit", "selector": "#login", "input": DUMMY},
             {"action": "wait", "ms": 100, "value": DUMMY}]
    make_source(output, config={"url": TARGET, "flows": [{"name": "login", "steps": steps}]})
    response = client.get(f"/api/v1/scans/{SOURCE}/resume", headers=AUTH)
    assert DUMMY not in response.text
    info = response.json()
    assert info["needs_input"] == ["flows"]
    returned = info["config"]["flows"][0]["steps"]
    assert [s.get("selector") for s in returned[1:5]] == ["#pin", "#otp", "#username", "#code"]
    assert returned[5]["ms"] == 100


def test_output_name_too_long_to_check_is_rejected(server):
    srv, client, output = server
    make_source(output)
    response = start(client, resume_scan_id=SOURCE, output_dir="output/" + "a" * 300)
    assert response.status_code == 400, response.text
    assert "出力先" in response.json()["error"]
    assert not srv.scan_request_event.is_set()


def test_history_rows_say_why_resume_is_unavailable_and_what_was_resumed(server):
    _srv, client, output = server
    make_source(output, "20260101_000001", status="done")
    make_source(output, "20260101_000002", status="aborted", config={"resume_scan_id": SOURCE})
    (make_source(output, "20260101_000003") / "checkpoint.json").unlink()
    # 一覧は中身を読まないので、壊れた checkpoint の行は押せる（確認の段階で理由が出る）。
    (make_source(output, "20260101_000004") / "checkpoint.json").write_text("{", encoding="utf-8")
    rows = {row["id"]: row for row in client.get("/api/v1/scans", headers=AUTH).json()["scans"]}
    assert "完了" in rows["20260101_000001"]["resume_blocked"]
    assert rows["20260101_000002"]["resume_blocked"] == ""
    assert rows["20260101_000002"]["resumed_from"] == SOURCE
    assert "checkpoint.json" in rows["20260101_000003"]["resume_blocked"]
    assert rows["20260101_000004"]["resume_blocked"] == ""


def test_scan_check_reports_the_start_scope_reason(server):
    srv, client, _output = server
    srv.allowed_target_hosts = ["127.0.0.1"]
    response = client.post("/api/v1/scan/check", headers=AUTH,
                           json={"config": {"url": "http://outside.invalid/"}})
    assert "スコープ外" in response.json()["scope_error"]
    inside = client.post("/api/v1/scan/check", headers=AUTH, json={"config": {"url": TARGET}})
    assert "scope_error" not in inside.json()


def test_engine_checks_match_what_the_engine_stores(monkeypatch, tmp_path):
    from wscan.engine import ScanEngine

    monkeypatch.chdir(tmp_path)
    for kwargs, resolved in (
        ({"ctf_mode": True}, {"ctf_mode": True}),
        ({"enable_tls_scan": True, "enable_component_intel": True}, {"tls_scan": True, "component_intel": True}),
    ):
        engine = ScanEngine(url=TARGET, checks=["xss"], llm_provider="none",
                            output_dir=str(tmp_path / "o"), **kwargs)
        assert engine.checks == resolve_engine_checks(["xss"], **resolved)
        assert len(engine.checks) > 1


@pytest.mark.parametrize("folder, spelled", [
    ("myscan", "output/myscan "), ("myscan", " output/myscan"), ("myscan", "output/MYSCAN"),
    ("検査 1", "output/検査 1 "), ("myscan", "output/none/../myscan"),
])
def test_other_spellings_of_the_source_folder_are_rejected_as_output(server, folder, spelled):
    srv, client, output = server
    make_source(output, folder)
    if spelled == "output/MYSCAN" and not (output / "MYSCAN").exists():
        pytest.skip("大文字小文字を区別するファイルシステムでは別のフォルダ")
    response = start(client, resume_scan_id=folder, output_dir=spelled)
    assert response.status_code == 400, response.text
    assert "出力先" in response.json()["error"]
    assert not srv.scan_request_event.is_set()
