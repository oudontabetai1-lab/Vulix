"""実行操作の HTTP/WS 境界（ASGI のみ、対象通信なし）。"""
import asyncio
from dataclasses import asdict, replace
import json
from pathlib import Path
import threading

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from wscan import checkpoint as cp, phase_contract as pc, phase_runtime as runtime
from wscan.monitor import MonitorServer

BASE = "http://127.0.0.1:8765"
CONFIG = {"url": "http://127.0.0.1/", "llm_provider": "none"}
AUTH = {"Authorization": "Bearer fixture-token"}


def start_body():
    return {"config": dict(CONFIG), "command_id": "start-test", "start_intent": {
        "command_id": "start-test", "kind": "start", "config": dict(CONFIG),
        "execution": {"schema_version": 1, "depth": "full", "start_phase": "prepare",
                      "end_phase": "finalize", "boundaries": [
                          {"after": p.value, "action": "auto"}
                          for p in pc.SUPPORTED_BOUNDARY_PHASES]}}}


@pytest.fixture
def server(tmp_path, monkeypatch):
    import wscan.monitor as mod
    monkeypatch.setattr(mod, "OUTPUT_BASE", tmp_path)
    monkeypatch.chdir(tmp_path)
    return MonitorServer(port=0, auth_token="fixture-token")


def client(server):
    return TestClient(server.app, base_url=BASE, headers=AUTH)


def command(owner, kind="pause", cid="control", **extra):
    return {"command_id": cid, "kind": kind, "identity": asdict(owner.identity),
            "expected_revision": owner.revision, **extra}


def test_public_typed_start_is_closed_without_allocating_identity(server, tmp_path):
    response = client(server).post("/api/v1/scan", json=start_body())
    assert response.status_code == 422
    assert response.json()["reason_code"] == "unsupported_execution_contract"
    assert response.json()["reasons"]
    assert not server.api_scan_id and not server.reserved_scan_id
    assert not server.scan_request_event.is_set()
    assert not list(tmp_path.glob("*/checkpoint.json"))


@pytest.mark.parametrize("body", [
    {**CONFIG, "command_id": "start-test"},
    {**CONFIG, "command_id": "start-test", "start_intent": {}},
    {"config": {**CONFIG, "command_id": "old"}},
    {"config": {**CONFIG, "start_intent": {}}},
    {"config": CONFIG, "command_id": "start-test"},
    {"config": CONFIG, "start_intent": {}},
])
def test_start_request_ids_are_not_reusable_configuration(server, body):
    assert client(server).post("/api/v1/scan", json=body).status_code == 400
    assert not server.scan_request_event.is_set()


def test_unknown_scan_has_no_execution_command_target(server):
    r = client(server).post("/api/v1/scans/missing/execution/commands", json={})
    assert r.status_code == 404


@pytest.fixture
def live(server, tmp_path):
    intent = pc.validate_start_intent(start_body()["start_intent"])
    owner, result = runtime.PhaseRunOwner.start_new(
        output_base=tmp_path, scan_dir=tmp_path / "scan", intent=intent,
        target_url=CONFIG["url"], checks=["security_headers"])
    assert isinstance(result, pc.CommandReceipt)
    owner.fact_provider = lambda *_: dict.fromkeys(runtime.SEND_FACTS, True)
    server.api_scan_id = server.current_scan_id = "scan"
    server.scan_in_progress = True
    server.bind_phase_owner(owner)
    yield owner
    owner.close()


def post(server, body, scan_id="scan", **kwargs):
    return client(server).post(f"/api/v1/scans/{scan_id}/execution/commands", json=body, **kwargs)


def unchanged(owner, before):
    assert cp.checkpoint_path(owner.scan_dir).read_bytes() == before
    assert owner.in_flight_count == 0
    assert not owner.execution_state.budget_ref.used.get("target_requests", 0)


@pytest.mark.parametrize("auth", ["Bearer fixture-token", "", "Bearer wrong"])
def test_http_uses_existing_authentication(server, live, auth):
    before = cp.checkpoint_path(live.scan_dir).read_bytes()
    r = post(server, command(live), headers={"Authorization": auth})
    assert r.status_code == (200 if auth == "Bearer fixture-token" else 401)
    if r.status_code != 200:
        unchanged(live, before)


@pytest.mark.parametrize("headers", [{"Origin": "http://foreign.test"},
                                        {"Origin": "null"}, {"Sec-Fetch-Site": "cross-site"}])
def test_cross_site_cannot_apply_commands(server, live, headers):
    before = cp.checkpoint_path(live.scan_dir).read_bytes()
    assert post(server, command(live), headers=headers).status_code == 403
    unchanged(live, before)


def test_no_auth_loopback_keeps_existing_host_and_operator_policy(server, live):
    server.auth_token = ""
    assert post(server, command(live), headers={"Host": "foreign.test"}).status_code == 403
    assert post(server, command(live)).status_code == 200


@pytest.mark.parametrize("patch", [
    {"expected_revision": True}, {"expected_revision": "1"}, {"expected_revision": 1.0},
    {"kind": "complete_finalize"}, {"kind": []}, {"kind": "unexpected"},
    {"actor": "admin"}, {"decided_by": "admin"}, {"policy": {}}, {"guard_facts": {}},
    {"kind": "confirm_boundary"}, {"unknown": 1},
])
def test_strict_commands_reject_forged_facts_and_internal_actions(server, live, patch):
    before = cp.checkpoint_path(live.scan_dir).read_bytes()
    assert post(server, {**command(live), **patch}).status_code == 400
    unchanged(live, before)


@pytest.mark.parametrize("field", ["scan_id", "run_id", "lineage_id", "owner_epoch"])
def test_foreign_identity_never_exposes_current_run(server, live, field):
    before = cp.checkpoint_path(live.scan_dir).read_bytes()
    body = command(live)
    body["identity"][field] = 99 if field == "owner_epoch" else "other"
    response = post(server, body)
    assert response.status_code == 409
    assert response.json() == {"reason_code": "identity_mismatch"}
    unchanged(live, before)


def test_foreign_existing_scan_cannot_target_live_owner(server, live, tmp_path):
    (tmp_path / "other").mkdir()
    before = cp.checkpoint_path(live.scan_dir).read_bytes()
    response = post(server, command(live), "other")
    assert response.status_code in (409, 422)
    assert live.identity.run_id not in response.text
    unchanged(live, before)


def test_stale_revision_and_plan_revision_have_safe_current_facts(server, live):
    before = cp.checkpoint_path(live.scan_dir).read_bytes()
    r = post(server, {**command(live), "expected_revision": 0})
    assert r.status_code == 409 and r.json()["reason_code"] == "stale_revision"
    assert r.json()["current"]["revision"] == live.revision
    body = command(live, "finish_current_phase_then_boundary", phase_visit_id=live.execution_state.phase_visit_id,
                   expected_plan_revision=0, boundary_action="stop")
    r = post(server, body)
    assert r.status_code == 409 and r.json()["reason_code"] == "stale_revision"
    unchanged(live, before)


def test_duplicate_lost_ack_and_same_id_different_body(server, live):
    body = command(live)
    first = post(server, body)
    assert first.status_code == 200
    before = cp.checkpoint_path(live.scan_dir).read_bytes()
    second = post(server, body)
    assert second.status_code == 200
    assert second.json()["receipt"] == first.json()["receipt"]
    assert post(server, {**body, "kind": "cancel"}).json() == {"reason_code": "command_id_conflict"}
    unchanged(live, before)
    with pytest.raises(runtime.PhaseFenceBlocked):
        live.reserve_send(CONFIG["url"])


@pytest.mark.parametrize("raw", ["[]", "null", '{"kind":"pause","kind":"cancel"}',
                                '{"expected_revision":NaN}', '{"padding":"' + "x" * 17000 + '"}'])
def test_wire_validation_bounds_and_duplicate_keys(server, live, raw):
    before = cp.checkpoint_path(live.scan_dir).read_bytes()
    response = client(server).post("/api/v1/scans/scan/execution/commands", content=raw,
                                   headers={"Content-Type": "application/json"})
    assert response.status_code == 400
    unchanged(live, before)


@pytest.mark.parametrize("kind", ["confirm_boundary", "refuse_boundary"])
def test_only_typed_confirmation_resolves_exact_confirmation(server, live, kind):
    live.advance_phase(pc.Phase.DISCOVER)
    conf = live.open_boundary_confirmation(pc.Phase.EXPLORE)
    body = command(live, kind, phase_visit_id=conf.phase_visit_id, confirmation_id=conf.confirmation_id)
    before = cp.checkpoint_path(live.scan_dir).read_bytes()
    assert post(server, {**body, "confirmation_id": "other"}).json()["reason_code"] == "identity_mismatch"
    assert server._handle_client_message('{"action":"plan_confirm"}')
    assert server._handle_client_message('{"action":"crawl_review","command":"continue"}')
    unchanged(live, before)
    r = post(server, body)
    assert r.status_code == 200, r.text
    pending = live.execution_state.pending_confirmation
    if pending:
        assert pending.decided_by == server._execution_principal()


def test_expired_confirmation_cannot_approve(server, live):
    live.advance_phase(pc.Phase.DISCOVER)
    conf = live.open_boundary_confirmation(pc.Phase.EXPLORE)
    live.expire_pending_confirmation(force_timeout=True)
    before = cp.checkpoint_path(live.scan_dir).read_bytes()
    response = post(server, command(live, "confirm_boundary", phase_visit_id=conf.phase_visit_id,
                                   confirmation_id=conf.confirmation_id))
    assert response.status_code == 409 and response.json()["reason_code"] == "approval_expired"
    unchanged(live, before)


@pytest.mark.parametrize("stage", ["before_snapshot", "after_snapshot_before_pointer", "after_pointer_before_ack"])
def test_storage_fault_never_acknowledges_success_or_sends(server, live, tmp_path, stage):
    def fault(where):
        if where == stage:
            raise OSError(f"secret path {tmp_path}")
    live.fault_hook = fault
    response = post(server, command(live))
    assert response.status_code == 503
    assert response.json() == {"reason_code": "phase_storage_unavailable"}
    assert str(tmp_path) not in response.text and "secret" not in response.text
    assert live.fence_active()
    with pytest.raises(runtime.PhaseFenceBlocked):
        live.reserve_send(CONFIG["url"])


def test_requested_pause_receipt_is_applied_only_after_drain(server, live):
    ticket = live.reserve_send(CONFIG["url"])
    live.dispatch_send(ticket)
    body = command(live)
    response = post(server, body)
    assert response.status_code == 200
    receipt = response.json()["receipt"]
    assert receipt["state"] == "requested" and receipt["applied_revision"] is None
    assert response.json()["phase_execution"]["status"] == "stopping"
    live.settle_send(ticket)
    response = post(server, body)
    assert response.status_code == 200
    assert response.json()["receipt"]["state"] == "applied"
    assert live.execution_state.status == pc.Status.PAUSED
    assert next(r for r in client(server).get("/api/v1/scans/scan/execution").json()["receipts"]
                if r["command_id"] == body["command_id"])["state"] == "applied"


def test_read_receipts_do_not_repair_or_dispatch(server, live, tmp_path):
    post(server, command(live))
    before = {p: p.read_bytes() for p in tmp_path.rglob("*.json")}
    for _ in range(2):
        r = client(server).get("/api/v1/scans/scan/execution")
        assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
        assert r.json()["receipts"][-1]["state"] == "applied"
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*.json")}
    assert server.command_queue.empty() and not server.scan_request_event.is_set()


def ws_result(ws, kind="execution_receipt"):
    for _ in range(6):
        message = ws.receive_json()
        if message["type"] == kind:
            return message
    pytest.fail("expected response missing")


def test_ws_shares_validation_receipts_and_connection_principal(server, live):
    live.advance_phase(pc.Phase.DISCOVER)
    conf = live.open_boundary_confirmation(pc.Phase.EXPLORE)
    principal = server._execution_principal()
    body = command(live, "refuse_boundary", phase_visit_id=conf.phase_visit_id,
                   confirmation_id=conf.confirmation_id)
    with client(server).websocket_connect("/ws") as ws:
        ws_result(ws, "scan_snapshot")
        server.auth_token = "rotated-token"
        ws.send_json({"action": "execution_command", "scan_id": "scan", "command": body})
        first = ws_result(ws)
        assert first["status_code"] == 200
        assert live.execution_state.pending_confirmation.decided_by == principal
        ws.send_json({"action": "execution_command", "scan_id": "scan", "command": body})
        assert ws_result(ws)["data"]["receipt"] == first["data"]["receipt"]
        ws.send_json({"action": "execution_command", "scan_id": "scan", "command": body, "actor": "admin"})
        assert ws_result(ws)["status_code"] == 400
    assert not server.scan_request_event.is_set()


@pytest.mark.parametrize("headers, code", [({"Authorization": ""}, 4401),
    ({"Authorization": "Bearer fixture-token", "Origin": "http://foreign.test"}, 4403)])
def test_ws_rejects_unauthenticated_and_foreign_origin(server, live, headers, code):
    from starlette.websockets import WebSocketDisconnect
    before = cp.checkpoint_path(live.scan_dir).read_bytes()
    with pytest.raises(WebSocketDisconnect) as exc:
        with TestClient(server.app, base_url=BASE).websocket_connect("/ws", headers=headers) as ws:
            ws.receive_json()
    assert exc.value.code == code
    unchanged(live, before)


@pytest.mark.parametrize("body, status", [(start_body(), 422),
    ({"config": CONFIG, "command_id": "start-test"}, 400),
    ({"config": {**CONFIG, "command_id": "old"}}, 400),
    ({**CONFIG, "command_id": "start-test", "start_intent": {}}, 400)])
def test_ws_typed_start_uses_same_envelope_and_closed_capability(server, body, status):
    with client(server).websocket_connect("/ws") as ws:
        ws_result(ws, "scan_snapshot")
        ws.send_json({"action": "start_scan", **body})
        result = ws_result(ws, "scan_rejected")
        assert result["data"]["status_code"] == status
    assert not server.api_scan_id and not server.scan_request_event.is_set()


def test_typed_start_existing_checks_precede_closed_capability(server, monkeypatch):
    monkeypatch.setattr(server, "_config_scope_error", lambda _: "scope denied")
    assert client(server).post("/api/v1/scan", json=start_body()).status_code == 403
    assert not server.api_scan_id


def test_legacy_start_keeps_accepted_response_without_receipt(server, tmp_path):
    result = client(server).post("/api/v1/scan", json={"config": CONFIG})
    assert result.status_code == 200 and result.json()["status"] == "accepted"
    assert set(result.json()) <= {"status", "scan_id", "message", "warnings", "overridden"}
    assert server.scan_request_data == CONFIG
    assert not list(tmp_path.glob("*/checkpoint.json"))


def test_parallel_commands_apply_once_and_keep_loop_responsive(server, live):
    entered, release = threading.Event(), threading.Event()
    def slow(stage):
        if stage == "before_snapshot":
            entered.set()
            assert release.wait(3)
    live.fault_hook = slow
    body = command(live)
    revision = live.revision

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server.app), base_url=BASE,
                                     headers=AUTH) as c:
            first = asyncio.create_task(c.post("/api/v1/scans/scan/execution/commands", json=body))
            second = None
            try:
                assert await asyncio.to_thread(entered.wait, 2)
                second = asyncio.create_task(c.post("/api/v1/scans/scan/execution/commands", json=body))
                assert (await asyncio.wait_for(c.get("/health"), 1)).status_code == 200
            finally:
                release.set()
                results = await asyncio.gather(first, *([second] if second else []))
            assert len(results) == 2
            assert [r.status_code for r in results] == [200, 200]
            assert results[0].json()["receipt"] == results[1].json()["receipt"]
    asyncio.run(run())
    assert live.revision == revision + 1


def test_parallel_distinct_commands_do_not_overwrite_revision(server, live):
    body = command(live)
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server.app), base_url=BASE,
                                     headers=AUTH) as c:
            return await asyncio.gather(*[c.post("/api/v1/scans/scan/execution/commands", json=b)
                for b in (body, {**body, "command_id": "other", "kind": "cancel"})])
    results = asyncio.run(run())
    assert sorted(r.status_code for r in results) == [200, 409]
    assert len(live.execution_state.receipts) == 2  # start と勝った操作だけ


def test_terminal_duplicate_replay_works_without_live_owner(server, live):
    body = command(live, "cancel")
    assert post(server, body).status_code == 200
    live.finish_execution("aborted")
    live.close()
    server.phase_owner = None
    before = cp.checkpoint_path(live.scan_dir).read_bytes()
    response = post(server, body)
    assert response.status_code == 200 and response.json()["receipt"]["state"] == "applied"
    assert post(server, {**body, "kind": "pause"}).status_code == 409
    assert cp.checkpoint_path(live.scan_dir).read_bytes() == before


@pytest.mark.parametrize("stage", ["after_snapshot_before_pointer", "after_pointer_before_ack"])
def test_storage_ack_retry_reconciles_same_receipt_without_reapplication(server, live, stage):
    def fault(where):
        if stage == where:
            raise OSError("write interrupted")
    live.fault_hook = fault
    body = command(live)
    assert post(server, body).status_code == 503
    live.fault_hook = None
    response = post(server, body)
    assert response.status_code == 200, response.text
    assert response.json()["receipt"]["command_id"] == body["command_id"]
    assert response.json()["receipt"]["admitted_revision"] == body["expected_revision"] + 1
    assert live.fence_active()  # 再送照合は admission を再開しない


def internal_start_client(tmp_path, validate, driver):
    from wscan import phase_api
    app = FastAPI()
    owners = []
    @app.post("/start")
    async def start(body: dict):
        from fastapi.responses import JSONResponse
        owner, (payload, status) = await asyncio.to_thread(
            phase_api.commit_start, body, output_base=tmp_path, principal="test-operator",
            validate=validate, driver=driver)
        if owner is not None:
            owners.append(owner)
        return JSONResponse(payload, status_code=status)
    return TestClient(app, base_url=BASE), owners


def test_internal_start_validates_commits_then_dispatches_once_after_restart(tmp_path):
    events = []
    def validate():
        events.append("validate")
    def driver(owner):
        assert cp.load_checkpoint(owner.scan_dir).execution["receipts"]["start-test"]
        events.append("driver")
    c, owners = internal_start_client(tmp_path, validate, driver)
    body = start_body()["start_intent"]
    first = c.post("/start", json=body)
    try:
        assert first.status_code == 200, first.text
        assert events == ["validate", "driver"]
        owners[0].close()
        restarted, _ = internal_start_client(tmp_path, validate, driver)
        replay = restarted.post("/start", json=body)
        assert replay.status_code == 200
        assert replay.json()["receipt"] == first.json()["receipt"]
        assert replay.json()["driver_dispatched"] is None
        assert events == ["validate", "driver", "validate"]
        assert len(list(tmp_path.glob("*/checkpoint.json"))) == 1
        conflict = restarted.post("/start", json={**body, "config": {**CONFIG, "checks": ["xss"]}})
        assert conflict.status_code == 409 and conflict.json()["reason_code"] == "command_id_conflict"
    finally:
        for owner in owners:
            owner.close()


def test_internal_start_crash_after_receipt_before_driver_never_launches_on_retry(tmp_path):
    events = []
    def interrupted(_):
        events.append("before_driver")
        raise RuntimeError("interrupted")
    c, owners = internal_start_client(tmp_path, lambda: None, interrupted)
    try:
        assert c.post("/start", json=start_body()["start_intent"]).status_code == 503
        for owner in owners:
            owner.close()
        retry, _ = internal_start_client(tmp_path, lambda: None, lambda _: events.append("launched"))
        result = retry.post("/start", json=start_body()["start_intent"])
        assert result.status_code == 200
        assert events == ["before_driver"]
        assert len(list(tmp_path.glob("*/checkpoint.json"))) == 1
    finally:
        for owner in owners:
            owner.close()


def test_internal_start_failed_validation_or_storage_has_no_driver(tmp_path, monkeypatch):
    events = []
    def fail(*args, **kwargs):
        raise OSError("private storage path")
    c, _ = internal_start_client(tmp_path, lambda: pc.Rejection("approval_required", "denied"),
                                 lambda _: events.append("driver"))
    assert c.post("/start", json=start_body()["start_intent"]).status_code == 409
    assert not list(tmp_path.iterdir())
    monkeypatch.setattr(cp, "save_checkpoint", fail)
    c, _ = internal_start_client(tmp_path, lambda: None, lambda _: events.append("driver"))
    result = c.post("/start", json=start_body()["start_intent"])
    assert result.status_code == 503 and "private" not in result.text
    assert not events
