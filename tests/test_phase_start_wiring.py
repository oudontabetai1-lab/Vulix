"""権限付きの開始の配線。公開の入口は閉じたまま、テストだけが内部の判定を開ける。

browser・対象への接続は使わない（CLI の拒否は送信前に終わる）。実 engine の確認は
tests/test_phase_start_wiring_e2e.py。
"""
import json
import math
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from wscan import (checkpoint as cp, phase_api, phase_contract as pc, phase_depth, phase_gate,
                   phase_runtime as runtime)
from wscan import scan_resume
from wscan.batch_runner import BatchRunner
from wscan.engine import ScanEngine
from wscan.monitor import MonitorServer
from wscan.phase_settings import Execution, normalize_execution

BASE = "http://127.0.0.1:8765"
AUTH = {"Authorization": "Bearer fixture-token"}
TARGET = "http://127.0.0.1:9/"  # 送信しない
ROOT = Path(__file__).resolve().parents[1]
LIMITS = {"target_requests": 3, "active_seconds": 30, "work_steps": 3, "concurrency": 1}


def execution(depth="full", **actions):
    return {"schema_version": 1, "depth": depth, "start_phase": "prepare", "end_phase": "finalize",
            "boundaries": [{"after": p.value, "action": actions.get(p.value, "auto")}
                           for p in pc.SUPPORTED_BOUNDARY_PHASES]}


def config(depth="full", limits=LIMITS, **extra):
    out = {"url": TARGET, "checks": ["security_headers"], "llm": "none",
           "execution": execution(depth), **extra}
    if limits is not None:
        out["execution_limits"] = dict(limits)
    return out


def start_body(cfg=None, command_id="start-1", kind="start", source=None, **extra):
    cfg = cfg or config()
    return {"config": cfg, "command_id": command_id, "start_intent": {
        "command_id": command_id, "kind": kind, "config": cfg, "execution": cfg["execution"],
        **({"source": source} if source else {})}, **extra}


@pytest.fixture
def opened(monkeypatch):
    monkeypatch.setattr(phase_api, "start_enabled", lambda: True)


@pytest.fixture
def output(tmp_path, monkeypatch):
    import wscan.monitor as mod
    path = tmp_path / "output"
    path.mkdir()
    monkeypatch.setattr(mod, "OUTPUT_BASE", path)
    monkeypatch.chdir(tmp_path)
    return path


@pytest.fixture
def server(output):
    server = MonitorServer(port=0, auth_token="fixture-token")
    yield server
    server.release_phase_start()


def client(server):
    return TestClient(server.app, base_url=BASE, headers=AUTH)


def post(server, body):
    return client(server).post("/api/v1/scan", json=body)


def checkpoints(output):
    return sorted(output.glob("*/checkpoint.json"))


def finish(server):
    """serve の実行ループが 1 件を終えたことにする。"""
    server.release_phase_start()
    server.scan_request_event.clear()


# ── 変換は 1 関数 ─────────────────────────────────────────────


def test_omitted_execution_adds_nothing():
    assert normalize_execution({"url": TARGET, "checks": ["xss"]}) is None


@pytest.mark.parametrize("cfg", [
    config(execution=None), config(execution={}), config(execution={"depth": "full"}),
    config(execution={**execution(), "extra": 1}), config(execution="full"),
    {"url": TARGET, "execution_limits": LIMITS},
    config(limits={}), config(limits={"target_requests": 1}),
    config(limits={**LIMITS, "llm_tokens": 1}), config(limits={**LIMITS, "extra": 1}),
    config(limits=None, execution_limits=None),
    config(limits={**LIMITS, "target_requests": True}),
    config(limits={**LIMITS, "target_requests": 1.5}),
    config(limits={**LIMITS, "active_seconds": math.nan}),
    config(limits={**LIMITS, "active_seconds": math.inf}),
    config(limits={**LIMITS, "active_seconds": 10**400}),
    config(limits={**LIMITS, "work_steps": -1}), config(limits={**LIMITS, "concurrency": 0}),
    config("quick", limits=None), config("adaptive", limits=None),
    config("quick", llm="ollama"), config("quick", llm="openai", llm_budget_tokens=10, llm_budget_cost_usd=1),
    config("quick", llm="ollama", llm_budget_tokens=10),
    config("quick", llm="ollama", llm_budget_tokens=10, llm_budget_cost_usd=1,
           ollama_url="http://remote.example:11434"),
    {k: v for k, v in config("quick").items() if k != "llm"},
    config("adaptive"), config("adaptive", target_urls=[TARGET]), config("adaptive", target_urls=[1]),
    config("quick", url="file:///etc/passwd"), config("quick", url="http://u:p@127.0.0.1:9/"),
])
def test_invalid_settings_are_rejected_not_completed(cfg):
    assert isinstance(normalize_execution(cfg), pc.Rejection), cfg


def test_full_keeps_limits_optional_and_local_llm_price_is_known():
    full = normalize_execution(config(limits=None))
    assert isinstance(full, Execution) and full.limits is None and full.read_plan is None
    quick = normalize_execution(config("quick", llm="ollama", llm_budget_tokens=10, llm_budget_cost_usd=1))
    assert isinstance(quick, Execution) and quick.limits == LIMITS


def test_adaptive_reads_only_listed_urls_and_shows_them_without_secrets():
    cfg = config("adaptive", target_urls=f"{TARGET}a?token=hidden\n{TARGET}b,{TARGET}")
    settings = normalize_execution(cfg)
    shown = settings.read_targets()
    assert len(shown) == 3 and "hidden" not in json.dumps(shown)
    assert [r.url for r in settings.read_plan.adaptive] == [f"{TARGET}a?token=hidden", f"{TARGET}b"]


# ── 公開の入口は閉じたまま ───────────────────────────────────


@pytest.mark.parametrize("depth", ["full", "quick"])
def test_closed_gate_still_answers_422_without_saving(server, output, depth):
    response = post(server, start_body(config(depth)))
    assert response.status_code in (400, 422)
    if depth == "full":
        assert response.json()["reasons"] == ["execution_start_not_available"]
    assert not server.scan_request_event.is_set() and not checkpoints(output)


# ── 型付きの開始 ─────────────────────────────────────────────


def test_start_saves_limits_under_the_serve_scan_id(opened, server, output):
    response = post(server, start_body())
    assert response.status_code == 200, response.text
    scan_id = response.json()["scan_id"]
    assert scan_id == server.api_scan_id == server.reserved_scan_id
    state = cp.load_checkpoint(output / scan_id).execution
    assert state["identity"]["scan_id"] == scan_id
    assert state["budget_ref"]["limits"] == LIMITS
    assert server.scan_request_data == config() and "command_id" not in server.scan_request_data
    owner = server.phase_owner
    # 操作 API がこの検査を見つけて停止できる。
    stopped = client(server).post(f"/api/v1/scans/{scan_id}/execution/commands", json={
        "command_id": "stop", "kind": "cancel", "expected_revision": owner.revision,
        "identity": {"scan_id": scan_id, "run_id": owner.identity.run_id,
                     "lineage_id": owner.identity.lineage_id, "owner_epoch": owner.identity.owner_epoch}})
    assert stopped.status_code == 200, stopped.text


def test_resend_returns_the_receipt_and_never_makes_a_second_scan(opened, server, output):
    first = post(server, start_body()).json()
    again = post(server, start_body())  # 実行中でも同じ要求は照合だけ
    assert again.status_code == 200
    assert again.json()["receipt"] == first["receipt"] and again.json()["driver_dispatched"] is None
    other = post(server, start_body(config(limits={**LIMITS, "target_requests": 9})))
    assert (other.status_code, other.json()["reason_code"]) == (409, "command_id_conflict")
    busy = post(server, start_body(command_id="start-2"))
    assert (busy.status_code, busy.json()["reason_code"]) == (409, "scan_already_running")
    assert len(checkpoints(output)) == 1
    finish(server)
    restarted = MonitorServer(port=0, auth_token="fixture-token")
    replay = post(restarted, start_body())
    assert replay.json()["receipt"] == first["receipt"]
    assert not restarted.scan_request_event.is_set() and not restarted.reserved_scan_id
    assert len(checkpoints(output)) == 1


def test_receipt_without_driver_is_recorded_as_canceled(opened, server, output):
    scan_id = post(server, start_body()).json()["scan_id"]
    finish(server)  # engine が送信前の検査まで進まなかった
    view = client(server).get(f"/api/v1/scans/{scan_id}/execution").json()
    assert view["receipts"][0]["command_id"] == "start-1"
    assert cp.load_checkpoint(output / scan_id).execution["status"] == "canceled"


def test_killed_process_leaves_a_receipt_that_is_not_restarted(opened, server, output):
    first = post(server, start_body()).json()
    server.phase_owner.close()  # OS が lock を手放した状態。後始末は走らない
    server._typed_owner = None
    restarted = MonitorServer(port=0, auth_token="fixture-token")
    replay = post(restarted, start_body()).json()
    assert replay["receipt"] == first["receipt"]
    assert (replay["execution_status"], replay["driver_dispatched"]) == ("running", None)
    assert not restarted.scan_request_event.is_set()


@pytest.mark.parametrize("depth, extra", [("quick", {}), ("adaptive", {"target_urls": [TARGET + "a"]})])
def test_finite_start_needs_the_exact_read_list(opened, server, output, depth, extra):
    cfg = config(depth, **extra)
    checked = client(server).post("/api/v1/scan/check", json={"config": cfg}).json()
    targets = checked["read_targets"]
    assert targets == [TARGET, *extra.get("target_urls", [])]
    for approved in (None, targets, {}, 1, True, "stale", "承認"):
        refused = post(server, start_body(cfg, **({"read_approval": approved} if approved else {})))
        assert (refused.status_code, refused.json()["reason_code"]) == (409, "read_approval_required")
        assert refused.json()["read_targets"] == targets
    assert not checkpoints(output) and not server.reserved_scan_id
    accepted = post(server, start_body(cfg, read_approval=checked["read_approval"]))
    assert accepted.status_code == 200, accepted.text
    owner = server.phase_owner
    assert owner._read_plan.quick[0].url == TARGET
    assert owner.execution_state.budget_ref.limits == LIMITS


@pytest.mark.parametrize("body, status", [
    ({"config": config()}, 400),  # 型付きでない execution
    ({"config": {**config(), "execution": None}, "command_id": "c", "start_intent": {}}, 400),
    (start_body(config(agent_mode=True)), 422),
    (start_body(config(output_dir="output/elsewhere")), 422),
    (start_body(config(), read_approval=normalize_execution(config("quick")).read_approval()), 400),
    ({**start_body(), "start_intent": {**start_body()["start_intent"], "execution": execution("quick")}}, 400),
])
def test_open_gate_never_falls_back_to_an_ordinary_scan(opened, server, output, body, status):
    assert post(server, body).status_code == status
    assert not server.scan_request_event.is_set() and not checkpoints(output)


def test_websocket_start_uses_the_same_path(opened, server, output):
    with client(server).websocket_connect("/ws?token=fixture-token") as ws:
        def result(kind):
            for _ in range(40):
                message = ws.receive_json()
                if message["type"] == kind:
                    return message["data"]
            raise AssertionError(kind)

        result("scan_snapshot")
        ws.send_json({"action": "start_scan", **start_body()})
        accepted = result("scan_start_accepted")
        assert accepted["status_code"] == 200 and len(checkpoints(output)) == 1
        ws.send_json({"action": "start_scan", **start_body(command_id="start-2")})
        assert result("scan_rejected")["reason_code"] == "scan_already_running"
    assert len(checkpoints(output)) == 1


# ── 再開 ─────────────────────────────────────────────────


def interrupted_source(server, output, *, release=True, **kwargs):
    """engine まで進まなかった権限付きの検査（使用量 0）。release=False は途中で process が消えた状態。"""
    scan_id = post(server, start_body(**kwargs)).json()["scan_id"]
    if release:
        server.release_phase_start()
    else:
        server.phase_owner.close()
        server._typed_owner = None
    server.scan_request_event.clear()
    return scan_id


def resume_config(scan_id, **extra):
    return {"url": TARGET, "checks": ["security_headers"], "llm": "none",
            "resume_scan_id": scan_id, **extra}


def test_authority_checkpoint_is_not_resumed_without_execution(opened, server, output):
    scan_id = interrupted_source(server, output)
    cfg = resume_config(scan_id)
    # HTTP
    refused = post(server, {"config": cfg})
    assert (refused.status_code, refused.json()["reason_code"]) == (409, "execution_required")
    assert client(server).get(f"/api/v1/scans/{scan_id}/resume").json()["resumable"] is False
    # WS
    with client(server).websocket_connect("/ws?token=fixture-token") as ws:
        ws.send_json({"action": "start_scan", "config": cfg})
        for _ in range(40):
            message = ws.receive_json()
            if message["type"] == "scan_rejected":
                break
        assert message["data"]["reason_code"] == "execution_required"
    # engine（CLI の --resume もここを通る）。--no-checkpoint でも黙って最初から送らない。
    for enabled in (True, False):
        engine = ScanEngine(url=TARGET, checks=["security_headers"], llm_provider="none",
                            resume_dir=str(output / scan_id), output_dir=str(output / f"next-{enabled}"),
                            enable_checkpoint=enabled)
        with pytest.raises(Exception, match="execution_required"):
            engine._init_checkpoint()
    assert not server.scan_request_event.is_set()


def test_cli_resume_of_authority_checkpoint_stops_before_sending(opened, server, output, tmp_path):
    scan_id = interrupted_source(server, output)
    result = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "scan", TARGET, "--checks", "security_headers",
         "--resume", str(output / scan_id), "--no-monitor", "--llm", "none",
         "--output", str(tmp_path / "cli")],
        cwd=tmp_path, capture_output=True, text=True, timeout=120,
        env={**os.environ, "WSCAN_NO_AUTO_OPEN": "1", "WSCAN_STATE_DIR": str(tmp_path / "state")})
    assert result.returncode != 0
    assert "execution_required" in result.stdout and "Traceback" not in result.stderr


def resume_body(output, scan_id, command_id, depth="quick", limits=LIMITS):
    state = cp.load_checkpoint(output / scan_id).execution
    source = {"scan_id": scan_id, "run_id": state["identity"]["run_id"], "revision": state["revision"],
              "phase_visit_id": state["phase_visit_id"]}
    return start_body(config(depth, limits, resume_scan_id=scan_id), command_id, "checkpoint_resume", source,
                      **({"read_approval": normalize_execution(config(depth, limits)).read_approval()} if depth == "quick" else {}))


def stopped_in_prepare(server, output):
    """engine が範囲規則を記録した後、Prepare の途中で中止した Quick の検査。"""
    scan_id = post(server, start_body(config("quick"), read_approval=normalize_execution(config("quick")).read_approval())).json()["scan_id"]
    owner = server.phase_owner
    phase_gate.prepare(ScanEngine(url=TARGET, checks=["security_headers"], llm_provider="none",
                                  output_dir=server.reserved_output_dir(), phase_owner=owner))
    owner.cancel_for_abort("fixture")
    owner.finish_execution("aborted")
    finish(server)
    return scan_id


def test_run_that_never_reached_the_engine_is_not_resumed(opened, server, output):
    scan_id = interrupted_source(server, output, cfg=config("quick"), read_approval=normalize_execution(config("quick")).read_approval())
    refused = post(server, resume_body(output, scan_id, "resume-unstarted"))
    assert (refused.status_code, refused.json()["reason_code"]) == (409, "approval_required")
    assert not server.scan_request_event.is_set() and len(checkpoints(output)) == 1


def test_typed_resume_inherits_budget_through_the_canonical_continuation(opened, server, output):
    scan_id = stopped_in_prepare(server, output)
    state = cp.load_checkpoint(output / scan_id).execution
    refused = post(server, resume_body(output, scan_id, "resume-0", limits={**LIMITS, "target_requests": 9}))
    assert (refused.status_code, refused.json()["reason_code"]) == (409, "budget_limits_mismatch")
    body = resume_body(output, scan_id, "resume-1")
    accepted = post(server, body)
    assert accepted.status_code == 200, accepted.text
    next_id = accepted.json()["scan_id"]
    assert next_id != scan_id and server.phase_owner is None
    engine = ScanEngine(url=TARGET, checks=["security_headers"], llm_provider="none",
                        resume_dir=server.resume_dir(server.scan_request_data),
                        output_dir=server.reserved_output_dir(), monitor=server)
    server.open_phase_resume(engine)
    owner = server.phase_owner
    assert owner is engine.phase_owner and owner.identity.scan_id == next_id
    assert owner.execution_state.budget_ref.limits == LIMITS
    assert owner.identity.lineage_id == state["identity"]["lineage_id"]
    finish(server)
    replay = post(server, body)
    assert replay.status_code == 200 and replay.json()["receipt"]["command_id"] == "resume-1"
    assert not server.scan_request_event.is_set() and len(checkpoints(output)) == 2


def test_full_run_without_restartable_artifacts_is_refused_before_accepting(opened, server, output):
    scan_id = interrupted_source(server, output)
    refused = post(server, resume_body(output, scan_id, "resume-full", "full"))
    assert (refused.status_code, refused.json()["reason_code"]) == (409, "continuation_artifact_unavailable")
    assert not server.scan_request_event.is_set() and len(checkpoints(output)) == 1


@pytest.mark.parametrize(("writer", "reason"), [
    ("alive", "lineage_active_conflict"),
    ("dead", "approval_required"),  # 書き手の確認は通る。engine まで進んでいないので方針の記録が無い
])
def test_source_left_running_is_resumed_only_after_its_writer_is_gone(opened, server, output, writer, reason):
    scan_id = interrupted_source(server, output, release=False) if writer == "dead" else None
    if writer == "alive":
        scan_id = post(server, start_body()).json()["scan_id"]
        server.scan_request_event.clear()
    state = cp.load_checkpoint(output / scan_id).execution
    source = {"scan_id": scan_id, "run_id": state["identity"]["run_id"], "revision": state["revision"],
              "phase_visit_id": state["phase_visit_id"]}
    refused = post(server, start_body(config(resume_scan_id=scan_id), "resume-left", "checkpoint_resume",
                                      source))
    assert (refused.status_code, refused.json()["reason_code"]) == (409, reason)
    assert not server.scan_request_event.is_set() and len(checkpoints(output)) == 1
    if writer == "alive":
        server.release_phase_start()


def test_recording_checkpoint_is_not_promoted_by_execution(opened, server, output):
    directory = output / "recorded"
    owner, _ = runtime.PhaseRunOwner.start_new(
        output_base=output, scan_dir=directory, target_url=TARGET, checks=["security_headers"],
        recording_only=True, intent=pc.StartIntent(
            command_id="record-1", kind=pc.StartIntentKind.START,
            execution=normalize_execution(config(limits=None)).spec, source=None, rerun_phase=None,
            config={}))
    owner.close()
    state = cp.load_checkpoint(directory)
    assert not scan_resume.requires_execution(state)
    source = {"scan_id": "recorded", "run_id": state.execution["identity"]["run_id"], "revision": 1}
    body = start_body(config(resume_scan_id="recorded"), "resume-r", "checkpoint_resume", source)
    refused = post(server, body)
    assert refused.status_code in (400, 409), refused.text
    assert not server.scan_request_event.is_set() and len(checkpoints(output)) == 1


# ── その他 ───────────────────────────────────────────────


@pytest.mark.parametrize("text", [
    "execution: {}\ntargets: [{url: 'http://127.0.0.1:9/'}]",
    "global: {execution_limits: {target_requests: 1}}\ntargets: [{url: 'http://127.0.0.1:9/'}]",
    "targets: [{url: 'http://127.0.0.1:9/', execution: null}]",
])
def test_batch_refuses_execution_settings(tmp_path, text):
    path = tmp_path / "batch.yaml"
    path.write_text(text)
    with pytest.raises(ValueError, match="execution"):
        BatchRunner.load_from_yaml(str(path))


def test_failure_before_the_send_gate_leaves_the_seed_planned(opened, server, output):
    import asyncio
    from types import SimpleNamespace

    cfg = config("quick")
    assert post(server, start_body(cfg, read_approval=normalize_execution(config("quick")).read_approval())).status_code == 200
    owner = server.phase_owner
    engine = ScanEngine(url=TARGET, checks=["security_headers"], llm_provider="none",
                        output_dir=server.reserved_output_dir(), phase_owner=owner)
    engine.browser._context = SimpleNamespace(request=None)  # 送信口へ入る前に失敗する
    with pytest.raises(RuntimeError, match="APIRequestContext"):
        asyncio.run(phase_depth.observe_seed(engine, TARGET))
    assert [(w.state, w.reason_code) for w in owner.execution_state.work_refs] == [
        (pc.WorkState.PLANNED, "read_not_sent")]


@pytest.mark.parametrize("change", ["query", "comma", "secret", "order", "depth", "restart"])
@pytest.mark.parametrize("resume", [False, True])
def test_read_approval_binds_real_plan(opened, server, output, monkeypatch, change, resume):
    from wscan import phase_settings
    scan_id = stopped_in_prepare(server, output) if resume else None
    cfg = config("adaptive", target_urls=[TARGET + "a", TARGET + "b"])
    if resume:
        cfg["resume_scan_id"] = scan_id
    if change == "secret":
        cfg["target_urls"][0] = TARGET + "?token=first-secret"
    elif change == "comma":
        cfg["target_urls"][0] = TARGET + "?page=1,http://listed.invalid/"
    else:
        cfg["target_urls"][0] = TARGET + "?view=profile"
    checked = client(server).post("/api/v1/scan/check", json={"config": cfg}).json()
    approval = checked["read_approval"]
    if change == "restart":
        monkeypatch.setattr(phase_settings, "_APPROVAL_KEY", b"different-process-key")
    elif change == "order":
        cfg["target_urls"].reverse()
    elif change == "depth":
        cfg["execution"] = execution("quick")
    else:
        cfg["target_urls"][0] = {
            "query": TARGET + "?action=delete&id=1",
            "comma": TARGET + "admin/reset?page=1,http://listed.invalid/",
            "secret": TARGET + "?token=second-secret",
        }[change]
    body = (resume_body(output, scan_id, "resume-mismatch") if resume else start_body())
    body["config"] = cfg
    body["start_intent"].update(config=cfg, execution=cfg["execution"])
    body["read_approval"] = approval
    refused = post(server, body)
    assert (refused.status_code, refused.json()["reason_code"]) == (409, "read_approval_required")
    assert refused.json()["read_approval"] != approval
    if change == "secret":
        assert refused.json()["read_targets"] == checked["read_targets"]
    assert not server.scan_request_event.is_set()
    assert len(checkpoints(output)) == int(resume)


def test_read_display_preserves_rows_and_nonsecret_query():
    urls = [TARGET + "a?view=profile&token=first-secret",
            TARGET + "a?view=profile&token=second-secret",
            TARGET + "a?page=1,http://listed.invalid/"]
    settings = normalize_execution(config("adaptive", target_urls=urls))
    rows = settings.read_targets()
    assert len(rows) == 4 and rows[1] == rows[2]
    assert "view=profile" in rows[1] and "first-secret" not in str(rows)
    assert rows[3] == urls[2]


def test_failed_reload_never_calls_driver(opened, server, output, monkeypatch):
    original = runtime._load_checkpoint_execution
    start_new = runtime.PhaseRunOwner.start_new
    created = []

    def start(*args, **kwargs):
        result = start_new(*args, **kwargs)
        created.append(result[0])
        return result

    def broken(directory):
        if created:
            return None, None, None, "injected"
        return original(directory)

    monkeypatch.setattr(runtime.PhaseRunOwner, "start_new", start)
    monkeypatch.setattr(runtime, "_load_checkpoint_execution", broken)
    response = post(server, start_body())
    assert response.status_code == 503
    assert created and created[0] is not None
    assert not server.scan_request_event.is_set() and server.phase_owner is None


def test_approval_is_not_persisted_and_overrides_are_returned(opened, server, output, monkeypatch):
    from wscan.engine import env_overridden_settings
    monkeypatch.setenv("WSCAN_HEADER_SCOPE_ENFORCE", "1")
    cfg = config("quick", header_scope_enforce=False)
    approval = normalize_execution(cfg).read_approval()
    response = post(server, start_body(cfg, read_approval=approval))
    assert response.status_code == 200
    assert response.json()["overridden"] == env_overridden_settings(cfg)
    assert "read_approval" not in server.scan_request_data
    assert approval not in json.dumps(response.json())
    for path in output.rglob("*"):
        if path.is_file():
            assert approval.encode() not in path.read_bytes()
    assert approval not in json.dumps(server.read_audit(200))


@pytest.mark.parametrize("value", [None, [], {}, True, 42, "", "承認"])
def test_invalid_resume_approval_returns_fresh_plan(opened, server, output, value):
    scan_id = stopped_in_prepare(server, output)
    body = resume_body(output, scan_id, "resume-invalid")
    body["read_approval"] = value
    response = post(server, body)
    assert (response.status_code, response.json()["reason_code"]) == (409, "read_approval_required")
    assert response.json()["read_targets"] == [TARGET]
    assert isinstance(response.json()["read_approval"], str)
    assert not server.scan_request_event.is_set() and len(checkpoints(output)) == 1


def test_read_display_does_not_split_a_url_or_show_userinfo():
    from dataclasses import replace
    settings = normalize_execution(config("quick"))
    rows = (TARGET + "a b,c?view=profile", "http://fixture-user:fixture-password@localhost/path")
    settings = replace(settings, read_plan=phase_depth.ReadPlan(tuple(
        phase_depth.ApprovedRead(url, pc.SideEffectClass.OBSERVATION_ONLY) for url in rows)))
    shown = settings.read_targets()
    assert len(shown) == 2 and shown[0] == rows[0]
    assert "fixture-user" not in shown[1] and "fixture-password" not in shown[1]
