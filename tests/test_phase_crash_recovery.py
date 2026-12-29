"""権限付きの検査の process が落ちた後の再開。子 process を SIGKILL で落とし、受信数で再送を数える。

``python -m tests.test_phase_crash_recovery <mode> <dir> <url>`` は落とされる側の子 process。
"""
from __future__ import annotations

import contextlib
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import httpx
import pytest

from wscan import checkpoint as cp, output_masks, phase_api, phase_contract as pc, phase_depth, phase_gate
from wscan import phase_runtime as runtime, url_scope
from wscan.engine import ScanEngine
from wscan.phase_runtime import PhaseFenceBlocked, PhaseRunOwner
from tests.test_phase_controls_depth import _finite_bounds, _owner, _spec

ROOT = Path(__file__).resolve().parents[1]
MOCK_URL = "http://127.0.0.1:9000/app"  # 送信は transport の差し替えで受ける（どこにも接続しない）
SECRET = "hunter22zz"  # 対象や利用者由来の文字列に混ざる秘密
SECRET_URL = f"{MOCK_URL}/{SECRET}"


def _record_sends(hits: Path):
    """transport に届いた要求を 1 行ずつ残す受信側。"""
    def send(_transport, request):
        # httpcore が header を書く直前と同じ合図。判定口はここで券を送信中にする。
        request.extensions.get("trace", lambda *_: None)("http11.send_request_headers.started", {})
        with hits.open("a") as out:
            out.write(f"{request.url}\n")
        return httpx.Response(200, headers={"content-type": "text/html"}, text="ok", request=request)

    httpx.HTTPTransport.handle_request = send


def _hits(hits: Path) -> int:
    return len(hits.read_text().splitlines()) if hits.exists() else 0


def _die(*_args, **_kwargs):
    os.kill(os.getpid(), signal.SIGKILL)


def _engine(url: str, directory: Path, **kwargs) -> ScanEngine:
    return ScanEngine(url=url, checks=["security_headers", "xss"], llm_provider="none", output_dir=str(directory),
                      enable_component_intel=False, enable_tls_scan=False, enable_ai_analysis=False,
                      enable_waf_detection=False, **kwargs)


def _plan(url: str) -> phase_depth.ReadPlan:
    return phase_depth.ReadPlan((phase_depth.ApprovedRead(url, pc.SideEffectClass.OBSERVATION_ONLY),))


def _read(engine, url: str) -> None:
    """承認済みの読み取り 1 件。engine と同じ順で、送る意図を保存してから判定口を通して送る。"""
    owner, work = engine.phase_owner, phase_depth.seed_id(url)
    decision = owner.admit_action(
        owner.make_work_ref(work, strategy_id="seed:direct_get"),
        guard_facts=pc.GuardFacts(current_owner_epoch=owner.owner_epoch,
                                  side_effect_class=pc.SideEffectClass.OBSERVATION_ONLY),
        persist_intent=True, reject_completed=True)
    if not decision.allowed:
        assert decision.reason_code in ("unknown_outcome_blocks_auto_replay", "work_already_completed"), decision
        return
    with httpx.Client(**phase_gate.client_kwargs(engine, {"trust_env": False})) as client:
        client.get(url)
    assert owner.settle_action(work, outcome=pc.WorkState.COMPLETE)


def _die_at(point: str):
    """``段階:N`` — N 回目の保存がその段階に来たら落ちる。"""
    stage, _, nth = point.partition(":")
    seen = []

    def hook(current):
        if current == stage:
            seen.append(current)
            if len(seen) == int(nth):
                _die()

    return hook


def _resume_intent(state, command_id="resume-1", spec=None):
    return pc.StartIntent(
        command_id=command_id, kind=pc.StartIntentKind.CHECKPOINT_RESUME, execution=spec or state.spec,
        rerun_phase=None, config={},
        source=pc.SourceRef(state.identity.scan_id, state.identity.run_id, state.revision, state.phase_visit_id))


def _stored(directory: Path) -> pc.ExecutionState:
    return runtime.execution_state_from_dict(cp.load_checkpoint(directory).execution)


def _continue(base: Path, intent, name="next", source="scan", **kwargs):
    return PhaseRunOwner.open_continuation(
        output_base=base, source_dir=base / source, new_scan_dir=base / name,
        target_url=cp.load_checkpoint(base / source).target_url,
        checks=["xss", "security_headers"], intent=intent,
        capabilities=pc.SpecCapabilities(depth_bounds=pc.DepthBounds(**_finite_bounds())), **kwargs)


def _digests(directory: Path) -> dict[str, str]:
    return {str(p.relative_to(directory)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(directory.rglob("*")) if p.is_file()}


@contextlib.contextmanager
def _registered(enabled: bool = True):
    """短い数字・hex・列挙値と同じ資格情報を、実行と同じ 2 つの伏せ口に登録する。"""
    values = ("cafe", "1234", "2024", "full", "auto", "running", "prepare",
              str(int(time.time()))[:4], SECRET) if enabled else ()
    with url_scope.secret_scope(), output_masks.values_scope(values):
        url_scope.register_secret_values([("password", value) for value in values])
        yield


def _send(owner, times: int = 1) -> None:
    for _ in range(times):  # 1 回で保存 3 回
        ticket = owner.reserve_send(MOCK_URL)
        owner.dispatch_send(ticket)
        owner.settle_send(ticket)


def _many_saves(base: Path, registered: bool) -> None:
    with _registered(registered):
        owner = _owner(base, depth=pc.Depth.FULL, url=SECRET_URL)
        for _ in range(5):  # 直前の digest の一部を秘密にする: 次の保存の prior_digest に必ず現れる
            _send(owner)
            head = json.loads(next((base / ".phase_lineages").glob("*.head.json")).read_text())
            if registered:
                url_scope.register_secret_values([("password", head["digest"][8:12])])
        _send(owner, 95)
        assert owner.evaluate_transport_fence(
            logical_id=f"browser:fill:{SECRET}:0123456789", strategy_id=f"browser:{SECRET}").allowed
        owner._close_admission(f"stopped at {SECRET}")
        owner._commit_counts()
        _die()


def _child(mode: str, base: Path, url: str) -> None:
    if url == MOCK_URL:
        _record_sends(base / "hits")
    if mode.startswith("secrets:"):
        _many_saves(base, mode == "secrets:registered")
    if mode == "resume":  # 同時に再開する 2 process の片方
        print("ready", flush=True)
        sys.stdin.readline()
        owner, result = _continue(base, _resume_intent(_stored(base / "scan"), f"resume-{os.getpid()}"),
                                  name=f"next-{os.getpid()}")
        print("ok" if owner else result.reason_code, flush=True)
        sys.stdin.read()  # 成功した側は lease を持ったまま待つ
        return
    if mode.startswith("resume_crash:"):  # 続きを保存している途中で落ちる
        _continue(base, _resume_intent(_stored(base / "scan"), "resume-crashed"), name="half",
                  fault_hook=_die_at(mode.removeprefix("resume_crash:") + ":1"))
        return
    owner = _owner(base, budget_limits=_finite_bounds(), url=url,
                   discover_action=pc.BoundaryAction.CONFIRM if mode == "waiting" else pc.BoundaryAction.AUTO)
    owner._read_plan = _plan(url)
    engine = _engine(url, owner.scan_dir, phase_owner=owner)
    phase_gate.prepare(engine)
    if ":" in mode:
        owner.fault_hook = _die_at(mode)  # 1=送信意図, 2=予約, 3=送信の決着, 4=作業の決着
    elif mode == "reserved":
        owner.dispatch_send = _die
    elif mode == "sent":
        owner.settle_send = _die
    elif mode == "pausing":  # 送信中の要求が残ったまま一時停止を受理して落ちる
        def pause_in_flight(_ticket):
            receipt, state = owner.apply_command(pc.ControlCommand(
                command_id="operator", identity=owner.identity, expected_revision=owner.revision,
                kind=pc.ControlCommandKind.PAUSE))
            assert state.status == pc.Status.STOPPING, receipt
            _die()
        owner.settle_send = pause_in_flight
    elif mode == "waiting":
        owner.advance_phase(pc.Phase.EXPLORE)
        assert owner.execution_state.status == pc.Status.WAITING_FOR_HUMAN
        _die()
    elif mode in ("paused", "cancelled", "cancelled_finalize"):
        kind = pc.ControlCommandKind.PAUSE if mode == "paused" else pc.ControlCommandKind.CANCEL
        receipt, _ = owner.apply_command(pc.ControlCommand(
            command_id="operator", identity=owner.identity, expected_revision=owner.revision, kind=kind))
        assert not isinstance(receipt, pc.Rejection), receipt
        if mode == "cancelled_finalize":
            owner.advance_phase(pc.Phase.FINALIZE, interrupted=True)
        _die()
    _read(engine, url)
    if mode == "live":
        print("ready", flush=True)
        sys.stdin.read()
        return
    _die()  # "settled": 決着まで保存してから落ちる


def _spawn(mode: str, base: Path, url: str, **kwargs):
    return subprocess.Popen([sys.executable, "-m", "tests.test_phase_crash_recovery", mode, str(base), url],
                            cwd=ROOT, text=True, **kwargs)


def _crash(mode: str, base: Path, url: str = MOCK_URL) -> None:
    child = _spawn(mode, base, url, stderr=subprocess.PIPE)
    _, errors = child.communicate(timeout=60)
    assert child.returncode == -signal.SIGKILL, errors


def _resume_and_observe(base: Path, url: str):
    """落ちた検査を続け、engine の経路で同じ読み取りをもう一度頼む。"""
    source = _stored(base / "scan")
    dest = _engine(url, base / "next", resume_dir=str(base / "scan"))
    receipt = phase_depth.open_continuation(dest, _resume_intent(source), _plan(url))
    assert isinstance(receipt, pc.CommandReceipt)
    owner = dest.phase_owner
    phase_gate.prepare(dest)
    dest._init_checkpoint()
    owner.advance_phase(pc.Phase.DISCOVER)
    _read(dest, url)
    return source, owner


def _check_crash(base: Path, mode: str, before: int, total: int, url: str, count) -> None:
    _crash(mode, base, url)
    assert count() == before
    untouched = _digests(base / "scan")
    source, owner = _resume_and_observe(base, url)
    try:
        assert count() == total
        assert _digests(base / "scan") == untouched
        state = owner.execution_state
        assert state.identity.owner_epoch == source.identity.owner_epoch + 1
        old = state.phase_visits[len(source.phase_visits) - 1]
        assert (old.outcome, old.reason_code) == (pc.PhaseVisitOutcome.PARTIAL, "interrupted_before_continuation")
        assert state.phase_visits[:len(source.phase_visits) - 1] == source.phase_visits[:-1]
        assert state.phase_visit_id not in {v.visit_id for v in source.phase_visits}
        assert set(source.receipts) < set(state.receipts)
        for dimension in ("target_requests", "work_steps", "active_seconds"):
            spent = source.budget_ref.used[dimension] + source.budget_ref.reserved.get(dimension, 0)
            assert state.budget_ref.used[dimension] + state.budget_ref.reserved.get(dimension, 0) >= spent
        assert state.budget_ref.used["concurrency"] == state.budget_ref.reserved["concurrency"] == 0
    finally:
        owner.close()


# (落とす時点, 落ちた時点の受信数, 再開して同じ読み取りを頼んだ後の受信数)
CRASHES = [
    ("before_snapshot:1", 0, 1),  # 何も残らず送ってもいないので、初回として送る
    ("after_snapshot_before_pointer:1", 0, 0),  # 送る意図が残った分は、送ったか不明として送らない
    ("after_pointer_before_ack:1", 0, 0),
    ("before_snapshot:2", 0, 0),
    ("after_snapshot_before_pointer:2", 0, 0),
    ("before_snapshot:3", 1, 1),
    ("after_snapshot_before_pointer:3", 1, 1),
    ("before_snapshot:4", 1, 1),
    ("after_snapshot_before_pointer:4", 1, 1),
    ("reserved", 0, 0),
    ("sent", 1, 1),
    ("settled", 1, 1),
    ("paused", 0, 1),
    ("pausing", 1, 1),
]


@pytest.mark.parametrize(("mode", "before", "total"), CRASHES)
def test_crashed_run_continues_without_resending(tmp_path, monkeypatch, mode, before, total):
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", httpx.HTTPTransport.handle_request)  # 後で元に戻す
    _record_sends(tmp_path / "hits")
    _check_crash(tmp_path, mode, before, total, MOCK_URL, lambda: _hits(tmp_path / "hits"))


@pytest.mark.parametrize(("mode", "before", "total"), [("reserved", 0, 0), ("sent", 1, 1)])
def test_crashed_run_does_not_resend_to_a_loopback_receiver(tmp_path, mode, before, total):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            received.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/app"
        _check_crash(tmp_path, mode, before, total, url, lambda: len(received))
    finally:
        server.shutdown()
        server.server_close()


def _refused(base: Path, **kwargs) -> str:
    heads = _digests(base / ".phase_lineages")
    owner, result = _continue(base, _resume_intent(_stored(base / "scan"), **kwargs))
    assert owner is None, "continuation was admitted"
    assert _digests(base / ".phase_lineages") == heads
    return result.reason_code


def test_a_live_writer_in_another_process_keeps_the_run(tmp_path):
    child = _spawn("live", tmp_path, MOCK_URL, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert child.stdout.readline().strip() == "ready"
        assert _refused(tmp_path) == "lineage_active_conflict"
    finally:
        child.communicate(timeout=30)


@pytest.mark.parametrize("tamper", ["replaced_lock", "copied_output"])
def test_a_swapped_lock_file_does_not_hide_a_live_writer(tmp_path, tamper):
    base = tmp_path / "out"
    base.mkdir()
    child = _spawn("live", base, MOCK_URL, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert child.stdout.readline().strip() == "ready"
        if tamper == "replaced_lock":
            fresh = base / "fresh"
            fresh.touch()
            os.replace(fresh, next((base / ".phase_lineages").glob("*.writer.lock")))
        else:
            shutil.copytree(base, tmp_path / "copy")
            base = tmp_path / "copy"
        assert _refused(base) == "lineage_active_conflict"
    finally:
        child.communicate(timeout=30)


def test_the_recorded_writer_lock_must_be_the_present_file(tmp_path):
    owner = _owner(tmp_path, depth=pc.Depth.FULL)
    owner.close()
    lock = next((tmp_path / ".phase_lineages").glob("*.writer.lock"))
    ino = lock.stat().st_ino
    for recorded, same in ((ino, True), (None, False), (str(ino), False), (0, False), (True, False), (ino + 1, False)):
        head = SimpleNamespace(execution={} if recorded is None else {"writer_lock_ino": recorded})
        assert runtime._same_writer_lock(tmp_path, owner.lineage_id, head) is same, recorded
    lock.unlink()
    assert not runtime._same_writer_lock(
        tmp_path, owner.lineage_id, SimpleNamespace(execution={"writer_lock_ino": ino}))


@pytest.mark.parametrize("registered", [True, False])
def test_registered_secrets_do_not_break_saving_or_resume(tmp_path, registered):
    _crash("secrets:registered" if registered else "secrets:plain", tmp_path)
    with _registered(registered):
        owner, result = _continue(tmp_path, _resume_intent(_stored(tmp_path / "scan")))
        assert owner is not None, result
        output_masks.add_output_dir(tmp_path / "next")  # 範囲を抜けるときの掃き出しも通す
        owner.fact_provider = lambda *_: dict.fromkeys(runtime.SEND_FACTS, True)
        _send(owner, 5)
        owner._close_admission(f"stopped at {SECRET}")
        owner._commit_counts()
        projection = owner.read_only_projection()
        receipt = next(iter(owner.execution_state.receipts.values()))
        view = phase_api.receipt_view(replace(receipt, reason_code=f"refused at {SECRET}"))
        assert (SECRET in view["reason_code"]) is (not registered)
        assert view["command_id"] == receipt.command_id
        shown = json.dumps([projection, view])
        owner.close()
    assert projection["identity"]["lineage_id"] == owner.lineage_id
    assert runtime.reconcile_lineage_head(tmp_path, owner.lineage_id).reconciled
    stored = "".join(p.read_text() for p in tmp_path.rglob("*.json"))
    # 対照: 登録しなければ同じ経路に平文で現れる
    assert (SECRET in stored) is (SECRET in shown) is (not registered)


def test_only_one_of_two_simultaneous_resumes_succeeds(tmp_path):
    _crash("sent", tmp_path)
    children = [_spawn("resume", tmp_path, MOCK_URL, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
                for _ in range(2)]
    try:
        assert [c.stdout.readline().strip() for c in children] == ["ready", "ready"]
        for child in children:
            child.stdin.write("go\n")
            child.stdin.flush()
        assert sorted(c.stdout.readline().strip() for c in children) == ["lineage_active_conflict", "ok"]
    finally:
        for child in children:
            child.communicate(timeout=30)


@pytest.mark.parametrize(("stage", "head"), [("before_snapshot", "scan"), ("after_snapshot_before_pointer", "half")])
def test_a_crash_while_saving_the_continuation_leaves_one_head(tmp_path, stage, head):
    _crash("sent", tmp_path)
    _crash(f"resume_crash:{stage}", tmp_path)
    owner, result = _continue(tmp_path, _resume_intent(_stored(tmp_path / head), "resume-again"), source=head)
    assert owner is not None, result
    assert owner.execution_state.previous_commit.scan_id == head
    owner.close()


def test_resume_receipt_is_replayed_and_a_different_body_conflicts(tmp_path):
    _crash("sent", tmp_path)
    source = _stored(tmp_path / "scan")
    owner, receipt = _continue(tmp_path, _resume_intent(source))
    assert owner is not None, receipt
    try:
        assert _continue(tmp_path, _resume_intent(source), name="again") == (None, receipt)
        other = _resume_intent(source, spec=_spec(pc.Depth.ADAPTIVE))
        assert _continue(tmp_path, other, name="again")[1].reason_code == "command_id_conflict"
    finally:
        owner.close()


@pytest.mark.parametrize("mode", ["cancelled", "cancelled_finalize"])
def test_an_accepted_cancel_is_not_continued(tmp_path, mode):
    _crash(mode, tmp_path)
    assert _refused(tmp_path) == "terminal_source_not_resumable"


def test_an_unanswered_confirmation_is_not_approved_by_resume(tmp_path):
    _crash("waiting", tmp_path)
    assert _refused(tmp_path, spec=_spec(pc.Depth.QUICK)) == "approval_required"
    owner, result = _continue(
        tmp_path, _resume_intent(_stored(tmp_path / "scan"),
                                 spec=_spec(pc.Depth.QUICK, discover_action=pc.BoundaryAction.CONFIRM)))
    assert owner is not None, result
    assert owner.execution_state.plan_review_approval is None
    owner.close()


def test_an_unanswered_plan_review_is_not_replaced_by_a_boundary_confirmation(tmp_path, monkeypatch):
    _crash("waiting", tmp_path)
    real = pc.evaluate_source_eligibility

    def as_plan_review(intent, evidence, head):  # 残った確認が計画確認 (from == to) だった場合
        conf = replace(head.head_confirmation, to_phase=head.head_confirmation.from_phase)
        return real(intent, evidence, replace(head, head_confirmation=conf))

    monkeypatch.setattr(pc, "evaluate_source_eligibility", as_plan_review)
    asks_at_the_boundary = _spec(pc.Depth.QUICK, discover_action=pc.BoundaryAction.CONFIRM)
    assert _refused(tmp_path, spec=asks_at_the_boundary) == "approval_required"


@pytest.mark.parametrize(("shift", "reason"), [(-10_000, "budget_exhausted"), (10_000, "budget_unknown"),
                                               ("missing", "budget_unknown"), ("text", "budget_unknown")])
def test_unrecorded_active_time_counts_as_spent(tmp_path, shift, reason):
    _crash("settled", tmp_path)
    path = cp.checkpoint_path(tmp_path / "scan")
    saved = json.loads(path.read_text())
    if shift == "missing":
        del saved["updated_at"]  # 読み込みの既定値(現在時刻)で、空いた時間を 0 にしない
    elif shift == "text":
        saved["updated_at"] = "now"
    else:
        saved["updated_at"] += shift  # 上限 120 秒より長く空いた / 時計が戻った
    path.write_text(json.dumps(saved))
    assert _refused(tmp_path) == reason


@pytest.mark.parametrize("problem", ["missing_lock_file", "lock_probe_fails", "no_lease_wanted"])
def test_unverifiable_writer_is_treated_as_alive(tmp_path, monkeypatch, problem):
    _crash("sent", tmp_path)
    if problem == "missing_lock_file":
        next((tmp_path / ".phase_lineages").glob("*.writer.lock")).unlink()
    elif problem == "lock_probe_fails":
        def broken(*_args, **_kwargs):
            raise OSError("no locks")
        monkeypatch.setattr(runtime._ActiveWriterLease, "is_locked_elsewhere", broken)
    else:
        source = _stored(tmp_path / "scan")
        owner, result = PhaseRunOwner.open_continuation(
            output_base=tmp_path, source_dir=tmp_path / "scan", new_scan_dir=tmp_path / "next",
            target_url=MOCK_URL, checks=["xss", "security_headers"], intent=_resume_intent(source),
            capabilities=pc.SpecCapabilities(depth_bounds=pc.DepthBounds(**_finite_bounds())),
            acquire_writer_lease=False)
        assert owner is None and result.reason_code == "lineage_active_conflict"
        return
    assert _refused(tmp_path) == "lineage_active_conflict"


def test_a_stale_owner_cannot_save_reserve_or_command(tmp_path):
    owner = _owner(tmp_path, budget_limits=_finite_bounds())
    ticket = owner.reserve_send(MOCK_URL)
    assert _refused(tmp_path) == "lineage_active_conflict"  # 同じ process の生きた書き手
    owner.close()  # lease だけが外れ、object は動き続ける
    next_owner, result = _continue(tmp_path, _resume_intent(_stored(tmp_path / "scan")))
    assert next_owner is not None, result
    heads, snapshot = _digests(tmp_path / ".phase_lineages"), _digests(tmp_path / "scan")
    try:
        for act in (lambda: owner.reserve_send(MOCK_URL), lambda: owner.dispatch_send(ticket),
                    lambda: owner.bind_policy_revision("stale-policy")):
            with pytest.raises(PhaseFenceBlocked):
                act()
        refused, _ = owner.apply_command(pc.ControlCommand(
            command_id="late", identity=owner.identity, expected_revision=owner.revision,
            kind=pc.ControlCommandKind.CANCEL))
        assert isinstance(refused, pc.Rejection)
        owner.settle_send(ticket)
        assert not owner.sync_checkpoint_fields(owner.checkpoint_state)
        assert _digests(tmp_path / ".phase_lineages") == heads
        assert _digests(tmp_path / "scan") == snapshot
    finally:
        next_owner.close()


@pytest.mark.parametrize("prior", ["kept", "forged_absent"])
def test_an_edited_head_snapshot_is_not_taken_for_a_pending_save(tmp_path, prior):
    _crash("settled", tmp_path)
    path = cp.checkpoint_path(tmp_path / "scan")
    saved = json.loads(path.read_text())
    saved["execution"]["budget_ref"]["used"]["target_requests"] = 0
    if prior == "forged_absent":
        del saved["execution"]["prior_digest"]
    path.write_text(json.dumps(saved))
    assert _refused(tmp_path) == "lineage_head_unreconciled"


if __name__ == "__main__":
    _child(sys.argv[1], Path(sys.argv[2]), sys.argv[3])
