"""Unit C transport and action fence tests across Normal, Agent, and Hybrid paths with request counters."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

import pytest

from wscan import agent_harness, checkpoint as cp, phase_contract as pc
from wscan.agent_engine import AgentEngine
from wscan.agent_test_values import AgentTestValueAdvisor
from wscan.browser import BrowserManager
from wscan.engine import ScanEngine
from wscan.injection_point import InjectionPoint
from wscan.intervention import AbortScan, ScanController
from wscan.llm_agent_browser import filter_probe_actions
from wscan.monitor import MonitorServer
from wscan.phase_runtime import LEGACY_AGENT_POINTER_SCHEMA_VERSION, PhaseRunOwner
from wscan.runtime_scope_guard import ScopePolicy
from wscan.scanners.base import BaseScanner, Finding
from wscan.test_values_runtime import ValueRuntime


def _spec(
    *,
    depth: pc.Depth = pc.Depth.FULL,
    start_phase: pc.Phase = pc.Phase.DISCOVER,
    end_phase: pc.Phase = pc.Phase.FINALIZE,
    boundaries: tuple[pc.BoundaryRule, ...] | None = None,
) -> pc.ExecutionSpec:
    if boundaries is None:
        boundaries = (
            pc.BoundaryRule(after=pc.Phase.PREPARE, action=pc.BoundaryAction.AUTO),
            pc.BoundaryRule(after=pc.Phase.DISCOVER, action=pc.BoundaryAction.AUTO),
            pc.BoundaryRule(after=pc.Phase.EXPLORE, action=pc.BoundaryAction.AUTO),
            pc.BoundaryRule(after=pc.Phase.VALIDATE, action=pc.BoundaryAction.AUTO),
        )
    return pc.ExecutionSpec(
        schema_version=1,
        depth=depth,
        start_phase=start_phase,
        end_phase=end_phase,
        boundaries=boundaries,
    )


def _start_owner(
    tmp_path: Path,
    name: str = "scan_fence",
    *,
    depth: pc.Depth = pc.Depth.FULL,
    mode: pc.Mode = pc.Mode.NORMAL,
    fault_hook=None,
    controller=None,
    test_value_runtime=None,
    boundaries=None,
    capabilities=None,
) -> PhaseRunOwner:
    base = tmp_path / "output"
    owner, rec = PhaseRunOwner.start_new(
        output_base=base,
        scan_dir=base / name,
        target_url="http://127.0.0.1:9000/app",
        checks=["xss", "sqli"],
        intent=pc.StartIntent(
            command_id=f"cmd-start-{name}",
            kind=pc.StartIntentKind.START,
            execution=_spec(depth=depth, boundaries=boundaries),
            source=None,
            rerun_phase=None,
            config=MappingProxyType({}),
        ),
        mode=mode,
        lineage_id=f"lin-{name}",
        capabilities=capabilities,
        fault_hook=fault_hook,
        controller=controller,
        test_value_runtime=test_value_runtime,
    )
    assert owner is not None and isinstance(rec, pc.CommandReceipt)
    return owner


class _DummyScanner(BaseScanner):
    CHECK_TYPE = "xss"

    async def scan_field(self, *args, **kwargs):
        return []


def _make_stub_scanner(owner: PhaseRunOwner | None, controller: ScanController | None = None) -> _DummyScanner:
    ctrl = controller or ScanController()
    if owner is not None:
        owner.attach_controller(ctrl)
    engine = SimpleNamespace(
        controller=ctrl,
        phase_owner=owner,
        request_logger=None,
        wave_errors=[],
        timeout=5.0,
        _probe_inconclusive=False,
        _js_handled_forms=set(),
    )
    scanner = _DummyScanner.__new__(_DummyScanner)
    scanner.engine = engine
    scanner.monitor = None
    scanner.findings = []
    return scanner


@pytest.mark.parametrize(
    "cmd_kind",
    [
        pc.ControlCommandKind.PAUSE,
        pc.ControlCommandKind.STOP_AT_SAFE_BOUNDARY,
        pc.ControlCommandKind.CANCEL,
    ],
)
def test_normal_probe_and_payload_fences_zero_sends_after_immediate_control(tmp_path: Path, cmd_kind):
    ctrl = ScanController()
    owner = _start_owner(tmp_path, f"scan_{cmd_kind.value}", controller=ctrl)
    scanner = _make_stub_scanner(owner, ctrl)
    ip = InjectionPoint.for_url_param("http://127.0.0.1:9000/app?q=1", "q")
    sent_count = {"n": 0}

    async def fake_send():
        sent_count["n"] += 1
        return "<html>ok</html>", {"request": {"url": ip.url}, "response": {"status": 200}}

    # Positive control (unfenced): send succeeds and increments counter.
    asyncio.run(scanner._send_probe(ip, fake_send, payload_fingerprint="fp-1"))
    assert sent_count["n"] == 1

    # Issue immediate control command -> fence activates immediately!
    rec, _ = owner.apply_command(
        pc.ControlCommand(
            command_id=f"cmd-{cmd_kind.value}",
            identity=owner.identity,
            expected_revision=owner.revision,
            kind=cmd_kind,
        )
    )
    assert isinstance(rec, pc.CommandReceipt)
    assert owner.fence_active() is True
    assert ctrl.phase_fenced() is True

    if cmd_kind == pc.ControlCommandKind.PAUSE:
        # 一時停止は中止せず、再開するまで送らずに待つ。
        with pytest.raises(asyncio.TimeoutError):
            asyncio.run(asyncio.wait_for(scanner._send_probe(ip, fake_send, payload_fingerprint="fp-2"), 0.3))
        assert sent_count["n"] == 1
        owner.apply_command(pc.ControlCommand(
            command_id="cmd-resume", identity=owner.identity, expected_revision=owner.revision,
            kind=pc.ControlCommandKind.RESUME))
        asyncio.run(scanner._send_probe(ip, fake_send, payload_fingerprint="fp-2"))
        assert sent_count["n"] == 2
        owner.close()
        return

    # Queued probe MUST raise AbortScan and issue 0 sends.
    with pytest.raises(AbortScan):
        asyncio.run(scanner._send_probe(ip, fake_send, payload_fingerprint="fp-2"))
    assert sent_count["n"] == 1

    # log_payload_test MUST also raise AbortScan.
    with pytest.raises(AbortScan):
        asyncio.run(scanner.log_payload_test("q", "<svg>", "xss", ip.url))

    # Even after controller.stop(), phase_fenced() remains True (blocking post-stop verification sends!).
    ctrl.stop()
    assert ctrl.phase_fenced() is True
    with pytest.raises(AbortScan):
        asyncio.run(scanner._send_probe(ip, fake_send, payload_fingerprint="fp-3"))
    assert sent_count["n"] == 1
    owner.close()


def test_httpx_token_managed_blocks_initial_and_retry_sends_when_fenced(tmp_path: Path):
    ctrl = ScanController()
    owner = _start_owner(tmp_path, "scan_httpx_retry", controller=ctrl)
    scanner = _make_stub_scanner(owner, ctrl)
    scanner._token_manager_enabled = lambda *a, **k: True  # type: ignore[method-assign]

    requests_sent = {"n": 0}

    class _FakeResp:
        def __init__(self, status_code: int, text: str):
            self.status_code = status_code
            self.headers = {"content-type": "application/json"}
            self.text = text
            self.request = SimpleNamespace(extensions={})
            self.extensions = {}

    class _FakeClient:
        async def request(self, method, url, content=None, headers=None):
            requests_sent["n"] += 1
            # Simulate operator pause arriving mid-flight before stale-token retry!
            if requests_sent["n"] == 1:
                owner.apply_command(
                    pc.ControlCommand(
                        command_id="cmd-pause-mid-retry",
                        identity=owner.identity,
                        expected_revision=owner.revision,
                        kind=pc.ControlCommandKind.PAUSE,
                    )
                )
            return _FakeResp(403, '{"error": "invalid csrf token"}')

    async def _fake_refresh(client, url, body, headers, carrier):
        return body, {**headers, "X-CSRF-Token": "fresh-tok"}, True

    scanner._refresh_httpx_token = _fake_refresh  # type: ignore[method-assign]

    with pytest.raises(asyncio.TimeoutError):  # 再開するまで再送を始めない
        asyncio.run(asyncio.wait_for(
            scanner._send_httpx_token_managed(
                _FakeClient(),
                "POST",
                "http://127.0.0.1:9000/api/items",
                {"name": "x"},
                {"X-CSRF-Token": "old-tok"},
                "json",
            ), 0.3)
        )
    # Initial request fired once; retry was FENCED (0 retry sends)!
    assert requests_sent["n"] == 1

    # Subsequent new httpx call while fenced sends 0 requests.
    with pytest.raises(asyncio.TimeoutError):  # 再開するまで再送を始めない
        asyncio.run(asyncio.wait_for(
            scanner._send_httpx_token_managed(
                _FakeClient(),
                "POST",
                "http://127.0.0.1:9000/api/items",
                {"name": "y"},
                {"X-CSRF-Token": "old-tok"},
                "json",
            ), 0.3)
        )
    assert requests_sent["n"] == 1
    owner.close()


def test_browser_navigate_and_js_submit_fenced_including_retries(tmp_path: Path):
    ctrl = ScanController()
    owner = _start_owner(tmp_path, "scan_browser_fence", controller=ctrl)
    eng = ScanEngine.__new__(ScanEngine)
    eng.controller = ctrl
    eng.phase_owner = owner

    goto_count = {"n": 0}
    submit_count = {"n": 0}

    class _FakePage:
        url = "http://127.0.0.1:9000/form"

        async def goto(self, url, wait_until="domcontentloaded", timeout=5000):
            goto_count["n"] += 1
            # First attempt returns 503 (would normally retry), and operator pauses before retry!
            if goto_count["n"] == 1:
                owner.apply_command(
                    pc.ControlCommand(
                        command_id="cmd-pause-before-nav-retry",
                        identity=owner.identity,
                        expected_revision=owner.revision,
                        kind=pc.ControlCommandKind.PAUSE,
                    )
                )
            return SimpleNamespace(status=503)

    bm = BrowserManager.__new__(BrowserManager)
    bm.page = _FakePage()
    bm.timeout = 5000
    bm.network = SimpleNamespace(clear=lambda: None, request_count=lambda: 0, probe_context=None)
    bm.browser_session = None
    bm.phase_fence_check = eng._browser_phase_fence_check
    bm.reset_dialog = lambda: None

    async def _fake_eval(*args, **kwargs):
        submit_count["n"] += 1
        return {"success": True}

    bm._evaluate_value_form = _fake_eval

    # Navigate attempt 1 fires, pause activates, retry attempt 2 is FENCED (0 retry navigations)!
    with pytest.raises(AbortScan):
        asyncio.run(bm.navigate("http://127.0.0.1:9000/form", retries=2, retry_delay=0.0))
    assert goto_count["n"] == 1

    # Browser JS form submit (single and multi) is FENCED (0 JS evaluations)!
    with pytest.raises(AbortScan):
        asyncio.run(bm._fill_and_submit_form_once(0, "q", "payload"))
    with pytest.raises(AbortScan):
        asyncio.run(bm.fill_and_submit_form_multi(0, {"q": "payload"}))
    assert submit_count["n"] == 0

    # Negative mutation control: clearing fence allows navigate/submit to run again!
    owner.apply_command(
        pc.ControlCommand(
            command_id="cmd-resume-nav",
            identity=owner.identity,
            expected_revision=owner.revision,
            kind=pc.ControlCommandKind.RESUME,
        )
    )
    asyncio.run(bm.navigate("http://127.0.0.1:9000/form", retries=0, retry_delay=0.0))
    assert goto_count["n"] == 2
    owner.close()


def test_post_abort_and_post_fence_verification_sends_zero_target_requests(tmp_path: Path):
    ctrl = ScanController()
    owner = _start_owner(tmp_path, "scan_verify_fence", controller=ctrl)
    verify_calls = {"n": 0}

    eng = ScanEngine.__new__(ScanEngine)
    eng.controller = ctrl
    eng.phase_owner = owner
    eng.scan_aborted = False
    eng.all_findings = [
        Finding(
            check_type="xss",
            severity="high",
            url="http://127.0.0.1:9000/search?q=1",
            field_name="q",
            payload="<svg>",
            evidence="reflected",
        )
    ]

    async def _fake_verify():
        verify_calls["n"] += 1

    eng._phase_verify = _fake_verify

    # Fence the owner, stop controller, then exercise the exact finally verification gate.
    owner.apply_command(
        pc.ControlCommand(
            command_id="cmd-cancel-verify",
            identity=owner.identity,
            expected_revision=owner.revision,
            kind=pc.ControlCommandKind.CANCEL,
        )
    )
    ctrl.stop()

    _verify_fenced = (
        eng.scan_aborted
        or ctrl.phase_fenced()
        or owner.fence_active()
    )
    assert _verify_fenced is True
    if _verify_fenced:
        eng._finalize_unverified_findings_on_fence()
    else:
        asyncio.run(eng._phase_verify())

    assert verify_calls["n"] == 0
    assert eng.all_findings[0].verification_state == "assumed"
    assert "送信なし" in eng.all_findings[0].verification_note
    owner.close()


def test_persist_failure_before_send_zero_requests_and_crash_after_send_blocks_replay(tmp_path: Path):
    fail_stage = {"stage": "before_send_persist"}

    def hook(stage: str) -> None:
        if stage == fail_stage["stage"]:
            raise OSError(f"simulated disk full at {stage}")

    ctrl = ScanController()
    owner = _start_owner(tmp_path, "scan_persist_fail", fault_hook=hook, controller=ctrl)
    scanner = _make_stub_scanner(owner, ctrl)
    ip = InjectionPoint.for_url_param("http://127.0.0.1:9000/app?q=1", "q")
    sent_count = {"n": 0}

    async def fake_send():
        sent_count["n"] += 1
        return "<html>ok</html>", {"request": {"url": ip.url}, "response": {"status": 200}}

    # 1. Pre-send persistence failure -> 0 target requests sent, admission closes fail-closed.
    with pytest.raises(AbortScan, match="persistence_failed"):
        asyncio.run(scanner._send_probe(ip, fake_send, payload_fingerprint="fp-fail-before"))
    assert sent_count["n"] == 0
    assert owner.fence_active() is True
    owner.close()

    # 2. Crash after transport send -> recorded as UNKNOWN and auto-replay is blocked (0 resends).
    owner2 = _start_owner(tmp_path, "scan_crash_after_send")
    scanner2 = _make_stub_scanner(owner2)
    crash_sends = {"n": 0}

    async def crashing_send():
        crash_sends["n"] += 1
        raise ConnectionResetError("connection dropped after request sent")

    with pytest.raises(ConnectionResetError):
        asyncio.run(scanner2._send_probe(ip, crashing_send, payload_fingerprint="fp-crash-1"))
    assert crash_sends["n"] == 1
    # Verify UNKNOWN recorded durably on disk.
    loaded = cp.load_checkpoint(tmp_path / "output" / "scan_crash_after_send")
    assert loaded is not None and loaded.execution is not None
    w_states = {w["logical_id"]: w["state"] for w in loaded.execution["work_refs"]}
    assert w_states["probe:xss:standard:fp-crash-1"] == "unknown"

    # Re-attempting same logical_id MUST be rejected without sending!
    with pytest.raises(AbortScan, match="unknown_outcome_blocks_auto_replay"):
        asyncio.run(scanner2._send_probe(ip, crashing_send, payload_fingerprint="fp-crash-1"))
    assert crash_sends["n"] == 1
    owner2.close()


def test_boundary_plan_update_does_not_fence_current_phase_and_is_superseded_by_immediate_stop(tmp_path: Path):
    ctrl = ScanController()
    owner = _start_owner(tmp_path, "scan_bpu", controller=ctrl)
    scanner = _make_stub_scanner(owner, ctrl)
    ip = InjectionPoint.for_url_param("http://127.0.0.1:9000/app?q=1", "q")
    sent_count = {"n": 0}

    async def fake_send():
        sent_count["n"] += 1
        return "<html>ok</html>", {"request": {"url": ip.url}, "response": {"status": 200}}

    # Apply BoundaryPlanUpdate(FINISH_CURRENT_PHASE_THEN_BOUNDARY, CONFIRM).
    bpu_rec, st = owner.apply_command(
        pc.BoundaryPlanUpdate(
            command_id="cmd-bpu-1",
            identity=owner.identity,
            expected_revision=owner.revision,
            phase_visit_id=owner.execution_state.phase_visit_id,
            kind=pc.BoundaryPlanUpdateKind.FINISH_CURRENT_PHASE_THEN_BOUNDARY,
            boundary_action=pc.BoundaryAction.CONFIRM,
            expected_plan_revision=owner.execution_state.plan_revision,
        )
    )
    assert isinstance(bpu_rec, pc.CommandReceipt)
    assert st.boundary_plan_update is not None
    # Current bounded phase actions MUST NOT be fenced!
    assert owner.fence_active() is False
    asyncio.run(scanner._send_probe(ip, fake_send, payload_fingerprint="fp-bpu-ok"))
    assert sent_count["n"] == 1

    # Immediate STOP_AT_SAFE_BOUNDARY supersedes BoundaryPlanUpdate and fences immediately!
    stop_rec, st2 = owner.apply_command(
        pc.ControlCommand(
            command_id="cmd-stop-supersede",
            identity=owner.identity,
            expected_revision=st.revision,
            kind=pc.ControlCommandKind.STOP_AT_SAFE_BOUNDARY,
        )
    )
    assert isinstance(stop_rec, pc.CommandReceipt)
    assert st2.boundary_plan_update is None
    assert owner.fence_active() is True
    with pytest.raises(AbortScan):
        asyncio.run(scanner._send_probe(ip, fake_send, payload_fingerprint="fp-bpu-blocked"))
    assert sent_count["n"] == 1
    owner.close()


def test_quick_depth_fences_state_changing_unknown_and_llm_payloads_zero_sends(tmp_path: Path):
    caps = pc.SpecCapabilities(
        depth_bounds=pc.DepthBounds(target_requests=50, active_seconds=120, work_steps=50, concurrency=2)
    )
    owner = _start_owner(tmp_path, "scan_quick_depth", depth=pc.Depth.QUICK, capabilities=caps)
    scanner = _make_stub_scanner(owner)
    ip = InjectionPoint.for_url_param("http://127.0.0.1:9000/app?q=1", "q")
    sent_count = {"n": 0}

    async def fake_send():
        sent_count["n"] += 1
        return "<html>ok</html>", {"request": {"url": ip.url}, "response": {"status": 200}}

    # Adaptive wave (LLM-generated payload) is disallowed in QUICK depth -> 0 sends!
    with pytest.raises(AbortScan):
        asyncio.run(scanner._send_probe(ip, fake_send, wave="adaptive", payload_fingerprint="fp-q-llm"))
    assert sent_count["n"] == 0

    # State-changing action is disallowed in QUICK depth -> 0 sends!
    scanner.ALWAYS_STATE_CHANGING = True
    with pytest.raises(AbortScan):
        asyncio.run(scanner._send_probe(ip, fake_send, wave="standard", payload_fingerprint="fp-q-mut"))
    assert sent_count["n"] == 0

    # Non-destructive observation is allowed -> 1 send!
    scanner.ALWAYS_STATE_CHANGING = False
    asyncio.run(scanner._send_probe(ip, fake_send, role="baseline", wave="standard", payload_fingerprint="fp-q-obs"))
    assert sent_count["n"] == 1
    owner.close()


def test_agent_action_filter_bound_input_harness_and_hybrid_shared_owner(tmp_path: Path):
    tv_runtime = ValueRuntime({"defaults": {"hint.address": "123 Example St"}, "profiles": [], "rules": []})
    owner = _start_owner(
        tmp_path,
        "scan_hybrid_shared",
        mode=pc.Mode.HYBRID,
        test_value_runtime=tv_runtime,
    )
    mon = MonitorServer(port=0)
    mon.bind_phase_owner(owner)
    proj = mon.phase_execution_projection()
    assert proj is not None and proj["fence_active"] is False

    # AgentHarness routes adapter_state.agent into canonical checkpoint.json (single writer).
    spec = agent_harness.AgentRunSpec(
        target_url="http://127.0.0.1:9000/app",
        mode="hybrid",
        provider="claude",
        model="test",
        checks=("xss",),
        max_steps=5,
        target_urls=("http://127.0.0.1:9000/app",),
        access_urls=(),
        exclude_urls=(),
        exclude_fields=(),
    )
    harness = agent_harness.AgentHarness(
        tmp_path / "output" / "scan_hybrid_shared",
        spec,
        phase_owner=owner,
    )
    assert harness.checkpoint() is True
    loaded_cp = cp.load_checkpoint(tmp_path / "output" / "scan_hybrid_shared")
    assert loaded_cp is not None
    assert isinstance(loaded_cp.adapter_state, dict) and "agent" in loaded_cp.adapter_state
    ptr = json.loads((tmp_path / "output" / "scan_hybrid_shared" / "agent_state.json").read_text(encoding="utf-8"))
    assert ptr["schema_version"] == LEGACY_AGENT_POINTER_SCHEMA_VERSION

    # Agent action filter + bound-input advisor allow when unfenced.
    advisor = AgentTestValueAdvisor(
        runtime=tv_runtime,
        scope_policy=ScopePolicy(target_urls=("http://127.0.0.1:9000/app",)),
        target_urls=["http://127.0.0.1:9000/app"],
        execution_profile="hybrid",
        phase_owner=owner,
    )
    assert advisor.can_trusted_input()[0] is True
    actions = [{"navigate": {"url": "http://127.0.0.1:9000/app/page"}}, {"click_element": {"index": 1}}]
    res_open = filter_probe_actions(
        actions,
        target_urls=["http://127.0.0.1:9000/app"],
        current_url="http://127.0.0.1:9000/app",
        phase_owner=owner,
    )
    allowed_open, blocked_open = res_open
    assert len(allowed_open) == 2 and blocked_open == 0

    # Pause canonical owner -> Agent filter, bound-input advisor, AgentEngine.run_recon, and Normal Phase 2 ALL fence!
    rec, _ = owner.apply_command(
        pc.ControlCommand(
            command_id="cmd-hybrid-pause",
            identity=owner.identity,
            expected_revision=owner.revision,
            kind=pc.ControlCommandKind.PAUSE,
        )
    )
    assert isinstance(rec, pc.CommandReceipt)
    assert mon.phase_execution_projection()["fence_active"] is True

    res_fenced = filter_probe_actions(
        actions,
        target_urls=["http://127.0.0.1:9000/app"],
        current_url="http://127.0.0.1:9000/app",
        phase_owner=owner,
    )
    allowed_fenced, blocked_fenced = res_fenced
    assert len(allowed_fenced) == 0 and blocked_fenced == 2
    assert advisor.can_trusted_input() == (False, "phase_fence_active")

    # AgentEngine.run_recon returns immediately with 0 steps / 0 sends when fenced!
    agent_eng = AgentEngine(
        url="http://127.0.0.1:9000/app",
        output_dir=str(tmp_path / "output" / "scan_hybrid_shared"),
        checks=["xss"],
        test_value_runtime=tv_runtime,
        phase_owner=owner,
    )
    handoff = asyncio.run(agent_eng.run_recon())
    assert handoff.discovered_urls == []
    assert handoff.coverage_complete is False
    assert handoff.incomplete_reason == "phase_fence_active"

    # Negative mutation control: without phase_owner, filter_probe_actions permits those exact actions!
    res_no_fence = filter_probe_actions(
        actions,
        target_urls=["http://127.0.0.1:9000/app"],
        current_url="http://127.0.0.1:9000/app",
        phase_owner=None,
    )
    allowed_no_fence, blocked_no_fence = res_no_fence
    assert len(allowed_no_fence) == 2 and blocked_no_fence == 0
    owner.close()


def test_direct_get_stale_owner_epoch_and_after_send_persist_failure_zero_sends(tmp_path: Path):
    # 1. Direct GET (_get) fenced -> 0 APIRequestContext.get calls.
    ctrl = ScanController()
    owner = _start_owner(tmp_path, "scan_direct_get", controller=ctrl)
    scanner = _make_stub_scanner(owner, ctrl)
    get_calls = {"n": 0}

    class _FakeReqCtx:
        async def get(self, url, headers=None, **kwargs):
            get_calls["n"] += 1
            return SimpleNamespace(status=200, headers={}, url=url, text=lambda: asyncio.sleep(0, result="ok"))

    scanner.engine.browser = SimpleNamespace(
        _context=SimpleNamespace(request=_FakeReqCtx()),
        DEFAULT_USER_AGENT="TestUA",
    )
    owner.apply_command(
        pc.ControlCommand(
            command_id="cmd-pause-get",
            identity=owner.identity,
            expected_revision=owner.revision,
            kind=pc.ControlCommandKind.PAUSE,
        )
    )
    # Rejected stale-revision resume MUST NOT clear the active fence!
    stale_rej, _ = owner.apply_command(
        pc.ControlCommand(
            command_id="cmd-stale-resume",
            identity=owner.identity,
            expected_revision=999,
            kind=pc.ControlCommandKind.RESUME,
        )
    )
    assert isinstance(stale_rej, pc.Rejection) and stale_rej.reason_code == "stale_revision"
    assert owner.fence_active() is True

    with pytest.raises(asyncio.TimeoutError):  # 一時停止中は送らずに待つ
        asyncio.run(asyncio.wait_for(scanner._get("http://127.0.0.1:9000/app"), 0.3))
    assert get_calls["n"] == 0

    # 2. Stale owner_epoch denies admit_action -> 0 sends.
    stale_dec = owner.admit_action(
        owner.make_work_ref("work-stale-epoch"),
        guard_facts=pc.GuardFacts(current_owner_epoch=owner.owner_epoch + 1),
    )
    assert stale_dec.allowed is False and stale_dec.reason_code == "identity_mismatch"
    owner.close()

    # 3. Post-send persistence failure marks UNKNOWN and closes admission fail-closed (0 further sends).
    fail_stage = {"stage": ""}

    def hook(stage: str) -> None:
        if stage == fail_stage["stage"]:
            raise OSError("simulated post-send write error")

    owner2 = _start_owner(tmp_path, "scan_after_send_fail", fault_hook=hook)
    scanner2 = _make_stub_scanner(owner2)
    ip = InjectionPoint.for_url_param("http://127.0.0.1:9000/app?q=1", "q")
    sent = {"n": 0}

    async def send_then_fail_persist():
        sent["n"] += 1
        fail_stage["stage"] = "after_send_persist"
        return "<html>ok</html>", {"request": {"url": ip.url}, "response": {"status": 200}}

    asyncio.run(scanner2._send_probe(ip, send_then_fail_persist, payload_fingerprint="fp-post-1"))
    assert sent["n"] == 1
    assert owner2.fence_active() is True
    # Subsequent queued send MUST be fenced with 0 target requests!
    fail_stage["stage"] = ""
    with pytest.raises(AbortScan, match="persistence_failed"):
        asyncio.run(scanner2._send_probe(ip, send_then_fail_persist, payload_fingerprint="fp-post-2"))
    assert sent["n"] == 1
    owner2.close()


def test_agent_cdp_fetch_network_guard_fails_paused_requests_when_fenced(tmp_path: Path):
    from wscan.llm_agent_browser import AgentBrowserScanner

    owner = _start_owner(tmp_path, "scan_cdp_guard", mode=pc.Mode.AGENT)
    scanner = AgentBrowserScanner(
        target_url="http://127.0.0.1:9000/app",
        target_urls=["http://127.0.0.1:9000/app"],
        phase_owner=owner,
    )
    registered_handlers: dict[str, object] = {}
    failed_requests: list[str] = []
    continued_requests: list[str] = []

    class _FakeFetchCommands:
        async def enable(self, params=None, session_id=None):
            return None

        async def failRequest(self, params=None, session_id=None):
            failed_requests.append((params or {}).get("requestId", ""))

        async def continueRequest(self, params=None, session_id=None):
            continued_requests.append((params or {}).get("requestId", ""))

    class _FakeFetchReg:
        def requestPaused(self, fn):
            registered_handlers["requestPaused"] = fn

    fake_cdp = SimpleNamespace(
        send=SimpleNamespace(Fetch=_FakeFetchCommands()),
        register=SimpleNamespace(Fetch=_FakeFetchReg()),
    )

    async def _run_scenario():
        ok = await scanner._enable_fetch_for_cdp_target(fake_cdp, "sess-1", "tgt-1")
        assert ok is True
        handler = registered_handlers["requestPaused"]
        # Pause owner -> incoming CDP Fetch requestPaused MUST failRequest, never continueRequest!
        owner.apply_command(
            pc.ControlCommand(
                command_id="cmd-cdp-pause",
                identity=owner.identity,
                expected_revision=owner.revision,
                kind=pc.ControlCommandKind.PAUSE,
            )
        )
        handler({"requestId": "req-fenced-1", "request": {"url": "http://127.0.0.1:9000/app/api"}}, "sess-1")
        if scanner._request_event_tasks:
            await asyncio.gather(*tuple(scanner._request_event_tasks), return_exceptions=True)

    asyncio.run(_run_scenario())
    assert failed_requests == ["req-fenced-1"]
    assert continued_requests == []
    owner.close()


def test_r4_queued_cdp_fetch_callback_rechecks_fence_and_tracks_inflight_drain(tmp_path: Path):
    """Deterministic event-loop interleaving for R4 queued CDP Fetch callback and bounded in-flight drain."""
    from wscan.llm_agent_browser import AgentBrowserScanner

    owner = _start_owner(tmp_path, "scan_r4_cdp_race", mode=pc.Mode.AGENT)
    scanner = AgentBrowserScanner(
        target_url="http://127.0.0.1:9000/app",
        target_urls=["http://127.0.0.1:9000/app"],
        phase_owner=owner,
    )
    registered: dict[str, object] = {}
    failed: list[str] = []
    continued: list[str] = []
    hold_continue: dict[str, asyncio.Event | None] = {"entered": None, "release": None}

    class _FakeFetchCommands:
        async def enable(self, params=None, session_id=None):
            return None

        async def failRequest(self, params=None, session_id=None):
            failed.append((params or {}).get("requestId", ""))

        async def continueRequest(self, params=None, session_id=None):
            rid = (params or {}).get("requestId", "")
            continued.append(rid)
            if hold_continue["entered"] is not None and rid == "req-inflight":
                hold_continue["entered"].set()
                assert hold_continue["release"] is not None
                await hold_continue["release"].wait()

    class _FakeFetchReg:
        def requestPaused(self, fn):
            registered["requestPaused"] = fn

    fake_cdp = SimpleNamespace(
        send=SimpleNamespace(Fetch=_FakeFetchCommands()),
        register=SimpleNamespace(Fetch=_FakeFetchReg()),
    )

    async def _run_r4():
        ok = await scanner._enable_fetch_for_cdp_target(fake_cdp, "sess-1", "tgt-1")
        assert ok is True
        handler = registered["requestPaused"]

        # 1. Negative mutation control (unfenced): queued callback DOES continueRequest.
        handler({"requestId": "req-unfenced", "request": {"url": "http://127.0.0.1:9000/app/ok", "method": "GET"}}, "sess-1")
        await asyncio.gather(*tuple(scanner._request_event_tasks), return_exceptions=True)
        assert continued == ["req-unfenced"]
        assert failed == []
        assert owner.in_flight_count == 0

        # 2. Exact R4 race: handler schedules task while unfenced -> PAUSE applied synchronously BEFORE yield -> failRequest!
        handler({"requestId": "req-queued-race", "request": {"url": "http://127.0.0.1:9000/app/race", "method": "GET"}}, "sess-1")
        owner.apply_command(
            pc.ControlCommand(
                command_id="cmd-r4-pause-before-run",
                identity=owner.identity,
                expected_revision=owner.revision,
                kind=pc.ControlCommandKind.PAUSE,
            )
        )
        await asyncio.gather(*tuple(scanner._request_event_tasks), return_exceptions=True)
        assert continued == ["req-unfenced"]
        assert failed == ["req-queued-race"]

        # 3. Bounded in-flight drain: resume -> first request enters continueRequest (in_flight_count == 1)
        # -> PAUSE enters STOPPING drain -> second queued request fails -> first finishes -> in_flight_count == 0.
        owner.apply_command(
            pc.ControlCommand(
                command_id="cmd-r4-resume",
                identity=owner.identity,
                expected_revision=owner.revision,
                kind=pc.ControlCommandKind.RESUME,
            )
        )
        hold_continue["entered"] = asyncio.Event()
        hold_continue["release"] = asyncio.Event()
        handler({"requestId": "req-inflight", "request": {"url": "http://127.0.0.1:9000/app/in", "method": "GET"}}, "sess-1")
        await hold_continue["entered"].wait()
        assert owner.in_flight_count == 1

        rec_drain, st_drain = owner.apply_command(
            pc.ControlCommand(
                command_id="cmd-r4-pause-drain",
                identity=owner.identity,
                expected_revision=owner.revision,
                kind=pc.ControlCommandKind.PAUSE,
            )
        )
        assert isinstance(rec_drain, pc.CommandReceipt)
        assert st_drain.status == pc.Status.STOPPING

        # Second request arriving while draining MUST be failed, never continued!
        handler({"requestId": "req-during-drain", "request": {"url": "http://127.0.0.1:9000/app/second", "method": "GET"}}, "sess-1")
        hold_continue["release"].set()
        await asyncio.gather(*tuple(scanner._request_event_tasks), return_exceptions=True)
        assert owner.in_flight_count == 0
        assert continued == ["req-unfenced", "req-inflight"]
        assert failed == ["req-queued-race", "req-during-drain"]

    asyncio.run(_run_r4())
    owner.close()
