"""Agent の Runtime Profile・型付きツール結果・EpisodeOutcome・完了ゲート（合成テスト）。

通信・ブラウザ・fixture アプリは使わない。harness は tmp_path に書くだけ。
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import sys
from dataclasses import asdict
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from wscan.permission_boundary import PermissionBoundary

import main
from wscan.agent_engine import AgentEngine, _convert_agent_findings
from wscan.agent_harness import (
    AgentHarness,
    AgentRole,
    AgentRunSpec,
    AgentRunState,
    AgentRunStatus,
    EpisodeEndReason,
    EpisodeOutcome,
    OutcomeStatus,
    RuntimeProfile,
    WorkStatus,
    classify_episode_end,
    parse_runtime_profile,
    resolve_runtime_options,
    tool_outcome_status,
    unsettled_episodes,
)
from wscan.agent_scanner_tools import AgentScannerTools
from wscan.llm_agent_browser import (
    AgentBrowserScanner,
    AgentFinding,
    RUNTIME_PROFILE_CAPABILITIES,
    _OPTIONAL_AGENT_TOOLS,
    _build_agent_controller,
    _finding_from_checkpoint,
    filter_probe_actions,
)
from tests.fixtures.agent_eval_fake import FakeController


def _spec(**kwargs) -> AgentRunSpec:
    values = dict(
        mode="agent", target_url="http://fixture.test", target_urls=("http://fixture.test",),
        access_urls=(), exclude_urls=(), exclude_fields=(), checks=("xss",),
        provider="ollama", model="exact-model", max_steps=10,
    )
    values.update(kwargs)
    return AgentRunSpec(**values)


# ── Runtime Profile ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("raw, expected", [
    (None, RuntimeProfile.STANDARD), ("", RuntimeProfile.STANDARD),
    (" Minimal ", RuntimeProfile.MINIMAL), ("experimental", RuntimeProfile.EXPERIMENTAL),
])
def test_parse_runtime_profile(raw, expected):
    assert parse_runtime_profile(raw) is expected


@pytest.mark.parametrize("raw", ["turbo", "std", "minimal;rm"])
def test_unknown_runtime_profile_is_input_error(raw):
    with pytest.raises(ValueError, match="minimal, standard, experimental"):
        parse_runtime_profile(raw)


@pytest.mark.parametrize("profile, configured, expected", [
    # standard は設定値をそのまま通す（従来の挙動）
    ("standard", (True, False, False, 100), (True, False, False, 100)),
    ("standard", (False, True, True, 7), (False, True, True, 7)),
    # minimal は実験機能を外し、budget を 50 までに抑える（小さい値はそのまま）
    ("minimal", (True, True, True, 100), (False, False, False, 50)),
    ("minimal", (True, True, True, 20), (False, False, False, 20)),
    # experimental は実験機能をすべて有効にする
    ("experimental", (False, False, False, 100), (True, True, True, 100)),
])
def test_resolve_runtime_options(profile, configured, expected):
    grounding, jit, shadow, steps = configured
    resolved = resolve_runtime_options(
        profile, grounding_tools=grounding, agent_jit_context=jit,
        information_gain_shadow=shadow, max_steps=steps,
    )
    assert (resolved["grounding_tools"], resolved["agent_jit_context"],
            resolved["information_gain_shadow"], resolved["max_steps"]) == expected


def test_standard_spec_hash_matches_pre_profile_checkpoints():
    spec = _spec()
    assert spec.profile == "standard"
    assert spec.execution_profile == "agent"
    legacy = asdict(spec)
    legacy.pop("profile")
    legacy.pop("execution_profile", None)
    legacy_hash = hashlib.sha256(json.dumps(
        legacy, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")).hexdigest()
    assert spec.spec_hash == legacy_hash
    assert _spec(profile="minimal").spec_hash != spec.spec_hash
    assert _spec(execution_profile="exploration_only").spec_hash != spec.spec_hash
    with pytest.raises(ValueError):
        _spec(profile="turbo")
    with pytest.raises(ValueError):
        _spec(execution_profile="unknown_profile")


@pytest.mark.parametrize("profile, expected", [
    ("minimal", False),
    ("standard", True),
    ("experimental", True),
])
def test_runtime_profile_capability_manifest_filters_registered_tools(profile, expected):
    scanner = AgentBrowserScanner.__new__(AgentBrowserScanner)
    scanner.runtime_profile = profile
    scanner.grounding_tools = True
    scanner._harness = object()
    scanner._permission_boundary = PermissionBoundary("agent")
    controller = FakeController()
    controller.action("test tool")(lambda: None)
    controller.registry.registry.actions["confirm_injection"] = lambda: None
    controller.registry.registry.actions["schedule_scanner"] = lambda: None

    scanner._apply_capability_manifest(controller)

    actions = controller.registry.registry.actions
    assert ("confirm_injection" in actions) is expected
    assert ("schedule_scanner" in actions) is expected
    assert "navigate" in actions  # Profile filtering does not weaken browser scope controls.
    assert bool(scanner._registered_tool_names()) is expected
    allowed_actions = scanner._allowed_action_names()
    assert ("confirm_injection" in allowed_actions) is expected
    assert ("schedule_scanner" in allowed_actions) is expected
    filtered_actions, blocked = filter_probe_actions(
        [{"schedule_scanner": {"injection_point_id": "p1", "check": "xss"}}],
        allow_mutation=True,
        allowed_tools=allowed_actions,
    )
    assert (len(filtered_actions) == 1 and blocked == 0) is expected


@pytest.mark.parametrize("profile, expected", [
    ("minimal", False),
    ("standard", True),
    ("experimental", True),
])
def test_real_controller_respects_runtime_profile_capability_manifest(tmp_path, profile, expected):
    try:
        from browser_use import Controller
    except Exception:
        pytest.skip("browser-use unavailable")
    scanner = AgentBrowserScanner(
        "http://fixture.test/", grounding_tools=True, runtime_profile=profile,
    )
    harness = AgentHarness(tmp_path, _spec(profile=profile))
    scanner._harness = harness
    controller = _build_agent_controller(Controller)
    scanner._maybe_register_grounding_tools(controller)
    scanner_tools = AgentScannerTools(scanner, harness)
    if RUNTIME_PROFILE_CAPABILITIES[profile]:
        scanner_tools.register_controller_actions(controller)
    scanner._apply_capability_manifest(controller)
    registered_optional = set(controller.registry.registry.actions) & _OPTIONAL_AGENT_TOOLS
    if expected:
        assert registered_optional == _OPTIONAL_AGENT_TOOLS
    else:
        assert registered_optional == set()
    assert "navigate" in controller.registry.registry.actions


def test_resume_rejects_a_different_profile(tmp_path):
    AgentHarness(tmp_path, _spec(profile="minimal"))
    with pytest.raises(ValueError, match="spec mismatch"):
        AgentHarness(tmp_path, _spec(profile="experimental"), resume=True)


def test_scanner_applies_profile_to_tools_and_budget():
    minimal = AgentBrowserScanner(
        "http://fixture.test/", grounding_tools=True, agent_jit_context=True,
        max_steps=100, runtime_profile="minimal",
    )
    assert (minimal.grounding_tools, minimal.agent_jit_context, minimal.max_steps) == (False, False, 50)
    experimental = AgentBrowserScanner(
        "http://fixture.test/", grounding_tools=False, runtime_profile="experimental",
    )
    assert experimental.grounding_tools and experimental.agent_jit_context
    assert experimental.information_gain_shadow
    standard = AgentBrowserScanner("http://fixture.test/", grounding_tools=True, max_steps=100)
    assert (standard.runtime_profile, standard.grounding_tools, standard.max_steps) == ("standard", True, 100)
    with pytest.raises(ValueError):
        AgentBrowserScanner("http://fixture.test/", runtime_profile="turbo")


def _capturing_scanner(captured: dict):
    class Scanner:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        async def run(self):
            return SimpleNamespace(error="fixture stop", findings=[], preserve_existing_artifacts=True)

    return Scanner


def test_agent_engine_validates_and_forwards_profile(tmp_path):
    with pytest.raises(ValueError):
        AgentEngine("http://fixture.test", output_dir=str(tmp_path / "bad"), runtime_profile="turbo")
    captured: dict = {}
    engine = AgentEngine("http://fixture.test", output_dir=str(tmp_path), runtime_profile="MINIMAL")
    with patch("wscan.llm_agent_browser.AgentBrowserScanner", _capturing_scanner(captured)):
        asyncio.run(engine.run())
    assert captured["runtime_profile"] == "minimal"


@pytest.mark.parametrize("yaml_text, expected", [
    ("{}\n", "standard"),
    ("agent_runtime_profile: minimal\n", "minimal"),
])
def test_config_key_backward_compatible(tmp_path, yaml_text, expected):
    path = tmp_path / "wscan.yaml"
    path.write_text(yaml_text, encoding="utf-8")
    assert main._load_config(path)["agent_runtime_profile"] == expected


@pytest.mark.parametrize("configured, cli, expected", [
    (None, [], "standard"),
    ("experimental", [], "experimental"),
    ("experimental", ["--runtime-profile", "minimal"], "minimal"),
])
def test_cli_uses_config_and_override(monkeypatch, configured, cli, expected):
    if configured is None:
        monkeypatch.delitem(main._CFG, "agent_runtime_profile", raising=False)
    else:
        monkeypatch.setitem(main._CFG, "agent_runtime_profile", configured)
    monkeypatch.setattr(sys, "argv", ["main.py", "agent", "http://fixture.test", *cli])
    assert main.parse_args().agent_runtime_profile == expected


@pytest.mark.parametrize("configured, cli", [
    ("standard", ["--runtime-profile", "turbo"]),
    ("turbo", []),  # config の誤記も CLI の入力エラーになる
])
def test_cli_rejects_unknown_profile(monkeypatch, configured, cli):
    monkeypatch.setitem(main._CFG, "agent_runtime_profile", configured)
    monkeypatch.setattr(sys, "argv", ["main.py", "agent", "http://fixture.test", *cli])
    with pytest.raises(SystemExit) as exc:
        main.parse_args()
    assert exc.value.code == 2


# ── 型付きのツール結果 ───────────────────────────────────────────────────────

@pytest.mark.parametrize("raw, expected", [
    ("completed", OutcomeStatus.COMPLETED), ("confirmed", OutcomeStatus.COMPLETED),
    ("no_match", OutcomeStatus.EXECUTED), (None, OutcomeStatus.EXECUTED),
    ("planned", OutcomeStatus.ATTEMPTED), ("inconclusive", OutcomeStatus.PARTIAL),
    ("blocked", OutcomeStatus.BLOCKED), ("denied", OutcomeStatus.BLOCKED),
    ("timeout", OutcomeStatus.FAILED), ("error", OutcomeStatus.FAILED),
    ("something-new", OutcomeStatus.PARTIAL),  # 未知は成功扱いしない
])
def test_tool_outcome_status(raw, expected):
    assert tool_outcome_status(raw) is expected


def test_wrapped_tool_result_records_typed_invocation_and_result(tmp_path):
    harness = AgentHarness(tmp_path, _spec(), secret_values=("s3cr3t-value",))
    tools = AgentScannerTools(
        SimpleNamespace(target_url="http://fixture.test", _active_episode_id="work-1:1"), harness,
    )
    wrapped = tools.wrap_tool_output(
        {"status": "blocked", "reason": "token s3cr3t-value rejected", "work_id": "work-9"},
        tool_name="run_scanner_work",
        arguments={"work_id": "work-9", "password": "s3cr3t-value"},
    )
    assert wrapped.tool_result.status is OutcomeStatus.BLOCKED
    assert wrapped.tool_result.evidence_refs == ("work-9",)
    lines = [json.loads(line) for line in (tmp_path / "agent_tool_calls.jsonl").read_text().splitlines()]
    assert [line["kind"] for line in lines] == ["invocation", "result"]
    assert lines[0]["episode_id"] == "work-1:1"
    assert lines[0]["invocation_id"] == lines[1]["invocation_id"]
    assert "s3cr3t-value" not in json.dumps(lines)
    # 旧来の dict 形・隔離テキストは変わらない
    assert wrapped["status"] == "blocked" and str(wrapped) == wrapped.wrapped_output


# ── EpisodeOutcome と完了ゲート ──────────────────────────────────────────────

@pytest.mark.parametrize("kwargs, expected", [
    ({"history_success": True, "completion_claimed": True},
     (OutcomeStatus.COMPLETED, EpisodeEndReason.COMPLETED)),
    # 完了マーカーだけ（history は非成功）では completed にしない
    ({"history_success": False, "completion_claimed": True},
     (OutcomeStatus.PARTIAL, EpisodeEndReason.INCOMPLETE)),
    ({"history_success": True, "completion_claimed": True, "error": "boom"},
     (OutcomeStatus.FAILED, EpisodeEndReason.ERROR)),
    ({"history_success": True, "completion_claimed": True, "stop_reason": "loop_detected"},
     (OutcomeStatus.PARTIAL, EpisodeEndReason.LOOP_DETECTED)),
    ({"history_success": False, "completion_claimed": False, "steps_used": 5, "step_budget": 5},
     (OutcomeStatus.PARTIAL, EpisodeEndReason.BUDGET_EXHAUSTED)),
    ({"history_success": False, "completion_claimed": False, "stop_reason": "budget_exhausted"},
     (OutcomeStatus.PARTIAL, EpisodeEndReason.BUDGET_EXHAUSTED)),
    ({"history_success": True, "completion_claimed": True, "is_authenticator": True, "auth_verified": False},
     (OutcomeStatus.PARTIAL, EpisodeEndReason.AUTH_FAILED)),
    ({"history_success": True, "completion_claimed": True, "is_authenticator": True, "auth_verified": True},
     (OutcomeStatus.COMPLETED, EpisodeEndReason.COMPLETED)),
])
def test_classify_episode_end(kwargs, expected):
    assert classify_episode_end(**kwargs) == expected


def _outcome(work_id, status, reason, episode="e"):
    return EpisodeOutcome(f"{work_id}:{episode}", work_id, "explorer", status, reason).to_dict()


def test_unsettled_episodes_uses_the_last_attempt_per_work():
    failed = _outcome("w1", OutcomeStatus.PARTIAL, EpisodeEndReason.BUDGET_EXHAUSTED, "0")
    retried = _outcome("w1", OutcomeStatus.COMPLETED, EpisodeEndReason.COMPLETED, "1")
    loop = _outcome("w2", OutcomeStatus.PARTIAL, EpisodeEndReason.LOOP_DETECTED)
    assert unsettled_episodes([failed, retried]) == []
    assert unsettled_episodes([retried, failed]) == ["explorer:budget_exhausted"]
    assert unsettled_episodes([failed, retried, loop]) == ["explorer:loop_detected"]


def _completed_harness(path) -> tuple[AgentHarness, str]:
    harness = AgentHarness(path, _spec())
    work = harness.enqueue(AgentRole.EXPLORER, "http://fixture.test")
    assert harness.next_work().work_id == work.work_id
    harness.finish_work(work.work_id, WorkStatus.COMPLETE, summary="EXPLORATION COMPLETE")
    return harness, work.work_id


def test_finalize_does_not_complete_with_an_unsettled_episode(tmp_path):
    harness, work_id = _completed_harness(tmp_path)
    assert harness.coverage_complete
    harness.record_episode_outcome(EpisodeOutcome(
        f"{work_id}:1", work_id, "explorer", OutcomeStatus.PARTIAL, EpisodeEndReason.LOOP_DETECTED,
    ))
    status = harness.finalize(success=True, coverage_complete=True)
    assert status is AgentRunStatus.PARTIAL
    assert harness.state.stop_reason == "episode_incomplete:explorer:loop_detected"
    manifest = json.loads((tmp_path / "agent_manifest.json").read_text())
    assert manifest["runtime_profile"] == "standard"
    assert manifest["episode_outcomes"][0]["reason"] == "loop_detected"
    # 完了ゲート → Agent の結果判定 → 非 0 exit（findings があっても成功 exit にしない）
    result = SimpleNamespace(error=None, harness_status=status.value, success=True,
                             coverage_gaps=[], findings=[object()])
    assert main._agent_exit_code(result) != 0


def test_finalize_completes_when_every_last_episode_completed(tmp_path):
    harness, work_id = _completed_harness(tmp_path)
    harness.record_episode_outcome(EpisodeOutcome(
        f"{work_id}:1", work_id, "explorer", OutcomeStatus.COMPLETED, EpisodeEndReason.COMPLETED,
    ))
    assert harness.finalize(success=True, coverage_complete=True) is AgentRunStatus.COMPLETE
    result = SimpleNamespace(error=None, harness_status="complete", success=True, coverage_gaps=[], findings=[])
    assert main._agent_exit_code(result) == 0


def test_episode_outcomes_survive_resume_and_old_checkpoints_load(tmp_path):
    harness, work_id = _completed_harness(tmp_path)
    harness.record_episode_outcome(EpisodeOutcome(
        f"{work_id}:1", work_id, "explorer", OutcomeStatus.FAILED, EpisodeEndReason.ERROR,
        detail="token s3cr3t",
    ))
    resumed = AgentHarness(tmp_path, _spec(), resume=True)
    loaded = EpisodeOutcome.from_dict(resumed.state.episode_outcomes[0])
    assert loaded.reason is EpisodeEndReason.ERROR
    assert loaded.run_id == harness.state.run_id
    assert loaded.correlation_id == work_id
    # 旧 agent_state.json（episode_outcomes / run_id / correlation_id なし）もそのまま読める
    legacy_outcome = dict(resumed.state.episode_outcomes[0])
    legacy_outcome.pop("run_id", None)
    legacy_outcome.pop("correlation_id", None)
    assert EpisodeOutcome.from_dict(legacy_outcome).run_id == ""
    assert EpisodeOutcome.from_dict(legacy_outcome).correlation_id == ""
    legacy = resumed.state.to_dict()
    legacy.pop("episode_outcomes")
    assert AgentRunState.from_dict(legacy).episode_outcomes == []


def test_tool_result_retains_run_episode_and_correlation_ids(tmp_path):
    harness = AgentHarness(tmp_path, _spec())
    invocation = harness.record_tool_invocation(
        "scan", {}, episode_id="work-1:1", correlation_id="work-1",
    )
    result = harness.record_tool_result(invocation, "executed")

    assert invocation.run_id == harness.state.run_id
    assert result.invocation_id == invocation.invocation_id
    assert result.episode_id == "work-1:1"
    assert result.correlation_id == "work-1"
    assert result.run_id == harness.state.run_id
    records = [json.loads(line) for line in (tmp_path / "agent_tool_calls.jsonl").read_text().splitlines()]
    assert [row["kind"] for row in records[-2:]] == ["invocation", "result"]
    assert records[-2]["run_id"] == harness.state.run_id
    assert records[-2]["episode_id"] == "work-1:1"
    assert records[-2]["correlation_id"] == "work-1"
    assert records[-1]["invocation_id"] == invocation.invocation_id
    assert records[-1]["run_id"] == harness.state.run_id
    assert records[-1]["episode_id"] == "work-1:1"
    assert records[-1]["correlation_id"] == "work-1"


def test_correlation_ids_propagate_through_findings_and_grounding(tmp_path):
    harness = AgentHarness(tmp_path, _spec())
    scanner = AgentBrowserScanner("http://fixture.test/", runtime_profile="standard")
    scanner._harness = harness
    scanner._active_episode_id = "work-1:1"
    scanner._active_correlation_id = "work-1"
    scanner._record_grounding_result(
        "confirm_injection", {"url": "http://fixture.test/q", "check_type": "xss"},
        SimpleNamespace(status="no_match", error=""),
    )
    tool_rows = [json.loads(line) for line in (tmp_path / "agent_tool_calls.jsonl").read_text().splitlines()]
    assert all(
        (row["run_id"], row["episode_id"], row["correlation_id"])
        == (harness.state.run_id, "work-1:1", "work-1")
        for row in tool_rows
    )

    tools = AgentScannerTools(scanner, harness)
    wrapped = tools.wrap_tool_output({"status": "ok"}, tool_name="list_scanner_capabilities")
    assert wrapped.tool_result.correlation_id == "work-1"
    assert wrapped.tool_result.run_id == harness.state.run_id

    raw = AgentFinding(
        check_type="xss", severity="high", url="http://fixture.test/xss",
        field_name="q", payload="<x>", evidence="reflected",
        run_id=harness.state.run_id, episode_id="work-1:1", correlation_id="work-1",
    )
    restored = _finding_from_checkpoint(raw.to_dict())
    assert (restored.run_id, restored.episode_id, restored.correlation_id) == (
        harness.state.run_id, "work-1:1", "work-1",
    )
    # 旧 checkpoint 形式（correlation ID なし）も互換読込できる
    legacy_dict = raw.to_dict()
    for key in ("run_id", "episode_id", "correlation_id"):
        legacy_dict.pop(key)
    legacy_finding = _finding_from_checkpoint(legacy_dict)
    assert (legacy_finding.run_id, legacy_finding.episode_id, legacy_finding.correlation_id) == ("", "", "")

    converted = _convert_agent_findings([restored])[0]
    assert converted.source == "agent"
    assert converted.evidence_details["run_id"] == harness.state.run_id
    assert converted.evidence_details["episode_id"] == "work-1:1"
    assert converted.evidence_details["correlation_id"] == "work-1"


def test_episode_error_detail_is_redacted_before_truncation(tmp_path):
    secret = "Sk9-registered-secret-value"
    harness = AgentHarness(tmp_path, _spec(), secret_values=(secret,))
    work = harness.enqueue(AgentRole.EXPLORER, "http://fixture.test")
    harness.next_work()
    scanner = AgentBrowserScanner("http://fixture.test/")
    scanner._harness = harness
    scanner._active_episode_id = f"{work.work_id}:1"
    # 秘密が 200 字の境界をまたぐ位置に来る
    scanner._record_episode_outcome(None, 0, error="x" * 190 + secret + " trailing")
    detail = harness.state.episode_outcomes[-1]["detail"]
    assert len(detail) <= 200
    assert secret[:6] not in detail and "<redacted" in detail
    assert secret[:6] not in (tmp_path / "agent_state.json").read_text()


def test_episode_gate_alone_gives_a_visible_reason(tmp_path):
    from wscan.terminal_outcome import agent_result_outcome
    harness, work_id = _completed_harness(tmp_path)
    harness.record_episode_outcome(EpisodeOutcome(
        f"{work_id}:1", work_id, "explorer", OutcomeStatus.PARTIAL, EpisodeEndReason.BUDGET_EXHAUSTED,
    ))
    assert harness.finalize(success=True, coverage_complete=True) is AgentRunStatus.PARTIAL
    gap = "episode_incomplete:explorer:budget_exhausted"
    assert harness.state.coverage_gaps == [gap]
    result = SimpleNamespace(error=None, harness_status="partial", success=True,
                             coverage_gaps=list(harness.state.coverage_gaps), findings=[])
    outcome = agent_result_outcome(result)
    assert outcome["reason"] == gap and outcome["exit_code"] != 0
