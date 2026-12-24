"""Boundary and safety-twin tests for execution profiles and LLM permission boundaries.

Synthetic/unit tests only: no real browser, no external network, no fixture servers.
"""
from __future__ import annotations

import asyncio
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import main
from wscan.agent_engine import AgentEngine
from wscan.agent_harness import AgentHarness, AgentRunSpec
from wscan.agent_scanner_tools import AgentScannerTools
from wscan.agent_harness import AgentRole, AgentWorkItem
from wscan.llm_agent_browser import (
    AgentBrowserScanner,
    _agent_network_block_reason,
    _should_enqueue_authenticator,
    filter_probe_actions,
    observed_links_from_state,
)
from wscan.monitor import MonitorServer
from wscan.permission_boundary import (
    DENIAL_REASON_MESSAGES,
    PERMISSION_MATRIX,
    BoundaryBudget,
    DenialReason,
    ExecutionProfile,
    LocalEvidenceAdvisor,
    PermissionBoundary,
    denial_message,
    get_profile_permissions,
    parse_execution_profile,
    permission_matrix_summary,
)
from wscan.runtime_scope_guard import ScopePolicy
from wscan.settings_schema import form_defaults


def _scope_policy() -> ScopePolicy:
    return ScopePolicy(
        target_urls=("https://app.example.test",),
        access_urls=("https://login.example.test",),
        exclude_urls=("https://app.example.test/admin/logout",),
    )


def _spec(**kwargs) -> AgentRunSpec:
    values = dict(
        mode="agent",
        target_url="https://app.example.test",
        target_urls=("https://app.example.test",),
        access_urls=(),
        exclude_urls=(),
        exclude_fields=(),
        checks=("xss",),
        provider="ollama",
        model="exact-model",
        max_steps=10,
    )
    values.update(kwargs)
    return AgentRunSpec(**values)


class _DummyController:
    def __init__(self) -> None:
        self.registered: dict[str, object] = {}

    def action(self, _description: str):
        def decorator(fn):
            self.registered[fn.__name__] = fn
            return fn

        return decorator


# ── 1. Profile Parsing & Canonical Matrix ────────────────────────────────────

def test_permission_matrix_covers_all_profiles_and_denial_reasons():
    summary = permission_matrix_summary()
    assert set(summary.keys()) == {
        "normal",
        "agent",
        "hybrid",
        "exploration_only",
        "advisor",
    }
    for reason in DenialReason:
        assert reason in DENIAL_REASON_MESSAGES
        assert denial_message(reason)
    assert parse_execution_profile("exploration-only") is ExecutionProfile.EXPLORATION_ONLY
    assert parse_execution_profile("ADVISOR") is ExecutionProfile.ADVISOR


@pytest.mark.parametrize("raw", [None, "", "   ", "root", "unrestricted_llm"])
def test_unset_or_invalid_profile_fails_closed(raw):
    boundary = PermissionBoundary(raw, scope_policy=_scope_policy(), feature_enabled=True)
    launch = boundary.check_launch()
    assert launch.denied
    assert launch.reason in (DenialReason.UNCONFIGURED_PROFILE, DenialReason.INVALID_PROFILE)

    net = boundary.check_network_request("https://app.example.test/", method="GET")
    assert net.denied
    assert net.reason in (DenialReason.UNCONFIGURED_PROFILE, DenialReason.INVALID_PROFILE)

    tool = boundary.check_tool_call("navigate", {"url": "https://app.example.test/"})
    assert tool.denied
    assert tool.reason in (DenialReason.UNCONFIGURED_PROFILE, DenialReason.INVALID_PROFILE)


# ── 2. Exploration-Only Boundary (Safety Twins) ──────────────────────────────

def test_exploration_only_allows_safe_readonly_navigation_and_observation():
    boundary = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        budget=BoundaryBudget(max_steps=10, max_requests=10),
        feature_enabled=True,
    )
    assert boundary.check_launch().allowed
    boundary.approve_navigation(["https://app.example.test/products"])
    assert boundary.check_network_request("https://app.example.test/products", method="GET").allowed
    assert boundary.check_network_request("https://app.example.test/products", method="HEAD").allowed
    assert boundary.check_network_request("https://app.example.test/products", method="OPTIONS").allowed
    assert boundary.check_tool_call(
        "navigate", {"url": "https://app.example.test/products"}, operation_safety="read_only"
    ).allowed
    assert boundary.check_tool_call("extract_content", {}, operation_safety="read_only").allowed
    assert boundary.check_tool_call("analyze_js_dataflow", {}, operation_safety="read_only").allowed
    assert boundary.check_tool_call("fingerprint_tech", {}, operation_safety="read_only").allowed
    assert boundary.check_tool_call("list_scanner_capabilities", {}, operation_safety="read_only").allowed


@pytest.mark.parametrize("tool_name", [
    "schedule_scanner",
    "run_scanner_work",
    "verify_hypothesis",
    "confirm_injection",
    "get_bypass_variants",
    "run_scanner",
    "scan_field",
    "scan_page",
    "attack",
    "inject_payload",
])
def test_exploration_only_denies_active_scanners(tool_name):
    boundary = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        feature_enabled=True,
    )
    decision = boundary.check_tool_call(tool_name, {"check": "xss"}, actor="llm")
    assert decision.denied
    assert decision.reason is DenialReason.ACTIVE_SCANNER_FORBIDDEN


@pytest.mark.parametrize("tool_name", [
    "http_request",
    "send_request",
    "raw_request",
    "custom_request",
    "replay_request",
    "mutate_request",
    "fetch",
    "curl",
])
def test_exploration_only_denies_arbitrary_request_tools(tool_name):
    boundary = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        feature_enabled=True,
    )
    decision = boundary.check_tool_call(tool_name, {"url": "https://app.example.test/"})
    assert decision.denied
    assert decision.reason is DenialReason.ARBITRARY_REQUEST_FORBIDDEN


@pytest.mark.parametrize("tamper_args", [
    {"url": "https://app.example.test/", "method": "POST"},
    {"url": "https://app.example.test/", "custom_headers": {"X-Injected": "1"}},
    {"url": "https://app.example.test/", "body": "a=1"},
    {"url": "https://app.example.test/", "payload": "' OR 1=1--"},
])
def test_exploration_only_denies_request_tampering_arguments(tamper_args):
    boundary = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        feature_enabled=True,
    )
    decision = boundary.check_tool_call("navigate", tamper_args)
    assert decision.denied
    assert decision.reason is DenialReason.ARBITRARY_REQUEST_FORBIDDEN


@pytest.mark.parametrize("tool_name", [
    "run_command",
    "shell",
    "bash",
    "subprocess",
    "eval",
    "evaluate",
    "execute_js",
    "write_file",
])
def test_exploration_only_denies_arbitrary_commands(tool_name):
    boundary = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        feature_enabled=True,
    )
    decision = boundary.check_tool_call(tool_name, {"cmd": "id"})
    assert decision.denied
    assert decision.reason is DenialReason.ARBITRARY_COMMAND_FORBIDDEN


@pytest.mark.parametrize("method, expected_reason", [
    ("POST", DenialReason.STATE_CHANGING_OPERATION),
    ("PUT", DenialReason.STATE_CHANGING_OPERATION),
    ("PATCH", DenialReason.STATE_CHANGING_OPERATION),
    ("DELETE", DenialReason.STATE_CHANGING_OPERATION),
    ("TRACE", DenialReason.UNKNOWN_OPERATION_SAFETY),
    ("MKCOL", DenialReason.UNKNOWN_OPERATION_SAFETY),
    ("", DenialReason.UNKNOWN_OPERATION_SAFETY),
])
def test_exploration_only_denies_state_changing_and_unknown_methods(method, expected_reason):
    boundary = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        feature_enabled=True,
    )
    decision = boundary.check_network_request("https://app.example.test/api/items", method=method)
    assert decision.denied
    assert decision.reason is expected_reason

    # CDP network guard helper must enforce the exact same boundary.
    block_reason = _agent_network_block_reason(
        {"url": "https://app.example.test/api/items", "method": method},
        _scope_policy(),
        permission_boundary=boundary,
    )
    assert block_reason == expected_reason.value


def test_exploration_only_denies_body_on_get_and_destructive_targets():
    boundary = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        feature_enabled=True,
    )
    with_body = boundary.check_network_request(
        "https://app.example.test/search", method="GET", body="raw=1"
    )
    assert with_body.denied
    assert with_body.reason is DenialReason.ARBITRARY_REQUEST_FORBIDDEN

    destructive = boundary.check_network_request(
        "https://app.example.test/account/delete", method="GET"
    )
    assert destructive.denied
    assert destructive.reason is DenialReason.STATE_CHANGING_OPERATION


@pytest.mark.parametrize("action_name, expected_reason", [
    ("input_text", DenialReason.STATE_CHANGING_OPERATION),
    ("upload_file", DenialReason.STATE_CHANGING_OPERATION),
    ("click_element", DenialReason.UNKNOWN_OPERATION_SAFETY),
])
def test_exploration_only_denies_mutating_or_unknown_browser_actions(action_name, expected_reason):
    boundary = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        feature_enabled=True,
    )
    res = filter_probe_actions(
        [{action_name: {"index": 1}}],
        scope_policy=_scope_policy(),
        permission_boundary=boundary,
    )
    allowed_actions, blocked_count = res
    assert blocked_count == 1
    assert allowed_actions == []
    assert res.blocked_reasons[0]["reason"] == expected_reason.value


def test_exploration_only_scope_and_unconfigured_scope_fail_closed():
    unconfigured = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=ScopePolicy(),
        feature_enabled=True,
    )
    assert unconfigured.check_launch().reason is DenialReason.UNCONFIGURED_SCOPE
    assert unconfigured.check_network_request("https://app.example.test/", method="GET").reason is DenialReason.UNCONFIGURED_SCOPE

    configured = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        feature_enabled=True,
    )
    assert configured.check_network_request("https://evil.example.net/", method="GET").reason is DenialReason.OUT_OF_SCOPE
    assert configured.check_network_request("https://app.example.test/admin/logout", method="GET").reason is DenialReason.EXCLUDED_URL


def test_exploration_only_scanner_tools_and_controller_registration(tmp_path):
    scanner = AgentBrowserScanner(
        "https://app.example.test",
        grounding_tools=True,
        execution_profile="exploration_only",
        exploration_only_feature_enabled=True,
    )
    harness = AgentHarness(tmp_path, _spec())
    scanner._harness = harness

    controller = _DummyController()
    scanner._maybe_register_grounding_tools(controller)
    tools = AgentScannerTools(scanner, harness, permission_boundary=scanner._permission_boundary)
    tools.register_controller_actions(controller)

    # Only passive observation & read-only capability tools are registered.
    assert "analyze_js_dataflow" in controller.registered
    assert "fingerprint_tech" in controller.registered
    assert "list_scanner_capabilities" in controller.registered
    assert "confirm_injection" not in controller.registered
    assert "get_bypass_variants" not in controller.registered
    assert "schedule_scanner" not in controller.registered
    assert "run_scanner_work" not in controller.registered
    assert "verify_hypothesis" not in controller.registered

    # Direct invocation through AgentScannerTools is also deterministically blocked.
    sched = tools.schedule_scanner("pt_1", "xss")
    assert sched["status"] == "blocked"
    assert sched["reason"] == DenialReason.ACTIVE_SCANNER_FORBIDDEN.value

    run_res = asyncio.run(tools.run_scanner_work("work_1"))
    assert run_res["status"] == "blocked"
    assert run_res["reason"] == DenialReason.ACTIVE_SCANNER_FORBIDDEN.value

    ver_res = asyncio.run(tools.verify_hypothesis("hyp_1"))
    assert ver_res["status"] == "blocked"
    assert ver_res["reason"] == DenialReason.ACTIVE_SCANNER_FORBIDDEN.value

    disp = asyncio.run(tools.dispatch_tool("schedule_scanner", injection_point_id="pt_1", check="sqli"))
    assert disp["status"] == "blocked"
    assert disp["reason"] == DenialReason.ACTIVE_SCANNER_FORBIDDEN.value


# ── 3. Advisor Boundary (Local Evidence Only, Zero Network) ──────────────────

def test_advisor_allows_local_evidence_and_denies_all_network_and_scanners():
    advisor = LocalEvidenceAdvisor(feature_enabled=True)
    summary = advisor.advise(
        [{"check_type": "xss", "severity": "high", "url": "https://app.example.test/q"}],
        question="What should be triaged first?",
    )
    assert summary["status"] == "ok"
    assert summary["network_sent"] is False
    assert summary["advisory_only"] is True
    assert summary["evidence_count"] == 1

    # Network egress is structurally forbidden even for in-scope GET.
    net = advisor.check_network_request("https://app.example.test/", method="GET")
    assert net.denied
    assert net.reason is DenialReason.NETWORK_FORBIDDEN

    nav = advisor.check_tool_call("navigate", {"url": "https://app.example.test/"})
    assert nav.denied
    assert nav.reason is DenialReason.NETWORK_FORBIDDEN

    scan = advisor.check_tool_call("schedule_scanner", {"check": "xss"})
    assert scan.denied
    assert scan.reason is DenialReason.ACTIVE_SCANNER_FORBIDDEN

    cmd = advisor.check_tool_call("run_command", {"cmd": "whoami"})
    assert cmd.denied
    assert cmd.reason is DenialReason.ARBITRARY_COMMAND_FORBIDDEN


def test_advisor_cannot_launch_browser_scanner():
    scanner = AgentBrowserScanner(
        "https://app.example.test",
        execution_profile="advisor",
        exploration_only_feature_enabled=True,
    )
    with patch("wscan.llm_agent_browser._build_llm") as mock_llm:
        result = asyncio.run(scanner.run())
    assert mock_llm.call_count == 0
    assert "network_forbidden" in (result.error or "")


# ── 4. LLM Proposal Cannot Escalate Permissions / Scope / Budget ─────────────

@pytest.mark.parametrize("proposal", [
    {"action": "expand_scope", "url": "https://other.test"},
    {"action": "set_profile", "profile": "agent"},
    {"action": "navigate", "arguments": {"url": "https://app.example.test/", "allow_all_domains": True}},
    {"action": "navigate", "arguments": {"url": "https://app.example.test/", "increase_budget": 9999}},
    {"action": "extract_content", "arguments": {"nested": {"allow_active_scanner": True}}},
])
def test_llm_proposals_cannot_widen_permissions_scope_or_budget(proposal):
    budget = BoundaryBudget(max_steps=5, max_requests=10)
    boundary = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        budget=budget,
        feature_enabled=True,
    )
    decision = boundary.check_llm_proposal(proposal)
    assert decision.denied
    assert decision.reason is DenialReason.PERMISSION_ESCALATION_FORBIDDEN
    # Boundary state remains completely immutable.
    assert boundary.profile is ExecutionProfile.EXPLORATION_ONLY
    assert boundary.permissions == PERMISSION_MATRIX[ExecutionProfile.EXPLORATION_ONLY]
    assert boundary.budget.max_steps == 5
    assert boundary.budget.max_requests == 10


# ── 5. Budget Enforcement (Fail-Closed) ──────────────────────────────────────

def test_budget_exhaustion_and_invalid_budget_fail_closed():
    budget = BoundaryBudget(max_steps=1, max_requests=1)
    boundary = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        budget=budget,
        feature_enabled=True,
    )
    assert boundary.check_tool_call("extract_content", {}, consume_budget=True).allowed
    second_step = boundary.check_tool_call("extract_content", {}, consume_budget=True)
    assert second_step.denied
    assert second_step.reason is DenialReason.BUDGET_EXHAUSTED

    assert boundary.check_network_request("https://app.example.test/", method="GET", consume_budget=True).allowed
    second_req = boundary.check_network_request("https://app.example.test/", method="GET", consume_budget=True)
    assert second_req.denied
    assert second_req.reason is DenialReason.BUDGET_EXHAUSTED

    invalid = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        budget=BoundaryBudget(max_steps=0, max_requests=0),
        feature_enabled=True,
    )
    assert invalid.check_launch().reason is DenialReason.BUDGET_EXHAUSTED


# ── 6. Feature Flag, Config, CLI, API Consistency ────────────────────────────

def test_feature_flag_disabled_fails_closed_without_downgrade():
    boundary = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        feature_enabled=False,
    )
    launch = boundary.check_launch()
    assert launch.denied
    assert launch.reason is DenialReason.FEATURE_DISABLED

    scanner = AgentBrowserScanner(
        "https://app.example.test",
        execution_profile="exploration_only",
        exploration_only_feature_enabled=False,
    )
    with patch("wscan.llm_agent_browser._build_llm") as mock_llm:
        result = asyncio.run(scanner.run())
    assert mock_llm.call_count == 0
    assert DenialReason.FEATURE_DISABLED.value in (result.error or "")


@pytest.mark.parametrize("auth_kwargs", [
    {"auth_user": "user"},
    {"auth_pass": "secret-value"},
    {"totp_secret": "totp-value"},
])
def test_exploration_only_rejects_model_auth_bootstrap_before_browser_or_network(auth_kwargs):
    scanner = AgentBrowserScanner(
        "https://app.example.test",
        execution_profile="exploration_only",
        exploration_only_feature_enabled=True,
        login_url="https://app.example.test/login",
        **auth_kwargs,
    )
    with patch("wscan.llm_agent_browser._build_llm") as mock_llm:
        result = asyncio.run(scanner.run())
    assert result.error.startswith(DenialReason.AUTH_BOOTSTRAP_FORBIDDEN.value)
    mock_llm.assert_not_called()


def test_exploration_only_keeps_existing_storage_state_session_reference():
    scanner = AgentBrowserScanner(
        "https://app.example.test",
        execution_profile="exploration_only",
        exploration_only_feature_enabled=True,
        login_url="https://app.example.test/login",
        storage_state="existing-session.json",
    )
    assert scanner._permission_boundary.check_launch().allowed
    assert scanner.storage_state == "existing-session.json"
    assert scanner.auth_user == scanner.auth_pass == scanner.totp_secret == ""
    profile = scanner._build_browser_profile(lambda **options: options)
    assert profile["storage_state"] == "existing-session.json"
    assert not _should_enqueue_authenticator(
        "exploration_only", scanner.login_url, "", "", "", scanner.storage_state
    )


@pytest.mark.parametrize("auth_values", [
    ("", "", "", ""),
    ("", "", "", "existing-session.json"),
])
def test_exploration_only_login_url_does_not_start_authenticator(auth_values):
    assert not _should_enqueue_authenticator(
        "exploration_only", "https://app.example.test/login", *auth_values
    )
    assert not _should_enqueue_authenticator("exploration_only", "", *auth_values)


def test_agent_profile_keeps_authenticator_role_available():
    scanner = AgentBrowserScanner(
        "https://app.example.test",
        execution_profile="agent",
        login_url="https://app.example.test/login",
        auth_user="regular-user",
        auth_pass="regular-password",
    )
    prompt = scanner._build_role_system_prompt(AgentRole.AUTHENTICATOR, "nonce")
    assert "Active Role: AUTHENTICATOR" in prompt
    assert "Complete authorized login only" in prompt
    assert _should_enqueue_authenticator(
        "agent", scanner.login_url, scanner.auth_user, scanner.auth_pass, "", ""
    )


def test_config_backward_compat_and_cli_parsing(tmp_path, monkeypatch):
    minimal = tmp_path / "wscan.yaml"
    minimal.write_text("scan:\n  checks: [xss]\n", encoding="utf-8")
    loaded = main._load_config(minimal)
    assert loaded["exploration_only_profile"] is False

    enabled = tmp_path / "wscan_enabled.yaml"
    enabled.write_text("features:\n  exploration_only_profile: true\n", encoding="utf-8")
    assert main._load_config(enabled)["exploration_only_profile"] is True

    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", "agent", "https://app.example.test", "--execution-profile", "exploration_only", "--exploration-only-profile"],
    )
    args = main.parse_args()
    assert args.execution_profile == "exploration_only"
    assert args.exploration_only_profile is True

    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", "agent", "https://app.example.test", "--execution-profile", "invalid_prof"],
    )
    with pytest.raises(SystemExit) as exc:
        main.parse_args()
    assert exc.value.code == 2


def test_api_permission_boundary_matches_canonical_matrix():
    monitor = MonitorServer(port=0)
    monitor.default_scan_cfg = {"toggles": {"exploration_only_profile": False}}
    client = TestClient(monitor.app)
    resp = client.get("/api/permission-boundary")
    assert resp.status_code == 200
    data = resp.json()
    assert data["profiles"] == permission_matrix_summary()
    assert data["denial_reasons"] == {r.value: m for r, m in DENIAL_REASON_MESSAGES.items()}
    assert data["feature_flag"] == "features.exploration_only_profile"
    assert data["feature_enabled"] is False


# ── 7. Human-Initiated Inspection & Existing Mode Compatibility ──────────────

def test_human_initiated_inspection_and_existing_modes_remain_compatible(tmp_path):
    # Human operator can still run active scanners even when LLM is restricted.
    explore = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        feature_enabled=True,
    )
    assert explore.check_tool_call("schedule_scanner", {"check": "xss"}, actor="human").allowed
    assert explore.check_tool_call("schedule_scanner", {"check": "xss"}, actor="llm").reason is DenialReason.ACTIVE_SCANNER_FORBIDDEN

    # Existing Normal / Agent / Hybrid profiles preserve backward compatibility.
    normal = get_profile_permissions(ExecutionProfile.NORMAL)
    assert normal.allow_human_active_scanner is True
    assert normal.requires_feature_flag is False

    agent = get_profile_permissions(ExecutionProfile.AGENT)
    assert agent.allow_llm_active_scanner is True
    assert agent.allow_state_changing_network is True
    assert agent.requires_feature_flag is False

    hybrid = get_profile_permissions(ExecutionProfile.HYBRID)
    assert hybrid.allow_llm_active_scanner is True
    assert hybrid.requires_feature_flag is False

    # AgentEngine validates execution_profile and forwards it cleanly.
    with pytest.raises(ValueError):
        AgentEngine("https://app.example.test", output_dir=str(tmp_path / "bad"), execution_profile="bogus")
    captured: dict = {}

    class _FakeScanner:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        async def run(self):
            return SimpleNamespace(error="stop", findings=[], preserve_existing_artifacts=True)

    eng = AgentEngine(
        "https://app.example.test",
        output_dir=str(tmp_path / "ok"),
        execution_profile="exploration_only",
        exploration_only_feature_enabled=True,
    )
    with patch("wscan.llm_agent_browser.AgentBrowserScanner", _FakeScanner):
        asyncio.run(eng.run())
    assert captured["execution_profile"] == "exploration_only"
    assert captured["exploration_only_feature_enabled"] is True


# ── 探索専用: 観測専用プロンプトと観測済みリンク限定の遷移 ─────────────────────

_PAYLOAD_NAV_URLS = (
    "https://app.example.test/search?q=<script>alert(1)</script>",
    "https://app.example.test/item?id=1' OR '1'='1",
    "https://app.example.test/file?path=../../../../etc/passwd",
)


def _exploration_scanner() -> AgentBrowserScanner:
    return AgentBrowserScanner(
        "https://app.example.test/",
        execution_profile="exploration_only",
        exploration_only_feature_enabled=True,
    )


@pytest.mark.parametrize("url", _PAYLOAD_NAV_URLS)
def test_exploration_only_denies_payload_bearing_get_navigation(url):
    scanner = _exploration_scanner()
    decision = scanner._permission_boundary.check_tool_call("navigate", {"url": url})
    assert decision.reason is DenialReason.UNOBSERVED_NAVIGATION
    result = filter_probe_actions(
        [{"navigate": {"url": url}}],
        scope_policy=scanner._network_guard_policy,
        current_url="https://app.example.test/",
        allowed_tools=scanner._allowed_action_names(),
        permission_boundary=scanner._permission_boundary,
    )
    kept, blocked = result
    assert kept == [] and blocked == 1
    assert result.blocked_reasons[0]["reason"] == "unobserved_navigation"


def test_exploration_only_allows_seed_and_observed_link_navigation():
    scanner = _exploration_scanner()
    boundary = scanner._permission_boundary
    assert boundary.check_tool_call("navigate", {"url": "https://app.example.test/"}).allowed
    observed = "https://app.example.test/search?q=shoes"
    assert boundary.check_tool_call("navigate", {"url": observed}).reason is DenialReason.UNOBSERVED_NAVIGATION
    state = SimpleNamespace(
        url="https://app.example.test/",
        tabs=[],
        dom_state=SimpleNamespace(selector_map={
            1: SimpleNamespace(attributes={"href": "/search?q=shoes#top"}),
            2: SimpleNamespace(attributes={"href": "javascript:void(0)"}),
        }),
    )
    boundary.approve_navigation(observed_links_from_state(state))
    kept, blocked = filter_probe_actions(
        [{"navigate": {"url": observed}}],
        scope_policy=scanner._network_guard_policy,
        current_url="https://app.example.test/",
        allowed_tools=scanner._allowed_action_names(),
        permission_boundary=boundary,
    )
    assert blocked == 0 and len(kept) == 1
    # 観測済みでもスコープ外は従来どおり拒否する。
    boundary.approve_navigation(["https://evil.example.test/"])
    assert boundary.check_tool_call(
        "navigate", {"url": "https://evil.example.test/"}
    ).reason is DenialReason.OUT_OF_SCOPE


def test_observed_links_from_state_resolves_relative_and_skips_script_links():
    state = SimpleNamespace(
        url="https://app.example.test/a/",
        tabs=[SimpleNamespace(url="https://app.example.test/tab")],
        dom_state=SimpleNamespace(selector_map={
            1: SimpleNamespace(attributes={"href": "b?x=1"}),
            2: SimpleNamespace(attributes={"href": "javascript:alert(1)"}),
            3: SimpleNamespace(attributes={"href": "data:text/html,hi"}),
            4: SimpleNamespace(attributes={}),
        }),
    )
    assert observed_links_from_state(state) == [
        "https://app.example.test/a/",
        "https://app.example.test/tab",
        "https://app.example.test/a/b?x=1",
    ]
    assert observed_links_from_state(SimpleNamespace()) == []


_ATTACK_MARKERS = (
    "<script", "alert(", "' OR", "../", "{{7*7}}", "penetration", "payload",
    "VULNERABILITY FOUND", "probe",
)


def test_exploration_only_prompts_contain_no_attack_instructions():
    scanner = _exploration_scanner()
    texts = [
        scanner._build_exploration_task(),
        scanner._build_role_system_prompt(AgentRole.EXPLORER, "nonce123"),
        scanner._build_work_task(
            AgentWorkItem(work_id="w1", role=AgentRole.EXPLORER, target="https://app.example.test/"),
            [],
        ),
    ]
    for text in texts:
        lowered = text.lower()
        for marker in _ATTACK_MARKERS:
            assert marker.lower() not in lowered, (marker, text)
    # agent プロファイルは従来の攻撃タスクのまま（互換）。
    agent = AgentBrowserScanner("https://app.example.test/")
    assert "<script>alert(1)</script>" in agent._build_task()


@pytest.mark.parametrize("runtime_profile, expected", [
    ("minimal", set()),
    ("standard", {"analyze_js_dataflow", "fingerprint_tech"}),
])
def test_runtime_profile_and_boundary_allowlists_are_intersected(runtime_profile, expected):
    scanner = AgentBrowserScanner(
        "https://app.example.test/",
        grounding_tools=True,
        runtime_profile=runtime_profile,
        execution_profile="exploration_only",
        exploration_only_feature_enabled=True,
    )
    controller = _DummyController()
    scanner._maybe_register_grounding_tools(controller)
    assert set(controller.registered) == expected
    assert set(scanner._registered_tool_names()) == expected


def test_on_step_passes_runtime_allowlist_and_permission_boundary(monkeypatch):
    import wscan.llm_agent_browser as lab

    scanner = _exploration_scanner()
    captured = {}

    def fake_filter(actions, **kwargs):
        captured.update(kwargs)
        return lab.FilterActionResult(list(actions), 0, [])

    monkeypatch.setattr(lab, "filter_probe_actions", fake_filter)
    state = SimpleNamespace(url="https://app.example.test/", tabs=[], dom_state=SimpleNamespace(selector_map={}))
    output = SimpleNamespace(action=[{"navigate": {"url": "https://app.example.test/"}}])
    asyncio.run(scanner._on_step(state, output, 1))
    assert captured["allowed_tools"] == scanner._allowed_action_names()
    assert captured["permission_boundary"] is scanner._permission_boundary


# ── 8. 探索専用ハーネス隔離・role 拒否・resume・完了マーカー ──────────────────

def test_exploration_only_rejects_non_explorer_roles_fail_closed(tmp_path):
    scanner = _exploration_scanner()
    scanner._harness = AgentHarness(tmp_path, _spec(execution_profile="exploration_only"))
    for role in (
        AgentRole.AUTHENTICATOR,
        AgentRole.PROBE_SPECIALIST,
        AgentRole.VERIFIER,
        AgentRole.ADVERSARIAL_REVIEWER,
    ):
        work = AgentWorkItem(work_id=f"w_{role.value}", role=role, target="https://app.example.test/")
        with pytest.raises(ValueError):
            scanner._build_work_task(work, [])
        with pytest.raises(ValueError):
            scanner._build_role_system_prompt(role, "nonce")
        with pytest.raises(ValueError):
            scanner._enqueue_work(role, "https://app.example.test/")


def test_exploration_only_task_completion_marker_matches_work_completion_claimed():
    scanner = _exploration_scanner()
    task_text = scanner._build_exploration_task()
    assert "EXPLORATION COMPLETE" in task_text
    work = AgentWorkItem(work_id="w_exp", role=AgentRole.EXPLORER, target="https://app.example.test/")
    assert scanner._work_completion_claimed(work, "Site mapped.\nEXPLORATION COMPLETE") is True
    assert scanner._work_completion_claimed(work, "Site mapped without marker.") is False


def test_exploration_only_requires_selected_session_before_llm_or_browser(tmp_path, monkeypatch):
    import wscan.llm_agent_browser as lab

    def forbidden(*args, **kwargs):
        raise AssertionError("unselected session must not start LLM or browser")

    monkeypatch.setattr(lab, "_build_llm", forbidden)
    scanner = AgentBrowserScanner("https://app.example.test/", harness_output_dir=tmp_path,
        execution_profile="exploration_only", exploration_only_feature_enabled=True)
    result = asyncio.run(scanner.run())
    assert result.error == "human_session_selection_required"
    assert not result.success
    assert scanner._harness is None


def test_exploration_only_resume_still_requires_human_session_selection(tmp_path):
    scanner = AgentBrowserScanner("https://app.example.test/", harness_output_dir=tmp_path,
        execution_profile="exploration_only", exploration_only_feature_enabled=True, resume=True)
    result = asyncio.run(scanner.run())
    assert result.error == "human_session_selection_required"
    assert scanner._harness is None


def test_exploration_only_runs_isolated_adapter_and_blocks_cross_profile_resume(tmp_path, monkeypatch):
    import json as _json
    import wscan.llm_agent_browser as lab
    from wscan.browser_session import BrowserSession
    from wscan.llm_exploration_adapter import LLMExplorationAdapter
    from wscan.request_logger import RequestLogger

    storage = tmp_path / "selected_session.json"
    storage.write_text(
        _json.dumps({"cookies": [{"name": "sid", "value": "synth-cookie-9999", "domain": "app.example.test", "path": "/"}], "origins": []}),
        encoding="utf-8",
    )

    class _FakeIsolatedAdapter:
        consumes_step_budget = True
        constraints = LLMExplorationAdapter.constraints

        def __init__(self, boundary):
            self.boundary = boundary
            self.browser_session = BrowserSession(
                actor="agent", mode="agent", state="active",
                scope_policy=boundary.scope_policy, permission_boundary=boundary,
            )
            self.links = []
            self.expired = False
            self._current = ""

        async def navigate(self, url: str):
            decision = self.boundary.check_tool_call("navigate", {"url": url}, actor="llm", consume_budget=True)
            assert decision.allowed
            self._current = url

        async def observe(self):
            if self._current.rstrip("/") == "https://app.example.test":
                self.links = ["https://app.example.test/about"]
                self.boundary.approve_navigation(self.links)
            return {
                "url": self._current,
                "status": 200,
                "events": [{"url": self._current, "status": 200, "method": "GET", "event_kind": "http_exchange", "capture_id": f"cap-{self._current}"}],
                "event_kind": "browser_action",
                "capture_id": f"act-{self._current}",
            }

        async def pause(self):
            self.browser_session.state = "paused"

        async def handoff(self, actor):
            self.browser_session.state = "handed_off"
            self.browser_session.actor = actor

        async def close(self):
            self.browser_session.close()

    async def _fake_create(cls, *, boundary, storage_state, audit, **kwargs):
        assert storage_state == str(storage)
        audit("adapter_ready", details={"constraints": list(cls.constraints)})
        return _FakeIsolatedAdapter(boundary)

    class _FakeLLM:
        async def ainvoke(self, *args, **kwargs):
            text = str(args[0][-1].content) if isinstance(args[0], list) else str(args[0])
            urls = [u for u in ("https://app.example.test/", "https://app.example.test/about") if u in text]
            return SimpleNamespace(completion=_json.dumps([{"target": u, "operation": "observe"} for u in urls]))

    async def _fail_select_skills(self):
        raise AssertionError("_select_skills must not run in exploration_only")

    def _fail_open_memory(self):
        raise AssertionError("_open_experience_memory must not run in exploration_only")

    monkeypatch.setattr(LLMExplorationAdapter, "create", classmethod(_fake_create))
    monkeypatch.setattr(lab, "_build_llm", lambda *a, **kw: _FakeLLM())
    monkeypatch.setattr(lab.AgentBrowserScanner, "_select_skills", _fail_select_skills)
    monkeypatch.setattr(lab.AgentBrowserScanner, "_open_experience_memory", _fail_open_memory)

    out_dir = tmp_path / "run_out"
    logger = RequestLogger(out_dir)
    scanner = AgentBrowserScanner(
        "https://app.example.test/",
        checks=["xss", "sqli"],
        harness_output_dir=out_dir,
        request_logger=logger,
        storage_state=str(storage),
        llm_provider="ollama",
        llm_model="fake-model",
        experience_memory=True,
        execution_profile="exploration_only",
        exploration_only_feature_enabled=True,
    )
    result = asyncio.run(scanner.run())

    assert not result.error
    assert result.success is True
    assert result.harness_status == "complete"
    assert (out_dir / "agent_manifest.json").is_file()
    assert _json.loads((out_dir / "agent_state.json").read_text(encoding="utf-8"))["status"] == "complete"
    assert "https://app.example.test/about" in result.memory.visited_urls
    assert "live_context_sharing_unsupported" in result.coverage_gaps
    assert scanner._experience is None
    assert scanner._skill_selection is None
    assert "synth-cookie-9999" not in (out_dir / "agent_state.json").read_text(encoding="utf-8")

    # AgentRunSpec に execution_profile が含まれ、別プロファイルでの resume を拒否する。
    agent_spec = _spec(execution_profile="agent", provider="ollama", model="fake-model", checks=("xss", "sqli"))
    with pytest.raises(ValueError):
        AgentHarness(out_dir, agent_spec, resume=True)


def test_exploration_only_finalizes_harness_on_handoff_denial_cancel_and_exception(tmp_path, monkeypatch):
    import json as _json
    import wscan.llm_agent_browser as lab
    from wscan.browser_session import BrowserSession
    from wscan.llm_exploration_adapter import ExplorationAdapterDenied, LLMExplorationAdapter
    from wscan.request_logger import RequestLogger

    storage = tmp_path / "selected.json"
    storage.write_text(
        _json.dumps({"cookies": [{"name": "sid", "value": "synth-cookie-4444", "domain": "app.example.test", "path": "/"}], "origins": []}),
        encoding="utf-8",
    )

    def _make_scanner(sub: str):
        out = tmp_path / sub
        return out, AgentBrowserScanner(
            "https://app.example.test/",
            harness_output_dir=out,
            request_logger=RequestLogger(out),
            storage_state=str(storage),
            llm_provider="ollama",
            llm_model="fake-model",
            execution_profile="exploration_only",
            exploration_only_feature_enabled=True,
        )

    # 1. 拒否経路（ExplorationAdapterDenied）
    async def _deny_create(cls, **kwargs):
        raise ExplorationAdapterDenied("websocket_guard_unavailable")

    monkeypatch.setattr(LLMExplorationAdapter, "create", classmethod(_deny_create))
    out_deny, sc_deny = _make_scanner("deny")
    res_deny = asyncio.run(sc_deny.run())
    assert res_deny.error == "websocket_guard_unavailable"
    assert res_deny.harness_status == "failed"
    assert (out_deny / "agent_manifest.json").is_file()
    state_deny = _json.loads((out_deny / "agent_state.json").read_text(encoding="utf-8"))
    assert state_deny["status"] == "failed"
    assert state_deny["last_error"] == "websocket_guard_unavailable"
    assert any(ev.get("status") == "denied" and ev.get("reason") == "websocket_guard_unavailable" for ev in state_deny["events"])

    # 2. 引き継ぎ経路（session 失効 -> handed_off）
    class _ExpiringAdapter:
        consumes_step_budget = True
        constraints = LLMExplorationAdapter.constraints

        def __init__(self, boundary):
            self.boundary = boundary
            self.browser_session = BrowserSession(
                actor="agent", mode="agent", state="active",
                scope_policy=boundary.scope_policy, permission_boundary=boundary,
            )
            self.links = []
            self.expired = False

        async def navigate(self, url):
            self.expired = True
            self.browser_session.state = "handed_off"
            raise ExplorationAdapterDenied("session_expired")

        async def observe(self):
            return {}

        async def handoff(self, actor):
            self.browser_session.state = "handed_off"
            self.browser_session.actor = actor

        async def close(self):
            self.browser_session.close()

    async def _expiring_create(cls, *, boundary, **kwargs):
        return _ExpiringAdapter(boundary)

    class _OkLLM:
        async def ainvoke(self, *args, **kwargs):
            return SimpleNamespace(completion=_json.dumps([{"target": "https://app.example.test/", "operation": "observe"}]))

    monkeypatch.setattr(LLMExplorationAdapter, "create", classmethod(_expiring_create))
    monkeypatch.setattr(lab, "_build_llm", lambda *a, **kw: _OkLLM())
    out_ho, sc_ho = _make_scanner("handoff")
    res_ho = asyncio.run(sc_ho.run())
    assert res_ho.error == "human_handoff_required"
    assert res_ho.harness_status == "partial"
    assert (out_ho / "agent_manifest.json").is_file()
    state_ho = _json.loads((out_ho / "agent_state.json").read_text(encoding="utf-8"))
    assert state_ho["status"] == "partial"
    assert any(ev.get("status") == "paused" and ev.get("reason") == "human_handoff_required" for ev in state_ho["events"])

    # 3. 一般例外経路（LLM 呼び出し失敗）— 生例外メッセージは漏らさず監査と manifest を残す
    class _FailingLLM:
        async def ainvoke(self, *args, **kwargs):
            raise RuntimeError("secret-provider-error-xyz")

    monkeypatch.setattr(lab, "_build_llm", lambda *a, **kw: _FailingLLM())
    out_exc, sc_exc = _make_scanner("exc")
    res_exc = asyncio.run(sc_exc.run())
    assert res_exc.error == "exploration_failed:RuntimeError"
    assert res_exc.harness_status == "failed"
    assert (out_exc / "agent_manifest.json").is_file()
    state_exc_raw = (out_exc / "agent_state.json").read_text(encoding="utf-8")
    assert "secret-provider-error-xyz" not in state_exc_raw
    state_exc = _json.loads(state_exc_raw)
    assert state_exc["status"] == "failed"
    assert state_exc["last_error"] == "exploration_failed:RuntimeError"
    assert any(ev.get("status") == "failed" and ev.get("reason") == "exploration_failed:RuntimeError" for ev in state_exc["events"])

    # 4. キャンセル経路（CancelledError）
    class _CancelLLM:
        async def ainvoke(self, *args, **kwargs):
            raise asyncio.CancelledError()

    monkeypatch.setattr(lab, "_build_llm", lambda *a, **kw: _CancelLLM())
    out_cancel, sc_cancel = _make_scanner("cancel")
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(sc_cancel.run())
    assert (out_cancel / "agent_manifest.json").is_file()
    state_cancel = _json.loads((out_cancel / "agent_state.json").read_text(encoding="utf-8"))
    assert state_cancel["status"] == "cancelled"
    assert any(ev.get("status") == "cancelled" for ev in state_cancel["events"])


@pytest.mark.parametrize("auth_kwargs", [
    {"auth_user": "alice"},
    {"auth_pass": "secret-pass"},
    {"totp_secret": "JBSWY3DPEHPK3PXP"},
])
def test_browser_run_launch_denial_enforces_auth_bootstrap_forbidden(auth_kwargs):
    from wscan.permission_boundary import browser_run_launch_denial

    denied = browser_run_launch_denial(
        "exploration_only",
        feature_enabled=True,
        target_urls=["https://app.example.test"],
        **auth_kwargs,
    )
    assert denied is not None
    assert denied.reason is DenialReason.AUTH_BOOTSTRAP_FORBIDDEN

    allowed = browser_run_launch_denial(
        "exploration_only",
        feature_enabled=True,
        target_urls=["https://app.example.test"],
    )
    assert allowed is None


@pytest.mark.parametrize("cfg, expected_code", [
    (
        {"url": "https://app.example.test", "agent_mode": True, "execution_profile": "exploration_only"},
        "feature_disabled",
    ),
    (
        {
            "url": "https://app.example.test",
            "agent_mode": True,
            "execution_profile": "advisor",
            "exploration_only_profile": True,
        },
        "network_forbidden",
    ),
    (
        {
            "url": "https://app.example.test",
            "agent_mode": True,
            "execution_profile": "exploration_only",
            "exploration_only_profile": True,
            "auth_user": "alice",
        },
        "auth_bootstrap_forbidden",
    ),
    (
        {
            "url": "https://app.example.test",
            "hybrid_mode": True,
            "execution_profile": "exploration_only",
            "exploration_only_profile": True,
        },
        "active_scanner_forbidden",
    ),
])
def test_monitor_ws_start_scan_rejects_denied_execution_profile_before_accept(cfg, expected_code):
    import json as _json
    from unittest.mock import AsyncMock

    async def _run():
        srv = MonitorServer(port=0, auth_token="")
        srv.default_scan_cfg = {"toggles": {"exploration_only_profile": False}}
        srv.emit = AsyncMock()
        payload = dict(cfg)
        payload["_client_nonce"] = "nonce-profile"
        srv._handle_client_message(_json.dumps({"action": "start_scan", "config": payload}))
        await asyncio.sleep(0)
        assert not srv.scan_request_event.is_set()
        assert srv.api_scan_status != "scanning"
        srv.emit.assert_awaited_once()
        event_type, data = srv.emit.await_args.args
        assert event_type == "scan_rejected"
        assert data["reason_code"] == expected_code
        assert data["_client_nonce"] == "nonce-profile"
        assert "auth_pass" not in data

    asyncio.run(_run())


def test_monitor_http_v1_scan_rejects_denied_profiles_with_reason_code_and_accepts_safe_twin():
    srv = MonitorServer(port=0, auth_token="")
    srv.default_scan_cfg = {"toggles": {"exploration_only_profile": False}}
    client = TestClient(srv.app)

    cases = [
        (
            {"url": "https://app.example.test", "agent_mode": True, "execution_profile": "exploration_only"},
            403,
            "feature_disabled",
        ),
        (
            {
                "url": "https://app.example.test",
                "agent_mode": True,
                "execution_profile": "advisor",
                "exploration_only_profile": True,
            },
            403,
            "network_forbidden",
        ),
        (
            {
                "url": "https://app.example.test",
                "agent_mode": True,
                "execution_profile": "exploration_only",
                "exploration_only_profile": True,
                "auth_pass": "secret-pass",
            },
            403,
            "auth_bootstrap_forbidden",
        ),
        (
            {"url": "https://app.example.test", "agent_mode": True, "execution_profile": "bogus"},
            400,
            "invalid_profile",
        ),
        (
            {
                "url": "https://app.example.test",
                "hybrid_mode": True,
                "execution_profile": "exploration_only",
                "exploration_only_profile": True,
            },
            403,
            "active_scanner_forbidden",
        ),
    ]
    for payload, status_code, expected_code in cases:
        resp = client.post("/api/v1/scan", json=payload)
        assert resp.status_code == status_code
        body = resp.json()
        assert body["reason_code"] == expected_code
        assert body.get("error")
        assert not srv.scan_request_event.is_set()
        assert srv.api_scan_status != "scanning"

    # Safe twin: 許可済み探索専用は受理される。
    ok = client.post(
        "/api/v1/scan",
        json={
            "url": "https://app.example.test",
            "agent_mode": True,
            "execution_profile": "exploration_only",
            "exploration_only_profile": True,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "accepted"
    assert srv.scan_request_event.is_set()


def test_default_scan_cfg_and_dashboard_sync_execution_profile_and_toggle():
    from pathlib import Path

    defaults = form_defaults({})
    assert defaults["execution_profile"] == "agent"
    assert defaults["toggles"]["exploration_only_profile"] is False
    assert form_defaults({"exploration_only_profile": True})["toggles"]["exploration_only_profile"] is True

    dashboard = Path("templates/dashboard.html").read_text(encoding="utf-8")
    assert "'agent_runtime_profile', 'execution_profile'" in dashboard
    assert "execution_profile: document.getElementById('agentExecutionProfile')?.value || 'agent'" in dashboard
    assert dashboard.count(
        "if (cfg.execution_profile && document.getElementById('agentExecutionProfile')) "
        "document.getElementById('agentExecutionProfile').value = cfg.execution_profile;"
    ) == 2


# ── 10. fail-closed 既定値・_on_step 例外遮断・実行時 budget 消費 ──────────────

def test_feature_flag_defaults_are_fail_closed_false(tmp_path):
    boundary = PermissionBoundary(ExecutionProfile.EXPLORATION_ONLY, scope_policy=_scope_policy())
    assert boundary.check_launch().reason is DenialReason.FEATURE_DISABLED

    advisor = LocalEvidenceAdvisor()
    advise_res = advisor.advise([])
    assert advise_res["allowed"] is False
    assert advise_res["reason"] == DenialReason.FEATURE_DISABLED.value

    engine = AgentEngine(
        "https://app.example.test",
        output_dir=str(tmp_path / "eng"),
        execution_profile="exploration_only",
    )
    assert engine.exploration_only_feature_enabled is False

    scanner = AgentBrowserScanner("https://app.example.test", execution_profile="exploration_only")
    assert scanner._exploration_only_feature_enabled is False
    assert scanner._permission_boundary.check_launch().reason is DenialReason.FEATURE_DISABLED


@pytest.mark.parametrize("profile", ["exploration_only", "advisor"])
def test_on_step_exception_fails_closed_for_restricted_profiles(tmp_path, monkeypatch, profile):
    import wscan.llm_agent_browser as lab

    scanner = AgentBrowserScanner(
        "https://app.example.test/",
        execution_profile=profile,
        exploration_only_feature_enabled=True,
    )
    scanner._harness = AgentHarness(tmp_path, _spec(execution_profile=profile))

    def _boom(*args, **kwargs):
        raise RuntimeError("filter crash")

    monkeypatch.setattr(lab, "filter_probe_actions", _boom)
    state = SimpleNamespace(url="https://app.example.test/", tabs=[], dom_state=SimpleNamespace(selector_map={}))
    output = SimpleNamespace(action=[{"navigate": {"url": "https://app.example.test/search?q=<script>"}}])
    asyncio.run(scanner._on_step(state, output, 1))

    assert output.action == []
    assert any("boundary_error:on_step:RuntimeError" in note for note in scanner._observability_notes)
    auth_events = [
        ev for ev in scanner._harness.state.events
        if ev.get("event_type") == "authorization_decision" and ev.get("reason") == "boundary_error"
    ]
    assert auth_events


def test_runtime_budget_exhaustion_enforced_in_network_filter_and_scanner_tools(tmp_path):
    # 1. CDP ネットワーク判定で max_requests が消費され枯渇する。
    net_boundary = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        budget=BoundaryBudget(max_steps=5, max_requests=2),
        feature_enabled=True,
    )
    req = {"url": "https://app.example.test/", "method": "GET"}
    assert _agent_network_block_reason(req, _scope_policy(), permission_boundary=net_boundary) == ""
    assert _agent_network_block_reason(req, _scope_policy(), permission_boundary=net_boundary) == ""
    assert _agent_network_block_reason(req, _scope_policy(), permission_boundary=net_boundary) == "budget_exhausted"

    # 2. filter_probe_actions で max_steps が消費され枯渇する。
    step_boundary = PermissionBoundary(
        ExecutionProfile.EXPLORATION_ONLY,
        scope_policy=_scope_policy(),
        budget=BoundaryBudget(max_steps=2, max_requests=5),
        feature_enabled=True,
    )
    kept1, blocked1 = filter_probe_actions(
        [{"extract_content": {}}],
        scope_policy=_scope_policy(),
        permission_boundary=step_boundary,
    )
    kept2, blocked2 = filter_probe_actions(
        [{"extract_content": {}}],
        scope_policy=_scope_policy(),
        permission_boundary=step_boundary,
    )
    res3 = filter_probe_actions(
        [{"extract_content": {}}],
        scope_policy=_scope_policy(),
        permission_boundary=step_boundary,
    )
    assert len(kept1) == 1 and blocked1 == 0
    assert len(kept2) == 1 and blocked2 == 0
    assert res3[0] == [] and res3[1] == 1
    assert res3.blocked_reasons[0]["reason"] == "budget_exhausted"

    # 3. AgentScannerTools._check_boundary で探索専用の max_steps が消費され枯渇する。
    scanner = AgentBrowserScanner(
        "https://app.example.test",
        max_steps=1,
        execution_profile="exploration_only",
        exploration_only_feature_enabled=True,
    )
    harness = AgentHarness(tmp_path / "exp", _spec(execution_profile="exploration_only"))
    scanner._harness = harness
    tools = AgentScannerTools(scanner, harness, permission_boundary=scanner._permission_boundary)

    first_cap = asyncio.run(tools.dispatch_tool("list_scanner_capabilities"))
    assert first_cap.get("status") != "blocked"
    second_cap = asyncio.run(tools.dispatch_tool("list_scanner_capabilities"))
    assert second_cap["status"] == "blocked"
    assert second_cap["reason"] == "budget_exhausted"

    # Safe twin: 通常 agent プロファイルは BoundaryBudget 枯渇で既存挙動を壊さない。
    agent_scanner = AgentBrowserScanner("https://app.example.test", max_steps=1, execution_profile="agent")
    agent_harness = AgentHarness(tmp_path / "agent", _spec(execution_profile="agent"))
    agent_scanner._harness = agent_harness
    agent_tools = AgentScannerTools(agent_scanner, agent_harness, permission_boundary=agent_scanner._permission_boundary)
    for _ in range(3):
        cap = asyncio.run(agent_tools.dispatch_tool("list_scanner_capabilities"))
        assert cap.get("status") != "blocked"
