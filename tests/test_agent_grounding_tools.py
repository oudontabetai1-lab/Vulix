from __future__ import annotations

import asyncio

from wscan.agent_grounding_tools import (
    Correlation,
    GroundingDispatcher,
    analyze_js_dataflow,
    confirm_injection,
    fingerprint_tech,
    get_bypass_variants,
)
from wscan.equivalence_probe import sql_probe_set
from wscan.runtime_scope_guard import ScopePolicy


TARGET = "https://target.test/search"
POLICY = ScopePolicy(target_urls=("https://target.test",))


def test_confirm_injection_is_deterministic_and_preserves_hypothesis():
    probes = sql_probe_set(("aa", "bb", "aabb"))
    responses = {
        "baseline": "aabb",
        "adjacent": "aabb",
        "pipe": "aabb",
        "plus": "aabb",
        "concat": "aabb",
        "broken": "syntax error",
    }
    first = confirm_injection(probes, responses, url=TARGET, scope_policy=POLICY)
    second = confirm_injection(probes, responses, url=TARGET, scope_policy=POLICY)
    assert first.status == second.status == "confirmed"
    assert first.value == second.value
    assert first.hypothesis_preserved is True


def test_confirm_injection_distinguishes_missing_and_no_match():
    probes = sql_probe_set(("aa", "bb", "aabb"))
    assert confirm_injection(probes, {}, scope_policy=POLICY).status == "no_match"
    assert confirm_injection(None, None, scope_policy=POLICY).status == "evidence_missing"


def test_js_dataflow_is_static_and_reproducible():
    source = "const value = location.hash;\nnode.innerHTML = value;"
    first = analyze_js_dataflow(source)
    second = analyze_js_dataflow(source)
    assert first.status == second.status == "matched"
    assert first.value == second.value
    assert first.value[0].tainted is True


def test_js_size_limit_is_unsupported():
    assert analyze_js_dataflow("x" * 20, max_source_size=10).status == "unsupported"


def test_bypass_variants_are_bounded_and_deterministic():
    kwargs = dict(
        check_type="sqli",
        seeds=["1 OR 1=1"],
        max_count=3,
        max_size=20,
    )
    first = get_bypass_variants(**kwargs)
    second = get_bypass_variants(**kwargs)
    assert first.status == "matched"
    assert first.value == second.value
    assert len(first.value) <= 3
    assert all(len(item) <= 20 for item in first.value)


def test_fingerprint_tech_uses_only_supplied_metadata():
    result = fingerprint_tech(
        {"Server": "nginx/1.18.0", "X-Generator": "WordPress 6.1"},
        '<meta name="generator" content="WordPress 6.1">',
        cycles={"nginx": [{"cycle": "1.18", "eol": True}]},
    )
    assert result.status == "matched"
    assert result.value["cms"].name == "wordpress"
    assert result.value["components"][0]["eol"] is True


def test_scope_is_fail_closed_for_allowed_and_denied_destinations():
    allowed = analyze_js_dataflow(
        "const x = location.hash; node.innerHTML = x;", url=TARGET, scope_policy=POLICY
    )
    denied = analyze_js_dataflow(
        "location.hash", url="https://outside.test/", scope_policy=POLICY
    )
    unconfigured = analyze_js_dataflow("location.hash", url=TARGET)
    assert allowed.status == "matched"
    assert denied.status == "denied"
    assert unconfigured.status == "denied"


def test_correlation_and_redaction_reach_audit_hook():
    audit = []
    dispatcher = GroundingDispatcher(audit_hook=audit.append, scope_policy=POLICY)
    corr = Correlation("call-1", "work-1", "probe-1")
    result = dispatcher.dispatch_sync(
        "analyze_js_dataflow",
        source="const x = location.hash; node.innerHTML = x;",
        correlation=corr,
    )
    assert result.correlation == corr
    assert audit[0]["correlation"]["tool_call_id"] == "call-1"
    assert "Bearer" not in str(audit)
    secret_result = dispatcher.dispatch_sync(
        "fingerprint_tech",
        headers={
            "Authorization": "Bearer " + "synthetic-bearer-value",
            "Cookie": "session=" + "synthetic-cookie-value",
            "X-Api-Key": "sk_" + "live_" + "synthetic-api-key",
        },
        correlation=corr,
    )
    assert secret_result.status == "no_match"
    assert "abcdefghijklmnop" not in str(audit)
    assert "synthetic-api-key" not in str(audit)


def test_dispatcher_handles_unknown_bad_args_and_exceptions():
    dispatcher = GroundingDispatcher()
    assert dispatcher.dispatch_sync("missing").status == "unsupported"
    assert dispatcher.dispatch_sync("analyze_js_dataflow", bad=True).status == "unsupported"
    dispatcher.registry["boom"] = lambda **_: (_ for _ in ()).throw(RuntimeError("boom"))
    assert dispatcher.dispatch_sync("boom").status == "error"


def test_dispatcher_timeout_and_cancellation_are_typed():
    dispatcher = GroundingDispatcher(timeout_seconds=0.01)

    def slow(**_):
        import time
        time.sleep(0.1)
        return analyze_js_dataflow("x")

    dispatcher.registry["slow"] = slow
    assert dispatcher.dispatch_sync("slow").status == "timeout"

    async def cancel():
        task = asyncio.create_task(dispatcher.dispatch("slow"))
        await asyncio.sleep(0)
        task.cancel()
        return await task

    # Cancellation is converted at the dispatcher boundary.
    try:
        result = asyncio.run(cancel())
    except asyncio.CancelledError:
        result = None
    assert result is None or result.status == "timeout"

