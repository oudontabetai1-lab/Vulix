from __future__ import annotations

import pytest

from wscan.agent_grounding_tools import analyze_js_dataflow
from wscan.runtime_scope_guard import ScopePolicy
from wscan.runtime_scope_sentinel import (
    RuntimeScopeSentinel,
    ScopeRule,
    normalize_destination,
)


def test_normalization_scheme_host_port_origin_and_path_boundary():
    item = normalize_destination("HTTPS://ExAmPle.COM:443/admin/../admin/search")
    assert item.origin == "https://example.com"
    assert item.path == "/admin/search"
    sentinel = RuntimeScopeSentinel(
        rules=(ScopeRule("allow", "https://example.com/admin"),)
    )
    assert sentinel.check_request("https://example.com/admin").allowed
    assert sentinel.check_request("https://example.com/administrator").allowed is False


def test_deny_and_explicit_exception_semantics():
    sentinel = RuntimeScopeSentinel(
        rules=(
            ScopeRule("allow", "https://example.test"),
            ScopeRule("explicit_exception", "https://example.test/partner", "approved partner"),
            ScopeRule("deny", "https://example.test/private", "restricted"),
        )
    )
    assert sentinel.check_request("https://example.test/partner").decision == "explicit_exception"
    blocked = sentinel.check_request("https://example.test/private")
    assert blocked.allowed is False
    assert blocked.reason == "restricted"


def test_redirect_chain_revalidation_blocks_out_of_scope():
    sentinel = RuntimeScopeSentinel(
        rules=(ScopeRule("allow", "https://target.test"),)
    )
    assert sentinel.check_redirect(
        "https://target.test/start", "/next"
    ).allowed
    blocked = sentinel.check_redirect(
        "https://target.test/start", "https://evil.test/steal"
    )
    assert blocked.allowed is False
    assert blocked.source_action == "redirect"


def test_cross_origin_strips_auth_and_cookie_headers():
    headers = {
        "Authorization": "Bearer synthetic",
        "Cookie": "session=synthetic",
        "Proxy-Authorization": "Basic synthetic",
        "X-Trace": "keep",
    }
    assert "Authorization" in RuntimeScopeSentinel.sanitize_cross_origin_headers(
        headers, "https://a.test", "https://a.test/path"
    )
    stripped = RuntimeScopeSentinel.sanitize_cross_origin_headers(
        headers, "https://a.test", "https://b.test"
    )
    assert stripped == {"X-Trace": "keep"}


def test_fail_closed_on_malformed_url_disallowed_scheme_and_evaluator_error():
    sentinel = RuntimeScopeSentinel(rules=(ScopeRule("allow", "https://target.test"),))
    for url in ("not a url", "javascript:alert(1)", "file:///tmp/x", "gopher://target.test", "https:///missing"):
        assert sentinel.check_request(url).allowed is False

    class BrokenPolicy:
        is_configured = True

    broken = RuntimeScopeSentinel(policy=BrokenPolicy())  # type: ignore[arg-type]
    assert broken.check_request("https://target.test").allowed is False


def test_audit_evidence_records_fields_and_redacts_secrets():
    audit = []
    sentinel = RuntimeScopeSentinel(
        rules=(ScopeRule("allow", "https://target.test"),),
        audit_hook=audit.append,
        actor="synthetic-agent",
        audit_allows=True,
    )
    decision = sentinel.check_request(
        "https://user:pass@evil.test/leak?token=synthetic",
        source_action="httpx",
        correlation_id="corr-1",
    )
    assert decision.allowed is False
    assert audit[0]["reason"]
    assert audit[0]["source_action"] == "httpx"
    assert audit[0]["actor"] == "synthetic-agent"
    assert audit[0]["correlation_id"] == "corr-1"
    assert "user" not in audit[0]["destination"]
    assert "synthetic" not in audit[0]["destination"]


def test_consistent_semantics_across_browser_httpx_ws_and_agent_actions():
    sentinel = RuntimeScopeSentinel(
        rules=(ScopeRule("allow", "https://target.test/api"),)
    )
    results = [
        sentinel.check_request("https://target.test/api/x", source_action=action).allowed
        for action in ("navigation", "fetch", "httpx", "websocket", "formaction", "agent_tool")
    ]
    assert results == [True] * 6
    assert sentinel.check_request(
        "https://outside.test/api/x", source_action="websocket"
    ).allowed is False


def test_guard_transport_blocks_before_send_callback():
    sentinel = RuntimeScopeSentinel(rules=(ScopeRule("allow", "https://target.test"),))
    calls = []

    def send():
        calls.append(True)
        return "sent"

    with pytest.raises(PermissionError):
        sentinel.guard_transport_call("https://evil.test", send, source_action="fetch")
    assert calls == []
    assert sentinel.guard_transport_call("https://target.test", send) == "sent"


def test_ipv6_and_userinfo_bypass_attempts_blocked():
    sentinel = RuntimeScopeSentinel(
        rules=(ScopeRule("allow", "https://allowed.example"),)
    )
    for url in (
        "https://[::1]/",
        "https://allowed.example@evil.example/",
        "https://allowed.example.evil.com/",
    ):
        assert sentinel.check_request(url).allowed is False


def test_agent_grounding_tools_integration_uses_sentinel_without_regression():
    sentinel = RuntimeScopeSentinel(
        policy=ScopePolicy(target_urls=("https://target.test",))
    )
    allowed = analyze_js_dataflow(
        "const x = location.hash; node.innerHTML = x;",
        url="https://target.test/page",
        scope_policy=sentinel,  # type: ignore[arg-type]
    )
    denied = analyze_js_dataflow(
        "location.hash",
        url="https://outside.test/page",
        scope_policy=sentinel,  # type: ignore[arg-type]
    )
    assert allowed.status == "matched"
    assert denied.status == "denied"
