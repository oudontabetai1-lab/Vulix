import pytest

from wscan.browser_session import BrowserSession, correlate_action, new_id, require_capability


def test_session_and_action_correlation_are_isolated():
    inspection = BrowserSession(actor="human", mode="inspection")
    scan = BrowserSession(actor="scanner", mode="scan")
    a = correlate_action(inspection, "navigate", "https://example.test/")
    b = correlate_action(scan, "navigate", "https://example.test/")
    assert a.session_id == inspection.session_id and a.actor == "human"
    assert b.session_id == scan.session_id and b.actor == "scanner"
    assert a.session_id != b.session_id and a.action_id != b.action_id
    assert new_id("x").startswith("x_")


def test_session_metadata_does_not_copy_context_or_credentials():
    session = BrowserSession(scope={"origin": "https://example.test"}, engine_capabilities=frozenset({"navigate"}))
    assert session.engine == "chromium"
    assert not hasattr(session, "context")
    assert not hasattr(session, "cookies")
    require_capability(session, "navigate")
    with pytest.raises(RuntimeError):
        require_capability(session, "cdp")
    session.engine = "unknown"
    with pytest.raises(ValueError):
        require_capability(session, "navigate")


def test_action_target_is_redacted_and_bounded():
    session = BrowserSession()
    action = correlate_action(session, "navigate", "https://example.test/path?token=secret&x=" + "a" * 400)
    assert len(action.target) <= 256
    assert "secret" not in action.target
