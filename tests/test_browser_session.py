from wscan.browser_session import BrowserSession, correlate_action, new_id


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
    session = BrowserSession(scope={"origin": "https://example.test"})
    assert session.engine == "playwright"
    assert not hasattr(session, "context")
    assert not hasattr(session, "cookies")
