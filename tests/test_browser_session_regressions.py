import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from wscan.browser import BrowserManager, WorkerBrowser, NetworkCapture
from wscan.browser_session import BrowserSession, begin_action, end_action, correlate_action
from wscan.passive_observation import sanitize_raw_event_for_queue
from wscan.request_logger import RequestLogger


@pytest.mark.asyncio
async def test_late_response_and_enrichment_keep_send_identity():
    session = BrowserSession(actor="scanner")
    events = []
    capture = NetworkCapture(browser_session=session, observation_pipeline=SimpleNamespace(ingest=events.append))
    request = SimpleNamespace(url="https://example.test/", method="GET", headers={}, post_data=None,
                              resource_type="document", redirected_from=None)
    action = begin_action(session, "navigate")
    capture.on_request(request)
    end_action(session)
    session.actor = "human"
    session.session_id = "later"
    response = SimpleNamespace(request=request, url=request.url, status=200, headers={}, text=AsyncMock(return_value="ok"))
    capture.on_response(response)
    begin_action(session, "submit")
    await capture.enrich_response(response)
    assert len(events) == 2
    for event in events:
        assert (event["action_id"], event["actor"], event["session_id"]) == (action.action_id, action.actor, action.session_id)


@pytest.mark.asyncio
async def test_workers_own_action_and_close_state():
    parent = BrowserManager()
    parent.browser_session.activate()
    a = WorkerBrowser(parent, AsyncMock())
    b = WorkerBrowser(parent, AsyncMock())
    action = begin_action(a.browser_session, "navigate")
    assert not b.browser_session.active_action_id
    other_action = begin_action(b.browser_session, "submit")
    assert a.browser_session.active_action_id == action.action_id
    assert action.action_id != other_action.action_id
    assert a.browser_session.session_id != parent.browser_session.session_id
    await a.close()
    assert parent.browser_session.state == "active"
    assert b.browser_session.state == "active"


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["navigate", "submit"])
async def test_action_is_cleared_on_cancellation(operation):
    browser = BrowserManager()
    browser.page = SimpleNamespace(goto=AsyncMock(side_effect=asyncio.CancelledError))
    browser._fill_and_submit_form_once = AsyncMock(side_effect=asyncio.CancelledError)
    with pytest.raises(asyncio.CancelledError):
        if operation == "navigate":
            await browser.navigate("https://example.test/")
        else:
            await browser.fill_and_submit_form(0, "field", "value")
    assert browser.browser_session.active_action_id == ""


def test_http_jsonl_keeps_correlation(tmp_path):
    logger = RequestLogger(tmp_path)
    action = correlate_action(BrowserSession(actor="scanner"), "navigate")
    identity = {k: getattr(action, k) for k in ("session_id", "actor", "action_id")}
    logger.log_http({**identity, "request": {"url": "https://example.test/"}, "response": {"status": 200}})
    row = json.loads(logger.http_path.read_text().splitlines()[0])
    assert {k: row[k] for k in identity} == identity


@pytest.mark.parametrize("correlation", [{}, {"session_id": "", "actor": None, "action_id": ""}])
def test_uncorrelated_http_jsonl_keeps_legacy_schema(tmp_path, correlation):
    logger = RequestLogger(tmp_path)
    logger.log_http({**correlation, "request": {"url": "https://example.test/", "method": "GET",
                                              "timestamp": 1700000000}, "response": {"status": 200}})
    row = json.loads(logger.http_path.read_text().splitlines()[0])
    assert row == {"ts": 1700000000, "method": "GET", "url": "https://example.test/",
                   "transport_route": "direct", "request_headers": {}, "post_data": None,
                   "status": 200, "response_headers": {}}


def test_http_jsonl_only_adds_present_correlation_values(tmp_path):
    logger = RequestLogger(tmp_path)
    logger.log_http({"actor": "scanner", "request": {"url": "https://example.test/"}, "response": {}})
    row = json.loads(logger.http_path.read_text().splitlines()[0])
    assert row["actor"] == "scanner"
    assert "session_id" not in row and "action_id" not in row


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["navigate", "submit"])
@pytest.mark.parametrize("session_missing", [False, True])
async def test_browser_operations_without_session(operation, session_missing):
    browser = BrowserManager()
    if session_missing:
        del browser.browser_session
    else:
        browser.browser_session = None
    browser.page = SimpleNamespace(goto=AsyncMock(return_value=SimpleNamespace(status=200)))
    browser._snapshot_session_storage = AsyncMock()
    browser._fill_and_submit_form_once = AsyncMock(return_value=("source", {}, {}, 1))
    if operation == "navigate":
        assert await browser.navigate("https://example.test/") is True
        browser.page.goto.assert_awaited_once()
    else:
        assert await browser.fill_and_submit_form(0, "field", "value") == ("source", {})
        browser._fill_and_submit_form_once.assert_awaited_once()


def test_non_url_action_target_is_redacted():
    action = correlate_action(BrowserSession(), "fill", "input[name=password][value=secret]")
    assert "secret" not in action.target


def test_scope_metadata_is_redacted_without_changing_runtime_policy():
    scope = {"target_url": "https://user:secret@example.test/?token=secret"}
    session = BrowserSession(scope=scope)
    assert "secret" not in str(session.scope)
    assert "secret" in scope["target_url"]


@pytest.mark.parametrize("prepared", [False, True])
def test_queue_rejects_invalid_action_id_before_retention(prepared):
    event = sanitize_raw_event_for_queue({"url": "https://example.test/", "action_id": "token=secret", "_observation_prepared": prepared})
    assert event["action_id"] == ""


def test_manual_http_events_are_not_new_user_actions():
    from wscan.manual_crawl import ManualCrawlSession
    events = []
    manual = ManualCrawlSession(observation_pipeline=SimpleNamespace(ingest=events.append))
    manual._emit_passive_observation(event_kind="http_exchange", url="https://example.test/")
    assert events[0]["action_id"] == ""


def test_manual_actions_do_not_forward_raw_selector_targets():
    from wscan.manual_crawl import ManualCrawlSession
    events = []
    manual = ManualCrawlSession(observation_pipeline=SimpleNamespace(ingest=events.append))
    for _ in range(2):
        manual._emit_passive_observation(event_kind="browser_action", url="https://example.test/",
            action_type="fill", action_target="input[name=password][value=secret]")
    assert "secret" not in json.dumps(events)
    assert events[0]["action_id"] != events[1]["action_id"]


def test_monitor_selects_concurrent_scan_and_manual_pipelines(tmp_path):
    from fastapi.testclient import TestClient
    from wscan.engine import ScanEngine
    from wscan.monitor import MonitorServer
    from wscan.manual_crawl import ManualCrawlSession
    from wscan.passive_observation import ObservationConfig, PassiveObservationPipeline

    monitor = MonitorServer()
    manual = ManualCrawlSession(observation_pipeline=PassiveObservationPipeline(
        ObservationConfig(enabled=True, target_urls=("https://manual.test/",))))
    monitor.manual_crawl_session = manual
    engine = ScanEngine("https://scan.test/", output_dir=str(tmp_path / "scan-one"),
                        monitor=monitor, passive_observation=True, llm_provider="none")
    scan = engine.observation_pipeline
    scan.ingest({"source": "browser", "url": "https://scan.test/ok", "status": 200})
    manual.observation_pipeline.ingest({"source": "manual_browser", "url": "https://manual.test/ok", "status": 200})
    with TestClient(monitor.app) as client:
        response = client.get("/api/v1/observation/status", params={"scan_id": "scan-one"})
        assert response.json() == scan.status()
        response = client.get("/api/v1/observation/status", params={"owner": "manual"})
        assert response.json() == manual.observation_pipeline.status()
        response = client.post("/api/v1/observation/config", json={"owner": "manual", "paused": True})
        assert response.status_code == 200
        assert manual.observation_pipeline.config.paused
        assert not scan.config.paused
        response = client.post("/api/v1/observation/purge", json={"scan_id": "scan-one"})
        assert response.json()["removed"] == 1
        assert manual.observation_pipeline.status()["knowledge"]["retained_count"] == 1
        assert client.get("/api/v1/observation/status?scan_id=missing").status_code == 404


def test_manual_marker_trace_uses_inspection_session_scope():
    from fastapi.testclient import TestClient
    from wscan.monitor import MonitorServer
    from wscan.manual_crawl import ManualCrawlSession
    from wscan.passive_observation import ObservationConfig, PassiveObservationPipeline

    monitor = MonitorServer()
    manual = ManualCrawlSession(observation_pipeline=PassiveObservationPipeline(
        ObservationConfig(enabled=True, target_urls=("https://manual.test/",))))
    monitor.manual_crawl_session = manual
    manual.observation_pipeline.ingest({"source": "manual_browser", "capture_id": "manual-event",
        "url": "https://manual.test/", "session_id": manual.browser_session.session_id,
        "response_body": "MANUAL_MARK_12345", "status": 200})
    with TestClient(monitor.app) as client:
        result = client.post("/api/v1/observation/marker-trace", json={"owner": "manual", "marker": "MANUAL_MARK_12345"})
        assert result.status_code == 200
        assert result.json()["first_seen"]["observation_id"] == "manual-event"
