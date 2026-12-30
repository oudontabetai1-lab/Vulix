"""プラン確認の待ちの間も停止でき、ログイン後の追加確認はそれと分かる。"""
import asyncio
from unittest.mock import AsyncMock

import pytest

from tests.test_api_first_planner import _planner_engine
from wscan.intervention import AbortScan
from wscan.monitor import MonitorServer

_FORMS = [{"inputs": [{"name": "q", "type": "text"}]}]


class _FakeMonitor:
    def __init__(self):
        self.emit_status = AsyncMock()
        self.emit_plan_review = AsyncMock()
        self.wait_for_plan_confirm = AsyncMock(return_value={})
        self.scan_abort_event = asyncio.Event()


def _engine():
    engine, _, pages = _planner_engine(forms=_FORMS)
    engine.interactive_plan = True
    engine.monitor = _FakeMonitor()
    return engine, pages


def test_post_auth_plan_review_is_marked_and_initial_call_is_unchanged():
    engine, pages = _engine()
    asyncio.run(engine._phase_plan(pages))
    assert engine.monitor.emit_plan_review.await_args.kwargs == {}  # 従来どおりの呼び方
    engine._plan_review_stage = "post_auth"
    asyncio.run(engine._phase_plan(pages))
    assert engine.monitor.emit_plan_review.await_args.kwargs == {"stage": "post_auth"}


def test_abort_during_plan_review_stops_before_attack():
    engine, pages = _engine()
    engine.monitor.scan_abort_event.set()
    with pytest.raises(AbortScan):
        asyncio.run(engine._phase_plan(pages))


def test_monitor_plan_wait_returns_on_abort_and_clears_pending_review():
    srv = MonitorServer(port=0, auth_token="")

    async def scenario():
        await srv.emit_plan_review([{"url": "http://x/"}], stage="post_auth")
        assert srv.pending_interactive["data"]["stage"] == "post_auth"
        loop = asyncio.get_running_loop()
        loop.call_later(0.05, srv.request_abort)
        t0 = loop.time()
        edits = await srv.wait_for_plan_confirm(timeout=30)
        return edits, loop.time() - t0

    edits, waited = asyncio.run(scenario())
    assert edits == {}
    assert waited < 5
    assert srv.pending_interactive is None  # 再接続しても古い確認を出さない
