"""遅れて確定するエラー画面の待機。偽の page のみで、通信・ブラウザ起動はしない。"""
import asyncio
from collections import defaultdict
from types import SimpleNamespace
from unittest.mock import AsyncMock

from playwright.async_api import Error, TimeoutError
import pytest

from wscan import browser as browser_module
from wscan.browser import BrowserManager
from wscan.intervention import AbortScan


class Page:
    def __init__(self, error=None, *, delay=.01, early=False, close=False):
        self.listeners = defaultdict(list)
        self.error, self.delay, self.early, self.close = error, delay, early, close
        self.pending = False
        self.url = "about:blank"
        self.calls = []
        self.timer = None

    def on(self, event, callback):
        self.listeners[event].append(callback)

    def remove_listener(self, event, callback):
        self.listeners[event].remove(callback)

    def emit(self, event):
        for callback in list(self.listeners[event]):
            callback()

    def finish(self):
        self.pending = False
        self.url = "chrome-error://chromewebdata/"
        self.emit("close" if self.close else "load")

    async def goto(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if len(self.calls) == 1 and self.error is not None:
            self.pending = True
            if self.early:
                self.finish()
            elif self.delay is not None:
                self.timer = asyncio.get_running_loop().call_later(self.delay, self.finish)
            raise self.error
        assert not self.pending, "late error page interrupted the next navigation"
        return SimpleNamespace(status=200)


def manager(page):
    result = BrowserManager()
    result.page = page
    result._snapshot_session_storage = AsyncMock()
    return result


@pytest.mark.parametrize("code", ["ERR_CONNECTION_REFUSED", "ERR_SOCKS_CONNECTION_FAILED", "ERR_HTTP_RESPONSE_CODE_FAILURE",
                                 "ERR_HTTP2_PROTOCOL_ERROR", "ERR_HTTP_1_1_REQUIRED"])
@pytest.mark.parametrize("retries", [0, 1])
@pytest.mark.parametrize("early", [False, True])
def test_error_page_finishes_before_return_or_retry(code, retries, early):
    async def run():
        error = Error(f"Page.goto: net::{code} at http://example.test/")
        page = Page(error, early=early)
        browser = manager(page)
        first = await browser.navigate("http://example.test/", retries=retries, retry_delay=0)
        assert first is bool(retries)
        if not retries:
            assert browser.last_navigation_error == f"Error: {error}"
            assert browser.last_navigation_status is None
            assert await browser.navigate("http://example.test/next", retries=0) is True
        assert len(page.calls) == 2
        assert browser.last_navigation_error == ""
        assert browser.last_navigation_status == 200
        assert not any(page.listeners.values())
    asyncio.run(run())


@pytest.mark.parametrize("error", [TimeoutError("Page.goto: Timeout"), Error("Page.goto: net::ERR_ABORTED"),
                                  Error("Page.goto: net::ERR_BLOCKED_BY_CLIENT"), Error("Target page has been closed"),
                                  RuntimeError("fence denied")])
def test_failures_without_an_error_document_do_not_wait(error):
    async def run():
        page = Page(error, delay=None)
        browser = manager(page)
        # 待機に入れば失敗する期限。成功しない goto の結果・理由は元のまま。
        assert await asyncio.wait_for(browser.navigate("http://example.test/", retries=0), .05) is False
        assert browser.last_navigation_error == f"{type(error).__name__}: {error}"
        assert browser.last_navigation_status is None
        assert len(page.calls) == 1
        assert not any(page.listeners.values())
    asyncio.run(run())


def test_missing_load_is_bounded_and_close_ends_the_wait(monkeypatch):
    monkeypatch.setattr(browser_module, "_ERROR_PAGE_WAIT_SECONDS", .03)

    async def run():
        for close in (False, True):
            error = Error("Page.goto: net::ERR_CONNECTION_REFUSED")
            page = Page(error, delay=.005 if close else None, close=close)
            browser = manager(page)
            assert await asyncio.wait_for(browser.navigate("http://example.test/", retries=0), .1) is False
            assert browser.last_navigation_error == f"Error: {error}"
            assert not any(page.listeners.values())
    asyncio.run(run())


@pytest.mark.parametrize("error", [asyncio.CancelledError(), AbortScan()])
def test_control_exceptions_escape_and_remove_listeners(error):
    async def run():
        page = Page(error, delay=None)
        with pytest.raises(type(error)):
            await manager(page).navigate("http://example.test/", retries=0)
        assert not any(page.listeners.values())
    asyncio.run(run())


def test_cancel_during_error_page_wait_escapes():
    async def run():
        page = Page(Error("Page.goto: net::ERR_CONNECTION_REFUSED"), delay=None)
        task = asyncio.create_task(manager(page).navigate("http://example.test/", retries=0))
        await asyncio.sleep(.005)
        assert not task.done()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not any(page.listeners.values())
    asyncio.run(run())


@pytest.mark.parametrize("wait_error", [RuntimeError("wait failed"), AbortScan()])
def test_wait_failure_keeps_the_original_error_but_control_exceptions_escape(monkeypatch, wait_error):
    async def failed_wait(future, timeout):
        assert timeout == browser_module._ERROR_PAGE_WAIT_SECONDS
        raise wait_error

    monkeypatch.setattr(browser_module.asyncio, "wait_for", failed_wait)

    async def run():
        original = Error("Page.goto: net::ERR_CONNECTION_REFUSED")
        page = Page(original, delay=None)
        expected = original if isinstance(wait_error, Exception) else wait_error
        with pytest.raises(type(expected)) as caught:
            await browser_module._goto_with_error_page(page, "http://example.test/")
        assert caught.value is expected
        assert not any(page.listeners.values())
    asyncio.run(run())


def test_prior_load_cannot_finish_the_error_document_wait():
    async def run():
        page = Page(Error("Page.goto: net::ERR_CONNECTION_REFUSED"), delay=None)
        task = asyncio.create_task(manager(page).navigate("http://example.test/", retries=0))
        await asyncio.sleep(0)
        page.emit("load")  # 前文書の遅れた load。URL はまだ about:blank。
        await asyncio.sleep(0)
        assert not task.done()
        page.finish()
        assert await task is False
        assert not any(page.listeners.values())
    asyncio.run(run())


def test_observation_failure_keeps_the_goto_result_and_cleans_partial_listeners():
    async def run():
        page = Page()
        on = page.on

        def fail_close(event, callback):
            if event == "close":
                raise RuntimeError("closed during observation setup")
            on(event, callback)

        page.on = fail_close
        response = await browser_module._goto_with_error_page(page, "http://example.test/")
        assert response.status == 200
        assert not any(page.listeners.values())
    asyncio.run(run())


@pytest.mark.parametrize("status", [200, 204, 404, 503])
def test_returned_response_does_not_wait_or_change_navigation_results(status):
    async def run():
        page = Page()
        response = SimpleNamespace(status=status)
        page.goto = AsyncMock(return_value=response)
        browser = manager(page)
        assert await asyncio.wait_for(browser.navigate("http://example.test/", retries=0), .05) is (status < 400)
        assert browser.last_navigation_status == status
        assert browser.last_navigation_error == (f"HTTP {status}" if status >= 400 else "")
        page.goto.assert_awaited_once_with("http://example.test/", wait_until="domcontentloaded", timeout=browser.timeout)
        assert not any(page.listeners.values())
    asyncio.run(run())
