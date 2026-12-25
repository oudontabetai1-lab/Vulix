"""画面へ配る送受信イベント（実 NetworkCapture・BrowserManager._on_response・MonitorServer。通信なし）。"""
import asyncio
import json
import time
from types import SimpleNamespace
from urllib.parse import quote, quote_plus

import pytest

from wscan import output_masks, request_logger, url_scope
from wscan.browser import BrowserManager, NetworkCapture
from wscan.monitor import MonitorServer
from wscan.request_logger import RequestLogger

# 空白・引用符・記号を含むダミー（エンコードで形が変わる）
SECRET = 'dummy pa~ss/"w@rd'
FORMS = (SECRET, quote(SECRET, safe=""), quote(SECRET, safe="").lower(),
         quote_plus(SECRET), json.dumps(SECRET)[1:-1], SECRET.replace(" ", "%20"))
ORIGIN = "http://127.0.0.1:1"


@pytest.fixture(autouse=True)
def registered_secrets():
    with url_scope.secret_scope():
        url_scope.register_secret_values([("session", SECRET)])
        request_logger.register_sensitive_headers(["X-Company-Auth"])
        yield
        request_logger.clear_sensitive_headers()


def make_exchange(url, *, headers=None, post_data=None, body="ok"):
    request = SimpleNamespace(
        url=url, method="POST", resource_type="document", headers=headers or {},
        post_data=post_data, redirected_from=None, frame=None,
    )

    async def text():
        return body

    response = SimpleNamespace(
        url=url, status=200, request=request, text=text,
        headers={"set-cookie": "sid=dummy-set-cookie", "location": "/next?token=dummy-location-token"},
    )
    return request, response


def browser_with(monitor, logger):
    browser = BrowserManager.__new__(BrowserManager)
    browser.network = NetworkCapture(logger=logger)
    browser.monitor = monitor
    return browser


def events(monitor, kind):
    return [e["data"] for e in monitor.event_history if e["type"] == kind]


class Client:
    def __init__(self):
        self.sent = []

    async def send_text(self, payload):
        self.sent.append(payload)


def test_probe_request_reaches_the_screen_without_secrets(tmp_path):
    monitor, logger = MonitorServer(), RequestLogger(tmp_path)
    client = Client()
    monitor.clients.add(client)
    browser = browser_with(monitor, logger)
    request, response = make_exchange(
        f"{ORIGIN}/login?token=dummy-query-token&q={quote(SECRET, safe='').lower()}",
        headers={"cookie": "sid=dummy-cookie", "authorization": "Bearer dummy-bearer",
                 "x-company-auth": "dummy-custom-header", "accept": "*/*"},
        post_data="password=dummy-password&note=" + quote_plus(SECRET),
        body=json.dumps({"access_token": "dummy-body-token", "echo": SECRET}),
    )
    async def run():
        # 検査の送信中と同じく、内部オブジェクトが載る要求にする
        with logger.probe_scope(None, "xss") as context:
            browser.network.probe_context = context
            browser.network.on_request(request)
            assert "_probe_context" in browser.network._pending[(request.url, id(request))]
            await browser._on_response(response)

    asyncio.run(run())

    [sent], [received] = events(monitor, "request"), events(monitor, "response")
    assert set(sent) == {"method", "url", "headers", "post_data"}
    assert set(received) == {"url", "status", "headers", "body"}
    assert sent["headers"]["accept"] == "*/*"
    assert received["status"] == 200

    saved = (tmp_path / "http_requests.jsonl").read_text(encoding="utf-8")
    assert saved
    for name, text in (("websocket", "".join(client.sent)),
                       ("history", json.dumps(list(monitor.event_history), ensure_ascii=False)),
                       ("audit", saved)):
        for leaked in FORMS + ("dummy-cookie", "dummy-bearer", "dummy-custom-header", "dummy-query-token",
                               "dummy-password", "dummy-set-cookie", "dummy-location-token"):
            assert leaked not in text, (name, leaked)
    assert "dummy-body-token" not in "".join(client.sent)


def test_each_response_is_paired_with_its_own_request(tmp_path):
    """本文の取得中に別の応答が届いても、配る組が入れ替わらない。"""
    monitor = MonitorServer()
    browser = browser_with(monitor, None)
    slow_request, slow = make_exchange(f"{ORIGIN}/slow", body="slow-body")
    fast_request, fast = make_exchange(f"{ORIGIN}/fast", body="fast-body")

    async def run():
        release = asyncio.Event()

        async def held():
            await release.wait()
            return "slow-body"

        slow.text = held
        browser.network.on_request(slow_request)
        browser.network.on_request(fast_request)
        first = asyncio.create_task(browser._on_response(slow))
        await asyncio.sleep(0)
        await browser._on_response(fast)
        release.set()
        await first

    asyncio.run(run())

    urls = [e["url"] for e in events(monitor, "request")]
    assert urls == [f"{ORIGIN}/fast", f"{ORIGIN}/slow"]
    assert [(e["url"], e["body"]) for e in events(monitor, "response")] == [
        (f"{ORIGIN}/fast", "fast-body"), (f"{ORIGIN}/slow", "slow-body")]


def test_large_body_is_cut_to_what_the_screen_shows(tmp_path):
    monitor = MonitorServer()
    browser = browser_with(monitor, None)
    request, response = make_exchange(f"{ORIGIN}/big", body="a" * 50000)

    async def run():
        browser.network.on_request(request)
        await browser._on_response(response)

    asyncio.run(run())

    assert len(events(monitor, "response")[0]["body"]) == request_logger._MAX_SCREEN_BODY


@pytest.mark.parametrize("length", [9000, 60000])
def test_long_secret_values_do_not_survive_truncation(tmp_path, length):
    """閉じ引用符が切り詰めや捕捉の上限の外にあっても、値の先頭を配らない・残さない。"""
    monitor, logger = MonitorServer(), RequestLogger(tmp_path)
    browser = browser_with(monitor, logger)
    long_json = '{"access_token": "' + "Z" * length + '"}'
    request, response = make_exchange(f"{ORIGIN}/token", post_data=long_json, body=long_json)

    async def run():
        browser.network.on_request(request)
        await browser._on_response(response)

    asyncio.run(run())
    logger.log_http(browser.network.pairs[-1])

    for text in (json.dumps(list(monitor.event_history)),
                 (tmp_path / "http_requests.jsonl").read_text(encoding="utf-8")):
        assert "ZZZZ" not in text


def test_cut_inside_an_escape_does_not_expose_the_value():
    text = '{"password": "SECRET\\n' + "x" * 3000
    cut = len('{"password": "SECRET\\')
    assert "SECRET" not in request_logger._redact_clipped(text, cut)


def test_hostile_post_body_is_redacted_in_bounded_time():
    """キー名の繰り返しで正規表現が 2 乗になる本文でも、上限の少し先までしか掛けない。"""
    started = time.perf_counter()
    request_logger._redacted_request({"post_data": '"' + "token" * 40000})
    assert time.perf_counter() - started < 10


def test_registered_value_split_by_the_window_does_not_move_into_view():
    """手前の長い値が伏せられて縮んでも、窓の端に掛かる登録値は残らない。"""
    head = '{"access_token": "' + "t" * 5000 + '", "note": "'
    text = head + "n" * (2000 + 4096 - len(head) - 8) + SECRET + '"}'
    assert "dummy pa" not in request_logger._redact_clipped(text, 2000)


@pytest.mark.parametrize("edge", [
    "http://dummyuser:dummy-userinfo-pass@127.0.0.1/",
    "see " + SECRET,
    '{"password": "dummy-userinfo-pass"}',
])
@pytest.mark.parametrize("shrink", [0, 5000])
def test_value_split_by_the_window_is_never_shown(edge, shrink):
    """原文を切った位置に何があっても、分断された値は表示へ出ない（手前が縮んでも）。"""
    head = '{"access_token": "' + "t" * shrink + '", "note": "'
    window = 2000 + request_logger._CUT_MARGIN
    for cut in range(1, len(edge), 3):
        text = head + "n" * (window - len(head) - cut) + edge + "x" * 100
        shown = request_logger._redact_clipped(text, 2000)
        assert "dummy-u" not in shown and "dummy pa" not in shown and "dummyuser:d" not in shown, cut


def test_configured_url_secret_is_masked_before_the_result_is_cut():
    """手前が縮んで余白の切り落としや上限に掛かる位置でも、設定 URL の秘密は残らない。"""
    secret = "dummy-configured-code-value"
    head = '{"access_token": "' + "t" * 1000 + '", "note": "'
    link = "https://app.test/?code=" + secret
    window = 2000 + request_logger._CUT_MARGIN
    with output_masks.scope({"login_url": link}):
        # 伏せた後の長さが「余白を捨てる位置」に掛かるよう、置く位置をずらす
        for filler in range(0, window - len(head) - len(link), 7):
            text = head + "n" * filler + link + " " + "x" * window
            shown = request_logger._redact_clipped(text, 2000)
            assert shown and secret[:12] not in shown, filler
