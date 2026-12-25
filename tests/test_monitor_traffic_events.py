"""画面へ配る送受信イベント（実 NetworkCapture・BrowserManager._on_response・MonitorServer。通信なし）。"""
import asyncio
import json
import re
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


# ── キー名と値が離れて書かれる本文 ─────────────────────────────────────────────
def _part(name, value, extra=""):
    return f'--B\r\nContent-Disposition: form-data; name={name}{extra}\r\n\r\n{value}\r\n'


def _outputs(tmp_path, body):
    """画面の要求・応答と requests.jsonl。"""
    pair = {"request": {"method": "POST", "url": ORIGIN, "headers": {}, "post_data": body},
            "response": {"url": ORIGIN, "status": 200, "headers": {}, "body": body}}
    sent, reply = request_logger.screen_exchange(pair)
    logger = RequestLogger(tmp_path)
    logger.log_http(pair)
    stored = json.loads(logger.http_path.read_text(encoding="utf-8").splitlines()[0])
    return sent["post_data"], reply["body"], stored["post_data"]


@pytest.mark.parametrize("body", [
    _part('"csrf_token"', "dummy-hidden-1") + _part('"keep"', "visible-neighbor") + "--B--\r\n",
    _part("password", "dummy-hidden-1") + _part("keep", "visible-neighbor") + "--B--\r\n",
    # 複数行（区切りに似た行を含む）と filename つき
    _part('"secret"', "-----BEGIN\r\ndummy-hidden-1\r\n\r\ndummy-hidden-2",
          '; filename="keep.pem"\r\nContent-Type: text/plain') + _part('"keep"', "visible-neighbor") + "--B--\r\n",
    # 値が空
    _part('"password"', "") + _part('"keep"', "visible-neighbor") + "--B--\r\n",
    # 切り詰めで閉じの区切りが欠ける
    _part('"keep"', "visible-neighbor") + _part('"password"', "dummy-hidden-1\r\ndummy-hidden-2")[:-4],
    '<p>visible-neighbor</p><input type="hidden" value="dummy-hidden-1" name="csrf_token">',
    '<p>visible-neighbor</p><input value=dummy-hidden-1 data-x="a>b" id=\'password\'>',
    '{"token":{"value":"dummy-hidden-1","list":["dummy-hidden-2"]},"keep":"visible-neighbor"}',
    '{"keep":"visible-neighbor","secrets":[{"value":"dummy-hidden-1 \\" dummy-hidden-2',
    # 長い属性の後ろに名前や値があっても打ち切らない
    'visible-neighbor<input value="' + "x" * 4200 + 'dummy-hidden-1" name="csrf_token">',
    'visible-neighbor<input data-x="' + "a" * 4200 + '" value="dummy-hidden-1" name="password">',
    # 切り詰めで名前が欠けた
    'visible-neighbor<input type="hidden" value="dummy-hidden-1',
    'visible-neighbor<input value="dummy-hidden-1" data-x="abc',
    # 画面の切り詰めの窓で、値の後ろの長い属性の途中で切れて名前が欠ける
    'visible-neighbor<input value="dummy-hidden-1" data-x="' + "a" * 8000 + '" name="password">',
    # 属性値の中に書かれた要素の長い値
    'visible-neighbor<input data-s="<input value=\'' + "x" * 4200 + 'dummy-hidden-1\' name=\'password\'>">',
    'visible-neighbor<input " value="dummy-hidden-1" name="password">',
    '<textarea name="password" rows="2">dummy-hidden-1\n<b>dummy-hidden-2</TEXTAREA>\nvisible-neighbor',
    'visible-neighbor<textarea id="api_key">dummy-hidden-1',
    # JSON 文字列内にエスケープされた HTML の textarea・input
    json.dumps({"html": '<textarea name="password">dummy-hidden-1</textarea>', "ok": "visible-neighbor"}),
    json.dumps({"html": '<textarea data-x="a>b" id="api_key">dummy-hidden-1\ndummy-hidden-2</textarea>',
                "ok": "visible-neighbor"}),
    json.dumps({"html": '<input value="dummy-hidden-1" data-x="a>b" name="password">', "ok": "visible-neighbor"}),
    json.dumps({"html": '<input type="hidden" value="dummy-hidden-1" name="csrf_token">', "ok": "visible-neighbor"}),
    json.dumps({"html": '<input value="dummy-hidden-1\\', "ok": "visible-neighbor"}),
    json.dumps({"html": '<input value="dummy-hidden-1\\" name="password">', "ok": "visible-neighbor"}),
    '<textarea name=\\"password\\">dummy-hidden-1<\\/textarea> visible-neighbor',
    "<textarea name=\\'password\\'>dummy-hidden-1</textarea> visible-neighbor",
    '{"ok":"visible-neighbor","html":"<input value=\\"dummy-hidden-1\\" data-x=\\"' + "a" * 8000 + '\\" name=\\"password\\">"}',
    # JSON 文字列内で \n / \r / \t で折り返された HTML の textarea・input
    json.dumps({"html": '<textarea\nname="password">dummy-hidden-1</textarea>', "ok": "visible-neighbor"}),
    json.dumps({"html": '<textarea\tname="password">dummy-hidden-1</textarea>', "ok": "visible-neighbor"}),
    json.dumps({"html": '<textarea rows="2"\r\nname="password"\n>dummy-hidden-1</textarea>', "ok": "visible-neighbor"}),
    json.dumps({"html": '<input\nvalue="dummy-hidden-1" name="password">', "ok": "visible-neighbor"}),
    json.dumps({"html": '<input value="dummy-hidden-1"\nname="password">', "ok": "visible-neighbor"}),
    json.dumps({"html": '<input " value="dummy-hidden-1" name="password">', "ok": "visible-neighbor"}),
    # 256 字を超えるキー（値、入れ子、切り詰めで閉じ引用符が欠けた値）
    '{"password' + "x" * 300 + '":"dummy-hidden-1","note":"visible-neighbor"}',
    '{"' + "x" * 300 + 'password":"dummy-hidden-1","note":"visible-neighbor"}',
    '{"note":"visible-neighbor","' + "x" * 300 + 'token":{"value":"dummy-hidden-1"}}',
    '{"note":"visible-neighbor","' + "x" * 300 + 'password":"dummy-hidden-1' + "y" * 60000,
])
def test_values_written_apart_from_their_key_are_redacted(tmp_path, body):
    for output in _outputs(tmp_path, body):
        assert "dummy-hidden" not in output
        assert "visible-neighbor" in output


@pytest.mark.parametrize("body", [
    '<input type="text" name="comment" value="visible-neighbor">',
    '{"items":{"value":"visible-neighbor"},"token_count":{"total":12}}',
    _part('"comment"', "visible-neighbor") + "--B--\r\n",
    '<textarea name="comment">visible-neighbor</textarea>',
    json.dumps({"html": '<textarea name="comment">visible-neighbor</textarea>', "ok": "keep"}),
    json.dumps({"html": '<input type="text" name="comment" value="visible-neighbor">', "ok": "keep"}),
    json.dumps({"html": '<textarea\nname="comment">visible-neighbor</textarea>', "ok": "keep"}),
    json.dumps({"html": '<input\ttype="text"\nname="comment" value="visible-neighbor">', "ok": "keep"}),
])
def test_ordinary_bodies_are_left_alone(tmp_path, body):
    for output in _outputs(tmp_path, body):
        assert output.rstrip() == body.rstrip()


def test_overlapping_tags_beyond_the_reading_limit_are_dropped(monkeypatch):
    monkeypatch.setattr(request_logger, "_TAG_SCAN_FACTOR", 0)

    assert request_logger._redact_text('kept <input name="q" value="dummy-hidden-1">') == "kept <redacted>"


@pytest.mark.parametrize("secret,written", [
    ("Dum/my/Pass1", r"Dum\/my\/Pass1"),
    ("Dum<my&Pass1", r"Dum\u003cmy\u0026Pass1"),
    ("Dum<my&Pass1", r"Dum\u003Cmy\u0026Pass1"),
    ('Dumé"Pass1', 'Dumé\\"Pass1'),
    ('Dumé"Pa/ss1', r"Dum\u00E9\u0022Pa\/ss1"),
    ("Dum\\my\\Pass1", r"Dum\\my\u005cPass1"),
])
def test_registered_values_in_json_escaped_forms(tmp_path, secret, written):
    url_scope.register_secret_values([("auth_password", secret)])

    for output in _outputs(tmp_path, f'{{"echo":"{written}"}} visible-neighbor'):
        assert written not in output and "visible-neighbor" in output


@pytest.mark.parametrize("unit,tail", [
    ('Content-Disposition: form-data; name="password"\n', ""),
    # 空の値の欄の空行が末尾にだけある（見出しごとに探し直すと 2 乗時間になる）
    ('Content-Disposition: form-data; name="password"\n', "\n\n--B"),
    ("<input ", ""), ('<input a="', ""), ('<input a=\\"', ""), ('"token":{', ""), ('"token', ""),
    ("<textarea name=password ", ""), ("<textarea name=password>", ""),
    ('<textarea name=\\"password\\" ', ""), ('<textarea name=\\"comment\\" data-x=\\"', ""),
    ('<textarea\\nname=\\"comment\\"\\t', ""), ('<input\\n\\r\\t', ""),
    ("token", ""), ('"token":"', ""), ('"' + "token" * 2000, ""),
])
def test_structured_rules_stay_linear(unit, tail):
    def seconds(size):
        text = "--B\n" + (unit * (size // len(unit) + 1))[:size] + tail
        best = float("inf")
        for _ in range(3):
            started = time.perf_counter()
            request_logger._redact_text(text)
            best = min(best, time.perf_counter() - started)
        return best

    # 長さ 4 倍で、線形なら約 4 倍、2 乗なら約 16 倍
    assert seconds(80000) < max(seconds(20000) * 10, 0.05)


@pytest.mark.parametrize("error", [None, RuntimeError, asyncio.CancelledError])
def test_compiled_patterns_live_only_as_long_as_the_registration(monkeypatch, error):
    url_scope._SECRET_VALUES.clear()
    url_scope._compiled_secrets.clear()
    built = []
    real = url_scope._configured_value_pattern
    with monkeypatch.context() as patch:
        patch.setattr(url_scope, "_configured_value_pattern",
                      lambda *args: built.append(args[0]) or real(*args))
        patch.setattr(url_scope, "_secret_holders", 0)   # fixture の保持を外して寿命を見る
        try:
            with url_scope.secret_scope():
                url_scope.register_secret_values([("a", "dummy-first-value")])
                for _ in range(3):
                    url_scope.redact_secret_values("x dummy-first-value", encoded_layers=2)
                assert built == ["dummy-first-value"]
                url_scope.register_secret_values([("b", "dummy-second")])
                assert "dummy-second" not in url_scope.redact_secret_values("dummy-second", encoded_layers=2)
                if error:
                    raise error()
        except BaseException as exc:
            assert error and isinstance(exc, error)

        assert url_scope._compiled_secrets == {}
        # re のキャッシュにも値を含むパターン（"d" の二重エンコード形を持つ）を残さない
        for cache in ("_cache", "_cache2"):
            assert not any("%2564" in str(key) for key in getattr(re, cache, {}))
