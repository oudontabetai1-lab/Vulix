"""適応検査の途中で止めて再開しても、送り終えた要求を送り直さない。

実 engine の ``_scan_field`` と実スキャナ（SQLi/XSS）を通し、差し替えるのはブラウザへの送信と
LLM の生成だけ。通信なし。
"""
import asyncio
import inspect
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from wscan.engine import _FIELD_PAYLOAD_STAGE, ScanEngine
from wscan.intervention import AbortScan
from wscan.scanners import SCANNERS

URL = "http://fixture.test/"
# 3 本目だけが脆弱なページで刺さる（安全な対はどれにも反応しない）
ADAPTIVE = ["<b data-a1>", "<b data-a2>", "<svg data-a3 onload=alert(1)>"]
# 判定の比較対象。両立しないので、未送信の値が残る単位では再開時も 1 回だけ送り直す。
BASELINES = {"sqli": "baseline_test", "xss": "wscanxssbaseline",
             "os": "baseline_os_test", "path_traversal": "baseline_test_value"}


class Browser:
    dialog_total = 0
    dialog_fired = False
    dialog_message = ""
    last_probe_delivered = True

    def __init__(self, check, vulnerable, abort_on):
        self.check, self.vulnerable, self.abort_on = check, vulnerable, abort_on
        self.sends = []
        self.body = "<html></html>"
        self.network = SimpleNamespace(status_counts={}, probe_context=None)
        self.page = SimpleNamespace(url=URL, content=AsyncMock(return_value="<html></html>"))

    def reset_dialog(self):
        pass

    async def navigate(self, url, **kwargs):
        self.sends.append(("GET", url))
        return True

    async def get_page_source(self):
        return self.body

    async def screenshot_b64(self, *args, **kwargs):
        return ""

    async def has_form_field(self, *args):
        return True

    async def find_forms(self, *args, **kwargs):
        return []

    async def fill_and_submit_form(self, form_index, name, value, *args, **kwargs):
        self.sends.append(("POST", str(value)))
        if self.abort_on and self.abort_on(str(value)):
            raise AbortScan("stop")
        self.body = "<html></html>"
        if self.vulnerable and "data-a3" in value:
            self.body = ("<html>You have an error in your SQL syntax; check the manual that "
                         "corresponds to your MySQL server version</html>"
                         if self.check == "sqli" else f"<html><body>{value}</body></html>")
        return self.body, {"request": {}, "response": {"status": 200}}


def _payload(text):
    return lambda value: text in value


def _in_adaptive_stage(nth):
    """適応段の nth 回目の送信で止める（固定の値だけを送る scanner 用）。"""
    sent = []

    def stop(value):
        if _FIELD_PAYLOAD_STAGE.get() == "adaptive":
            sent.append(value)
        return len(sent) == nth

    return stop


def _run(out, check, *, resume=False, vulnerable=False, abort_on=None, name="q"):
    engine = ScanEngine(
        URL, checks=[check], llm_provider="none", output_dir=out, open_report=False,
        enable_waf_detection=False, enable_ai_analysis=False, enable_payload_learning=False,
        enable_adaptive_payloads=True, resume_dir=str(out) if resume else "")
    engine._browser = browser = Browser(check, vulnerable, abort_on)
    engine.scanners = {check: SCANNERS[check](engine)}
    engine.payload_gen.generate = AsyncMock(return_value=["s1", "s2"])
    engine._init_checkpoint()
    engine.controller._active = True
    engine.adaptive_enabled = engine._adaptive_llm_available = True
    engine.adaptive_engine.generate = AsyncMock(return_value=(list(ADAPTIVE), "ok"))
    try:
        asyncio.run(engine._scan_field(URL, 0, {"name": name, "type": "text"}))
    except AbortScan:
        engine._save_checkpoint()
    return engine, browser.sends


def _posts(sends):
    return [value for method, value in sends if method == "POST"]


@pytest.fixture(autouse=True)
def _state_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path / "state"))


@pytest.mark.parametrize("vulnerable", [True, False])
@pytest.mark.parametrize("check", ["sqli", "xss"])
def test_resume_sends_only_what_was_not_sent(tmp_path, check, vulnerable):
    _, first = _run(tmp_path, check, vulnerable=vulnerable, abort_on=_payload("data-a2"))
    engine, second = _run(tmp_path, check, resume=True, vulnerable=vulnerable)

    # 値の一致だけでは、毎回乱数の印を使う probe の再送を見逃すので、送ってよい値を挙げる:
    # 基準値と、未送信の 3 本目とその変形。
    unexpected = [value for value in _posts(second)
                  if value != BASELINES[check] and "data-a3" not in value.lower()]
    assert unexpected == []
    assert _posts(second).count(BASELINES[check]) == 1
    # 送る前に止まった 3 本目は再開で送る
    assert not any("data-a3" in value for value in _posts(first))
    assert any("data-a3" in value for value in _posts(second))
    assert bool(engine.all_findings) is vulnerable


@pytest.mark.parametrize("unsent,baselines", [("<b data-a4>", 1), ("1) AND (1=1", 2)])
def test_resumed_sqli_measures_variance_only_for_a_boolean_check(tmp_path, monkeypatch, unsent, baselines):
    """自然変動は boolean 判定だけが使う。組の値が残る再開だけ、基準値を 2 回取る。"""
    monkeypatch.setattr(f"{__name__}.ADAPTIVE", ["<b data-a1>", "<b data-a2>", unsent])
    _run(tmp_path, "sqli", abort_on=_payload("data-a2"))
    _, second = _run(tmp_path, "sqli", resume=True)

    assert unsent in _posts(second)
    assert _posts(second).count(BASELINES["sqli"]) == baselines


@pytest.mark.parametrize("check", ["os", "path_traversal"])
def test_resumed_unit_sends_the_baseline_once(tmp_path, check):
    _run(tmp_path, check, abort_on=_payload("data-a2"))
    _, second = _run(tmp_path, check, resume=True)

    assert _posts(second).count(BASELINES[check]) == 1
    assert any("data-a3" in value for value in _posts(second))


@pytest.mark.parametrize("check,abort_on", [
    ("sqli", _payload("data-a3")),
    ("xss", _payload("data-a3")),
    # 適応の payload 列を使わない scanner は固定値の繰り返しなので、残りは無い
    ("nosql", _in_adaptive_stage(2)),
    ("ssti", _in_adaptive_stage(2)),
])
def test_nothing_is_sent_when_nothing_is_left(tmp_path, check, abort_on):
    _, first = _run(tmp_path, check, abort_on=abort_on)
    engine, second = _run(tmp_path, check, resume=True)

    assert _posts(first) and _posts(second) == []
    ip = engine._injection_point_for(URL, "q", 0, False, -1, {"name": "q"})
    assert engine._checkpoint_is_done_ip(ip, f"(adaptive:{check})")


def test_resume_does_not_resend_login_bypass_payloads(tmp_path):
    _, first = _run(tmp_path, "sqli", name="username", abort_on=_payload("data-a2"))
    _, second = _run(tmp_path, "sqli", name="username", resume=True)

    assert "' OR '1'='1" in _posts(first)
    assert set(_posts(first)) & set(_posts(second)) <= {BASELINES["sqli"]}


def test_scanners_that_read_the_payload_queue_say_so():
    for check, scanner in SCANNERS.items():
        assert scanner.USES_PAYLOAD_QUEUE == ("get_payloads(" in inspect.getsource(scanner)), check
