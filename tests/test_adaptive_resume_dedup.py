"""適応検査の途中で止めて再開しても、送り終えた要求を送り直さない。

実 engine の ``_scan_field`` と実スキャナ（SQLi/XSS）を通し、差し替えるのはブラウザへの送信と
LLM の生成だけ。通信なし。
"""
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from wscan.engine import ScanEngine
from wscan.intervention import AbortScan
from wscan.scanners import SCANNERS

URL = "http://fixture.test/"
# 3 本目だけが脆弱なページで刺さる（安全な対はどれにも反応しない）
ADAPTIVE = ["<b data-a1>", "<b data-a2>", "<svg data-a3 onload=alert(1)>"]
# 判定の比較対象。両立しないので再開時も送り直す。
BASELINES = {"baseline_test", "wscanxssbaseline"}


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
        self.sends.append(("POST", value))
        if self.abort_on and self.abort_on in value:
            raise AbortScan("stop")
        self.body = "<html></html>"
        if self.vulnerable and "data-a3" in value:
            self.body = ("<html>You have an error in your SQL syntax; check the manual that "
                         "corresponds to your MySQL server version</html>"
                         if self.check == "sqli" else f"<html><body>{value}</body></html>")
        return self.body, {"request": {}, "response": {"status": 200}}


def _run(out, check, *, resume=False, vulnerable=False, abort_on=""):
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
        asyncio.run(engine._scan_field(URL, 0, {"name": "q", "type": "text"}))
    except AbortScan:
        engine._save_checkpoint()
    return engine, browser.sends


@pytest.mark.parametrize("vulnerable", [True, False])
@pytest.mark.parametrize("check", ["sqli", "xss"])
def test_resume_sends_only_what_was_not_sent(tmp_path, monkeypatch, check, vulnerable):
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path / "state"))
    out = tmp_path / "out"
    _, first = _run(out, check, vulnerable=vulnerable, abort_on="data-a2")
    engine, second = _run(out, check, resume=True, vulnerable=vulnerable)

    # 値の一致だけでは、毎回乱数の印を使う等価性 probe の再送を見逃すので、送ってよい値を挙げる:
    # 基準値、未送信の 3 本目とその変形、適応段で初めて走る反射 probe。
    unexpected = [value for method, value in second if method == "POST"
                  and value not in BASELINES
                  and "data-a3" not in value.lower()
                  and not value.startswith("wscanEVO")]
    assert unexpected == []
    # 送る前に止まった 3 本目は再開で送る
    assert not any("data-a3" in value for _, value in first)
    assert any("data-a3" in value for _, value in second)
    assert bool(engine.all_findings) is vulnerable
