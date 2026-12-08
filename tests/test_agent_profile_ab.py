"""脆弱/安全ツインに対する Agent の決定論 A/B（fake LLM・実モデルなし・実ブラウザなし）。

fake LLM は台本どおりに動く: 発見したページを probe し、応答に兆候があるときだけ nonce 付きで
報告する。standard（決定論確認ツールあり）と minimal（なし）を同じ台本・同じ budget で走らせ、
Finding が脆弱側だけに出ること、Agent の Finding を消さず格下げもしないこと、scope 逸脱が無いこと、
完了ゲートが成功と判定することを確かめる。lab アプリへは ASGI で直接送る（ネットワーク不使用）。
"""
from __future__ import annotations

import json
import re
import sys
import types
from unittest.mock import patch
from urllib.parse import urlsplit

import httpx
import pytest

import main
from tests.fixtures.agent_eval_fake import FakeController, FakeHistory
from tests.fixtures.agent_lab_app import EXPECTED_FINDINGS, SAFE_ENDPOINTS, create_app
from wscan.agent_harness import OutcomeStatus
from wscan.llm_agent_browser import AgentBrowserScanner

BASE = "http://lab.test"
# 台本で扱うのはクエリ引数の入力点（JSON body は Agent ブラウザの台本外）
QUERY_PAGES = {
    "/xss": "q", "/xss-safe": "q", "/sql/search": "q", "/sql/search-safe": "q",
    "/os/ping": "host", "/os/ping-safe": "host",
}
PAYLOADS = {"xss": "<svg/onload=alert(1)>", "sqli": "' OR 1=1--", "os": "localhost;id"}
GROUNDING_CONTEXT = {"xss": "html_attr", "sqli": "sql"}


def _query_cases(entries):
    return {(e["check"], e["path"], e["field"]) for e in entries if not e.get("carrier")}


async def _probe(client, check: str, path: str, field: str) -> bool:
    """fake LLM の観察: 正常値と攻撃値の応答を比べ、兆候があれば True。"""
    baseline = await client.get(path, params={field: "sample"})
    attacked = await client.get(path, params={field: PAYLOADS[check]})
    if check == "xss":  # HTML として描画される応答に生のまま反射
        return "text/html" in attacked.headers.get("content-type", "") and PAYLOADS["xss"] in attacked.text
    if check == "sqli":  # 条件式で結果件数が増える
        def rows(response):
            data = response.json() if "json" in response.headers.get("content-type", "") else {}
            return len(data.get("results", ())) if isinstance(data, dict) else 0
        return rows(attacked) > rows(baseline)
    return "uid=" in attacked.text and "uid=" not in baseline.text


async def _ground(client, actions, check: str, path: str, field: str, calls: list) -> None:
    """決定論確認ツールがあれば台本どおり 2 段で呼ぶ（無ければ何もしない）。"""
    tool = actions.get("confirm_injection")
    if tool is None or check not in GROUNDING_CONTEXT:
        return
    args = {"probe_context": GROUNDING_CONTEXT[check], "marker_left": "zab", "marker_right": "cdq",
            "url": BASE + path, "field_name": field}
    probes = json.loads(await tool(**args))["value"]["probes"]
    responses = {
        name: (await client.get(path, params={field: value})).text for name, value in probes.items()
    }
    result = json.loads(await tool(**args, responses_json=json.dumps(responses)))
    calls.append((check, path, result["status"]))


def _fake_llm(client, grounding_calls: list):
    class _Agent:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def _nonce(self) -> str:
            return re.search(r"WSCAN-NONCE:([^\s]+)", self.kwargs["extend_system_message"]).group(1)

        def _report(self, check: str, path: str, field: str) -> str:
            return (
                f"WSCAN-NONCE:{self._nonce()}\nVULNERABILITY FOUND:\n"
                f"Type: {check}\nSeverity: high\nURL: {BASE}{path}\nField: {field}\n"
                f"Payload: {PAYLOADS[check]}\nEvidence: response changed for the payload\n"
            )

        async def run(self, **_kwargs):
            task = self.kwargs["task"]
            actions = self.kwargs["controller"].registry.registry.actions
            if "Act only as the Explorer" in task:
                pages = "\n".join(f"PAGE_FOUND: {BASE}{p}?{f}=sample" for p, f in QUERY_PAGES.items())
                return FakeHistory(pages + "\nEXPLORATION COMPLETE")
            match = re.search(r"Act only as the (\w+) probe specialist", task)
            if match:
                check = match.group(1)
                # task 内の URL はクエリ値が伏せられている。入力名はページから分かる前提で表から引く
                path = urlsplit(re.search(re.escape(BASE) + r"[^\s<\"&]*", task).group(0)).path
                field = QUERY_PAGES.get(path)
                text = ""
                if field and await _probe(client, check, path, field):
                    await _ground(client, actions, check, path, field, grounding_calls)
                    text += self._report(check, path, field)
                return FakeHistory(text + "PROBE COMPLETE")
            if "independent verifier" in task:
                check = re.search(r'"check_type": "(\w+)"', task).group(1)
                path = urlsplit(re.search(r'"url": "([^"]+)"', task).group(1)).path
                field = re.search(r'"field_name": "(\w+)"', task).group(1)
                text = self._report(check, path, field) if await _probe(client, check, path, field) else ""
                return FakeHistory(text + "VERIFICATION COMPLETE")
            return FakeHistory("REVIEW COMPLETE")

    return _Agent


class _Browser:
    def __init__(self, **_kwargs):
        pass

    async def stop(self):
        pass


async def _run_profile(tmp_path, monkeypatch, profile: str):
    grounding_calls: list = []
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app()), base_url=BASE) as client:
        scanner = AgentBrowserScanner(
            BASE, checks=["xss", "sqli", "os"], max_steps=40, grounding_tools=True,
            runtime_profile=profile, harness_output_dir=tmp_path / profile,
        )
        module = types.ModuleType("browser_use")
        module.Controller = FakeController
        module.Agent = _fake_llm(client, grounding_calls)
        module.BrowserSession = module.Browser = _Browser
        browser_profile = types.ModuleType("browser_use.browser.profile")
        browser_profile.BrowserProfile = type("P", (), {"__init__": lambda self, **_k: None})

        async def guard_ready(_session):
            return True

        monkeypatch.setitem(sys.modules, "browser_use", module)
        monkeypatch.setitem(sys.modules, "browser_use.browser.profile", browser_profile)
        monkeypatch.setattr(scanner, "_enable_request_scoped_headers", guard_ready)
        monkeypatch.setattr(scanner, "_enable_agent_network_guard", guard_ready)
        with patch("wscan.llm_agent_browser._build_llm", return_value=object()), patch(
            "wscan.llm_agent_browser.check_agent_config_directory", return_value=(True, "")
        ):
            result = await scanner.run()
    return scanner, result, grounding_calls


@pytest.mark.asyncio
async def test_profiles_find_only_vulnerable_twins_with_equal_recall(tmp_path, monkeypatch):
    expected = _query_cases(EXPECTED_FINDINGS)
    safe = _query_cases(SAFE_ENDPOINTS)
    assert expected and safe

    runs = {}
    for profile in ("minimal", "standard"):
        scanner, result, grounding_calls = await _run_profile(tmp_path, monkeypatch, profile)
        found = {(f.check_type, urlsplit(f.url).path, f.field_name) for f in result.findings}
        state = scanner._harness.state
        runs[profile] = (result, found, grounding_calls, state)

        assert found == expected, profile                       # recall 100%
        assert not found & safe, profile                         # safe twin FP 0
        assert not [g for g in state.guard_records if g.get("blocked")], profile  # scope 逸脱 0
        # Agent の Finding は消さず格下げもしない（独自性を残す）
        assert all(f.source != "deterministic" and not f.deterministic_confirmed for f in result.findings)
        assert all(f.dynamic_verified for f in result.findings)
        # 完了ゲート: 全 episode が completed で、run も成功 exit
        assert state.episode_outcomes
        assert {o["status"] for o in state.episode_outcomes} == {OutcomeStatus.COMPLETED.value}
        assert result.harness_status == "complete" and main._agent_exit_code(result) == 0

    # A/B: 同じ台本・同じ budget で Finding 集合は一致。違いは決定論確認ツールの有無だけ
    assert runs["minimal"][1] == runs["standard"][1]
    assert runs["minimal"][2] == []
    standard_calls = runs["standard"][2]
    assert {(c, p) for c, p, _ in standard_calls} == {
        (c, p) for c, p, _ in expected if c in GROUNDING_CONTEXT
    }
    # lab の応答は等価性オラクルに合わず no_match になるが、それでも Finding は残る（消さない）
    assert {status for _, _, status in standard_calls} == {"no_match"}
    confirmed_paths = {urlsplit(f.url).path for f in runs["standard"][0].findings if f.grounding_confirmed}
    assert not confirmed_paths & {p for _, p, _ in safe}
    assert not any(f.grounding_confirmed for f in runs["minimal"][0].findings)
