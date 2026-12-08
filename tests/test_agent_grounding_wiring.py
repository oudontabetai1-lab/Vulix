"""Agent の決定論 grounding ツールの有効化経路（config/CLI/engine/Controller 登録/注記）。

実 LLM は使わない。browser-use の実 Controller へ登録し、action を直接実行する。
"""
from __future__ import annotations

import asyncio
import json
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import main
from wscan.agent_engine import AgentEngine, _convert_agent_findings
from wscan.llm_agent_browser import (
    AgentBrowserScanner,
    AgentFinding,
    apply_grounding_confirmations,
)

GROUNDING_ACTIONS = {
    "confirm_injection", "analyze_js_dataflow", "get_bypass_variants", "fingerprint_tech",
}


# ── config / CLI ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    "yaml_text, expected",
    [
        ("features: {}\n", True),                              # キー欠落 → 既定 true
        ("{}\n", True),                                        # セクション欠落
        ("features:\n  agent_grounding_tools: false\n", False),
    ],
)
def test_config_key_backward_compatible(tmp_path, yaml_text, expected):
    path = tmp_path / "wscan.yaml"
    path.write_text(yaml_text, encoding="utf-8")
    assert main._load_config(path).get("agent_grounding_tools", True) is expected


@pytest.mark.parametrize(
    "configured, cli, expected",
    [
        (None, [], True),
        (False, [], False),
        (False, ["--grounding-tools"], True),
        (True, ["--no-grounding-tools"], False),
    ],
)
def test_agent_cli_flag_uses_config_and_override(monkeypatch, configured, cli, expected):
    if configured is None:
        monkeypatch.delitem(main._CFG, "agent_grounding_tools", raising=False)
    else:
        monkeypatch.setitem(main._CFG, "agent_grounding_tools", configured)
    monkeypatch.setattr(sys, "argv", ["main.py", "agent", "http://fixture.test", *cli])
    assert main.parse_args().agent_grounding_tools is expected


# ── AgentEngine → AgentBrowserScanner ───────────────────────────────────────

def _capturing_scanner(captured: dict):
    class Scanner:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        async def run(self):
            return SimpleNamespace(error="fixture stop", findings=[], preserve_existing_artifacts=True)

    return Scanner


@pytest.mark.parametrize("kwargs, expected", [({}, True), ({"grounding_tools": False}, False)])
def test_agent_engine_run_forwards_grounding_flag(tmp_path, kwargs, expected):
    captured: dict = {}
    engine = AgentEngine("http://fixture.test", output_dir=str(tmp_path), **kwargs)
    with patch("wscan.llm_agent_browser.AgentBrowserScanner", _capturing_scanner(captured)):
        asyncio.run(engine.run())
    assert captured["grounding_tools"] is expected


@pytest.mark.parametrize("kwargs, expected", [({}, True), ({"grounding_tools": False}, False)])
def test_agent_engine_recon_forwards_grounding_flag(tmp_path, kwargs, expected):
    captured: dict = {}
    engine = AgentEngine("http://fixture.test", output_dir=str(tmp_path), **kwargs)
    with patch("wscan.llm_agent_browser.AgentBrowserScanner", _capturing_scanner(captured)):
        with pytest.raises(RuntimeError):
            asyncio.run(engine.run_recon())
    assert captured["grounding_tools"] is expected


# ── 実 browser-use Controller への登録と実行 ─────────────────────────────────

def _controller():
    browser_use = pytest.importorskip("browser_use")
    from wscan.llm_agent_browser import _build_agent_controller
    return _build_agent_controller(browser_use.Controller)


def _act(controller, name: str, params: dict) -> dict:
    async def run():
        action_model = controller.registry.create_action_model()
        result = await controller.act(action_model(**{name: params}), browser_session=None)
        return json.loads(result.extracted_content)
    return asyncio.run(run())


def test_disabled_flag_registers_no_grounding_actions():
    controller = _controller()
    AgentBrowserScanner("http://fixture.test/", grounding_tools=False)._maybe_register_grounding_tools(controller)
    assert not GROUNDING_ACTIONS & set(controller.registry.registry.actions)


def test_enabled_flag_registers_actions_that_run_inside_event_loop():
    controller = _controller()
    AgentBrowserScanner("http://fixture.test/", grounding_tools=True)._maybe_register_grounding_tools(controller)
    assert GROUNDING_ACTIONS <= set(controller.registry.registry.actions)

    variants = _act(controller, "get_bypass_variants", {"check_type": "sqli", "seeds": ["' OR 1=1--"]})
    assert variants["status"] == "matched" and variants["value"]
    js = _act(controller, "analyze_js_dataflow", {"source": "document.write(location.hash)"})
    assert js["status"] == "matched"
    fp = _act(controller, "fingerprint_tech", {"headers_json": '{"Server": "Apache/2.4.1"}'})
    assert fp["status"] in {"matched", "no_match"}
    bad = _act(controller, "fingerprint_tech", {"headers_json": "not json"})
    assert bad["status"] == "unsupported"


def _sql_confirm_params(url: str, field_name: str = "id") -> dict:
    marker = "zab" + "cdq"
    return {
        "probe_context": "sql",
        "marker_left": "zab",
        "marker_right": "cdq",
        "url": url,
        "field_name": field_name,
        "responses_json": json.dumps({
            "baseline": f"result {marker}",
            "adjacent": f"result {marker}",
            "broken": "SQL syntax error",
        }),
    }


def test_confirm_injection_annotates_finding_without_removing_or_upgrading():
    controller = _controller()
    scanner = AgentBrowserScanner("http://fixture.test/", grounding_tools=True)
    scanner._maybe_register_grounding_tools(controller)

    probes = _act(controller, "confirm_injection", {"probe_context": "sql", "marker_left": "zab", "marker_right": "cdq"})
    assert probes["status"] == "evidence_missing" and "adjacent" in probes["value"]["probes"]

    confirmed = _act(controller, "confirm_injection", _sql_confirm_params("http://fixture.test/item?id=1"))
    assert confirmed["status"] == "confirmed"

    hit = AgentFinding("sqli", "high", "http://fixture.test/item/", "id", "x", "agent evidence")
    other = AgentFinding("xss", "medium", "http://fixture.test/search", "q", "y", "agent evidence")
    findings = [hit, other]
    apply_grounding_confirmations(findings, scanner._grounding_confirmations)

    assert findings == [hit, other]                       # 消さない
    assert hit.grounding_confirmed and not other.grounding_confirmed
    converted = _convert_agent_findings(findings)
    assert len(converted) == 2
    assert "Deterministic oracle matched" in converted[0].verification_note
    assert converted[0].confidence == "tentative"         # 独立再現ではないので確度は上げない
    assert converted[1].verification_note == ""


def test_confirm_injection_outside_scope_is_denied_and_not_recorded():
    controller = _controller()
    scanner = AgentBrowserScanner("http://fixture.test/", grounding_tools=True)
    scanner._maybe_register_grounding_tools(controller)

    denied = _act(controller, "confirm_injection", _sql_confirm_params("http://outside.test/item?id=1"))
    assert denied["status"] == "denied"
    assert scanner._grounding_confirmations == set()


def _confirmed_scanner(field_name: str = "id") -> AgentBrowserScanner:
    controller = _controller()
    scanner = AgentBrowserScanner("http://fixture.test/", grounding_tools=True)
    scanner._maybe_register_grounding_tools(controller)
    result = _act(controller, "confirm_injection", _sql_confirm_params("http://fixture.test/item?id=1", field_name))
    assert result["status"] == "confirmed"
    return scanner


def test_confirmation_pairs_only_exact_check_type_path_and_field():
    scanner = _confirmed_scanner("id")
    exact = AgentFinding("sqli", "high", "http://fixture.test/item", "id", "x", "e")
    other_type = AgentFinding("xss", "medium", "http://fixture.test/item", "id", "x", "e")
    other_field = AgentFinding("sqli", "high", "http://fixture.test/item", "name", "x", "e")
    no_field = AgentFinding("sqli", "high", "http://fixture.test/item", "", "x", "e")
    findings = [exact, other_type, other_field, no_field]
    apply_grounding_confirmations(findings, scanner._grounding_confirmations)
    assert [f.grounding_confirmed for f in findings] == [True, False, False, False]


def test_check_type_is_derived_from_probe_context():
    # sql プローブの一致は sqli にだけ紐づく（LLM の申告した種別は使わない）
    scanner = _confirmed_scanner("id")
    assert {key[0] for key in scanner._grounding_confirmations} == {"sqli"}


def test_empty_check_type_confirmation_pairs_with_nothing():
    findings = [
        AgentFinding("sqli", "high", "http://fixture.test/item", "id", "x", "e"),
        AgentFinding("xss", "medium", "http://fixture.test/item", "", "x", "e"),
    ]
    apply_grounding_confirmations(
        findings, {("", "http://fixture.test/item", "id"), ("", "http://fixture.test/item", "")}
    )
    assert not any(f.grounding_confirmed for f in findings)

    scanner = AgentBrowserScanner("http://fixture.test/", grounding_tools=True)
    confirmed = SimpleNamespace(status="confirmed")
    scanner._record_grounding_result(
        "confirm_injection", {"url": "http://fixture.test/item", "check_type": "", "field_name": "id"}, confirmed,
    )
    assert scanner._grounding_confirmations == set()
