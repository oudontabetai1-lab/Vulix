"""``WSCAN_LLM_SEND_POLICY`` は、画面・API・CLI・設定ファイルより優先してすべての LLM 送信に効く。"""
import asyncio
import json
import sys

import pytest
from fastapi.testclient import TestClient

import main
import wscan.monitor as monitor_mod
from tests.test_llm_fallback import _mutate, _plan, ask, conn, make_pg, mock  # noqa: F401
from tests.test_scan_engine_arguments import TARGET, _isolate, _serve
from tests.ui_harness import require_browser
from wscan import llm_privacy
from wscan.llm_agent_browser import _build_llm

ENV = llm_privacy.SEND_POLICY_ENV


@pytest.mark.parametrize("value,fixed", [
    (None, None), ("", None), ("  ", None), ("disabled", "disabled"), ("local_only", "local_only"),
    ("external_explicit", "external_explicit"), ("off", "disabled"), ("Local_Only", "disabled"),
])
def test_value_of_the_environment_variable(monkeypatch, value, fixed):
    monkeypatch.delenv(ENV, raising=False)
    if value is not None:
        monkeypatch.setenv(ENV, value)
    assert llm_privacy.env_send_policy() == fixed
    # どの作り方の方針にも同じ値が効く。
    expected = fixed or "external_explicit"
    assert llm_privacy.build_policy("external_explicit", True).send_policy == expected
    assert llm_privacy.LLMPrivacyPolicy(send_policy="external_explicit").send_policy == expected


@pytest.mark.parametrize("value", ["disabled", "invalid-value"])
def test_disabled_stops_every_send_path(mock, monkeypatch, value):  # noqa: F811
    primary, backup = mock(), mock()
    pg = make_pg(primary.url, conn("backup", backup.url),
                 llm_send_policy="external_explicit", allow_external_llm=True)
    monkeypatch.setenv(ENV, value)

    assert ask(pg)[0] in ("", None)  # one-shot（triage・report・remediation・適応も同じ入口）と接続の切り替え
    _plan(pg)
    _mutate(pg)
    with pytest.raises(RuntimeError, match="policy_disabled"):  # Agent・Hybrid の偵察
        _build_llm("openai_compatible", "m", base_url=primary.url, llm_send_policy="local_only")
    assert primary.requests == [] and backup.requests == []


def test_local_only_blocks_an_external_fallback_the_request_allowed(mock, monkeypatch):  # noqa: F811
    primary, backup = mock("500"), mock()
    pg = make_pg(primary.url, conn("backup", backup.external_url),
                 llm_send_policy="external_explicit", allow_external_llm=True)
    monkeypatch.setenv(ENV, "local_only")

    ask(pg)

    assert primary.requests and backup.requests == []


def test_connection_test_follows_the_environment(mock, monkeypatch):  # noqa: F811
    server = mock()
    monitor = monitor_mod.MonitorServer(port=0)
    monitor.default_scan_cfg = {"llm_send_policy": "external_explicit", "allow_external_llm": True}
    body = {"provider": "openai_compatible", "openai_base_url": server.url}
    monkeypatch.setenv(ENV, "disabled")
    with TestClient(monitor.app, base_url="http://127.0.0.1") as client:
        response = client.post("/api/v1/settings/llm/test", json=body)
    assert response.status_code == 403 and response.json()["reason"] == "policy_disabled"
    assert server.requests == []


def test_environment_wins_over_the_config_file(tmp_path, monkeypatch):
    path = tmp_path / "wscan.yaml"
    path.write_text("llm:\n  send_policy: external_explicit\n", encoding="utf-8")
    monkeypatch.delenv(ENV, raising=False)
    assert main._load_config(path)["llm_send_policy"] == "external_explicit"
    monkeypatch.setenv(ENV, "local_only")
    assert main._load_config(path)["llm_send_policy"] == "local_only"


@pytest.mark.parametrize("value,warned", [("invalid-value", True), ("disabled", False)])
def test_startup_warns_about_an_invalid_value(monkeypatch, capsys, value, warned):
    monkeypatch.setenv(ENV, value)
    monkeypatch.setattr(sys, "argv", ["main.py", "serve"])
    monkeypatch.setattr(main, "_dispatch", lambda args: None)
    main.main()
    assert (ENV in capsys.readouterr().err) == warned


def test_serve_reports_the_override_and_both_screens_show_it_read_only(tmp_path, monkeypatch):
    require_browser()
    captured = _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv(ENV, "disabled")
    main._CFG.update(main._load_config(main._CONFIG_PATH))

    async def run():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client:
            defaults = (await client.get("/api/config/defaults")).json()
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                page = await browser.new_page()
                await page.goto(f"{client.base_url}/app#/setup", wait_until="domcontentloaded")
                control = page.locator("#cfgLlmSendPolicy[data-env-locked]")
                await control.wait_for(state="attached")
                shown = (await control.input_value(), await control.is_disabled())
                await browser.close()
            async with asyncio.timeout(20):
                started = await client.post("/api/v1/scan", json={"config": {
                    "url": TARGET, "llm_send_policy": "external_explicit", "allow_external_llm": True}})
                while not captured:
                    await asyncio.sleep(0.05)
            return defaults, shown, started.json()

    defaults, shown, started = asyncio.run(run())
    assert defaults["env_locked"]["llm_send_policy"] == {"env": ENV, "value": "disabled"}
    assert shown == ("disabled", True)
    assert started["overridden"] == [{"key": "llm_send_policy", "env": ENV, "value": "disabled"}]
    assert llm_privacy.build_policy(captured[0]["llm_send_policy"], True).send_policy == "disabled"


def test_scheduled_and_batch_runs_use_the_same_gate(monkeypatch):
    # 定期実行と batch は要求の値を持たず、_llm_policy_kwargs の値を同じ判定へ渡す。
    monkeypatch.setenv(ENV, "disabled")
    kwargs = main._llm_policy_kwargs({})
    policy = llm_privacy.build_policy(kwargs["llm_send_policy"], kwargs["allow_external_llm"],
                                      kwargs["allowed_llm_endpoints"])
    decision = llm_privacy.evaluate_egress_policy(policy, provider="ollama", endpoint="http://127.0.0.1:9/")
    assert (decision.allowed, decision.reason) == (False, "policy_disabled")
    assert json.dumps(policy.to_dict())
