"""``WSCAN_LLM_SEND_POLICY`` の値の解釈、画面・要求・設定ファイルより優先すること、表示と起動時警告。

送信経路ごとの確認は ``test_llm_send_policy_env_paths.py``。
"""
import asyncio
import json
import sys

import pytest

import main
from tests.test_scan_engine_arguments import TARGET, _isolate, _serve
from tests.ui_harness import require_browser
from wscan import llm_privacy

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
