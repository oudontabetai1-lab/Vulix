"""設定の入口と宣言が一致し、片方にだけ足すと検査が落ちること。"""
import asyncio
import json

import pytest

from scripts import check_settings_parity as parity
from wscan.monitor import MonitorServer


@pytest.fixture(scope="module")
def surfaces():
    return parity.surfaces()


def test_every_setting_entry_is_declared(surfaces):
    assert parity.problems(surfaces) == []


@pytest.mark.parametrize("surface, added", [
    ("cli", "brand_new_option"), ("yaml", "scan.brand_new_key"), ("env", "WSCAN_BRAND_NEW"),
    ("engine", "brand_new_param"), ("request", "brand_new_request_key"),
])
def test_an_undeclared_entry_fails(surfaces, surface, added):
    changed = {**surfaces, surface: surfaces[surface] | {added}}
    assert any(added in problem for problem in parity.problems(changed))


@pytest.mark.parametrize("surface, removed", [
    ("cli", "depth"), ("yaml", "scan.depth"), ("env", "WSCAN_BEARER"), ("engine", "depth"),
])
def test_a_declaration_without_an_entry_fails(surfaces, surface, removed):
    changed = {**surfaces, surface: surfaces[surface] - {removed}}
    assert any(removed in problem for problem in parity.problems(changed))


def test_a_setting_without_a_screen_needs_a_reason(surfaces, monkeypatch):
    from wscan import settings_schema

    monkeypatch.delitem(settings_schema.NOT_ON_SCREEN, "host")
    assert any("host が画面に無い" in problem for problem in parity.problems(surfaces))


def test_readers_see_new_yaml_keys_and_environment_variables():
    loader = "def _load_config(raw):\n    s = raw.get('scan', {})\n    x = s.get('brand_new_key')\n"
    assert parity.loader_paths(loader, ("_load_config",)) == {"scan.brand_new_key"}
    assert parity.env_names(["import os\nos.environ.get('WSCAN_BRAND_NEW')\n"]) == {"WSCAN_BRAND_NEW"}


@pytest.mark.parametrize("path", ["websocket", "helper"])
def test_derived_display_keys_are_not_taken_into_a_scan_request(path):
    """表示用に返したキーは、送り返されても開始要求に含めない（engine まで通す確認は nightly）。"""
    async def submit():
        monitor = MonitorServer()
        config = {"url": "http://fixture.test/", "llm_effective_roles": ["x"], "llm_profile_warnings": ["y"]}
        if path == "helper":
            assert monitor.request_scan(config)
        else:
            monitor._handle_client_message(json.dumps({"action": "start_scan", "config": config}))
        return monitor.scan_request_data

    assert set(asyncio.run(submit())) == {"url"}
