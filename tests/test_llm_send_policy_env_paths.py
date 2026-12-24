"""``WSCAN_LLM_SEND_POLICY`` が各送信経路で効くことを、模擬 LLM サーバーへの要求で確かめる。"""
import pytest
from fastapi.testclient import TestClient

import wscan.monitor as monitor_mod
from tests.test_llm_fallback import _mutate, _plan, ask, conn, make_pg, mock  # noqa: F401
from wscan import llm_privacy
from wscan.llm_agent_browser import _build_llm

ENV = llm_privacy.SEND_POLICY_ENV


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
