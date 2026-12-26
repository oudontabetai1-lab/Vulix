"""保存、競合、取込、秘密の非公開。検査 API の入口は既存の保護を通す。"""

from fastapi.testclient import TestClient
import pytest

import main
import wscan.monitor as monitor_mod
from wscan.monitor import MonitorServer
from tests.test_test_values import rule


URL = "/api/v1/settings/test-values"


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    result = MonitorServer(port=0)
    result.server_configured = {}
    return result


def test_settings_revision_reset_import_export_and_audit(server):
    with TestClient(server.app, base_url="http://127.0.0.1") as client:
        initial = client.get(URL).json()
        assert initial["config"]["revision"] == 0
        cfg = {"revision": 0, "defaults": {"fallback": "sample-private-text"},
               "rules": [rule()], "profiles": [{"id": "p", "name": "Profile"}]}
        saved = client.put(URL, json=cfg)
        assert saved.status_code == 200
        assert client.put(URL, json=cfg).status_code == 409
        exported = client.get(URL + "/export").json()
        assert exported["revision"] == 1 and exported["defaults"] == cfg["defaults"]
        preview = client.post(URL + "/import", json={"config": exported}).json()
        assert preview["valid"] and not any(preview["changed"].values())
        assert client.get(URL).json()["config"]["revision"] == 1
        assert client.post(URL + "/import", json={"config": exported, "revision": 1, "confirm": True}).status_code == 200
        reset = client.post(URL + "/reset", json={"revision": 2}).json()["config"]
        assert reset["defaults"] == {} and reset["rules"] and reset["profiles"]
        assert reset["revision"] == 3
    audit = monitor_mod.OUTPUT_BASE / "management_audit.jsonl"
    assert audit.exists() and "sample-private-text" not in audit.read_text()
    assert server._load_settings()["test_values"]["revision"] == 3
    assert server._settings_path().stat().st_mode & 0o777 == 0o600


def test_validation_preview_unknown_and_env_never_returns_secret(server, monkeypatch):
    monkeypatch.setenv("WSCAN_TV_FIXTURE", "dummy-secret-value")
    cfg = {"revision": 0, "rules": [rule(value="bad", match={"field": {"mode": "regex", "value": "(a|aa)+$"}})]}
    with TestClient(server.app, base_url="http://127.0.0.1") as client:
        assert client.put(URL, json=cfg).status_code == 400
        cfg["rules"] = [{**rule(), "value": {"generator": "env", "name": "WSCAN_TV_FIXTURE"}}]
        assert client.put(URL, json=cfg).status_code == 200
        preview = client.post(URL + "/preview", json={"context": {"url": "http://127.0.0.1/", "field": "q"}})
        assert preview.status_code == 200 and preview.json()["value"] == "環境変数"
        assert "dummy-secret-value" not in preview.text + client.get(URL + "/export").text
        assert client.post(URL + "/reset", json={"revision": 1, "kind": "control.nosql"}).status_code == 400
        assert client.put(URL, json={"revision": 1, "rules": [rule(match={"field": {"mode": "exact", "value": "password"}})]}).status_code == 400


def test_existing_auth_csrf_and_serve_only_guards(server):
    server.auth_token = "fixture-token"
    with TestClient(server.app, base_url="http://127.0.0.1") as client:
        assert client.get(URL).status_code == 401
        headers = {"Authorization": "Bearer fixture-token"}
        assert client.get(URL, headers=headers).status_code == 200
        response = client.put(URL, headers={**headers, "Origin": "http://different.test"}, json={"revision": 0})
        assert response.status_code == 403
        server.server_configured = None
        assert client.get(URL, headers=headers).status_code == 409


def test_yaml_request_saved_precedence_and_cli_mapping(server, monkeypatch):
    server._update_settings(lambda saved: saved.update(test_values={"defaults": {"fallback": "saved"}}))
    monkeypatch.setattr(main, "_CFG", {})
    assert main._test_values_for_scan({}, server)["defaults"]["fallback"] == "saved"
    monkeypatch.setattr(main, "_CFG", {"test_values": {"defaults": {"fallback": "yaml"}}})
    assert main._test_values_for_scan({}, server)["defaults"]["fallback"] == "yaml"
    assert main._test_values_for_scan({"test_values": {}}, server)["defaults"] == {}
    from wscan.settings_schema import engine_args_from_args, engine_args_from_request
    from types import SimpleNamespace
    args = engine_args_from_args(SimpleNamespace(test_value=["q=CLI"], test_value_profile="p"), {})
    assert args["test_value"] == ["q=CLI"] and args["test_value_profile"] == "p"
    args = engine_args_from_request({"test_value": {"q": "API"}, "test_value_profile": "p"}, {})
    assert args["test_value"] == {"q": "API"} and args["test_value_profile"] == "p"
