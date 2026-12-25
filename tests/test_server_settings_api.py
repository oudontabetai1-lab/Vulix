"""画面から保存するサーバー設定（解決・固定と緩和・API・効くタイミング）。通信はしない。"""
import asyncio
import json
import time

import pytest
from fastapi.testclient import TestClient

import main
import wscan.monitor as monitor_mod
from tests.test_scan_engine_arguments import _isolate, _serve, _until
from wscan import server_settings as rules
from wscan.engine import ScanEngine, _component_intel_config
from wscan.monitor import MonitorServer, target_in_scope

URL = "/api/v1/settings/server"
NVD = "https://services.nvd.nist.gov"
OTHER = "http://127.0.0.1:9"
TARGET = "http://127.0.0.1:9/"  # 検査を始める対象は loopback だけ


@pytest.fixture
def monitor(tmp_path, monkeypatch):
    for key in rules.SETTINGS:
        if name := rules._env_name(key):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    server = MonitorServer(port=0)
    server.server_configured = {}  # serve と同じ（設定ファイルの指定なし）
    return server


def _client(monitor):
    return TestClient(monitor.app, base_url="http://127.0.0.1")


def _items(client):
    return {item["key"]: item for item in client.get(URL).json()["settings"]}


def test_bundled_config_and_no_saved_value_change_nothing(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    configured = rules.file_values(main._CFG, _component_intel_config())
    assert configured == {}
    assert rules.engine_overrides(configured, {}, {}) == ({}, [])
    assert rules.engine_overrides(configured, {"WSCAN_NVD_API_KEY": "dummy-env-key"}, {}) == ({}, [])
    assert rules.values(configured, {}, {}) == {
        key: setting.builtin for key, setting in rules.SETTINGS.items() if setting.kind != "secret"}


@pytest.mark.parametrize("key,configured,env,saved,expected,source,mode", [
    # 指定なしは画面の値
    ("allowed_target_hosts", {}, {}, ["a.example"], ["a.example"], "saved", "free"),
    ("trust_proxy", {}, {}, True, True, "saved", "free"),
    ("scan_timeout_minutes", {}, {}, 30, 30, "saved", "free"),
    ("component_intel.timeout", {}, {}, 20, 20, "saved", "free"),
    ("mfa_code_length", {}, {}, 8, 8, "saved", "free"),
    # 指定された制限は、厳しくする方向だけ
    ("allowed_target_hosts", {"allowed_target_hosts": ["a.example"]}, {}, ["s.a.example"], ["s.a.example"], "saved", "tighten"),
    ("allowed_target_hosts", {"allowed_target_hosts": ["a.example"]}, {}, ["b.example"], ["a.example"], "yaml", "tighten"),
    ("allowed_target_hosts", {"allowed_target_hosts": ["a.example"]}, {}, [], ["a.example"], "yaml", "tighten"),
    ("denied_target_hosts", {}, {"WSCAN_DENIED_HOSTS": "a.example"}, ["b.example"], ["a.example", "b.example"], "saved", "tighten"),
    ("denied_target_hosts", {}, {"WSCAN_DENIED_HOSTS": "a.example"}, [], ["a.example"], "env", "tighten"),
    ("allowed_ws_origins", {"allowed_ws_origins": ["https://a.example"]}, {}, ["https://b.example"], ["https://a.example"], "yaml", "tighten"),
    ("scan_timeout_minutes", {}, {"WSCAN_SCAN_TIMEOUT_MIN": "30"}, 10, 10, "saved", "tighten"),
    ("scan_timeout_minutes", {}, {"WSCAN_SCAN_TIMEOUT_MIN": "30"}, 0, 30, "env", "tighten"),
    ("scan_timeout_minutes", {}, {"WSCAN_SCAN_TIMEOUT_MIN": "30"}, 60, 30, "env", "tighten"),
    # trust_proxy: 環境変数は true でも false に下げられ、false は固定。設定ファイルは固定しない
    ("trust_proxy", {}, {"WSCAN_TRUST_PROXY": "1"}, False, False, "saved", "tighten"),
    ("trust_proxy", {}, {"WSCAN_TRUST_PROXY": "false"}, True, False, "env", "readonly"),
    ("trust_proxy", {"trust_proxy": True}, {}, False, False, "saved", "free"),
    # 制限でない指定は固定
    ("component_intel.nvd_base_url", {"component_intel.nvd_base_url": OTHER}, {}, NVD, OTHER, "yaml", "readonly"),
    ("mfa_code_length", {}, {"WSCAN_MFA_CODE_LENGTH": "8"}, 7, 8, "env", "readonly"),
    # 環境変数は設定ファイルより強く、空・空白は指定なし
    ("allowed_target_hosts", {"allowed_target_hosts": ["y.example"]}, {"WSCAN_ALLOWED_HOSTS": "e.example"}, None, ["e.example"], "env", "tighten"),
    ("allowed_target_hosts", {"allowed_target_hosts": ["y.example"]}, {"WSCAN_ALLOWED_HOSTS": "  "}, None, ["y.example"], "yaml", "tighten"),
])
def test_resolution(key, configured, env, saved, expected, source, mode):
    state = rules.resolve(key, configured, env, {} if saved is None else {key: saved})
    assert (state["value"], state["source"], state["mode"]) == (expected, source, mode)


@pytest.mark.parametrize("key,raw", [
    ("allowed_target_hosts", None), ("allowed_target_hosts", "a.example"), ("allowed_target_hosts", [1]),
    ("allowed_target_hosts", ["http://a.example"]), ("allowed_ws_origins", ["*"]),
    ("trust_proxy", None), ("trust_proxy", "true"), ("trust_proxy", 1),
    ("scan_timeout_minutes", ""), ("scan_timeout_minutes", True), ("scan_timeout_minutes", -1),
    ("scan_timeout_minutes", float("nan")), ("mfa_code_length", 3), ("mfa_code_length", 6.5),
    ("mfa_email_page_size", "5"), ("component_intel.osv_base_url", ""), ("component_intel.osv_base_url", "   "),
    ("component_intel.osv_base_url", "ftp://a.example"), ("component_intel.osv_base_url", "https://u:dummy@a.example"),
    ("component_intel.osv_base_url", "https://a.example/?k=dummy"), ("mfa_code_regex", "("),
    ("mfa_code_regex", None), ("nvd_api_key", "dummy\nkey"), ("nvd_api_key", 1),
    ("scan_timeout_minutes", 10 ** 400), ("mfa_code_length", 10 ** 400), ("component_intel.timeout", 10 ** 400),
])
def test_rejected_shapes(key, raw):
    with pytest.raises(ValueError) as error:
        rules.parse(key, raw)
    assert "dummy" not in str(error.value)
    assert rules.load({key: raw}) == {}


def test_accepted_shapes_and_broken_file():
    assert rules.parse("allowed_target_hosts", [" a.example ", "", "  "]) == ["a.example"]
    assert rules.parse("nvd_api_key", "   ") == ""
    assert rules.parse("mfa_code_regex", "  ") == ""
    assert rules.parse("component_intel.osv_base_url", " http://127.0.0.1:9/x/ ") == "http://127.0.0.1:9/x"
    for broken in (None, "", [], 1, {"unknown": 1}):
        assert rules.load(broken) == {}


def test_api_saves_deletes_and_never_returns_the_key(monitor):
    with _client(monitor) as client:
        response = client.post(URL, json={"values": {
            "allowed_target_hosts": ["a.example"], "nvd_api_key": "dummy-nvd-key"}})
        assert response.status_code == 200, response.text
        assert monitor.allowed_target_hosts == ["a.example"]
        items = _items(client)
        assert items["allowed_target_hosts"]["source"] == "saved"
        assert items["nvd_api_key"]["set"] is True and "value" not in items["nvd_api_key"]
        assert "dummy-nvd-key" not in client.get(URL).text
        # 空欄は変更なし
        client.post(URL, json={"values": {"nvd_api_key": ""}})
        assert monitor.saved_server()["nvd_api_key"] == "dummy-nvd-key"
        assert client.delete(f"{URL}/nvd_api_key").status_code == 200
        assert not {"nvd_api_key", "nvd_api_key_destination"} & set(monitor.saved_server())
        assert client.delete(f"{URL}/unknown").status_code == 404


@pytest.mark.parametrize("body", [
    [], {}, {"values": None}, {"values": []}, {"values": {"unknown": 1}}, {"values": {"trust_proxy": None}},
    {"values": {"trust_proxy": "1"}}, {"values": {"scan_timeout_minutes": 10 ** 400}},
])
def test_api_rejects_bad_body(monitor, body):
    with _client(monitor) as client:
        assert client.post(URL, json=body).status_code == 400
    assert monitor.saved_server() == {}


def test_api_rejects_loosening_of_a_specified_limit(monitor, monkeypatch):
    monkeypatch.setenv("WSCAN_ALLOWED_HOSTS", "a.example")
    monitor.apply_server_settings()
    with _client(monitor) as client:
        response = client.post(URL, json={"values": {"allowed_target_hosts": ["b.example"]},
                                          "confirm": ["allowed_target_hosts"]})
        assert response.status_code == 409 and "緩める" in response.json()["error"]
        assert client.post(URL, json={"values": {"allowed_target_hosts": ["s.a.example"]}}).status_code == 200
    assert monitor.allowed_target_hosts == ["s.a.example"]


def test_check_reports_without_saving_and_api_save_warns(monitor):
    with _client(monitor) as client:
        checked = client.post(URL, json={"values": {"trust_proxy": True}, "check": True}).json()
        assert [w["key"] for w in checked["warnings"]] == ["trust_proxy"]
        assert monitor.saved_server() == {}
        saved = client.post(URL, json={"values": {"trust_proxy": True}}).json()
        assert [w["key"] for w in saved["warnings"]] == ["trust_proxy"] and monitor.trust_proxy is True
        assert "warnings" not in client.post(URL, json={"values": {"trust_proxy": False}}).json()


def test_warns_before_the_open_page_is_shut_out(monitor):
    monitor.bind_host = "127.0.0.1"
    monitor.allowed_ws_origins = []
    with TestClient(monitor.app, base_url="http://127.0.0.1") as client:
        client.post(URL, json={"values": {"allowed_ws_origins": ["http://screen.example"]}})
    with TestClient(monitor.app, base_url="http://screen.example") as client:
        headers = {"origin": "http://screen.example"}
        checked = client.post(URL, json={"values": {"allowed_ws_origins": []}, "check": True}, headers=headers)
        assert [w["key"] for w in checked.json()["warnings"]] == ["allowed_ws_origins_lockout"]
        assert "開き直すと接続できなくなります" in checked.json()["warnings"][0]["reason"]
        deleted = client.delete(f"{URL}/allowed_ws_origins?check=true", headers=headers)
        assert [w["key"] for w in deleted.json()["warnings"]] == ["allowed_ws_origins_lockout"]
    assert monitor.saved_server()["allowed_ws_origins"] == ["http://screen.example"]


def test_nvd_key_goes_only_to_its_destination(monitor, monkeypatch):
    url_key = "component_intel.nvd_base_url"
    with _client(monitor) as client:
        client.post(URL, json={"values": {"nvd_api_key": "dummy-saved-key"}})
        response = client.post(URL, json={"values": {url_key: OTHER}})
        assert response.status_code == 400 and "入力し直し" in response.json()["error"]
        client.post(URL, json={"values": {url_key: OTHER, "nvd_api_key": "dummy-new-key"}})
    saved = monitor.saved_server()
    assert rules.nvd_key({}, {}, saved) == ("dummy-new-key", "")
    # 後から設定ファイルが宛先を指定したら、保存したキーは送らない
    key, reason = rules.nvd_key({url_key: "https://mirror.example.invalid"}, {}, saved)
    assert key == "" and reason
    # 環境変数のキーは、画面で変えた宛先へは送らない
    env = {"WSCAN_NVD_API_KEY": "dummy-env-key"}
    key, reason = rules.nvd_key({}, env, {url_key: OTHER})
    assert key == "" and reason
    overrides, notices = rules.engine_overrides({}, env, {url_key: OTHER, "component_intel.nvd_enabled": True})
    assert overrides["component_intel_server"]["nvd_api_key"] == "" and notices[0]["key"] == "nvd_api_key"
    assert rules.nvd_key({url_key: OTHER}, env, {}) == ("dummy-env-key", "")


def test_engine_receives_saved_values_and_environment_wins(tmp_path, monkeypatch):
    for name in ("WSCAN_NVD_API_KEY", "WSCAN_MFA_CODE_LENGTH", "WSCAN_MFA_EMAIL_TIMEOUT"):
        monkeypatch.delenv(name, raising=False)
    overrides, _ = rules.engine_overrides({}, {}, {
        "component_intel.timeout": 20, "nvd_api_key": "dummy-saved-key", "nvd_api_key_destination": NVD,
        "mfa_code_length": 8, "mfa_email_timeout": 90,
    })
    engine = ScanEngine(url="http://127.0.0.1:9/", output_dir=str(tmp_path / "a"), **overrides)
    assert engine.component_intel["timeout"] == 20
    assert engine.component_intel["nvd_api_key"] == "dummy-saved-key"
    assert (engine._mfa_config.code_length, engine._mfa_config.email_timeout) == (8, 90.0)
    monkeypatch.setenv("WSCAN_MFA_CODE_LENGTH", "7")
    engine = ScanEngine(url="http://127.0.0.1:9/", output_dir=str(tmp_path / "b"), **overrides)
    assert engine._mfa_config.code_length == 7


def test_immediate_and_next_scan_match_behaviour(monitor):
    assert rules.SETTINGS["allowed_target_hosts"].effect == "next_start"
    assert rules.SETTINGS["scan_timeout_minutes"].effect == "next_scan"

    async def waiting():
        monitor.scan_request_event = asyncio.Event()

    monitor.scan_in_progress = True
    monitor.mark_scan_started()
    with _client(monitor) as client:
        client.post(URL, json={"values": {"allowed_target_hosts": ["a.example"], "scan_timeout_minutes": 1}})
        monitor._scan_started_at = time.time() - 120
        assert monitor.watchdog_check() is False  # 実行中の検査の制限は開始時のまま
        monitor.scan_in_progress = False
        client.portal.call(waiting)
        refused = client.post("/api/v1/scan", json={"config": {"url": "http://b.example/"}})
        assert refused.status_code >= 400
    monitor.scan_in_progress = True
    monitor.mark_scan_started()
    monitor._scan_started_at = time.time() - 120
    assert monitor.watchdog_check() is True


def test_serve_applies_saved_values_at_start_and_to_the_next_scan(tmp_path, monkeypatch):
    captured = _isolate(monkeypatch, tmp_path)
    (tmp_path / "wscan_settings.json").write_text(json.dumps({"server": {"mfa_code_length": 8}}))

    async def scenario():
        async with _serve(monkeypatch) as client:
            items = {i["key"]: i for i in (await client.get(URL)).json()["settings"]}
            assert items["mfa_code_length"]["value"] == 8
            await client.post(URL, json={"values": {"component_intel.timeout": 20}})
            async with asyncio.timeout(20):
                while not captured:
                    await client.post("/api/v1/scan", json={"config": {"url": TARGET}})
                    await asyncio.sleep(0.3)

    asyncio.run(scenario())
    assert captured[0]["component_intel_server"] == {"timeout": 20}
    assert captured[0]["mfa_defaults"] == {"WSCAN_MFA_CODE_LENGTH": "8"}


def test_config_url_credentials_are_not_returned(monitor):
    url_key = "component_intel.osv_base_url"
    monitor.server_configured = {url_key: "https://user:dummy-secret@mirror.example.invalid/osv"}
    with _client(monitor) as client:
        response = client.get(URL)
        assert "dummy-secret" not in response.text
        assert "mirror.example.invalid/osv" in _items(client)[url_key]["value"]


def test_api_requires_authentication_and_the_same_origin(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    with _client(MonitorServer(port=0, auth_token="dummy-token")) as client:
        assert client.get(URL).status_code == 401
        assert client.post(URL, json={"values": {"trust_proxy": True}}).status_code == 401
        assert client.delete(f"{URL}/trust_proxy").status_code == 401
        headers = {"authorization": "Bearer dummy-token", "origin": "http://foreign.example"}
        assert client.post(URL, json={"values": {}}, headers=headers).status_code == 403


def _write_saved(tmp_path, server_value):
    (tmp_path / "wscan_settings.json").write_text(json.dumps({"server": server_value}), encoding="utf-8")


def test_unreadable_lists_keep_the_readable_entries():
    assert rules.load({
        "denied_target_hosts": ["blocked.example", "http://typo/"], "allowed_ws_origins": ["http://a.example", 3],
        "allowed_target_hosts": ["127.0.0.1:80"],
    }) == {"denied_target_hosts": ["blocked.example"], "allowed_ws_origins": ["http://a.example"]}


@pytest.mark.parametrize("saved, broken", [
    ({"denied_target_hosts": ["blocked.example", "http://typo/"]}, ["denied_target_hosts"]),
    ({"denied_target_hosts": "blocked.example"}, ["denied_target_hosts"]),
    ({"allowed_target_hosts": ["127.0.0.1:80"]}, ["allowed_target_hosts"]),
    ({"scan_timeout_minutes": "30"}, ["scan_timeout_minutes"]),
    ([], list(rules.RESTRICTIONS)),
    (None, list(rules.RESTRICTIONS)),
])
def test_unreadable_restriction_blocks_every_start_until_saved_again_or_deleted(monitor, tmp_path, saved, broken):
    _write_saved(tmp_path, saved)
    monitor.apply_server_settings()
    monitor.add_schedule(TARGET, [], 1, 1)

    async def arm():
        monitor.scan_request_event = asyncio.Event()

    with _client(monitor) as client:
        client.portal.call(arm)
        refused = client.post("/api/v1/scan", json={"config": {"url": TARGET}})
        assert refused.status_code == 403 and "保存し直すか" in refused.json()["error"]
        with client.websocket_connect("/ws") as ws:
            ws.send_json({"action": "start_scan", "config": {"url": TARGET}})
            while (event := ws.receive_json())["type"] != "scan_rejected":
                pass
        assert event["data"]["reason_code"] == "saved_settings_unreadable"
        assert monitor.trigger_due_schedules() is None
        assert monitor.list_schedules()[0]["last_run"] == 0 and not monitor.scan_request_event.is_set()

        assert [n["key"] for n in client.get(URL).json()["notices"]] == ["blocked"]
        items = _items(client)
        assert all(items[key]["unreadable"] and items[key]["saved"] for key in broken)
        # 他の項目を保存しても解けない
        assert client.post(URL, json={"values": {"mfa_code_length": 8}}).status_code == 200
        assert monitor.saved_settings_error()
        first, *rest = broken
        assert client.post(URL, json={"values": {first: items[first]["value"]}}).status_code == 200
        for key in rest:
            assert monitor.saved_settings_error()
            assert client.delete(f"{URL}/{key}").status_code == 200
        assert monitor.saved_settings_error() == "" and client.get(URL).json()["notices"] == []
        assert monitor.trigger_due_schedules()


def test_other_unreadable_values_are_named_without_their_values(monitor, tmp_path):
    _write_saved(tmp_path, {"mfa_code_length": "dummy-bad-value", "allowed_ws_origins": ["dummy-bad-origin"]})
    monitor.apply_server_settings()
    with _client(monitor) as client:
        body = client.get(URL).json()
        assert {n["key"] for n in body["notices"]} == {"mfa_code_length", "allowed_ws_origins"}
        assert "dummy-bad" not in client.get(URL).text
    assert monitor.saved_settings_error() == ""


@pytest.mark.parametrize("content", ['{"server": {"denied', "[1]", "[]", "null"])
def test_broken_file_is_reported_while_the_backup_remains(monitor, tmp_path, content):
    (tmp_path / "wscan_settings.json").write_text(content, encoding="utf-8")
    with _client(monitor) as client:
        for _ in range(2):
            notices = client.get(URL).json()["notices"]
            assert [n["key"] for n in notices] == ["corrupt"] and "保存した制限も失われています" in notices[0]["reason"]
        assert monitor.saved_settings_error() == ""
        (tmp_path / "wscan_settings.json.corrupt").unlink()
        assert client.get(URL).json()["notices"] == []


def test_ipv6_hosts_are_saved_in_the_matching_form(monitor):
    with _client(monitor) as client:
        response = client.post(URL, json={"values": {"denied_target_hosts": ["[::1]", "0:0:0:0:0:0:0:2"]}})
        assert response.status_code == 200, response.text
    assert monitor.denied_target_hosts == ["::1", "::2"]
    assert not target_in_scope("http://[::1]:9/", [], monitor.denied_target_hosts)
    assert rules.load({"denied_target_hosts": ["[::1]"]}) == {"denied_target_hosts": ["::1"]}
    for bad in ("[::1", "::1]:9", "fe80::1%lo0", "[example]"):
        with pytest.raises(ValueError):
            rules.parse("denied_target_hosts", [bad])


@pytest.mark.parametrize("entry, urls", [
    ("::1", ["http://[0:0:0:0:0:0:0:1]:9/", "http://[::0001]/"]),
    ("0:0:0:0:0:0:0:1", ["http://[::1]/"]),
    ("[::1]", ["http://[::1]/"]),
    ("127.0.0.1", ["http://[::ffff:127.0.0.1]:9/", "http://127.1/", "http://2130706433/", "http://0x7f000001/",
                   "http://0177.0.0.1/", "http://127.0.0.%31/", "http://\uff11\uff12\uff17.0.0.1/"]),
    ("::1", ["http://[::1%25lo0]/"]),
    ("internal.example", ["http://internal%2Eexample/", "http://internal\u3002example/",
                          "http://in\u00adternal.example/", "http://in\u200bternal.example/"]),
    ("xn--wgv71a.example", ["http://\u65e5\u672c.example/"]),
    ("\u65e5\u672c.example", ["http://xn--wgv71a.example/"]),
])
def test_scope_matching_ignores_how_an_address_is_written(entry, urls):
    for url in urls:
        assert not target_in_scope(url, [], [entry]), url
        assert target_in_scope(url, [entry], []), url


@pytest.mark.parametrize("url", [
    "http://127.0.0.1%20.other.example/", "http://other.example%2F.allowed.example/",
    "http://999.999.999.999/", "http://[::1%25lo0]x/",
])
def test_scope_refuses_hosts_a_browser_cannot_open(url):
    assert not target_in_scope(url, ["127.0.0.1", "allowed.example"], [])


@pytest.mark.parametrize("url", ["http://127.0.0.1\\@allowed.example/", "http://allowed.example\\@127.0.0.1/"])
def test_scope_refuses_a_backslash_that_clients_read_differently(url):
    for allowed, denied in ((["allowed.example"], []), (["127.0.0.1"], []), ([], ["127.0.0.1"])):
        assert not target_in_scope(url, allowed, denied)
    assert target_in_scope("http://allowed.example/?q=\\", ["allowed.example"], [])


def test_settings_api_is_only_for_serve(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    with _client(MonitorServer(port=0)) as client:  # scan / agent のダッシュボード
        for response in (client.get(URL), client.post(URL, json={"values": {"trust_proxy": True}}),
                         client.delete(f"{URL}/trust_proxy")):
            assert response.status_code == 409 and "serve" in response.json()["error"]
    assert not (tmp_path / "wscan_settings.json").exists()


def test_serve_names_the_saved_values_in_use_and_the_unreadable_ones(tmp_path, monkeypatch, capsys):
    _isolate(monkeypatch, tmp_path)
    _write_saved(tmp_path, {"mfa_code_length": 8, "trust_proxy": False,
                            "component_intel.timeout": "dummy-bad-value", "scan_timeout_minutes": 10 ** 400})

    async def scenario():
        async with _serve(monkeypatch) as client:
            assert (await client.post("/api/v1/scan", json={"config": {"url": TARGET}})).status_code == 403

    asyncio.run(scenario())
    out = capsys.readouterr().out.replace("\n", "")
    assert "画面の保存値が効いている項目: コードの桁数保存値を読めない項目: 照会のタイムアウト（秒）、検査の時間制限（分）" in out
    assert "検査を開始しません: 検査の時間制限（分）" in out and "dummy-bad-value" not in out


def test_schedule_waits_while_a_partly_readable_allow_list_blocks(monitor, tmp_path):
    """読める要素だけのスコープで「対象外」にして、次回へ送らない。"""
    _write_saved(tmp_path, {"allowed_target_hosts": ["localhost", "127.0.0.1:80"]})
    monitor.apply_server_settings()
    added = monitor.add_schedule(TARGET, [], 1, 1)
    monitor.scan_request_event = asyncio.Event()
    assert monitor.trigger_due_schedules() is None
    assert monitor.list_schedules() == [added]


@pytest.mark.parametrize("denied", [[], ["blocked.example"]])
def test_backslash_is_refused_with_its_reason_at_every_entrance(monitor, denied):
    bad = TARGET + "a\\b"
    monitor.denied_target_hosts = denied

    def assert_reason(message, where):
        assert "\\" in message and "スコープ" not in message, (where, message)

    async def arm():
        monitor.scan_request_event = asyncio.Event()
        monitor.crawl_review_event = asyncio.Event()

    with _client(monitor) as client:
        client.portal.call(arm)
        for path, body in [
            ("/api/v1/scan", {"config": {"url": bad}}),
            ("/api/v1/scan", {"config": {"url": TARGET, "target_urls": [bad]}}),
            ("/api/v1/schedules", {"url": bad}),
            ("/api/v1/preflight", {"config": {"url": bad}}),
            ("/api/v1/manual-crawl/start", {"url": bad}),
            ("/api/v1/manual-crawl/import", {"urls": bad}),
            ("/api/v1/observation/config", {"target_urls": [bad]}),
        ]:
            res = client.post(path, json=body)
            assert res.status_code in (400, 403), (path, res.text)
            assert_reason(res.json()["error"], path)
        with client.websocket_connect("/ws") as ws:
            ws.send_json({"action": "start_scan", "config": {"url": bad}})
            while (event := ws.receive_json())["type"] != "scan_rejected":
                pass
        assert_reason(event["data"]["message"], "ws")
        review = json.dumps({"action": "crawl_review", "extra_urls": [bad, TARGET]})
        assert_reason(client.portal.call(monitor._handle_client_message, review, "ws") or "", "crawl_review")
        assert monitor.crawl_review_action["extra_urls"] == [TARGET]
        assert not monitor.scan_request_event.is_set() and monitor.list_schedules() == []


@pytest.mark.parametrize("url", [
    "http://127.0.0.1\u3000/", "http://127.0.0.1\u00a0/", "http:// 127.0.0.1/", "http://127.0.0.1%20/",
])
def test_a_space_inside_the_host_does_not_match_the_allow_list(url):
    assert not target_in_scope(url, ["127.0.0.1"], [])


@pytest.mark.parametrize("url", [
    " http://127.0.0.1:9 ", "\thttp://127.0.0.1\n", "http://127.0.0.1\u3000", " http://127.0.0.1/ ",
])
def test_padding_around_a_url_or_a_list_entry_is_ignored(url):
    assert target_in_scope(url, [" 127.0.0.1 "], [])
    assert not target_in_scope(url, [], [" 127.0.0.1\u3000"])
    assert target_in_scope(url, [], ["blocked.example"])
