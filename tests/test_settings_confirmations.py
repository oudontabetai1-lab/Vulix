"""危険な設定の確認: 判定（純粋関数）と REST / WebSocket の警告。"""
import asyncio
import json

import pytest
from fastapi.testclient import TestClient

import main
from tests.test_scan_engine_arguments import _isolate, _serve
from tests.ui_harness import require_browser
from wscan.monitor import MonitorServer
from wscan.settings_schema import (
    RISKY, engine_args_from_request, missing_confirmations, scan_risk_baseline, scan_risk_values,
)

EXTERNAL = "https://llm.example.invalid/v1"
_ABSENT = object()


def _keys(requested, baseline=None, confirm=()):
    base = scan_risk_baseline(baseline or {})
    return [w["key"] for w in missing_confirmations(requested, base, confirm)]


# (キー, 基準値, 要求の値, 警告するか)
TABLE = [
    ("allow_state_changing_probes", False, True, True),
    ("allow_state_changing_probes", True, True, False),
    ("auto_register", False, True, True),
    ("skip_registration", True, False, True),
    ("skip_registration", False, False, False),
    ("header_scope_enforce", True, False, True),
    ("header_scope_enforce", False, False, False),
    ("header_scope_enforce", False, True, False),
    ("tls_verify", True, False, True),
    ("tls_verify", False, False, False),
    ("allow_external_llm", False, True, True),
    ("llm_send_policy", "local_only", "external_explicit", True),
    ("llm_send_policy", "disabled", "local_only", True),
    ("llm_send_policy", "external_explicit", "local_only", False),
    ("llm_send_policy", "local_only", "unknown-value", False),  # engine が全送信を止める
    ("allowed_llm_endpoints", [], [EXTERNAL], False),  # 無制限から絞る
    ("allowed_llm_endpoints", [EXTERNAL], [], True),
    ("allowed_llm_endpoints", [EXTERNAL], [EXTERNAL], False),
    ("allowed_llm_endpoints", [EXTERNAL], ["https://other.example.invalid/v1"], True),
    ("ollama_url", "http://localhost:11434", "http://127.0.0.1:9999", False),
    ("ollama_url", "http://localhost:11434", EXTERNAL, True),
    ("webhook_url", "", "https://hook.example.invalid/x", True),
    ("webhook_url", "https://hook.example.invalid/x", "", False),
    ("retention_days", 30, 7, True),
    ("retention_days", 7, 30, False),
    ("retention_days", 7, 0, False),
    ("allowed_target_hosts", [], ["a.example"], False),  # 制限なしからは狭めるだけ
    ("allowed_target_hosts", ["a.example"], [], True),
    ("allowed_target_hosts", ["a.example"], ["sub.a.example"], False),
    ("allowed_target_hosts", ["a.example"], ["b.example"], True),
    ("denied_target_hosts", [], ["a.example"], False),
    ("denied_target_hosts", ["a.example"], ["A.example", "b.example"], False),
    ("denied_target_hosts", ["a.example"], [], True),
    ("allowed_ws_origins", [], ["https://a.example"], True),
    ("allowed_ws_origins", ["https://a.example"], [], False),
    ("trust_proxy", False, True, True),
    ("trust_proxy", True, False, False),
    ("scan_timeout_minutes", 0, 30, False),
    ("scan_timeout_minutes", 30, 0, True),
    ("scan_timeout_minutes", 30, 60, True),
    ("scan_timeout_minutes", 30, 10, False),
    ("assessment_memory", False, True, True),
    ("assessment_memory", True, False, False),
    ("component_intel.nvd_base_url", "https://services.nvd.nist.gov", EXTERNAL, True),
    ("component_intel.nvd_base_url", EXTERNAL, "https://services.nvd.nist.gov", False),  # 内蔵へ戻す
    ("component_intel.nvd_base_url", "https://services.nvd.nist.gov", "http://127.0.0.1:9", True),
    ("component_intel.nvd_base_url", "http://127.0.0.1:9", "http://127.0.0.1:9/", False),
    ("component_intel.nvd_enabled", False, True, True),
    ("llm_connection_destination", "", EXTERNAL, True),
    ("llm_connection_destination", EXTERNAL, EXTERNAL, False),
    ("llm_connection_destination", "", "http://127.0.0.1:11434", False),
    ("llm_connection_allow", ["POST /chat/completions"], ["POST /chat/completions", "GET /models"], True),
    ("llm_connection_allow", ["POST /chat/completions", "GET /models"], ["POST /chat/completions"], False),
    ("llm_connection_allow_private", False, True, True),
    ("llm_connection_allow_private", True, False, False),
    ("llm_connection_copy_secret", False, True, True),
    ("llm_connection_in_use", False, True, True),
    ("llm_unreadable_cleanup", False, True, True),
    ("llm_budget", {"tokens": 10}, {"tokens": 20}, True),
    ("llm_budget", {"tokens": 10, "cost_usd": 1.0}, {"tokens": 10}, True),
    ("llm_budget", {"tokens": 20}, {"tokens": 10, "cost_usd": 1.0}, False),
    ("llm_budget", {}, {"tokens": 10}, False),
    ("llm_budget", {"rpm": None, "tokens": 10}, {"rpm": 5, "tokens": 10}, False),
    ("llm_external_fallback", [], ["ext"], True),
    ("llm_external_fallback", ["ext"], [], False),
]


@pytest.mark.parametrize("key,old,new,warns", TABLE)
def test_only_the_more_dangerous_side_is_reported(key, old, new, warns):
    found = missing_confirmations({key: new}, {key: old})
    assert [w["key"] for w in found] == ([key] if warns else [])


def test_every_judged_key_is_covered_by_the_table():
    # LLM の URL は 4 項目とも同じ判定、保持の上限は 3 項目とも同じ判定。
    representative = {
        "openai_base_url": "ollama_url", "agent_ollama_url": "ollama_url",
        "hybrid_ollama_url": "ollama_url", "retention_max_scans": "retention_days",
        "retention_max_bytes": "retention_days",
        "component_intel.eol_base_url": "component_intel.nvd_base_url",
        "component_intel.osv_base_url": "component_intel.nvd_base_url",
    }
    covered = {row[0] for row in TABLE}
    assert {representative.get(key, key) for key in RISKY} <= covered


def test_confirmed_keys_are_not_reported_and_wrong_confirm_type_is_ignored():
    requested = {"tls_verify": False, "auto_register": True}
    baseline = {"tls_verify": True}
    assert missing_confirmations(requested, baseline, ["tls_verify", "auto_register"]) == []
    assert [w["key"] for w in missing_confirmations(requested, baseline, ["tls_verify"])] == ["auto_register"]
    for confirm in (None, "tls_verify,auto_register", True, {"tls_verify": True}, [None, 1]):
        assert len(missing_confirmations(requested, baseline, confirm)) == 2


def test_reason_does_not_contain_the_value():
    secret_url = "https://dummy-user:dummy-secret@hook.example.invalid/dummy-token"
    found = missing_confirmations({"webhook_url": secret_url}, {})
    assert found and "dummy" not in json.dumps(found, ensure_ascii=False)


@pytest.mark.parametrize("shape", [_ABSENT, None, "", "false", "true", 0, 1, True, False, []])
@pytest.mark.parametrize("key,engine_arg", [
    ("allow_state_changing_probes", "allow_state_changing_probes"),
    ("auto_register", "auto_register"),
    ("skip_registration", "skip_registration"),
    ("header_scope_enforce", "header_scope_enforce"),
    ("tls_verify", "tls_verify"),
])
def test_flag_is_judged_on_the_value_the_engine_receives(key, engine_arg, shape):
    """無し・null・空・型違いで、判定と engine の引数が食い違わないこと。"""
    from wscan.engine import _coerce_header_scope_enforce

    cfg = {"header_scope_enforce": True}
    request = {} if shape is _ABSENT else {key: shape}
    received = engine_args_from_request(request, cfg)[engine_arg]
    if key == "header_scope_enforce":
        received = _coerce_header_scope_enforce(received)
    base = scan_risk_baseline(cfg)
    dangerous = not received if key in ("skip_registration", "header_scope_enforce", "tls_verify") else received
    safe_baseline = not base[key] if key in ("skip_registration", "header_scope_enforce", "tls_verify") else base[key]
    reported = key in [w["key"] for w in missing_confirmations(scan_risk_values(request), base)]
    # 省略と null は「指定なし」。判定しない（従来の要求の応答を変えない）。
    expected = shape is not _ABSENT and shape is not None and bool(dangerous) and not safe_baseline
    assert reported == expected


@pytest.mark.parametrize("request_,expected", [
    ({}, []),
    ({"llm_send_policy": None, "allowed_llm_endpoints": None, "ollama_url": None}, []),
    ({"llm_send_policy": "", "ollama_url": "", "openai_base_url": ""}, []),
    ({"allow_external_llm": "true"}, []),  # 文字列は engine でも許可にならない
    ({"allow_external_llm": True}, ["allow_external_llm"]),
    ({"llm": "none", "openai_base_url": EXTERNAL}, []),  # この検査では使わない
    ({"llm": "openai_compatible", "openai_base_url": EXTERNAL}, ["openai_base_url"]),
    ({"hybrid_llm": "openai_compatible", "openai_base_url": EXTERNAL}, ["openai_base_url"]),
    ({"agent_ollama_url": EXTERNAL}, ["agent_ollama_url"]),
])
def test_llm_values(request_, expected):
    assert _keys(scan_risk_values(request_)) == expected


def test_environment_locked_item_is_not_asked(monkeypatch):
    monkeypatch.setenv("WSCAN_HEADER_SCOPE_ENFORCE", "true")
    assert scan_risk_values({"header_scope_enforce": False}) == {}


# ── REST / WebSocket ──

RISKY_CONFIG = {"url": "http://fixture.test/", "llm": "none", "allow_state_changing_probes": True,
                "cookie": "dummy-cookie-value"}


def _monitor():
    monitor = MonitorServer(port=0)
    monitor.risk_baseline = {"tls_verify": False}
    return monitor


def _client(monitor):
    return TestClient(monitor.app, base_url="http://127.0.0.1")


def _post_scan(monitor, body):
    async def waiting():
        monitor.scan_request_event = asyncio.Event()

    with _client(monitor) as client:
        client.portal.call(waiting)
        return client.post("/api/v1/scan", json=body)


@pytest.mark.parametrize("extra,warned", [
    ({}, True),
    ({"confirm": ["allow_state_changing_probes"]}, False),
    ({"confirm": "allow_state_changing_probes"}, True),
    ({"allow_state_changing_probes": False}, False),
])
def test_rest_accepts_and_reports(extra, warned):
    monitor = _monitor()
    response = _post_scan(monitor, {**RISKY_CONFIG, **extra})
    assert response.status_code == 200
    assert monitor.scan_request_data["url"] == "http://fixture.test/"
    assert "confirm" not in monitor.scan_request_data
    keys = [w["key"] for w in response.json().get("warnings", [])]
    assert keys == (["allow_state_changing_probes"] if warned else [])
    assert ("warnings" in response.json()) == warned
    assert "dummy-cookie-value" not in response.text


def test_check_endpoint_reports_without_starting():
    monitor = _monitor()
    with _client(monitor) as client:
        response = client.post("/api/v1/scan/check", json={"config": {**RISKY_CONFIG, "confirm": [
            "allow_state_changing_probes"]}})
        # 確認前の一覧なので、要求の confirm は見ない。
        assert [w["key"] for w in response.json()["warnings"]] == ["allow_state_changing_probes"]
        for body in ({}, {"config": None}, {"config": []}, []):
            assert client.post("/api/v1/scan/check", json=body).status_code == 400
    assert monitor.scan_request_data is None or "url" not in monitor.scan_request_data
    assert "dummy-cookie-value" not in response.text


@pytest.mark.parametrize("confirm,warned", [(None, True), (["allow_state_changing_probes"], False)])
def test_websocket_accepts_and_emits_warnings(confirm, warned):
    monitor = _monitor()
    frames = []

    class FakeClient:
        async def send_text(self, payload):
            frames.append(json.loads(payload))

    async def run():
        monitor.scan_request_event = asyncio.Event()
        monitor.clients.add(FakeClient())
        config = {**RISKY_CONFIG, **({"confirm": confirm} if confirm else {})}
        monitor._handle_client_message(json.dumps({"action": "start_scan", "config": config}))
        await asyncio.sleep(0.05)

    asyncio.run(run())
    assert monitor.scan_request_data["url"] == "http://fixture.test/"
    assert "confirm" not in monitor.scan_request_data
    sent = [f for f in frames if f.get("type") == "scan_warnings"]
    assert bool(sent) == warned
    assert "dummy-cookie-value" not in json.dumps(sent)


# ── 固定した LLM の制限は、要求から緩められない ──

ALLOWED = ["http://127.0.0.1:11434", "https://llm.example.invalid/v1"]


@pytest.mark.parametrize("server,extra,accepted", [
    ({"llm_send_policy": "disabled"}, {}, True),
    ({"llm_send_policy": "disabled"}, {"llm_send_policy": "disabled"}, True),
    ({"llm_send_policy": "disabled"}, {"llm_send_policy": ""}, True),  # engine は不明な値を全て止める
    ({"llm_send_policy": "disabled"}, {"llm_send_policy": "local_only"}, False),
    ({"llm_send_policy": "disabled"}, {"llm_send_policy": "external_explicit"}, False),
    ({"llm_send_policy": "disabled"}, {"llm_send_policy": None}, False),  # null は local_only になる
    ({"llm_send_policy": "typo"}, {"llm_send_policy": "local_only"}, False),
    ({"llm_send_policy": "local_only"}, {"llm_send_policy": "external_explicit"}, True),  # 確認の対象
    ({"allowed_llm_endpoints": ALLOWED}, {}, True),
    ({"allowed_llm_endpoints": ALLOWED}, {"allowed_llm_endpoints": ALLOWED}, True),
    ({"allowed_llm_endpoints": ALLOWED}, {"allowed_llm_endpoints": ["https://llm.example.invalid/v1/chat"]}, True),
    ({"allowed_llm_endpoints": ALLOWED}, {"allowed_llm_endpoints": "http://127.0.0.1:11434/api"}, True),
    ({"allowed_llm_endpoints": ALLOWED}, {"allowed_llm_endpoints": []}, False),
    ({"allowed_llm_endpoints": ALLOWED}, {"allowed_llm_endpoints": ""}, False),
    ({"allowed_llm_endpoints": ALLOWED}, {"allowed_llm_endpoints": None}, False),
    ({"allowed_llm_endpoints": ALLOWED}, {"allowed_llm_endpoints": 1}, False),
    ({"allowed_llm_endpoints": ALLOWED}, {"allowed_llm_endpoints": ALLOWED + ["https://other.example.invalid"]},
     False),
    ({"allowed_llm_endpoints": ALLOWED}, {"allowed_llm_endpoints": ["https://llm.example.invalid"]}, False),
    ({}, {"allowed_llm_endpoints": []}, True),
])
def test_pinned_llm_limits_cannot_be_loosened_by_a_request(monkeypatch, server, extra, accepted):
    monkeypatch.delenv("WSCAN_LLM_SEND_POLICY", raising=False)
    monitor = _monitor()
    monitor.risk_baseline = server
    config = {"url": "http://fixture.test/", **extra}
    with _client(monitor) as client:
        checked = client.post("/api/v1/scan/check", json={"config": config})
    started = _post_scan(monitor, config)
    assert (checked.status_code, started.status_code) == ((200, 200) if accepted else (403, 403))
    if not accepted:
        assert started.json()["reason_code"] == "llm_policy_locked" and checked.json()["error"]
        assert not monitor.scan_request_event.is_set()


def test_websocket_rejects_loosening_a_pinned_llm_limit(monkeypatch):
    monkeypatch.delenv("WSCAN_LLM_SEND_POLICY", raising=False)
    monitor = _monitor()
    monitor.risk_baseline = {"llm_send_policy": "disabled"}
    frames = []

    class FakeClient:
        async def send_text(self, payload):
            frames.append(json.loads(payload))

    async def run():
        monitor.scan_request_event = asyncio.Event()
        monitor.clients.add(FakeClient())
        monitor._handle_client_message(json.dumps({"action": "start_scan", "config": {
            "url": "http://fixture.test/", "llm_send_policy": "local_only"}}))
        await asyncio.sleep(0.05)
        return monitor.scan_request_event.is_set()

    assert asyncio.run(run()) is False
    assert [f["data"]["reason_code"] for f in frames if f.get("type") == "scan_rejected"] == ["llm_policy_locked"]


def _capture_auto_config(monkeypatch, server, llm_config, llm_cfg=None):
    """/api/auto-config が作る生成器を返す（LLM は呼ばない）。llm_cfg は検査の要求で書き換わった後の状態。"""
    import wscan.auto_config as auto_config

    seen = []

    async def generate(gen, description):
        seen.append(gen)
        return {}

    monkeypatch.setattr(auto_config, "generate_from_description", generate)
    monitor = _monitor()
    monitor.risk_baseline = server
    monitor.llm_cfg = dict(llm_cfg or server)
    with _client(monitor) as client:
        response = client.post("/api/auto-config",
                               json={"description": "dummy", "llm_config": llm_config})
    assert response.status_code == 200
    return seen[0]


@pytest.mark.parametrize("key,pinned,sent", [
    ("llm_send_policy", "disabled", "external_explicit"),
    ("llm_send_policy", "local_only", "external_explicit"),
    ("allow_external_llm", False, True),
    ("allowed_llm_endpoints", ALLOWED, [EXTERNAL]),
    ("allowed_llm_endpoints", ALLOWED, []),
])
def test_auto_config_takes_the_send_policy_from_the_server_only(monkeypatch, key, pinned, sent):
    from wscan import llm_privacy

    monkeypatch.delenv("WSCAN_LLM_SEND_POLICY", raising=False)
    # 本文の指定も、検査の要求で書き換わった llm_cfg も使わない。
    gen = _capture_auto_config(monkeypatch, {"provider": "ollama", key: pinned},
                               {"provider": "ollama", key: sent}, {"provider": "ollama", key: sent})
    attr = {"llm_send_policy": "send_policy", "allow_external_llm": "allow_external_llm",
            "allowed_llm_endpoints": "allowed_endpoints"}[key]
    value = getattr(llm_privacy.policy_from_pg(gen), attr)
    assert (list(value) if isinstance(pinned, list) else value) == pinned


def test_auto_config_takes_the_ollama_url_from_the_config_file(monkeypatch):
    gen = _capture_auto_config(monkeypatch, {"provider": "ollama", "ollama_url": "http://127.0.0.1:9"}, {},
                               {"provider": "ollama", "ollama_url": "http://127.0.0.1:10"})
    assert gen.ollama_url == "http://127.0.0.1:9"


def test_auto_config_takes_connections_from_the_server_only(monkeypatch):
    connection = {"id": "default", "provider": "openai_compatible", "base_url": EXTERNAL,
                  "api_key_env": "DUMMY_KEY_ENV"}
    sent = {key: [connection] for key in ("connections", "llm_connections")}
    sent.update(role_connections={"planner": "default"}, llm_fallback={"fallback_connections": ["default"]})
    monkeypatch.setenv("DUMMY_KEY_ENV", "dummy-key")
    gen = _capture_auto_config(monkeypatch, {"provider": "ollama"}, sent)
    assert gen.provider == "ollama" and not gen._connection_api_keys


@pytest.mark.parametrize("sent,keeps_key", [
    ("http://127.0.0.1:9/v1", True),
    ("http://127.0.0.1:9/v1/", True),
    ("http://127.0.0.1:10/v1", False),
])
def test_auto_config_sends_the_env_api_key_to_the_server_base_url_only(monkeypatch, sent, keeps_key):
    from wscan import llm_endpoint

    monkeypatch.setenv("WSCAN_LLM_API_KEY", "dummy-key")
    server = {"provider": "openai_compatible", "openai_base_url": "http://127.0.0.1:9/v1"}
    gen = _capture_auto_config(monkeypatch, server,
                               {"provider": "openai_compatible", "openai_base_url": sent})
    assert gen.openai_api_key == ("dummy-key" if keeps_key else llm_endpoint.NO_API_KEY)
    # 本文に指定が無くても、書き換わった llm_cfg の送信先は使わない。
    gen = _capture_auto_config(monkeypatch, server, {}, {**server, "openai_base_url": sent})
    assert gen.openai_base_url == "http://127.0.0.1:9/v1" and gen.openai_api_key == "dummy-key"


def test_screen_values_of_a_pinned_allowlist_are_accepted(tmp_path, monkeypatch):
    require_browser()
    captured = _isolate(monkeypatch, tmp_path)
    main._CFG["allowed_llm_endpoints"] = list(ALLOWED)

    async def run():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client:
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                page = await browser.new_page()
                await page.goto(f"{client.base_url}/app#/setup", wait_until="domcontentloaded")
                await page.locator("#cfgInputUrl").fill("http://fixture.test/")
                await page.locator("#setupStartScanBtn").click()
                async with asyncio.timeout(30):
                    while not captured:
                        await asyncio.sleep(0.05)
                await browser.close()

    asyncio.run(run())
    assert captured[0]["allowed_llm_endpoints"]


# ── サーバー側の保存（通知・保持） ──

@pytest.fixture
def saved_monitor(tmp_path, monkeypatch):
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    for name in ("WSCAN_RETENTION_DAYS", "WSCAN_RETENTION_MAX_SCANS", "WSCAN_RETENTION_MAX_BYTES",
                 "WSCAN_WS_QUEUE_LIMIT", "WSCAN_EVENT_HISTORY_LIMIT"):
        monkeypatch.delenv(name, raising=False)
    monitor = MonitorServer(port=0)
    with _client(monitor) as client:
        yield client, monitor


HOOK = "https://hook.example.invalid/dummy-token"


def test_webhook_save_is_checked_confirmed_and_deletable(saved_monitor):
    client, monitor = saved_monitor

    def post(**notifications):
        return client.post("/api/v1/settings", json={"notifications": notifications})

    check = client.post("/api/v1/settings", json={"check": True, "notifications": {"webhook_url": HOOK}})
    assert [w["key"] for w in check.json()["warnings"]] == ["webhook_url"]
    assert monitor._notify_settings()["webhook_url"] == "" and "dummy-token" not in check.text

    saved = post(webhook_url=HOOK)  # API は確認が無くても受け付けて警告する
    assert saved.status_code == 200 and saved.json()["warnings"] and "dummy-token" not in saved.text
    assert monitor._notify_settings()["webhook_url"] == HOOK
    for body in ({}, {"webhook_url": None}, {"webhook_url": HOOK}, {"enabled": False}):
        assert "warnings" not in post(**body).json()
    assert monitor._notify_settings()["webhook_url"] == HOOK  # 空欄の保存では消えない
    confirmed = client.post("/api/v1/settings", json={
        "confirm": ["webhook_url"], "notifications": {"webhook_url": HOOK + "-2"}})
    assert "warnings" not in confirmed.json()

    assert "warnings" not in post(webhook_url="").json()
    assert monitor._notify_settings()["webhook_url"] == ""


def test_retention_save_is_checked_and_warns_on_lower_limits(saved_monitor):
    client, monitor = saved_monitor

    def save(**body):
        return client.post("/api/v1/settings/retention", json=body)

    checked = save(check=True, retention={"retention_max_scans": 5})
    assert [w["key"] for w in checked.json()["warnings"]] == ["retention_max_scans"]
    assert monitor.retention_max_scans == 0
    assert save(retention={"retention_max_scans": 5}).json()["warnings"]
    assert monitor.retention_max_scans == 5
    for limit in (5, 10, 0):
        assert "warnings" not in save(retention={"retention_max_scans": limit}).json()


def test_retention_save_is_rejected_while_environment_sets_it(saved_monitor, monkeypatch):
    client, monitor = saved_monitor
    monkeypatch.setenv("WSCAN_RETENTION_DAYS", "30")
    for body in ({"retention": {"retention_max_scans": 5}}, {"check": True, "retention": {}}):
        response = client.post("/api/v1/settings/retention", json=body)
        assert response.status_code == 409 and "WSCAN_RETENTION_DAYS" in response.json()["error"]
    assert monitor.retention_max_scans == 0
    assert client.get("/api/v1/settings/retention").json()["env_locked"] == ["WSCAN_RETENTION_DAYS"]
