"""serve の要求で指定できるパスと URL の制限の回帰。

run_serve() を通した確認は tests/test_serve_request_paths_run.py。
"""
from __future__ import annotations

import ast
import asyncio
import json
import os
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

import main
from wscan import monitor as monitor_mod
from wscan.monitor import MonitorServer
from wscan.request_paths import (
    REQUEST_PATH_FIELDS, RequestPathError, resolve_request_path,
)
from wscan.settings_schema import request_keys

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1:8765"
TARGET = "https://app.example.test/"
# 走査設定（REST / WebSocket の start_scan）で受けるパス項目。
SCAN_FIELDS = sorted(set(REQUEST_PATH_FIELDS) - {"output_path", "totp_qr", "api_spec", "accounts_file"})


@pytest.fixture(autouse=True)
def _workdir(monkeypatch, tmp_path):
    work = tmp_path / "work"
    (work / "output" / "uploads").mkdir(parents=True)
    monkeypatch.chdir(work)
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", work / "output")
    return work


def _resolve(field, value, **kwargs):
    return resolve_request_path(field, value, base=Path.cwd() / "output", **kwargs)


def _inside(field):
    """項目ごとの、受け付けられる指定。"""
    return {"dir": "output/run1", "json": "output/flows/a.json",
            "read": "output/uploads/a.json"}[REQUEST_PATH_FIELDS[field]]


@pytest.mark.parametrize("field", sorted(REQUEST_PATH_FIELDS))
def test_every_path_field_is_confined(field, tmp_path):
    outside = str(tmp_path / "elsewhere.json")
    for value in (outside, "elsewhere.json", "output/../elsewhere.json", "output", "~/a.json"):
        with pytest.raises(RequestPathError) as caught:
            _resolve(field, value)
        assert caught.value.field == field
        assert field in str(caught.value) and str(tmp_path) not in str(caught.value)
    assert _resolve(field, _inside(field)) == _inside(field)
    assert _resolve(field, str(Path.cwd() / _inside(field))) == _inside(field)
    assert _resolve(field, "") == ""


@pytest.mark.parametrize("value", [
    "$HOME/a.json", "output/%X%/a.json", "output/a\x00.json", "output/a\n.json", 5, ["output/a.json"],
    "output/../../a.json", "output/missing/../../a.json", "OUTPUT2/a.json",
    "output/wscan_settings.json", "output/WSCAN_Settings.JSON", "output/wscan_settings.json.",
    "output/wscan_settings.json.tmp", "output/wscan_settings.json.corrupt",
    "output/management_audit.jsonl", "output/context_chat/c.json", "output/Context_Chat/c.json",
])
def test_unsafe_spellings_and_server_files_are_rejected(value):
    for field in ("payloads_file", "output_path", "output_dir"):
        with pytest.raises(RequestPathError):
            _resolve(field, value)


@pytest.mark.parametrize("field, value", [
    ("output_path", "output/uploads/a.json"), ("output_dir", "output/uploads"),
    ("learning_file", "output/uploads/a.json"), ("output_path", "output/run1/report.html"),
    ("output_path", "output/run1/scan_config.json"), ("learning_file", "output/run1/evidence.json"),
    ("output_path", "output/uploads"),
])
def test_writes_cannot_replace_uploads_or_scan_artifacts(field, value):
    with pytest.raises(RequestPathError):
        _resolve(field, value)


def test_symlinks_are_resolved_before_the_check(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.json").write_text("{}", encoding="utf-8")
    out = Path.cwd() / "output"
    (out / "linkdir").symlink_to(outside, target_is_directory=True)
    (out / "file.json").symlink_to(outside / "secret.json")
    (out / "dangling.json").symlink_to(outside / "new.json")
    (out / "loop").symlink_to(out / "loop")
    (out / "settings.json").symlink_to(out / "wscan_settings.json")
    (out / "inner").symlink_to(out / "uploads", target_is_directory=True)
    for value in ("output/linkdir/secret.json", "output/linkdir/new.json", "output/file.json",
                  "output/dangling.json", "output/loop/a.json", "output/settings.json"):
        for field in ("payloads_file", "output_path"):
            with pytest.raises(RequestPathError):
                _resolve(field, value)
    # 中を指すリンクは、解決した先のパスとして扱う。
    assert _resolve("payloads_file", "output/inner/a.json") == "output/uploads/a.json"
    with pytest.raises(RequestPathError):
        _resolve("output_path", "output/inner/a.json")


def test_alias_of_a_server_file_is_rejected():
    """名前が違っても実体が同じなら拒否する（短縮名などの別名を想定）。"""
    out = Path.cwd() / "output"
    (out / "wscan_settings.json").write_text("{}", encoding="utf-8")
    os.link(out / "wscan_settings.json", out / "alias.json")
    with pytest.raises(RequestPathError):
        _resolve("payloads_file", "output/alias.json")


def test_operator_value_passes_only_unchanged():
    operator = {"tls_ca_cert": ("/etc/corp/ca.pem",)}
    assert _resolve("tls_ca_cert", "/etc/corp/ca.pem", operator=operator) == "/etc/corp/ca.pem"
    for field, value in [("tls_ca_cert", "/etc/corp/other.pem"), ("payloads_file", "/etc/corp/ca.pem")]:
        with pytest.raises(RequestPathError):
            _resolve(field, value, operator=operator)


def test_operator_paths_cover_yaml_and_env(monkeypatch):
    monkeypatch.setenv("WSCAN_MFA_TOTP_QR", "/srv/env-qr.png")
    paths = main._operator_paths({"mfa_totp_qr": "/srv/qr.png", "proxy_export_file": "/srv/p.har"})
    assert paths["totp_qr"] == paths["mfa_totp_qr"] == ("/srv/qr.png", "/srv/env-qr.png")
    assert paths["proxy_export"] == ("/srv/p.har",)


# ── 要求の受け口 ──────────────────────────────────────────────────


def _client(server):
    return TestClient(server.app, base_url=BASE)


@pytest.mark.parametrize("field", SCAN_FIELDS)
def test_scan_request_rejects_outside_paths(field, tmp_path):
    server = MonitorServer(port=0)
    config = {"url": TARGET, field: str(tmp_path / "x.json")}
    res = _client(server).post("/api/v1/scan", json={"config": config})
    assert res.status_code == 400 and res.json()["field"] == field
    assert str(tmp_path) not in res.text
    assert not server.scan_request_event.is_set()

    events = []

    async def over_websocket():
        server.emit = AsyncMock(side_effect=lambda kind, data: events.append((kind, data)))
        server._handle_client_message(json.dumps({"action": "start_scan", "config": config}))
        await asyncio.sleep(0)

    asyncio.run(over_websocket())
    assert events[0][0] == "scan_rejected" and field in events[0][1]["message"]
    assert not server.scan_request_event.is_set()


@pytest.mark.parametrize("path, body, field", [
    ("/api/v1/preflight", {"url": TARGET, "api_spec": "X"}, "api_spec"),
    ("/api/v1/preflight", {"url": TARGET, "accounts_file": "X"}, "accounts_file"),
    ("/api/v1/preflight", {"url": TARGET, "tls_ca_cert": "X"}, "tls_ca_cert"),
    ("/api/v1/manual-crawl/start", {"url": TARGET, "output_path": "X"}, "output_path"),
    ("/api/v1/manual-crawl/start", {"url": TARGET, "totp_qr": "X"}, "totp_qr"),
    ("/api/v1/manual-crawl/start", {"url": TARGET, "mfa_totp_qr": "X"}, "totp_qr"),
    ("/api/v1/manual-crawl/import", {"urls": TARGET, "output_path": "X"}, "output_path"),
])
def test_other_endpoints_reject_outside_paths(path, body, field, tmp_path):
    outside = tmp_path / "x.json"
    body = {k: (str(outside) if v == "X" else v) for k, v in body.items()}
    server = MonitorServer(port=0)
    res = _client(server).post(path, json=body)
    assert res.status_code == 400 and res.json()["field"] == field, res.text
    assert str(tmp_path) not in res.text
    assert not outside.exists()
    assert server.manual_crawl_session is None


def test_url_list_import_writes_inside_output_without_absolute_paths(tmp_path):
    client = _client(MonitorServer(port=0))
    res = client.post("/api/v1/manual-crawl/import", json={"urls": TARGET})
    assert res.status_code == 200
    assert res.json()["output_path"] == "output/flows/manual_crawl.json"
    assert Path("output/flows/manual_crawl.json").is_file()
    assert str(tmp_path) not in res.text
    # 保存先はスキャン履歴や成果物配信の対象にしない。
    assert client.get("/api/v1/scans").json()["scans"] == []
    assert client.get("/reports/flows/manual_crawl.json").status_code == 404


def test_upload_can_be_used_as_an_input():
    client = _client(MonitorServer(port=0))
    path = client.post("/api/v1/upload", files={"file": ("ids.json", b"{}")}).json()["path"]
    res = client.post("/api/v1/scan", json={"config": {"url": TARGET, "manual_crawl_file": path}})
    assert res.status_code == 200, res.text


def test_crawl_review_reports_a_rejected_file():
    server = MonitorServer(port=0)
    message = server._handle_client_message(json.dumps({
        "action": "crawl_review", "command": "recrawl", "manual_crawl_file": "../x.json",
        "flows": [{"name": "f", "steps": [{"action": "navigate", "url": "file:///x"}]}],
    }))
    assert "manual_crawl_file" in message
    assert server.crawl_review_action["manual_crawl_file"] == ""
    assert server.crawl_review_action["flows"] == []


@pytest.mark.parametrize("url", [
    "file:///x", "FILE:/x", " \x01file:///x", "fi\tle:///x", "view-source:file:///x",
    "data:text/html,a", "javascript:alert(1)", "chrome://version",
])
@pytest.mark.parametrize("key", ["url", "login_url", "target_urls", "access_urls", "flows"])
def test_requests_cannot_open_local_resources(url, key):
    value = {"url": url, "login_url": url, "target_urls": [url], "access_urls": url,
             "flows": [{"steps": [{"action": "navigate", "url": url}]}]}[key]
    config = {"url": TARGET, key: value}
    server = MonitorServer(port=0)
    assert _client(server).post("/api/v1/scan", json={"config": config}).status_code == 403
    assert not server.scan_request_event.is_set()


def test_local_resource_url_is_refused_by_schedules_and_preflight():
    client = _client(MonitorServer(port=0))
    for path in ("/api/v1/schedules", "/api/v1/preflight"):
        assert client.post(path, json={"url": "file:///x"}).status_code == 400, path
    for url in ("https://a.example/", "a.example", "localhost:3000/x", "127.0.0.1:80"):
        assert MonitorServer(port=0)._config_scope_error({"url": url}) is None, url



# ── URL 一覧・フローの形と navigate 先の検査 ──────────────────────

@pytest.mark.parametrize("step", [
    {"url": "file:///x"},                       # action 欠落（engine は navigate 扱い）
    {"action": "navigate", "url": "file:///x"},
    {"action": "goto", "url": "file:///x"},
])
def test_missing_action_or_goto_flow_step_cannot_open_local_resources(step):
    server = MonitorServer(port=0)
    config = {"url": TARGET, "flows": [{"name": "f", "steps": [step]}]}
    assert server._config_scope_error(config) is not None
    res = _client(server).post("/api/v1/scan", json={"config": config})
    assert res.status_code == 403
    assert not server.scan_request_event.is_set()

    events = []

    async def over_websocket():
        server.emit = AsyncMock(side_effect=lambda kind, data: events.append((kind, data)))
        server._handle_client_message(json.dumps({"action": "start_scan", "config": config}))
        await asyncio.sleep(0)

    asyncio.run(over_websocket())
    assert events and events[0][0] == "scan_rejected"
    assert not server.scan_request_event.is_set()


def test_allowed_hosts_block_missing_action_flow_step_out_of_scope():
    server = MonitorServer(port=0)
    server.allowed_target_hosts = ["example.com"]
    assert server._config_scope_error({
        "url": "http://example.com/",
        "flows": [{"name": "f", "steps": [{"url": "http://evil.com/"}]}],
    }) is not None
    assert server._config_scope_error({
        "url": "http://example.com/",
        "flows": [{"name": "f", "steps": [{"url": "http://example.com/next"}]}],
    }) is None
    res = _client(server).post("/api/v1/scan", json={"config": {
        "url": "http://example.com/",
        "flows": [{"name": "f", "steps": [{"url": "http://evil.com/"}]}],
    }})
    assert res.status_code == 403 and not server.scan_request_event.is_set()


@pytest.mark.parametrize("flow", [
    {"name": "f", "steps": [{"url": "file:///x"}]},
    {"name": "f", "steps": [{"action": "navigate", "url": "file:///x"}]},
])
def test_crawl_review_blocks_missing_action_local_flow(flow):
    server = MonitorServer(port=0)
    message = server._handle_client_message(json.dumps({
        "action": "crawl_review", "command": "continue", "flows": [flow],
    }))
    assert message and "flows" in message
    assert server.crawl_review_action["flows"] == []


def test_crawl_review_allowed_hosts_block_missing_action_flow_out_of_scope():
    server = MonitorServer(port=0)
    server.allowed_target_hosts = ["example.com"]
    message = server._handle_client_message(json.dumps({
        "action": "crawl_review", "command": "continue",
        "flows": [
            {"name": "bad", "steps": [{"url": "http://evil.com/"}]},
            {"name": "ok", "steps": [{"url": "http://example.com/p"}]},
        ],
    }))
    assert message
    assert [f["name"] for f in server.crawl_review_action["flows"]] == ["ok"]


def test_crawl_review_rejects_malformed_flow_shapes():
    server = MonitorServer(port=0)
    message = server._handle_client_message(json.dumps({
        "action": "crawl_review", "command": "continue",
        "flows": [
            {"name": "bad", "steps": [1]},
            {"name": "bad2", "steps": [{"url": {"x": 1}}]},
            {"name": "ok", "steps": [{"action": "navigate", "url": "http://example.com/"}]},
        ],
    }))
    assert message and "flows" in message
    assert [f["name"] for f in server.crawl_review_action["flows"]] == ["ok"]


def test_crawl_review_rejects_malformed_url_lists_and_non_http_extra_urls():
    server = MonitorServer(port=0)
    for bad in ({"http://example.com": 1}, [123], ["http://example.com", {"url": "x"}], 42):
        message = server._handle_client_message(json.dumps({
            "action": "crawl_review", "command": "continue", "extra_urls": bad,
        }))
        assert message and "extra_urls" in message
        assert server.crawl_review_action["extra_urls"] == []

    message = server._handle_client_message(json.dumps({
        "action": "crawl_review", "command": "continue",
        "extra_urls": ["http://example.com/a", "file:///x", "javascript:alert(1)",
                       "https://example.com/b", "ftp://example.com/c"],
    }))
    assert message and "extra_urls" in message
    assert server.crawl_review_action["extra_urls"] == [
        "http://example.com/a", "https://example.com/b",
    ]


@pytest.mark.parametrize("key", ["target_urls", "access_urls"])
def test_url_lists_reject_object_and_non_string_elements(key):
    server = MonitorServer(port=0)
    for bad in ({"http://evil.example/": 1}, [123], [{"url": "http://evil.example/"}], 7):
        err = server._config_scope_error({"url": TARGET, key: bad})
        assert err and key in err, (key, bad, err)
        res = _client(server).post("/api/v1/scan", json={"config": {"url": TARGET, key: bad}})
        assert res.status_code == 403 and key in res.json()["error"]
        assert not server.scan_request_event.is_set()


@pytest.mark.parametrize("key", ["target_urls", "access_urls"])
@pytest.mark.parametrize("value", [
    None, "", "https://a.example/\nhttps://b.example/",
    ["https://a.example/", ""], (), ["", "   "],
])
def test_url_lists_accept_none_string_and_string_arrays(key, value):
    server = MonitorServer(port=0)
    assert server._config_scope_error({"url": TARGET, key: value}) is None


def test_malformed_flow_shapes_are_rejected():
    server = MonitorServer(port=0)
    for flows in (
        {"steps": []},
        "not-a-list",
        [123],
        [{"name": "f", "steps": {"action": "navigate"}}],
        [{"name": "f", "steps": [1]}],
        [{"name": "f", "steps": [{"action": 5, "url": "http://a.example/"}]}],
        [{"name": "f", "steps": [{"action": "navigate", "url": {"x": 1}}]}],
        [{"name": "f", "steps": [{"url": ""}]}],
    ):
        err = server._config_scope_error({"url": TARGET, "flows": flows})
        assert err and "flows" in err, (flows, err)
        res = _client(server).post("/api/v1/scan", json={"config": {"url": TARGET, "flows": flows}})
        assert res.status_code == 403 and "flows" in res.json()["error"]


@pytest.mark.parametrize("path", ["/api/v1/preflight", "/api/v1/schedules"])
@pytest.mark.parametrize("key", ["target_urls", "access_urls"])
def test_preflight_and_schedules_reject_malformed_url_lists(path, key):
    client = _client(MonitorServer(port=0))
    for bad in ({"http://evil.example/": 1}, [123], [{"url": "http://evil.example/"}], 7):
        res = client.post(path, json={"url": TARGET, key: bad})
        assert res.status_code == 400, (path, key, bad, res.text)
        assert key in res.json()["error"]


def test_schedules_reject_non_string_url():
    client = _client(MonitorServer(port=0))
    for bad in ({"http://example.com/": 1}, 42, ["http://example.com/"]):
        res = client.post("/api/v1/schedules", json={"url": bad})
        assert res.status_code == 400, (bad, res.text)


@pytest.mark.parametrize("value", [
    None, "https://a.example/\nhttps://b.example/",
    ["https://a.example/", ""], (),
])
def test_preflight_accepts_valid_url_list_shapes(monkeypatch, value):
    async def fake_preflight(*args, **kwargs):
        captured["target_urls"] = kwargs.get("target_urls")
        captured["access_urls"] = kwargs.get("access_urls")
        return {"verdict": "pass", "checks": []}

    captured = {}
    monkeypatch.setattr("wscan.preflight.run_preflight", fake_preflight)
    client = _client(MonitorServer(port=0))
    for key in ("target_urls", "access_urls"):
        captured.clear()
        res = client.post("/api/v1/preflight", json={"url": TARGET, key: value})
        assert res.status_code == 200, res.text
        expected = [] if value is None else (
            ["https://a.example/", "https://b.example/"] if isinstance(value, str)
            else [u for u in value if u]
        )
        assert captured[key] == expected

# ── 棚卸し漏れの検出 ───────────────────────────────────────────────

# 要求から読むキーのうち、ファイルの読み書きに使わないもの。
# 新しいキーを読むようにしたら、パスなら REQUEST_PATH_FIELDS、そうでなければここへ足す。
NOT_PATH_KEYS = set("""
adaptive_payloads checkpoint logged_in_marker ollama_url payload_evolution payload_mutation
relogin_on_expiry sarif token_lifecycle_manager
_client_nonce access_urls accounts accounts_configured action actor agent_experience_memory
mfa_own_mailbox
agent_grounding_tools agent_jit_context agent_mode agent_model agent_ollama_url
agent_runtime_profile agent_vision alerts all allow_external_llm allow_state_changing_probes approved_reads
allowed_hours allowed_llm_endpoints assessment_id attached_items attack_plans auth_configured
auth_pass auth_user auto_register auto_spa_crawl bearer budget checks claude_model command config
confirmation_token cookie cookies coverage ctf_flag_pattern ctf_mode data depth description domain
edges edits enable_ai_analysis enable_community_payloads enable_component_intel
enable_llm_web_browsing enable_payload_learning enable_sitemap_crawl enable_tls_scan
enable_waf_detection enabled event exclude_fields exclude_urls execution_profile
exhausted_truncations exploration_only_profile extra_urls fast_mode findings findings_available
flows forbidden_hours from_assistance from_view gemini_model header header_refresh_cmd
header_refresh_interval header_scope_enforce headers headless host hybrid_llm hybrid_mode
hybrid_model hybrid_ollama_url interactive_crawl_review interactive_plan interval_hours item
item_id items kind lang llm llm_budget_cost_usd llm_budget_tokens llm_concurrency llm_config llm_connection llm_runtime llm_send_policy
llm_stream_timeout_seconds llm_timeout_seconds login_pass_field login_success_indicator login_url
login_user_field low_priv_cookies mailbox marker max_items max_total_chars method methods
mfa_email_account mfa_email_address mfa_email_imap_host mfa_email_imap_password
mfa_email_imap_port mfa_email_imap_ssl mfa_email_imap_user mfa_field mfa_selector
mfa_totp_algorithm mfa_totp_digits mfa_totp_period mfa_totp_secret mfa_totp_uri mfa_type
min_severity mode models no_monitor nodes notification_id notification_ids notifications
notify_complete observability older_than ollama_model ollama_url oob open_report openai_base_url
openai_model owner page_graph pages passive_observation password popup_header_intercept port
protocol provider proxy question reason reason_code report_lang request_delay request_stop
requested_profile_change retention role_models sasori_crawl sasori_required save_view_state
scan_id scan_mode selector skip_registration source_id spa_crawl ssl start_url state state_profile
status stream target_url target_urls terminal_outcome text timeout title tls_client_cert_password
tls_verify to_assistance to_view totp_algorithm totp_digits totp_period totp_secret totp_uri
traffic_entries truncation_counts url urls use_planner use_ssl username version view_id
visited_urls webhook_url
check confirm resume_scan_id test_value test_value_profile test_values
""".split())


def _request_keys(tree) -> set[str]:
    """``cfg.get("x")`` / ``body["x"]`` などで読んでいるキー。"""
    holders = {"cfg", "config", "body", "msg", "data"}
    keys = set()
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("get", "pop") and node.args):
            holder, key = node.func.value, node.args[0]
        elif isinstance(node, ast.Subscript):
            holder, key = node.value, node.slice
        else:
            continue
        if (isinstance(holder, ast.Name) and holder.id in holders
                and isinstance(key, ast.Constant) and isinstance(key.value, str)):
            keys.add(key.value)
    return keys


def test_every_request_key_is_classified():
    main_tree = ast.parse((ROOT / "main.py").read_text(encoding="utf-8"))
    scan = next(n for n in ast.walk(main_tree)
                if isinstance(n, ast.AsyncFunctionDef) and n.name == "run_one_scan")
    keys = _request_keys(scan) | request_keys()
    for name in ("monitor", "workspace_api", "assessment_memory_api", "advisor_api"):
        keys |= _request_keys(ast.parse((ROOT / "wscan" / f"{name}.py").read_text(encoding="utf-8")))
    assert {"output_dir", "output_path", "api_spec"} <= keys
    assert keys - set(REQUEST_PATH_FIELDS) - NOT_PATH_KEYS == set()
    assert not NOT_PATH_KEYS & set(REQUEST_PATH_FIELDS)
