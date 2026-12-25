"""秘密のヒントと /api/config/defaults の URL 伏字（ブラウザ・ネットワーク不要）。"""
import asyncio
import json
import random
from types import SimpleNamespace as NS

import pytest
from fastapi.testclient import TestClient

import main
from wscan.engine import ScanEngine
from wscan.monitor import MonitorServer
from wscan.passive_observation import ObservationConfig
from wscan.runtime_scope_guard import ScopePolicy, evaluate_scope
from wscan.url_normalize import normalize_proxy_server
from wscan.url_scope import (
    apply_url_masks, redact_config_url, redact_config_urls, restore_config_urls, restored_url_masks,
)
from wscan.workspace_api import _load_migration_source_config, _resolve_server_scope_policy
from wscan.workspace_exploration import build_exploration_preflight_summary
from wscan.settings_schema import form_defaults

_URL_CFG = {
    "proxy": "http://puser:Pr0xyPw9@proxy.test:8080",
    "login_url": "http://app.test/login?token=LoginTok99",
    "openai_base_url": "http://luser:LlmPw777@llm.test/v1",
    "target_urls": ["http://tuser:TgtPw555@app.test/", "http://app.test/b#access_token=FragTok1"],
    "access_urls": ["http://app.test/sso?client_secret=AccSec22"],
    "exclude_urls": ["http://xuser:ExcPw333@app.test/logout"],
    "allowed_llm_endpoints": ["http://euser:EndPw444@llm.test/v1"],
}
_URL_SECRETS = ("Pr0xyPw9", "LoginTok99", "LlmPw777", "TgtPw555", "FragTok1", "AccSec22",
                "ExcPw333", "EndPw444", "puser", "tuser")


def _monitor_with_defaults() -> MonitorServer:
    monitor = MonitorServer()
    monitor.default_scan_cfg = main._redact_secrets(form_defaults(_URL_CFG), placeholder="")
    return monitor


def _no_substring(secret: str, body: str) -> None:
    leaked = [secret[i:i + 3] for i in range(len(secret) - 2) if secret[i:i + 3] in body]
    assert not leaked, leaked


@pytest.mark.parametrize("password", ["Qz7!kW9#x", "Qz7!kW9#xJ4&vB2^", "Qz7!kW9#xJ4&vB2^Gq5*Yt8$Lm3@Hd6%Rf1+Nc0="])
def test_oob_password_hint_reveals_nothing(tmp_path, monkeypatch, password):
    assert len(password) in (9, 16, 40)
    monkeypatch.setenv("WSCAN_OOB_HOST", "mail.test")
    monkeypatch.setenv("WSCAN_OOB_PASSWORD", password)
    monitor = MonitorServer()
    monkeypatch.setattr(monitor, "_settings_path", lambda: tmp_path / "s.json")
    resp = TestClient(monitor.app).get("/api/v1/settings/oob")
    assert resp.json()["password_set"] is True
    _no_substring(password, resp.text)


def test_webhook_hint_shows_only_scheme_and_host(tmp_path, monkeypatch):
    token = "Xk9QzJ7vWm4Tb2"
    monitor = MonitorServer()
    monkeypatch.setattr(monitor, "_settings_path", lambda: tmp_path / "s.json")
    client = TestClient(monitor.app)
    client.post("/api/v1/settings", json={"notifications": {
        "webhook_url": f"https://u:{token}@hooks.example.com/services/{token}?sig={token}"}})
    resp = client.get("/api/v1/settings")
    assert resp.json()["notifications"]["webhook_hint"] == "https://hooks.example.com/…"
    _no_substring(token, resp.text)


def test_config_defaults_hide_url_credentials_and_keep_host_and_path():
    monitor = _monitor_with_defaults()
    resp = TestClient(monitor.app).get("/api/config/defaults")
    for secret in _URL_SECRETS:
        assert secret not in resp.text
    body = resp.json()
    assert body["proxy"] == "http://__redacted__@proxy.test:8080"
    assert body["login_url"] == "http://app.test/login?__redacted__"
    assert body["exclude_urls"] == "http://__redacted__@app.test/logout"
    # サーバー内の値は実値のまま。伏せた形を送り返すと実値に戻り、書き換えた値はそのまま。
    restored = restore_config_urls(body, monitor.default_scan_cfg)
    for key, value in _URL_CFG.items():
        expected = value if key in ("proxy", "login_url", "openai_base_url", "allowed_llm_endpoints") else "\n".join(value)
        assert restored[key] == expected, key
    edited = {"proxy": "http://other.test:8080", "login_url": "", "target_urls": [body["target_urls"].split("\n")[0], "http://new.test/"]}
    assert restore_config_urls(edited, monitor.default_scan_cfg) == {
        "proxy": "http://other.test:8080", "login_url": "",
        "target_urls": [_URL_CFG["target_urls"][0], "http://new.test/"],
    }


_PREVIEW_CFG = {
    "proxy": "socks5://puser:Pr0xyPw9@proxy.test:1080",
    "login_url": "http://app.test/login?token=LoginTok99&key=KeyVal777#access_token=FragTok1",
    "openai_base_url": "http://llm.test/v1?api_key=ApiKey123",
    "target_urls": "http://app.test/?sig=SigVal222\nftp://tuser:TgtPw555@app.test/",
    "url": "http://muser:MainPw66@app.test/",
}
_PREVIEW_SECRETS = ("Pr0xyPw9", "LoginTok99", "KeyVal777", "FragTok1", "ApiKey123", "SigVal222", "TgtPw555", "MainPw66")


@pytest.mark.parametrize("source_id", ["current_config", "scan:s1"])
def test_migration_preview_hides_url_credentials(monkeypatch, source_id):
    monitor = MonitorServer()
    monitor.default_scan_cfg = dict(_PREVIEW_CFG)
    monkeypatch.setattr(monitor, "_list_context_chat_scopes", lambda: [{"scan_id": "s1"}])
    monkeypatch.setattr("wscan.workspace_api._read_scan_stored_config", lambda _s, _i: dict(_PREVIEW_CFG))
    client = TestClient(monitor.app)
    resp = client.post("/api/v1/workspace/migration-preview", json={"source_id": source_id},
                       headers={"origin": "http://testserver"})
    assert resp.status_code == 200, resp.text
    for secret in _PREVIEW_SECRETS:
        assert secret not in resp.text
    assert "socks5://__redacted__@proxy.test:1080" in resp.text
    assert monitor.default_scan_cfg == _PREVIEW_CFG


def test_config_url_redaction_does_not_depend_on_scan_secret_registry():
    cfg = {"auth_user": "admin", "login_url": "http://admin.app.test/admin/login?token=LoginTok99"}
    monitor = MonitorServer()
    monitor.default_scan_cfg = dict(cfg)
    client = TestClient(monitor.app)
    main._register_scan_secret_values(cfg)
    try:
        during = client.get("/api/config/defaults").json()
    finally:
        main._clear_scan_secret_values()
    assert during["login_url"] == client.get("/api/config/defaults").json()["login_url"]
    assert during["login_url"].startswith("http://admin.app.test/admin/login?")
    assert restore_config_urls(during, cfg)["login_url"] == cfg["login_url"]


@pytest.mark.parametrize("path,body", [
    ("/api/v1/scan", lambda url: {"url": "http://app.test/", "login_url": url}),
    ("/api/v1/preflight", lambda url: {"url": "http://app.test/", "login_url": url}),
    ("/api/v1/settings/llm/test", lambda url: {"provider": "openai_compatible", "openai_base_url": url}),
    ("/api/v1/settings/llm/models", lambda url: {"provider": "openai_compatible", "openai_base_url": url}),
    ("/api/v1/manual-crawl/start", lambda url: {"url": "http://app.test/", "proxy": url}),
])
def test_edited_redacted_url_is_rejected(path, body):
    monitor = _monitor_with_defaults()
    client = TestClient(monitor.app)
    edited = client.get("/api/config/defaults").json()["login_url"] + "&page=2"
    resp = client.post(path, json=body(edited), headers={"origin": "http://testserver"})
    assert resp.status_code == 400, resp.text
    assert "__redacted__" in resp.json()["error"]
    assert not monitor.scan_request_event.is_set()


@pytest.mark.parametrize("real", [
    "puser:DummyPw@login.test/login",
    "http://puser:Dummy/Pw@login.test/login",
    "http://puser:12,Dummy@login.test/login",
    "aa,Dummy,puser@login.test/login",
])
def test_scope_error_never_echoes_restored_url(real):
    monitor = MonitorServer()
    monitor.allowed_target_hosts = ["app.test"]
    monitor.default_scan_cfg = {"login_url": real}
    client = TestClient(monitor.app)
    resp = client.post("/api/v1/scan", headers={"origin": "http://testserver"},
                       json={"url": "http://app.test/", "login_url": redact_config_url(real)})
    assert resp.status_code == 403, resp.text
    assert "Dummy" not in resp.text and "puser" not in resp.text


# ── 性質テスト: どんな記号が混じっても、userinfo・query・fragment の中身はどこにも出ない ──

_PLAIN = "QZXJKVW789秘密鍵値"
_SPECIAL = ";,&=%/?#@\"'{}[]: 。"


def _secrets(count: int) -> list:
    """記号と英数字・日本語を交互に並べる。4 文字の断片は必ず英数字・日本語を 2 つ含む。"""
    rng = random.Random(119)
    special = list(_SPECIAL)
    out = []
    for n in range(count):
        chars = [rng.choice(_PLAIN)]
        for i in range(5):
            # 先頭側は順番に割り当て、全記号を必ず使う。
            chars += [special[(n + i) % len(special)] if i < 3 else rng.choice(special), rng.choice(_PLAIN)]
        out.append("".join(chars))
    return out


_URL_SHAPES = (
    "http://{a}:{b}@app.test/p",
    "http://user:{a}@app.test:8080/p?x=1",
    "http://{a}@app.test/p",
    "socks5://u:{a}@app.test:1080",
    "u:{a}@app.test:8080",
    "//u:{a}@app.test/p",
    "  http://u:{a}@app.test/p",
    "https://app.test/p?{a}",
    "https://app.test/p?q={a}&r={b}",
    "https://app.test/p?{a}={b}",
    "https://app.test/p#{a}",
    "https://u:{a}@app.test/p?q={b}#{a}",
)


def _strings(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)
    elif isinstance(value, str):
        yield value


def _assert_clean(secrets, *values):
    text = "\n".join(line for value in values for line in _strings(value))
    for secret in secrets:
        leaked = [secret[i:i + 4] for i in range(len(secret) - 3) if secret[i:i + 4] in text]
        assert not leaked, (secret, leaked)


def _cases():
    secrets = _secrets(len(_URL_SHAPES) * 8)
    for i in range(0, len(secrets), 2):
        a, b = secrets[i], secrets[i + 1]
        yield [a, b], _URL_SHAPES[(i // 2) % len(_URL_SHAPES)].format(a=a, b=b)


def test_url_secrets_never_reach_responses_errors_events_or_audit(tmp_path, monkeypatch):
    monkeypatch.setattr("wscan.monitor.OUTPUT_BASE", tmp_path)
    monitor = MonitorServer()
    monitor.allowed_target_hosts = ["allowed.test"]
    client = TestClient(monitor.app)
    headers = {"origin": "http://testserver"}
    for secrets, url in _cases():
        cfg = {"proxy": url, "login_url": url, "target_urls": url}
        monitor.default_scan_cfg = dict(cfg)
        shown = client.get("/api/config/defaults").json()
        preview = client.post("/api/v1/workspace/migration-preview", headers=headers,
                              json={"source_id": "current_config"}).json()
        restored = restore_config_urls(shown, cfg)
        assert {k: restored[k] for k in cfg} == {k: v.strip() for k, v in cfg.items()}, url

        # 未編集の値を送り返す → 実値に戻り、スコープ違反のエラーになる
        error = client.post("/api/v1/scan", headers=headers, json={"url": "http://allowed.test/", **shown})
        assert error.status_code == 403, (url, error.text)

        # 実値を使うスキャンが出すイベント・結果・監査
        monitor.url_masks = restored_url_masks(shown, restored)
        real = url.strip()
        asyncio.run(monitor.emit("status", {"message": f"goto failed: {real}", "urls": [real]}))
        monitor.api_findings = [{"url": real, "evidence": f"at {real}."}]
        monitor._audit("scan_error", detail=f"failed {real}")
        _assert_clean(secrets, shown, preview, error.json(), list(monitor.event_history),
                      monitor.api_findings, monitor.read_audit(1))
        monitor.url_masks = ()


def test_preflight_masks_restored_urls(monkeypatch):
    real = "http://u:Pa55-word@app.test/login?t=Qz7Secret"
    monitor = MonitorServer()
    monitor.default_scan_cfg = {"login_url": real}
    client = TestClient(monitor.app)
    shown = client.get("/api/config/defaults").json()["login_url"]
    body = {"url": "http://app.test/", "login_url": shown}

    async def report(*_args, **kwargs):
        return {"checks": [{"detail": f"redirected from {kwargs['login_url']} with ?t=Qz7Secret"}]}

    async def fail(*_args, **kwargs):
        raise RuntimeError(f"cannot reach {kwargs['login_url']}")

    for fake in (report, fail):
        monkeypatch.setattr("wscan.preflight.run_preflight", fake)
        resp = client.post("/api/v1/preflight", json=body, headers={"origin": "http://testserver"})
        assert "Pa55-word" not in resp.text and "Qz7Secret" not in resp.text, resp.text


@pytest.mark.parametrize("key", ["target_urls", "access_urls"])
def test_scope_error_is_built_from_redacted_line_not_split_pieces(key):
    monitor = MonitorServer()
    monitor.allowed_target_hosts = ["allowed.test"]
    err = monitor._config_scope_error({key: "http://puser:12,Dummy99@blocked.test/"})
    assert err and "puser" not in err and "Dummy99" not in err


def test_identical_looking_lines_restore_their_own_url_or_are_rejected():
    cfg = {"target_urls": ["http://staging.test:8000/?u=a@b", "http://prod.test:8000/?u=a@b"],
           "exclude_urls": "http://app.test/x?a=1\nhttp://app.test/x?a=2"}
    shown = redact_config_urls(cfg)
    assert shown["target_urls"] == ["__redacted1__", "__redacted2__"]
    # 1 行消しても、残した行は自分の URL に戻る
    kept = {"target_urls": shown["target_urls"][1:], "exclude_urls": shown["exclude_urls"].split("\n")[1]}
    restored = restore_config_urls(kept, cfg)
    assert restored == {"target_urls": cfg["target_urls"][1:], "exclude_urls": "http://app.test/x?a=2"}
    # 番号の無い曖昧な伏字は戻さず、理由つきで拒否する
    monitor = MonitorServer()
    monitor.default_scan_cfg = cfg
    for bad in ({"target_urls": ["__redacted__"]}, {"exclude_urls": "http://app.test/x?__redacted__"}):
        resolved, error = monitor._resolve_config_urls(bad)
        assert resolved == bad and "一意に対応しません" in error


_REAL = "http://tguser:TgPwFFF6@app.test/?sig=TgSigGGG7"
_DUMMIES = ("TgPwFFF6", "TgSigGGG7")


def _restored_monitor(real=_REAL):
    """serve と同じ手順で、伏せた URL から実値へ戻した状態の MonitorServer を作る。"""
    monitor = MonitorServer()
    monitor.default_scan_cfg = {"target_urls": real}
    sent = redact_config_urls(monitor.default_scan_cfg)
    monitor.url_masks = restored_url_masks(sent, restore_config_urls(sent, monitor.default_scan_cfg))
    return monitor


def test_retained_state_is_masked_during_a_scan(tmp_path, monkeypatch):
    monkeypatch.setattr("wscan.monitor.OUTPUT_BASE", tmp_path)
    monitor = _restored_monitor()
    monitor.api_scan_status = "scanning"
    monitor.scan_in_progress = True
    monitor.current_scan_id = "scan1"
    (tmp_path / "scan1").mkdir()
    client = TestClient(monitor.app)
    finding = {"check_type": "xss", "url": _REAL, "field_name": "q", "payload": "p", "severity": "high"}

    async def scan():
        await monitor.emit_scan_config(_REAL, ["xss"], 1, 1, 1)
        await monitor.emit_finding(dict(finding))
        await monitor.emit_finding_update(dict(finding, verified=True))

    asyncio.run(scan())
    assert len(monitor.api_findings) == 1
    _assert_clean(_DUMMIES, list(monitor.api_findings), monitor.api_target)
    for path in ("/api/v1/scan/findings", "/api/v1/scan/results", "/api/v1/scans/scan1/findings"):
        response = client.get(path)
        assert response.status_code == 200, path
        assert "app.test" in response.text
        _assert_clean(_DUMMIES, response.json())
    for emit_review in (monitor.emit_plan_review, monitor.emit_crawl_review):
        asyncio.run(emit_review([{"url": _REAL}]))
        _assert_clean(_DUMMIES, monitor.pending_interactive)
        with client.websocket_connect("/ws", headers={"origin": "http://testserver"}) as ws:
            snapshot = ws.receive_json()
        assert snapshot["type"] == "scan_snapshot" and snapshot["data"]["pending_interactive"]
        _assert_clean(_DUMMIES, snapshot)


@pytest.mark.parametrize("configured, sample", [
    ("http://app.test/#/login", {"url": "http://app.test/api/login", "reason": "POST /login failed"}),
    ("http://app.test/login?next=/", {"url": "http://app.test/search?next=/home"}),
    ("http://admin@app.test/", {"url": "http://app.test/admin/users", "role": "admin"}),
    ("http://data@app.test/?type", {"type": "x?typed", "data": {"url": "u"}}),
])
def test_url_masks_do_not_break_unrelated_text(configured, sample):
    assert apply_url_masks(sample, _restored_monitor(configured).url_masks) == sample


def test_url_masks_replace_structured_forms():
    masks = _restored_monitor("http://admin:pw@app.test/p?next=/#/login").url_masks
    text = "admin:pw@app.test sent ?next=/ then #/login."
    assert apply_url_masks(text, masks) == "__redacted__@app.test sent ?__redacted__ then #__redacted__."
    assert apply_url_masks({"?next=/": 1}, masks) == {"?next=/": 1}


@pytest.mark.parametrize("urls", [
    ["http://app.test/index?page=home"],
    ["http://app.test/index?page=home", "http://app.test/index?__redacted__"],
])
def test_plan_edits_apply_to_masked_urls(urls):
    monitor = _restored_monitor(urls[0])
    engine = ScanEngine.__new__(ScanEngine)
    engine.monitor = monitor
    plans = {url: NS(page_purpose="", planned_by="", fields=[
        NS(name="q", risk_score=9, priority_checks=[], rationale="", is_url_param=True,
           form_index=0, custom_payloads={}, skip=False)]) for url in urls}
    asyncio.run(monitor.emit_plan_review(engine._serialize_plans(plans)))
    shown = [page["url"] for page in monitor.pending_interactive["data"]["plans"]]
    assert len(set(shown)) == len(urls) and urls[0] not in shown
    # 画面は表示 URL をキーに編集を集める。先頭だけ skip する。
    engine._apply_plan_edits(plans, {name: {"q": {"skip": i == 0}} for i, name in enumerate(shown)})
    assert [plan.fields[0].skip for plan in plans.values()] == [True, False][:len(urls)]
    # 伏字入りで戻ったペイロードは実値を上書きしない
    engine._apply_plan_edits(plans, {shown[0]: {"q": {"custom_payloads": {"xss": ["?__redacted__"]}}}})
    assert plans[urls[0]].fields[0].custom_payloads == {}


def test_review_urls_are_never_accessed_in_masked_form():
    real = "http://app.test/index?page=home"
    engine = ScanEngine.__new__(ScanEngine)
    engine.monitor = _restored_monitor(real)
    engine.visited_urls = {real}
    shown = engine.monitor.shown_url(real)
    assert shown != real
    assert engine._real_url(shown) == real
    assert engine._real_url(shown + "extra") is None
    assert engine._real_url("http://app.test/typed") == "http://app.test/typed"
    assert engine._real_flow({"steps": [{"action": "navigate", "url": shown}]})["steps"][0]["url"] == real
    assert engine._real_flow({"steps": [{"action": "navigate", "url": "http://__redacted__@app.test/"}]}) is None


def test_crawl_review_and_manual_payload_use_real_urls():
    real = "http://app.test/index?page=home"
    monitor = _restored_monitor(real)
    engine = ScanEngine.__new__(ScanEngine)
    engine.monitor = monitor
    engine.visited_urls = {real}
    engine.flows = []
    engine._is_access_allowed_url = lambda _u: True
    engine._is_url_excluded = lambda _u: False
    page = NS(url=real, depth=0, forms=[{"action": real, "inputs": []}], url_params=[])

    async def review():
        task = asyncio.create_task(engine._phase_crawl_review([page]))
        while not monitor.pending_interactive:
            await asyncio.sleep(0)
        sent = monitor.pending_interactive["data"]["pages"][0]
        _assert_clean(("page=home",), sent)
        monitor._handle_client_message(json.dumps({
            "action": "crawl_review", "command": "continue",
            "flows": [{"name": "f", "steps": [{"action": "navigate", "url": sent["form_details"][0]["action"]}]}],
        }))
        await task

    asyncio.run(review())
    assert [step.url for step in engine.flows[0].steps] == [real]

    seen = []

    async def scan_field(url, *_args, **_kwargs):
        seen.append(url)
        engine.controller._active = False
        return []

    engine.controller = NS(_active=True)
    engine.scanners = {"xss": NS(scan_field=scan_field)}
    engine.custom_payloads = {}
    monitor.manual_payload_queue.put_nowait(
        {"url": monitor.shown_url(real), "field": "q", "payload": "p", "check_type": "xss"})
    asyncio.run(engine._manual_payload_listener())
    assert seen == [real]


def test_scope_error_names_only_the_offending_host():
    monitor = MonitorServer()
    monitor.allowed_target_hosts = ["only.test"]
    error = monitor._config_scope_error({"target_urls": "http://only.test/,http://evil.test/x?t=Qz7Secret"})
    assert "evil.test" in error and "only.test" not in error and "Qz7Secret" not in error
    error = monitor._config_scope_error({"target_urls": "http://u:Pa55,word@evil.test/"})
    assert "Pa55" not in error


def test_config_url_read_apis_and_proxy_errors_hide_values():
    scope = ScopePolicy(target_urls=(_REAL,), access_urls=(_REAL,), exclude_urls=(_REAL,))
    summary = build_exploration_preflight_summary(
        assessment_id="default", scan_id="", scope_policy=scope, auth_session={}, budget={},
        selected_methods=[], llm_governance={})
    observation = ObservationConfig(target_urls=(_REAL,), access_urls=(_REAL,), exclude_urls=(_REAL,))
    _assert_clean(_DUMMIES, summary["allowed_targets"], observation.to_public_dict())
    for bad in ("http://u:TgPwFFF6 x@proxy.test", "http://TgPwFFF6@"):
        with pytest.raises(ValueError) as caught:
            normalize_proxy_server(bad)
        _assert_clean(("TgPwFFF6",), str(caught.value))


def test_manual_crawl_restores_the_proxy_and_masks_its_status(monkeypatch):
    real = "http://u:Pa55-word@proxy.test:8080"
    seen = []

    class Session:
        running = False

        async def start(self, **kwargs):
            seen.append(kwargs["proxy"])
            return self.status()

        def status(self):
            return {"running": False, "last_error": f"cannot use {real}"}

    monkeypatch.setattr("wscan.manual_crawl.ManualCrawlSession", Session)
    monitor = MonitorServer()
    monitor.default_scan_cfg = {"proxy": real}
    client = TestClient(monitor.app)
    body = {"url": "http://app.test/", "proxy": redact_config_url(real)}
    started = client.post("/api/v1/manual-crawl/start", json=body, headers={"origin": "http://testserver"})
    assert seen == [real], started.text
    for response in (started, client.get("/api/v1/manual-crawl/status")):
        _assert_clean(("Pa55-word",), response.json())


def test_llm_probe_restores_the_base_url():
    real = "http://u:Pa55-word@127.0.0.1:9/v1"
    monitor = MonitorServer()
    monitor.default_scan_cfg = {"openai_base_url": real}
    context = monitor._llm_probe_context(
        {"provider": "openai_compatible", "openai_base_url": redact_config_url(real)})
    assert "__redacted__" not in context["endpoint"] and context["key_bound"]


# authority を解釈できない設定値は全体が伏字になる。伏字のまま検査すると scheme が見えず通ってしまう。
_HIDDEN_LOCAL = "file:///tmp/a@b"


@pytest.mark.parametrize("path,status", [("/api/v1/scan", 403), ("/api/v1/preflight", 400)])
def test_local_url_check_sees_the_restored_value(path, status):
    monitor = MonitorServer()
    monitor.default_scan_cfg = {"login_url": _HIDDEN_LOCAL}
    client = TestClient(monitor.app)
    shown = redact_config_url(_HIDDEN_LOCAL)
    assert shown == "__redacted__"
    resp = client.post(path, json={"url": "http://app.test/", "login_url": shown},
                       headers={"origin": "http://testserver"})
    assert resp.status_code == status, resp.text
    assert not monitor.scan_request_event.is_set()


def test_ws_start_checks_the_restored_value():
    monitor = MonitorServer()
    monitor.default_scan_cfg = {"login_url": _HIDDEN_LOCAL}
    monitor._handle_client_message(json.dumps({"action": "start_scan", "config": {
        "url": "http://app.test/", "login_url": redact_config_url(_HIDDEN_LOCAL)}}))
    assert not monitor.scan_request_event.is_set()


def test_crawl_review_rejection_does_not_echo_url_credentials():
    monitor = MonitorServer()
    monitor.allowed_target_hosts = ["app.test"]
    rejection = monitor._handle_client_message(json.dumps(
        {"action": "crawl_review", "extra_urls": ["http://puser:Dummy/Pw@evil.test/"]}))
    assert rejection and "puser" not in rejection and "Dummy" not in rejection


_TWO_ARGS = "http://app.test/item?page=1&sig=DummySig777"


@pytest.mark.parametrize("configured, seen, expected", [
    # 先行する引数の書き換え、順序違い、秘密の引数への payload 追加
    (_TWO_ARGS, "http://app.test/item?page=%27&sig=DummySig777", "http://app.test/item?page=%27&sig=__redacted__"),
    (_TWO_ARGS, "http://app.test/item?sig=DummySig777&page=1", "http://app.test/item?sig=__redacted__&page=__redacted__"),
    (_TWO_ARGS, "?page=2&sig=DummySig777%27", "?page=2&sig=__redacted__%27"),
    (_TWO_ARGS, "?page=2&sig=DummySig777'", "?page=2&sig=__redacted__'"),
    (_TWO_ARGS, "sig=DummySig777abc", "sig=__redacted__abc"),
    (_TWO_ARGS, "a=1&amp;sig=DummySig777", "a=1&amp;sig=__redacted__"),
    (_TWO_ARGS, "/x#sig=DummySig777", "/x#sig=__redacted__"),
    # エンコード形の違い（生・quote・quote_plus・16 進の大小・デコード後）
    ("http://app.test/?k=Ab%2fCd+Ef", "?z=1&k=Ab%2FCd+Ef", "?z=1&k=__redacted__"),
    ("http://app.test/?k=Ab%2fCd+Ef", "?z=1&k=Ab%2fCd%20Ef", "?z=1&k=__redacted__"),
    ("http://app.test/?k=Ab%2fCd+Ef", "?z=1&k=Ab/Cd%20Ef", "?z=1&k=__redacted__"),
    ("http://app.test/?k=Ab%2fCd+Ef", "?z=1&k=Ab/Cd Ef", "?z=1&k=__redacted__"),
    ("http://app.test/?k[]=Sec+ret9", "?z=1&k%5B%5D=Sec%20ret9", "?z=1&k%5B%5D=__redacted__"),
    # ハッシュルート内の引数
    ("http://app.test/#/cb?token=HashTok42", "http://app.test/#/other?token=HashTok42",
     "http://app.test/#/other?token=__redacted__"),
    # 短い値はそこで終わるときだけ伏せる。名前の一部・裸の値・値のない引数は置換しない
    ("http://app.test/?page=1", "http://app.test/?page=12", "http://app.test/?page=12"),
    ("http://app.test/?page=1", "?x=2&page=1&y=3", "?x=2&page=__redacted__&y=3"),
    ("http://app.test/?next=/", "http://app.test/?next=/home", "http://app.test/?next=/home"),
    (_TWO_ARGS, "design=DummySig777 and DummySig777", "design=DummySig777 and DummySig777"),
    ("http://app.test/?logout", "x?logout=1 logout", "x?logout=1 logout"),
])
def test_url_masks_cover_each_parameter(configured, seen, expected):
    assert apply_url_masks(seen, _restored_monitor(configured).url_masks) == expected


def test_rewritten_two_parameter_urls_stay_masked_during_a_scan(tmp_path, monkeypatch):
    monkeypatch.setattr("wscan.monitor.OUTPUT_BASE", tmp_path)
    monitor = _restored_monitor(_TWO_ARGS)
    monitor.api_scan_status = "scanning"
    monitor.scan_in_progress = True
    monitor.current_scan_id = "scan1"
    (tmp_path / "scan1").mkdir()
    client = TestClient(monitor.app)
    rewritten = ["http://app.test/item?page=%27&sig=DummySig777",
                 "http://app.test/item?sig=DummySig777&page=1"]

    async def scan():
        await monitor.emit_scan_config(_TWO_ARGS, ["xss"], 1, 1, 1)
        for number, url in enumerate(rewritten):
            finding = {"check_type": "xss", "url": url, "field_name": f"f{number}", "payload": "p",
                       "severity": "high", "request": {"url": url}, "evidence": f"GET {url}."}
            await monitor.emit_finding(dict(finding))
            await monitor.emit_finding_update(dict(finding, verified=True))
        await monitor.emit_plan_review([{"url": rewritten[0]}])

    asyncio.run(scan())
    for path in ("/api/v1/scan/findings", "/api/v1/scan/results", "/api/v1/scans/scan1/findings",
                 "/api/v1/monitor/events"):
        response = client.get(path)
        assert response.status_code == 200, path
        _assert_clean(("DummySig777",), response.json())
    with client.websocket_connect("/ws", headers={"origin": "http://testserver"}) as ws:
        snapshot = ws.receive_json()
    assert snapshot["type"] == "scan_snapshot"
    _assert_clean(("DummySig777",), snapshot, list(monitor.event_history), monitor.api_findings)

    # 増えた伏せ形から、実 URL へ引き当てられる
    engine = ScanEngine.__new__(ScanEngine)
    engine.monitor = monitor
    engine.visited_urls = set(rewritten)
    for url in rewritten:
        assert monitor.shown_url(url) != url
        assert engine._real_url(monitor.shown_url(url)) == url
    plans = {url: NS(page_purpose="", planned_by="", fields=[
        NS(name="q", risk_score=9, priority_checks=[], rationale="", is_url_param=True,
           form_index=0, custom_payloads={}, skip=False)]) for url in rewritten}
    asyncio.run(monitor.emit_plan_review(engine._serialize_plans(plans)))
    shown = [page["url"] for page in monitor.pending_interactive["data"]["plans"]]
    engine._apply_plan_edits(plans, {shown[1]: {"q": {"skip": True}}})
    assert [plan.fields[0].skip for plan in plans.values()] == [False, True]


def test_review_names_are_append_only_and_ambiguous_manual_payload_is_rejected():
    a, b, c = (f"http://app.test/x?t={value}" for value in ("AaaaSec1", "BbbbSec2", "CcccSec3"))
    monitor = _restored_monitor("\n".join((a, b, c)))
    engine = ScanEngine.__new__(ScanEngine)
    engine.monitor = monitor
    engine.visited_urls = set()
    first = engine._review_url_table([a])
    second = engine._review_url_table([a, b])
    third = engine._review_url_table([c, b])
    (name_a,), name_b = first, [n for n, url in second.items() if url == b][0]
    # 重なった時点で 1 件目にも番号付きの名前が付き、画面に出る
    alias_a = [n for n, url in second.items() if url == a][0]
    assert alias_a != name_a and third[name_b] == b
    assert [url for _name, url in engine._review_urls.items()] == [a, b, a, c]
    # 番号の無い表示は A の名前でもあるが、B も同じ表示になるので推測しない
    assert engine._real_url(name_a) is None
    assert engine._real_url(alias_a) == a and engine._real_url(name_b) == b

    sent, statuses = [], []
    engine.controller = NS(_active=True)

    async def status(message, *_args):
        statuses.append(message)

    async def listen():
        task = asyncio.create_task(engine._manual_payload_listener())
        while not monitor.manual_payload_queue.empty():
            await asyncio.sleep(0.01)
        engine.controller._active = False  # 取り出した 1 件を処理し終えたら抜ける
        await asyncio.wait_for(task, timeout=5)

    async def scan_field(*args, **_kwargs):
        sent.append(args)

    monitor.emit_status = status
    engine.scanners = {"xss": NS(scan_field=scan_field)}
    monitor.manual_payload_queue.put_nowait({"url": name_a, "field": "q", "payload": "p"})
    asyncio.run(listen())
    assert not sent and ["一意に決まりません" in message for message in statuses] == [True]
    # 拒否文は、実際に送れる名前を挙げる
    assert alias_a in statuses[0] and name_b in statuses[0]


def test_auto_config_restores_the_shown_base_url(monkeypatch):
    real = "http://luser:LlmPw777@llm.test/v1?api-version=VerSecret1"
    monitor = MonitorServer()
    monitor.default_scan_cfg = {"openai_base_url": real}
    client = TestClient(monitor.app)
    shown = client.get("/api/config/defaults").json()["openai_base_url"]
    used = []

    async def generate(gen, _description):
        used.append(gen.openai_base_url)
        raise RuntimeError(f"cannot reach {gen.openai_base_url}")

    monkeypatch.setattr("wscan.auto_config.generate_from_description", generate)

    def post(base):
        return client.post("/api/auto-config", headers={"origin": "http://testserver"}, json={
            "description": "d", "llm_config": {"provider": "openai_compatible", "openai_base_url": base}})

    response = post(shown)
    assert used == [real]
    assert "LlmPw777" not in response.text and "VerSecret1" not in response.text
    response = post(shown.replace("llm.test", "other.test"))
    assert response.status_code == 400 and len(used) == 1


def test_observation_status_values_can_be_posted_back():
    excludes = ["http://app.test/logout?act=1", "http://app.test/logout?act=2", "http://app.test/a@b"]
    monitor = MonitorServer()
    monitor.observation_pipeline.configure(ObservationConfig.from_mapping(
        {"target_urls": ["http://u:TgtPw555@app.test/"], "exclude_urls": excludes}))
    client = TestClient(monitor.app)
    headers = {"origin": "http://testserver"}

    def current():
        config = monitor.observation_pipeline.config
        return list(config.target_urls), list(config.exclude_urls)

    before = current()
    status = client.get("/api/v1/observation/status").json()["config"]
    response = client.post("/api/v1/observation/config", headers=headers, json=status)
    assert response.status_code == 200, response.text
    assert current() == before
    response = client.post("/api/v1/observation/config", headers=headers,
                           json={"exclude_urls": ["http://app.test/other?__redacted__"]})
    assert response.status_code == 400 and current() == before


class _StoredServer:
    def __init__(self, directory, default):
        self.directory, self.default_scan_cfg = directory, default

    def _scan_dir(self, _scan_id):
        return self.directory

    def _list_context_chat_scopes(self):
        return [{"scan_id": "s1", "assessment_id": "a1", "target": "http://app.test/"}]


@pytest.mark.parametrize("default", [
    "http://app.test/logout?act=1",      # 保存時のまま
    "http://app.test/logout?act=2",      # 保存後に既定が変わった
    "",                                  # 既定から消えた
])
def test_stored_masked_excludes_never_widen_the_exploration_scope(tmp_path, default):
    submitted = redact_config_urls({"url": "http://app.test/", "exclude_urls": "http://app.test/logout?act=1"})
    (tmp_path / "scan_config.json").write_text(json.dumps({"config": submitted}), encoding="utf-8")
    server = _StoredServer(tmp_path, {"exclude_urls": default})
    policy, _fingerprint = _resolve_server_scope_policy(server, "a1")
    assert evaluate_scope("http://app.test/logout?act=1", policy).reason == "excluded_url"
    assert evaluate_scope("http://app.test/home", policy).allowed
    migrated, _ref = _load_migration_source_config(server, "a1", "scan:s1")
    assert "http://app.test/logout" in migrated["exclude_urls"].split("\n")
    assert "__redacted__" not in migrated["exclude_urls"]


def test_stored_exclude_without_a_known_range_refuses_exploration(tmp_path):
    real = "http://app.test/logout?mail=a@b"
    submitted = redact_config_urls({"url": "http://app.test/", "exclude_urls": real, "target_urls": real})
    (tmp_path / "scan_config.json").write_text(json.dumps({"config": submitted}), encoding="utf-8")
    server = _StoredServer(tmp_path, {"exclude_urls": real, "target_urls": "http://other.test/?u=a@b"})
    assert _resolve_server_scope_policy(server, "a1") == (None, "")
    migrated, _ref = _load_migration_source_config(server, "a1", "scan:s1")
    # 全体が伏字の対象は、変わった既定の別ホストへ戻さない
    assert not migrated["target_urls"]


@pytest.mark.parametrize("targets", [
    "http://only.test/, evil.test/x?t=Sec2",
    "http://only.test/,evil.test/x?t=Sec2",
    "http://only.test/?a=1, evil.test/x?t=Sec2",
])
def test_scope_error_names_the_offending_host_without_a_scheme(targets):
    monitor = MonitorServer()
    monitor.allowed_target_hosts = ["only.test"]
    error = monitor._config_scope_error({"target_urls": targets})
    assert "evil.test" in error and "Sec2" not in error


def test_unrestorable_stored_target_is_not_explored(tmp_path):
    submitted = redact_config_urls({"url": "http://app.test/", "target_urls": "http://app.test/x?k=StoredSec1"})
    (tmp_path / "scan_config.json").write_text(json.dumps({"config": submitted}), encoding="utf-8")
    policy, _fingerprint = _resolve_server_scope_policy(_StoredServer(tmp_path, {}), "a1")
    assert policy.target_urls == ("http://app.test/",)


@pytest.mark.parametrize("real, probe", [
    ("http://app.test/a/＊/logout?act=1", "http://app.test/a/x/logout?act=1"),
    ("http://*.test/logout?act=1", "http://app.test/logout?act=1"),
])
def test_stored_masked_wildcard_excludes_keep_matching(tmp_path, real, probe):
    submitted = redact_config_urls({"url": "http://app.test/", "exclude_urls": real})
    (tmp_path / "scan_config.json").write_text(json.dumps({"config": submitted}), encoding="utf-8")
    policy, _fingerprint = _resolve_server_scope_policy(_StoredServer(tmp_path, {}), "a1")
    assert evaluate_scope(probe, policy).reason == "excluded_url"


@pytest.mark.parametrize("default", [
    "http://app.test/p1?x=1,http://app.test/p2",   # 保存時のまま
    "http://app.test/p1?x=2",                      # 後ろの URL が消えた
])
def test_url_list_swallowed_by_a_query_is_not_dropped_from_excludes(tmp_path, default):
    real = "http://app.test/p1?x=1,http://app.test/p2"
    shown = redact_config_urls({"url": "http://app.test/", "exclude_urls": real})
    assert shown["exclude_urls"] == "__redacted__"
    (tmp_path / "scan_config.json").write_text(json.dumps({"config": shown}), encoding="utf-8")
    server = _StoredServer(tmp_path, {"exclude_urls": default})
    assert _resolve_server_scope_policy(server, "a1") == (None, "")
