"""設定を何も変えずに開始した検査が、engine へ渡す引数を固定する。

CLI の既定の ``scan``、``/app`` で URL だけ入れて開始、``url`` だけの API 要求の 3 通り。
期待値は ``fixtures/scan_engine_arguments.json`` に 1 引数 1 行で ``[CLI, 画面, API]``。
意図して既定の挙動を変えるときは ``UPDATE_SNAPSHOT=1`` で作り直し、差分を確認する。
"""
import asyncio
import contextlib
import json
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import yaml

import main
import wscan.monitor as monitor_mod
from tests.ui_harness import find_free_port, require_browser
from wscan import output_masks
from wscan.batch_runner import BatchRunner, BatchTarget
from wscan.capability_manifest import get_default_checks
from wscan.engine import ScanEngine
from wscan.llm_privacy import prepare_llm_egress
from wscan.settings_schema import engine_args_from_request, merge_exclusions

SNAPSHOT = Path(__file__).parent / "fixtures" / "scan_engine_arguments.json"
# ``/app`` が URL だけ入れた開始で送る値そのもの。
PAYLOAD_SNAPSHOT = SNAPSHOT.with_name("app_scan_payload.json")
TARGET = "http://fixture.test/"
PATHS = ("cli", "screen", "api")
NOT_PASSED = "<not passed>"
_ENV_PREFIXES = ("WSCAN_", "OPENAI_", "ANTHROPIC_", "GEMINI_", "OLLAMA_")


def _plain(value, tmp_path):
    if isinstance(value, dict):
        return {str(k): _plain(v, tmp_path) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        if list(value) == list(get_default_checks()):
            return "<default checks>"
        return [_plain(v, tmp_path) for v in value]
    if isinstance(value, (str, Path)):
        text = str(value).replace(str(tmp_path), "<tmp>").replace(str(main._CONFIG_PATH.parent.parent), "<repo>")
        # serve は受付で決めた名前（時刻）の出力先を渡す。
        return re.sub(r"<tmp>/\d{8}_\d{6}(_\d+)?$", "<tmp>/<scan-id>", text)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return f"<{type(value).__name__}>"


def _isolate(monkeypatch, tmp_path):
    """同梱の config/wscan.yaml だけが効く状態にし、engine と外部への出口を差し替える。"""
    for name in list(os.environ):
        if name.startswith(_ENV_PREFIXES):
            monkeypatch.delenv(name)
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(main, "_CFG", main._load_config(main._CONFIG_PATH))
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)

    async def keep_model(args, console):
        return None

    # CLI はこのマシンの Ollama に入っているモデルへ差し替える。期待値が環境で変わらないようにする。
    monkeypatch.setattr(main, "_resolve_ollama_model", keep_model)

    captured = []

    class FakeScanEngine:
        def __init__(self, **kwargs):
            captured.append(kwargs)
            self.output_dir = tmp_path
            self.wave_errors = []

        async def run(self):
            return None

        def _terminal_status(self):
            return "done"

    monkeypatch.setattr("wscan.engine.ScanEngine", FakeScanEngine)
    return captured


async def _until(condition, seconds=30):
    async with asyncio.timeout(seconds):
        while not condition():
            await asyncio.sleep(0.05)


@contextlib.asynccontextmanager
async def _serve(monkeypatch):
    """loopback の serve を起動し、HTTP クライアントを返す。"""
    port = find_free_port()
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1", "--port", str(port), "--no-open-browser"])
    server = asyncio.create_task(main.run_serve(main.parse_args()))
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", trust_env=False) as client:
            async with asyncio.timeout(20):
                while True:
                    with contextlib.suppress(httpx.TransportError):
                        await client.get("/app")
                        break
                    await asyncio.sleep(0.1)
            yield client
    finally:
        server.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await server


async def _post_scan(client, captured):
    async with asyncio.timeout(20):
        before = len(captured)
        while len(captured) == before:
            await client.post("/api/v1/scan", json={"config": {"url": TARGET}})
            await asyncio.sleep(0.3)


async def _serve_two_requests(monkeypatch, captured):
    from playwright.async_api import async_playwright

    async with _serve(monkeypatch) as client:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page()
            await page.goto(f"{client.base_url}/app#/setup", wait_until="domcontentloaded")
            await page.locator("#cfgInputUrl").fill(TARGET)
            before = len(captured)
            await page.locator("#setupStartScanBtn").click()
            await _until(lambda: len(captured) > before)
            await browser.close()
        await _post_scan(client, captured)


def test_engine_arguments_of_unchanged_settings(tmp_path, monkeypatch):
    require_browser()
    captured = _isolate(monkeypatch, tmp_path)
    requests = []
    fallback = main.apply_config_secret_fallback
    monkeypatch.setattr(main, "apply_config_secret_fallback",
                        lambda cfg, defaults: requests.append(dict(cfg)) or fallback(cfg, defaults))

    monkeypatch.setattr(sys, "argv", ["main.py", "scan", TARGET, "--no-monitor"])
    asyncio.run(main.run_scan(main.parse_args()))
    asyncio.run(_serve_two_requests(monkeypatch, captured))

    assert len(captured) == 3
    runs = [_plain(kwargs, tmp_path) for kwargs in captured]
    actual = {
        key: [run.get(key, NOT_PASSED) for run in runs]
        for key in sorted(set().union(*runs))
    }
    if os.environ.get("UPDATE_SNAPSHOT"):
        rows = ",\n".join(f"  {json.dumps(k)}: {json.dumps(v, ensure_ascii=False, sort_keys=True)}" for k, v in actual.items())
        SNAPSHOT.write_text("{\n" + rows + "\n}\n", encoding="utf-8")
    expected = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    changed = {
        key: {path: (before, after) for path, before, after in zip(PATHS, expected.get(key, [NOT_PASSED] * 3), actual.get(key, [NOT_PASSED] * 3)) if before != after}
        for key in sorted(set(expected) | set(actual))
        if expected.get(key) != actual.get(key)
    }
    assert not changed, f"engine arguments changed (before, after): {changed}"

    payload = {k: _plain(v, tmp_path) for k, v in sorted(requests[0].items()) if k != "_client_nonce"}
    if os.environ.get("UPDATE_SNAPSHOT"):
        PAYLOAD_SNAPSHOT.write_text(json.dumps(payload, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    assert payload == json.loads(PAYLOAD_SNAPSHOT.read_text(encoding="utf-8"))


@pytest.mark.parametrize("slow", ["boot", "socket"])
def test_first_start_click_waits_for_the_websocket(tmp_path, monkeypatch, slow):
    """画面を開いて最初の開始は Monitor の起動中・接続中に届く。未接続として捨てない。"""
    from playwright.async_api import async_playwright
    from starlette.websockets import WebSocket

    require_browser()
    captured = _isolate(monkeypatch, tmp_path)
    accept = WebSocket.accept

    async def slow_accept(self, *args, **kwargs):
        await asyncio.sleep(1)  # iframe の load より後に接続が開く
        await accept(self, *args, **kwargs)

    async def slow_boot(route):
        if route.request.frame.url.endswith("/monitor"):
            await asyncio.sleep(1)  # iframe の load より後に connect() する
        await route.continue_()

    if slow == "socket":
        monkeypatch.setattr(WebSocket, "accept", slow_accept)
    target = "http://127.0.0.1:9/"

    async def scenario():
        async with _serve(monkeypatch) as client, async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page()
            if slow == "boot":
                await page.route("**/api/config/defaults", slow_boot)
            await page.goto(f"{client.base_url}/app#/setup", wait_until="domcontentloaded")
            await page.locator("#cfgInputUrl").fill(target)
            await page.locator("#setupStartScanBtn").click()
            await _until(lambda: captured)
            await browser.close()

    asyncio.run(scenario())
    assert [c["url"] for c in captured] == [target]


def test_yaml_exclusions_apply_at_every_entry_and_never_replace_requested_ones(tmp_path, monkeypatch):
    captured = _isolate(monkeypatch, tmp_path)
    main._CFG.update(exclude_urls=["/logout"], exclude_fields=["csrf_token"])
    (tmp_path / "urls.txt").write_text("/from-file\n", encoding="utf-8")

    for flags in ([], ["--exclude", "page", "--exclude-urls-file", str(tmp_path / "urls.txt")]):
        monkeypatch.setattr(sys, "argv", ["main.py", "scan", TARGET, "--no-monitor", *flags])
        asyncio.run(main.run_scan(main.parse_args()))

    class FakeAgentEngine:
        def __init__(self, **kwargs):
            captured.append(kwargs)

        async def run(self):
            return SimpleNamespace(error=None, success=True, findings=[])

    monkeypatch.setattr("wscan.agent_engine.AgentEngine", FakeAgentEngine)
    monkeypatch.setattr(sys, "argv", ["main.py", "agent", TARGET, "--no-monitor"])
    asyncio.run(main.run_agent(main.parse_args()))

    runner = BatchRunner(targets=[], global_kwargs={}, output_base=tmp_path / "batch")
    asyncio.run(runner._run_one(BatchTarget(url=TARGET)))

    assert [(c["exclude_urls"], c["exclude_fields"]) for c in captured] == [
        (["/logout"], ["csrf_token"]),
        (["/from-file", "/logout"], ["page", "csrf_token"]),
        (["/logout"], ["csrf_token"]),
        (["/logout"], ["csrf_token"]),
    ]


@pytest.mark.parametrize("value, expected", [
    (None, []),
    ("", []),
    ("/logout", ["/logout"]),
    (" /a?ids=1 \n\n /b\n", ["/a?ids=1", "/b"]),
    (["/a?ids=1,2"], ["/a?ids=1,2"]),
    (["/a", " /b "], ["/a", "/b"]),
    ([1, 2.5], ["1", "2.5"]),
    (["/a", None, "", "  "], ["/a"]),
])
def test_configured_lists_accept_text_and_lists(value, expected):
    assert main._cfg_list(value, "scan.exclude_urls") == expected


@pytest.mark.parametrize("value", [{"dummy-value": 1}, True, 5, [True], [["dummy-value"]], [{"dummy-value": 1}]])
def test_configured_lists_of_other_shapes_stop_without_showing_the_value(value):
    with pytest.raises(SystemExit) as stopped:
        main._cfg_list(value, "scan.exclude_urls")
    assert "scan.exclude_urls" in str(stopped.value) and "一覧" in str(stopped.value)
    assert "dummy-value" not in str(stopped.value)


@pytest.mark.parametrize("key", ["exclude_fields", "exclude_urls", "target_urls", "access_urls"])
@pytest.mark.parametrize("value", [
    "/dummy-value,/b",
    "/dummy-value、/b",
    "/dummy-value，/b",
    "/dummy-value /b",
    "/dummy-value\u3000/b",
    yaml.safe_load("v: >\n  /dummy-value\n  /b\n")["v"],
])
def test_configured_text_with_ambiguous_separators_stops(key, value):
    with pytest.raises(SystemExit) as stopped:
        main._cfg_list(value, f"scan.{key}")
    message = str(stopped.value)
    assert f"scan.{key}" in message and "- で始まる行" in message
    assert "dummy-value" not in message


@pytest.mark.parametrize("key", ["exclude_urls", "target_urls", "access_urls"])
def test_configured_url_items_with_spaces_stop(key):
    with pytest.raises(SystemExit) as stopped:
        main._cfg_list(["/dummy-value /b"], f"scan.{key}")
    assert "dummy-value" not in str(stopped.value)


def test_configured_field_items_with_spaces_are_kept():
    assert main._cfg_list(["first name", "a,b"], "scan.exclude_fields") == ["first name", "a,b"]


def test_exclusion_written_as_text_excludes_only_that_url_at_every_entry(tmp_path, monkeypatch):
    captured = _isolate(monkeypatch, tmp_path)
    config = tmp_path / "wscan.yaml"
    config.write_text("scan:\n  exclude_urls: /logout\n", encoding="utf-8")
    monkeypatch.setattr(main, "_CFG", main._load_config(config))

    monkeypatch.setattr(sys, "argv", ["main.py", "scan", TARGET, "--no-monitor", "--llm", "none"])
    asyncio.run(main.run_scan(main.parse_args()))

    async def scenario():
        async with _serve(monkeypatch) as client:
            await _post_scan(client, captured)

    asyncio.run(scenario())
    asyncio.run(BatchRunner(targets=[], output_base=tmp_path / "batch")._run_one(BatchTarget(url=TARGET)))

    assert [c["exclude_urls"] for c in captured] == [["/logout"]] * 3


@pytest.mark.parametrize("line", ['ollama_url: ""', "ollama_url:"])
def test_empty_configured_ollama_url_means_the_builtin_default(tmp_path, line):
    config = tmp_path / "wscan.yaml"
    config.write_text(f"llm:\n  {line}\n", encoding="utf-8")

    assert main._load_config(config)["ollama_url"] == "http://localhost:11434"


@pytest.mark.parametrize("url, sent", [("http://127.0.0.1:1", True), ("http://ollama.invalid:11434", False)])
def test_triage_sends_to_the_configured_ollama_destination(tmp_path, monkeypatch, url, sent):
    from wscan.triage import TriageEngine

    _isolate(monkeypatch, tmp_path)
    main._CFG.update(ollama_url=url)
    urls = []

    async def record(client, request, **kwargs):  # 通信は一切出さない
        urls.append(str(request.url))
        return httpx.Response(200, json={"response": "ok", "done": True}, request=request)

    async def analyse_only(engine):
        engine.report.llm_analysis = await engine._llm_analyse()
        return engine.report

    monkeypatch.setattr(httpx.AsyncClient, "send", record)
    monkeypatch.setattr(TriageEngine, "run", analyse_only)
    monkeypatch.setattr(sys, "argv", ["main.py", "triage", TARGET, "--llm", "ollama"])
    asyncio.run(main.run_triage(main.parse_args()))

    assert bool(urls) is sent
    assert all(u.startswith(url) for u in urls), urls


@pytest.mark.parametrize("request_value, expected", [
    ({}, ["/logout"]),                                  # 省略は YAML
    ({"exclude_urls": None}, ["/logout"]),
    ({"exclude_urls": []}, ["/logout"]),                # 空の指定でも設定ファイルの分は残る
    ({"exclude_urls": ""}, ["/logout"]),
    ({"exclude_urls": ["/a", "/logout"]}, ["/a", "/logout"]),
    ({"exclude_urls": "/a\n/b"}, ["/a", "/b", "/logout"]),
    ({"exclude_urls": {"/a": 1}}, ["/logout"]),          # 型の違う指定は設定ファイルの分だけ
    ({"exclude_urls": 5}, ["/logout"]),
])
def test_merge_exclusions_only_reduces_targets(request_value, expected):
    merged = merge_exclusions(request_value, {"exclude_urls": ["/logout"]})
    assert merged["exclude_urls"] == expected


@pytest.mark.parametrize("key", ["exclude_urls", "exclude_fields"])
@pytest.mark.parametrize("value", [{"a": 1}, 5, True, [{"a": 1}]])
def test_serve_rejects_exclusions_of_the_wrong_type(key, value):
    server = monitor_mod.MonitorServer(port=0)
    assert server._config_scope_error({"url": "http://127.0.0.1:1/", key: value}) is not None


def test_configured_ollama_url_reaches_the_engine_and_the_send_decision(tmp_path, monkeypatch):
    captured = _isolate(monkeypatch, tmp_path)
    remote = "http://ollama.invalid:11434"
    main._CFG.update(ollama_url=remote)

    monkeypatch.setattr(sys, "argv", ["main.py", "scan", TARGET, "--no-monitor", "--llm", "none"])
    asyncio.run(main.run_scan(main.parse_args()))
    asyncio.run(BatchRunner(targets=[], output_base=tmp_path / "batch")._run_one(BatchTarget(url=TARGET)))

    assert [c["ollama_url"] for c in captured] == [remote, remote]
    assert engine_args_from_request({}, main._CFG)["ollama_url"] == remote
    assert engine_args_from_request({"ollama_url": "http://127.0.0.1:1"}, main._CFG)["ollama_url"] == "http://127.0.0.1:1"


@pytest.mark.parametrize("url, allowed", [("http://127.0.0.1:11434", True), ("http://ollama.invalid:11434", False)])
def test_send_decision_judges_the_configured_ollama_destination(tmp_path, url, allowed):
    engine = ScanEngine(TARGET, llm_provider="ollama", ollama_url=url,
                        llm_send_policy="local_only", output_dir=str(tmp_path))

    assert engine.payload_gen.ollama_url == url
    assert prepare_llm_egress(engine.payload_gen, "prompt").allowed is allowed


def test_secrets_in_configured_exclusions_are_masked_at_every_outer_layer(tmp_path, monkeypatch):
    captured = _isolate(monkeypatch, tmp_path)
    # serve は設定 URL の引数をすべて伏せ、CLI は秘密らしい名前の引数を伏せる。
    excluded = "http://fixture.test/logout?ref=dummy-value-0001&token=dummy-value-0002"
    main._CFG.update(exclude_urls=[excluded])
    shown = []

    class Probe(sys.modules["wscan.engine"].ScanEngine):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            shown.extend([output_masks.mask(excluded), kwargs["monitor"]._masked(excluded)])

    monkeypatch.setattr("wscan.engine.ScanEngine", Probe)

    async def scenario():
        async with _serve(monkeypatch) as client:
            await _post_scan(client, captured)

    asyncio.run(scenario())
    monkeypatch.setattr(sys, "argv", ["main.py", "scan", TARGET])
    with main._cli_mask_scope(main.parse_args()):
        in_cli = output_masks.mask(excluded)

    assert len(shown) == 2
    assert not [text for text in shown if "dummy-value" in text]
    assert "dummy-value-0002" not in in_cli


def test_environment_fixed_setting_is_reported_not_silently_ignored(tmp_path, monkeypatch):
    require_browser()
    captured = _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("WSCAN_HEADER_SCOPE_ENFORCE", "0")
    seen = {}

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client:
            seen["defaults"] = (await client.get("/api/config/defaults")).json()
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                page = await browser.new_page()
                await page.goto(f"{client.base_url}/app#/setup", wait_until="domcontentloaded")
                await page.locator(".setup-env-lock").wait_for(state="attached")
                box = page.locator("#cfgHeaderScopeEnforce")
                seen["screen"] = (await box.is_checked(), await box.is_disabled(),
                                  await page.locator(".setup-env-lock").text_content())

                # 旧画面: 保存済みの逆の値があっても固定値が勝つ。
                page = await browser.new_page()
                await page.add_init_script(
                    "localStorage.setItem('wscan_config', JSON.stringify({toggles: {header_scope_enforce: true}}))")
                await page.goto(f"{client.base_url}/monitor", wait_until="domcontentloaded")
                await page.wait_for_function(
                    "() => VulixCapabilityReader.defaultReader.isReady() && state.ws?.readyState === 1")
                await page.locator(".cfg-tab", has_text="認証・Cookie").click()
                toggle = page.locator("#tog-header_scope_enforce")
                await toggle.click()
                await page.evaluate("() => applyImportedConfig({toggles: {header_scope_enforce: true}})")
                seen["legacy"] = (
                    "off" in (await toggle.get_attribute("class")).split(),
                    await toggle.get_attribute("aria-disabled"),
                    await page.locator("[data-env-lock-row] .cfg-field-hint").is_visible(),
                    await page.locator("[data-env-lock-row] .cfg-field-hint").text_content(),
                )
                await page.evaluate("""() => {
                  document.getElementById('cfgInputUrl').value = 'http://fixture.test/';
                  setSelectedChecks(['xss']);
                  saveConfigToStorage();
                }""")
                seen["stored"] = await page.evaluate(
                    "() => JSON.parse(localStorage.getItem('wscan_config')).toggles")
                await page.evaluate("() => submitScanConfig()")
                await _until(lambda: captured)
                seen["from_legacy"] = captured[-1]["header_scope_enforce"]
                await browser.close()
            seen["accepted"] = (await client.post(
                "/api/v1/scan", json={"config": {"url": TARGET, "header_scope_enforce": True}})).json()
            await _until(lambda: len(captured) > 1)
            await _until(lambda: captured[-1]["monitor"].event_history)

    asyncio.run(scenario())

    lock = {"env": "WSCAN_HEADER_SCOPE_ENFORCE", "value": False}
    assert seen["defaults"]["env_locked"] == {"header_scope_enforce": lock}
    assert seen["defaults"]["header_scope_enforce"] is False
    assert seen["defaults"]["toggles"]["header_scope_enforce"] is False
    assert seen["legacy"][:3] == (True, "true", True)
    assert "環境変数 WSCAN_HEADER_SCOPE_ENFORCE で固定" in seen["legacy"][3]
    assert "header_scope_enforce" not in seen["stored"]
    assert seen["from_legacy"] is False
    assert seen["screen"] == (False, True, "環境変数 WSCAN_HEADER_SCOPE_ENFORCE で固定")
    assert seen["accepted"]["overridden"] == [{"key": "header_scope_enforce", **lock}]
    assert "WSCAN_HEADER_SCOPE_ENFORCE" in str(list(captured[-1]["monitor"].event_history))


_CONFIGURED = {
    "depth": 5, "max_forms": 7, "request_delay": 2.5, "navigation_retries": 4,
    "ollama_model": "configured-model", "enable_waf_detection": True, "auto_spa_crawl": True,
    "role_models": {"planner": "configured-planner"}, "ctf_flag_pattern": "FLAG[0-9]+",
    "target_urls": ["http://fixture.test/a"], "exclude_urls": ["/logout?ref=dummy-value-0003"],
    "auth_user": "dummy-user-0004", "auth_pass": "dummy-value-0005",
    "token_lifecycle_manager": True,
    "ollama_url": "http://127.0.0.1:2",
}


async def _start_from_app(page, client, captured):
    await page.goto(f"{client.base_url}/app#/setup", wait_until="domcontentloaded")
    await page.locator("#cfgInputUrl").fill(TARGET)
    before = len(captured)
    await page.locator("#setupStartScanBtn").click()
    await _until(lambda: len(captured) > before)
    return captured[-1]


def test_app_form_starts_from_configured_values_and_keeps_user_changes(tmp_path, monkeypatch):
    require_browser()
    captured = _isolate(monkeypatch, tmp_path)
    main._CFG.update(_CONFIGURED)
    seen = {}

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client, async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page()
            seen["defaults"] = (await client.get("/api/config/defaults")).text
            seen["untouched"] = await _start_from_app(page, client, captured)
            seen["locked"] = await page.locator(".setup-locked-exclusions").text_content()
            seen["secret_hint"] = await page.locator("#cfgAuthPass").get_attribute("placeholder")

            page = await browser.new_page()
            await page.goto(f"{client.base_url}/app#/setup", wait_until="domcontentloaded")
            await page.locator("#cfgTargetUrls").wait_for(state="attached")
            read_sources = """() => Object.fromEntries([...document.querySelectorAll('.setup-field-source')]
                .map((n) => [n.parentElement.dataset.fieldKey, n.dataset.source]))"""
            seen["sources_before"] = await page.evaluate(read_sources)
            # 利用者の操作（折りたたみの中の欄もあるので、値を直接変える）。
            await page.evaluate("""() => {
              for (const [id, value] of [['cfgDelay', '0'], ['cfgNavigationRetries', '0'], ['cfgTargetUrls', ''], ['cfgExcludeUrls', ''], ['cfgOllamaUrl', '']]) {
                const el = document.getElementById(id);
                el.value = value;
                el.dispatchEvent(new Event('input', { bubbles: true }));
              }
              document.getElementById('cfgLoggedInMarker').value = 'Sign out';
              for (const name of ['enable_waf_detection', 'auto_spa_crawl', 'checkpoint', 'sarif']) {
                const el = document.querySelector(`input[data-toggle="${name}"]`);
                el.checked = false;
                el.dispatchEvent(new Event('change', { bubbles: true }));
              }
            }""")
            seen["sources_after"] = await page.evaluate(read_sources)
            await page.locator("#cfgInputUrl").fill(TARGET)
            before = len(captured)
            await page.locator("#setupStartScanBtn").click()
            await _until(lambda: len(captured) > before)
            seen["changed"] = captured[-1]

            page = await browser.new_page()
            await page.goto(f"{client.base_url}/monitor", wait_until="domcontentloaded")
            note = page.locator("#cfgLockedExcludeUrls:not([hidden])")
            await note.wait_for(state="attached")
            seen["legacy"] = (await note.text_content(), await page.locator("#cfgExcludeUrls").input_value())
            # 旧画面からも、足した項目が engine へ届くまで送る。
            await page.wait_for_function("() => VulixCapabilityReader.defaultReader.isReady() && state.ws?.readyState === 1")
            await page.evaluate("""() => {
              document.getElementById('cfgInputUrl').value = 'http://fixture.test/';
              document.getElementById('cfgLoggedInMarker').value = 'Legacy marker';
              toggleCfg('checkpoint');
              setSelectedChecks(['xss']);
            }""")
            before = len(captured)
            await page.evaluate("() => submitScanConfig()")
            await _until(lambda: len(captured) > before)
            seen["from_legacy"] = captured[-1]
            await page.evaluate("() => { document.getElementById('cfgOllamaUrl').value = ''; }")
            before = len(captured)
            await page.evaluate("() => submitScanConfig()")
            await _until(lambda: len(captured) > before)
            seen["emptied_legacy"] = captured[-1]
            await browser.close()

    asyncio.run(scenario())

    untouched, changed = seen["untouched"], seen["changed"]
    for key, value in _CONFIGURED.items():
        assert untouched[key] == value, key
    assert changed["request_delay"] == 0 and changed["navigation_retries"] == 0
    assert changed["target_urls"] == []
    assert changed["enable_waf_detection"] is False and changed["auto_spa_crawl"] is False
    assert changed["exclude_urls"] == _CONFIGURED["exclude_urls"]  # 設定ファイルの除外は外せない
    assert changed["depth"] == 5
    # 画面に足した項目も、利用者の値が engine へ届く。
    assert changed["enable_checkpoint"] is False and changed["sarif"] is False
    assert changed["logged_in_marker"] == "Sign out"
    before, after = seen["sources_before"], seen["sources_after"]
    assert (before["depth"], before["toggles.checkpoint"]) == ("yaml", "default")
    assert (after["request_delay"], after["toggles.checkpoint"], after["depth"]) == ("screen", "screen", "yaml")
    assert "dummy-value" not in seen["defaults"] and "dummy-user" not in seen["defaults"]
    assert "設定ファイルを編集" in seen["locked"] and "dummy-value" not in seen["locked"]
    assert "設定ファイルに設定あり" in seen["secret_hint"]
    # 旧画面も同じ一覧を示し、入力欄は追加分だけ。
    assert "/logout" in seen["legacy"][0] and "dummy-value" not in seen["legacy"][0]
    assert seen["legacy"][1] == ""
    legacy = seen["from_legacy"]
    assert (legacy["logged_in_marker"], legacy["enable_checkpoint"], legacy["sarif"]) == ("Legacy marker", False, True)
    assert legacy["token_lifecycle_manager"] is True  # 設定ファイルで on のスイッチが画面で off にならない
    assert legacy["exclude_urls"] == _CONFIGURED["exclude_urls"]
    # Ollama URL は、触れなければ設定の値（untouched は上の一覧で確認）、空にすると内蔵の既定。
    assert legacy["ollama_url"] == _CONFIGURED["ollama_url"]
    assert changed["ollama_url"] == seen["emptied_legacy"]["ollama_url"] == "http://localhost:11434"


def test_app_form_does_not_start_when_configured_values_cannot_be_read(tmp_path, monkeypatch):
    require_browser()
    captured = _isolate(monkeypatch, tmp_path)
    seen = {}

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client, async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page()
            await page.route("**/api/config/defaults", lambda route: route.fulfill(status=500, body="{}"))
            await page.goto(f"{client.base_url}/app#/setup", wait_until="domcontentloaded")
            await page.locator("#setupDefaultsError").wait_for()
            seen["start_buttons"] = await page.locator("#setupStartScanBtn").count()
            await page.unroute("**/api/config/defaults")
            await page.locator("#setupDefaultsError button").click()
            await page.locator("#setupStartScanBtn").wait_for()
            await browser.close()

    asyncio.run(scenario())

    assert seen["start_buttons"] == 0
    assert not captured


def test_redaction_keeps_switches_whose_name_looks_secret():
    cfg = {"toggles": {"token_lifecycle_manager": True}, "token_lifecycle_manager": False, "api_token": "dummy-value"}
    assert main._redact_secrets(cfg, placeholder="") == {
        "toggles": {"token_lifecycle_manager": True}, "token_lifecycle_manager": False, "api_token": "",
    }
