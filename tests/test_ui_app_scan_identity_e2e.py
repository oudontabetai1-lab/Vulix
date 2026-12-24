"""1 件の検査は 1 つの ID で届く（headless・loopback のみ。engine は ``run`` だけ差し替え）。

engine の構築（出力ディレクトリと監視の ID を結び付ける所）は実物を通す。
"""
import asyncio
import json
import re

import pytest

import wscan.monitor as monitor_mod

from tests.test_scan_engine_arguments import TARGET, _isolate, _serve, _until
from tests.ui_harness import require_browser
from wscan import engine as engine_mod

_ScanEngine = engine_mod.ScanEngine
FINDING = {
    "check_type": "xss", "severity": "high", "url": TARGET, "field_name": "q",
    "payload": "dummy", "evidence": "FIXTURE-EVIDENCE", "description": "FIXTURE-FINDING",
    "verified": True, "verification_state": "confirmed",
}


def _setup(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("WSCAN_LLM_SEND_POLICY", "disabled")
    monkeypatch.setattr(engine_mod, "OUTPUT_BASE", tmp_path)
    started, release, engines = asyncio.Event(), asyncio.Event(), []

    class Engine(_ScanEngine):
        async def run(self):
            engines.append(self)
            await self.monitor.emit_status("FIXTURE running", "running")
            started.set()
            await release.wait()
            await self.monitor.emit_finding(dict(FINDING))
            (self.output_dir / "evidence.json").write_text(
                json.dumps({"target": TARGET, "status": "done", "findings": [FINDING]}), encoding="utf-8")
            (self.output_dir / "report.html").write_text("<p>FIXTURE-REPORT</p>", encoding="utf-8")
            self.monitor.api_report_path = str(self.output_dir / "report.html")
            await self.monitor.emit("scan_complete", {"status": "done", "total_findings": 1})

        def _terminal_status(self):
            return "done"

    monkeypatch.setattr(engine_mod, "ScanEngine", Engine)
    return started, release, engines


@pytest.mark.parametrize("width", [1440, 768])
def test_scan_started_after_connecting_is_shown_to_the_end_and_a_second_start_is_refused(
        tmp_path, monkeypatch, width):
    require_browser()

    async def scenario():
        from playwright.async_api import async_playwright

        started, release, engines = _setup(monkeypatch, tmp_path)
        async with _serve(monkeypatch) as client, async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page(viewport={"width": width, "height": 900})
            frames = []  # 画面に実際に届いたイベント
            page.on("websocket", lambda ws: ws.on("framereceived", lambda data: frames.append(json.loads(data))))
            await page.goto(f"{client.base_url}/app#/setup", wait_until="domcontentloaded")
            # 接続が済んでから開始する（接続前に押すと、以前の不具合は出ない）。
            await page.wait_for_function(
                "() => { const s = document.querySelector('#monitorFrame')?.contentWindow?.state;"
                " return s?.ws?.readyState === 1 && Boolean(s.serverInstanceId); }")
            await page.locator("#cfgInputUrl").fill(TARGET)
            await page.locator("#setupStartScanBtn").click()
            await page.wait_for_function("() => location.hash.includes('/monitor')")
            async with asyncio.timeout(20):
                await started.wait()

            await page.evaluate("() => { location.hash = '#/setup'; }")
            await page.locator("#setupStartScanBtn").click()
            await page.wait_for_selector("#setupStartError:not([hidden])", timeout=8000)
            error = await page.locator("#setupStartError").inner_text()
            assert "拒否" in error and "実行中" in error, error
            assert await page.locator("#setupStartScanBtn").is_enabled()

            release.set()
            scan_id = engines[0].output_dir.name
            await page.evaluate("() => { location.hash = '#/monitor'; }")
            await page.wait_for_function(
                "(id) => { const s = document.querySelector('#monitorFrame').contentWindow.state;"
                " return s.scanId === id && s.findingCount === 1 && s.scanDone; }", arg=scan_id)
            await page.wait_for_function(
                "(id) => document.querySelector('#scanContext').textContent.includes(id)"
                " && document.querySelector('#scanContext').textContent.includes('done')", arg=scan_id)
            await page.evaluate("(id) => { location.hash = `#/findings?scan=${id}`; }", scan_id)
            await page.wait_for_function("() => document.body.innerText.includes('FIXTURE-EVIDENCE')")
            assert "指定 scan は見つかりません" not in await page.locator("body").inner_text()
            await browser.close()
        assert len(engines) == 1
        return frames, scan_id

    frames, scan_id = asyncio.run(scenario())
    run_id = next(e["run_id"] for e in frames if e["type"] == "scan_started")
    this_scan = [e for e in frames if e.get("run_id") == run_id and e["type"] not in ("ping", "scan_snapshot")]
    assert {"scan_started", "scan_rejected", "finding", "scan_complete"} <= {e["type"] for e in this_scan}
    assert {e["scan_id"] for e in this_scan} == {scan_id}


def test_the_id_returned_by_rest_is_the_one_used_until_the_end(tmp_path, monkeypatch):
    async def scenario():
        started, release, engines = _setup(monkeypatch, tmp_path)
        async with _serve(monkeypatch) as client:
            headers = {"origin": str(client.base_url).rstrip("/")}
            accepted = (await client.post("/api/v1/scan", json={"config": {"url": TARGET}},
                                          headers=headers)).json()
            scan_id = accepted["scan_id"]
            async with asyncio.timeout(20):
                await started.wait()
            status = (await client.get("/api/v1/scan/status")).json()
            refused = await client.post("/api/v1/scan", json={"config": {"url": TARGET}}, headers=headers)
            assert status["scan_id"] == refused.json()["scan_id"] == scan_id
            assert engines[0].output_dir == tmp_path / scan_id
            release.set()
            await _until(lambda: (tmp_path / scan_id / "report.html").is_file())
            assert (await client.get("/api/v1/scan/results")).json()["scan_id"] == scan_id
            saved = (await client.get(f"/api/v1/scans/{scan_id}/findings")).json()
            assert saved["findings"][0]["description"] == "FIXTURE-FINDING"
            assert "FIXTURE-REPORT" in (await client.get(f"/reports/{scan_id}/report.html")).text

    asyncio.run(scenario())


@pytest.mark.parametrize("config, prefix", [
    ({}, ""), ({"hybrid_mode": True}, ""), ({"agent_mode": True}, "agent_"),
    # Agent は出力先の指定を使わない。
    ({"agent_mode": True, "output_dir": "mine"}, "agent_"),
    ({"output_dir": "  "}, ""), ({"output_dir": None}, ""), ({"output_dir": "../outside"}, ""),
])
def test_reserved_id_names_the_output_directory(tmp_path, monkeypatch, config, prefix):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    monitor = monitor_mod.MonitorServer()
    monitor.reserve_scan_id(config)
    first = monitor.api_scan_id
    assert re.fullmatch(prefix + r"\d{8}_\d{6}", first)
    assert monitor.reserved_output_dir() == str(tmp_path / first)
    # Hybrid の偵察は別の出力先を開く。検査の ID は変えない。
    monitor.bind_scan_dir("agent_recon")
    assert (monitor.current_scan_id, monitor.api_scan_id) == ("agent_recon", first)
    # 同じ秒の次の検査は、前の出力先と混ざらない。
    (tmp_path / first).mkdir()
    monitor.reserve_scan_id(config)
    assert monitor.api_scan_id != first


def test_requested_output_directory_is_the_id(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    monitor = monitor_mod.MonitorServer()
    monitor.reserve_scan_id({"output_dir": str(tmp_path / "nightly")})
    assert monitor.api_scan_id == "nightly"
    assert monitor.reserved_output_dir() == str(tmp_path / "nightly")


def test_start_without_acceptance_keeps_the_directory_name(tmp_path, monkeypatch):
    """CLI の検査は受付を通らないので、engine の出力先の名前がそのまま ID になる。"""
    monitor = monitor_mod.MonitorServer()
    assert monitor.reserved_output_dir() is None
    monitor.bind_scan_dir("20260101_000000")
    assert (monitor.current_scan_id, monitor.api_scan_id) == ("20260101_000000",) * 2
