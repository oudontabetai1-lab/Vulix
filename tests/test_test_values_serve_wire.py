"""serve の実 HTTP API で保存し、実エンジンが送った正常値を確認する。"""
import asyncio
import json

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

import main
from tests.test_scan_engine_arguments import _isolate, _serve
from tests.test_totp_login_e2e import serving
from tests.test_test_values import rule
from wscan.engine import ScanEngine


def test_real_serve_save_scan_resume_keeps_effective_values(tmp_path, monkeypatch, loopback_only):
    _isolate(monkeypatch, tmp_path)
    import wscan.engine
    monkeypatch.setattr(wscan.engine, "ScanEngine", ScanEngine)
    received = []
    app = FastAPI()

    @app.get("/form")
    async def form():
        return HTMLResponse('<form action="/capture" method="POST"><input name="needle"><input name="q"><button>Send</button></form>')

    @app.post("/capture")
    async def capture(request: Request):
        received.append(dict(await request.form()))
        return HTMLResponse("<h1>Safe response</h1>")

    with serving(app) as target:
        async def run():
            async with _serve(monkeypatch) as client:
                cfg = {"revision": 0, "rules": [{**rule(), "value": {"generator": "uuid"}}]}
                saved = await client.put("/api/v1/settings/test-values", json=cfg)
                assert saved.status_code == 200, saved.text
                scan = {"url": target + "/form", "checks": ["path_traversal"], "llm": "none", "headless": True,
                        "depth": 0, "max_forms": 1, "max_payloads": 1, "exclude_fields": ["q"],
                        "use_planner": False, "interactive_plan": False, "enable_ai_analysis": False,
                        "adaptive_payloads": False, "payload_evolution": False, "payload_mutation": False,
                        "enable_waf_detection": False, "enable_sitemap_crawl": False,
                        "request_delay": 0, "sleep_factor": 0.01, "component_intel": False, "open_report": False}
                reply = await client.post("/api/v1/scan", json={"config": scan})
                assert reply.status_code in (200, 202), reply.text
                async with asyncio.timeout(90):
                    while True:
                        status = (await client.get("/api/v1/scan/status")).json()
                        if status["status"] in {"done", "completed", "failed", "aborted", "partial"}:
                            break
                        await asyncio.sleep(0.1)
                assert status["status"] in {"done", "completed", "partial"}, status
                assert len(received) >= 2 and len({r["q"] for r in received}) == 1
                value = received[0]["q"]
                scan_id = status["scan_id"]
                checkpoint_path = tmp_path / scan_id / "checkpoint.json"
                checkpoint = json.loads(checkpoint_path.read_text())
                assert checkpoint["test_values"]["selected"]
                cfg["revision"] = 1
                cfg["rules"] = [rule(value="changed-after-start")]
                assert (await client.put("/api/v1/settings/test-values", json=cfg)).status_code == 200
                resumed = ScanEngine(url=target + "/form", checks=["path_traversal"], llm_provider="none",
                                     headless=True, output_dir=str(tmp_path / "resumed"), resume_dir=str(checkpoint_path.parent),
                                     test_values=main._test_values_for_scan())
                assert resumed.test_value_runtime.state["config"] == checkpoint["test_values"]["config"]
                await resumed._browser.init()
                try:
                    await resumed._browser.navigate(target + "/form")
                    await resumed._browser.fill_and_submit_form(0, "needle", "resume_probe")
                    assert received[-1]["q"] == value
                finally:
                    await resumed._browser.close()
        asyncio.run(run())
