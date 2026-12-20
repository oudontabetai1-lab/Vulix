"""Shared-loop in-process ASGI performance regression; no network listener."""
import asyncio
import json
import time

import httpx

from wscan.monitor import MonitorServer


def test_large_scan_reads_share_loop_with_heartbeat(tmp_path, monkeypatch):
    """Real large JSONL reads must yield to live delivery and manual operations."""
    import wscan.monitor as module
    import wscan.context_chat  # exclude one-time module initialization from the IO gate
    import wscan.knowledge_task_views
    monkeypatch.setattr(module, "OUTPUT_BASE", tmp_path)
    for sid in ("active", "archived"):
        directory = tmp_path / sid
        directory.mkdir()
        row = json.dumps({"method": "GET", "url": "http://example.invalid/", "status": 200}) + "\n"
        (directory / "http_requests.jsonl").write_text(row * 280_000)
    monitor = MonitorServer(output_dir=tmp_path / "active")
    monitor.current_scan_id = monitor.api_scan_id = "active"

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=monitor.app), base_url="http://test") as api:
            await monitor.emit("status", {"message": "warmup"})
            await api.get("/api/v1/monitor/metrics")
            for path in ("context-chat/catalog", "scan/knowledge-view", "scan/task-view", "scan/dual-graph", "scan/advisor-cards", "workspace/descriptor"):
                for sid in ("active", "archived"):
                    gaps = []
                    async def heartbeat():
                        last = time.perf_counter()
                        while True:
                            await asyncio.sleep(.005)
                            now = time.perf_counter()
                            gaps.append(now - last)
                            last = now
                    ticker = asyncio.create_task(heartbeat())
                    try:
                        await asyncio.sleep(.02)
                        response = await api.get("/api/v1/" + path, params={"scan_id": sid})
                        assert response.status_code == 200, (path, response.text)
                        await asyncio.sleep(.02)
                        # Distinguish a full-log stall (>1s) from thread/CI scheduling noise.
                        assert max(gaps) < .4, (path, sid, max(gaps))
                    finally:
                        ticker.cancel()
                        await asyncio.gather(ticker, return_exceptions=True)
    asyncio.run(exercise())
