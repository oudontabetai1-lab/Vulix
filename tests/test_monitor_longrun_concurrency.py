"""Shared-loop ASGI read concurrency contracts; no network listener."""
import asyncio
import json
import queue
import threading
import time

import httpx

from wscan.monitor import MonitorServer


class ReadProbe:
    """A read can finish only after the owner loop has made progress during it."""
    def __init__(self):
        self.waiting = queue.SimpleQueue()
        self.progress = []

    def wrap(self, read):
        def measured(*args, **kwargs):
            gate = threading.Event()
            self.waiting.put(gate)
            # Liveness timeout, not latency allowance: an on-loop read cannot
            # receive the heartbeat signal at any speed and must time out.
            self.progress.append(gate.wait(timeout=5))
            return read(*args, **kwargs)
        return measured

    async def run(self, label, operation):
        self.progress.clear()
        gaps = []
        async def heartbeat():
            last = time.perf_counter()
            while True:
                await asyncio.sleep(.005)
                now = time.perf_counter()
                gaps.append(now - last)
                last = now
                while not self.waiting.empty():
                    self.waiting.get_nowait().set()
        ticker = asyncio.create_task(heartbeat())
        try:
            await asyncio.sleep(.02)
            result = await operation()
            await asyncio.sleep(.02)
            assert self.progress and all(self.progress), (label, self.progress, max(gaps))
            print({"case": label, "max_gap_ms": round(max(gaps) * 1000, 2), "reads": len(self.progress)})
            return result
        finally:
            ticker.cancel()
            await asyncio.gather(ticker, return_exceptions=True)


def test_large_scan_reads_share_loop_with_heartbeat(tmp_path, monkeypatch):
    """Use the same real read and progress handshake in baseline and API cases."""
    import wscan.monitor as module
    import wscan.context_chat
    import wscan.knowledge_task_views as views
    monkeypatch.setattr(module, "OUTPUT_BASE", tmp_path)
    for sid in ("active", "archived"):
        directory = tmp_path / sid
        directory.mkdir()
        row = json.dumps({"method": "GET", "url": "http://example.invalid/", "status": 200}) + "\n"
        (directory / "http_requests.jsonl").write_text(row * 280_000)
    monitor = MonitorServer(output_dir=tmp_path / "active")
    monitor.current_scan_id = monitor.api_scan_id = "active"
    probe = ReadProbe()
    monkeypatch.setattr(views, "read_traffic_log", probe.wrap(views.read_traffic_log))
    monkeypatch.setattr(monitor, "_list_context_chat_scopes", probe.wrap(monitor._list_context_chat_scopes))

    async def exercise():
        # Same real IO off-loop in this process calibrates scheduler availability.
        # Contention affects diagnostic gaps, but cannot create loop progress
        # inside a synchronous read; no raised timing threshold masks regressions.
        await probe.run("threaded baseline", lambda: asyncio.to_thread(views.read_traffic_log, tmp_path / "active"))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=monitor.app), base_url="http://test") as api:
            for path in ("context-chat/status", "context-chat/catalog", "scan/knowledge-view", "scan/task-view", "scan/dual-graph", "scan/advisor-cards", "workspace/descriptor"):
                for sid in ("active", "archived"):
                    response = await probe.run((path, sid), lambda: api.get("/api/v1/" + path, params={"scan_id": sid}))
                    assert response.status_code == 200, (path, response.text)
    asyncio.run(exercise())


def test_archive_reads_yield_to_heartbeat(tmp_path, monkeypatch):
    """Routes that walk the whole scan archive must run off the owner loop."""
    import shutil
    import wscan.monitor as module
    import wscan.workspace_api as workspace_api
    monkeypatch.setattr(module, "OUTPUT_BASE", tmp_path)
    evidence = json.dumps({"status": "done", "target": "http://example.invalid", "findings": [
        {"severity": "info", "url": "http://example.invalid", "evidence": "x" * 100}
    ] * 3000})
    for n in range(30):
        directory = tmp_path / str(n)
        directory.mkdir()
        (directory / "evidence.json").write_text(evidence)
    monitor = MonitorServer()
    probe = ReadProbe()
    monkeypatch.setattr(monitor, "storage_summary", probe.wrap(monitor.storage_summary))
    monkeypatch.setattr(monitor, "prune_old_scans", probe.wrap(monitor.prune_old_scans))
    monkeypatch.setattr(monitor, "read_audit", probe.wrap(monitor.read_audit))
    monkeypatch.setattr(workspace_api, "_resolve_server_scope_policy", probe.wrap(workspace_api._resolve_server_scope_policy))
    monkeypatch.setattr(shutil, "rmtree", probe.wrap(shutil.rmtree))

    async def exercise():
        baseline = await probe.run("archive threaded baseline", lambda: asyncio.to_thread(monitor.storage_summary))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=monitor.app), base_url="http://test") as api:
            response = await probe.run("retention archive", lambda: api.get("/api/v1/settings/retention"))
            assert response.status_code == 200
            assert response.json()["summary"] == baseline
            assert baseline["scan_count"] == 30
            for label, call in (
                ("audit", lambda: api.get("/api/v1/audit")),
                ("scans/prune", lambda: api.post("/api/v1/scans/prune")),
                ("workspace/transition", lambda: api.post("/api/v1/workspace/transition", json={"requested_profile_change": "normal"})),
                ("scan delete", lambda: api.delete("/api/v1/scans/0")),
            ):
                response = await probe.run(label, call)
                assert response.status_code < 500, (label, response.text)
    asyncio.run(exercise())


def test_async_routes_call_archive_readers_only_through_to_thread():
    """Static guard for readers the heartbeat tests above do not exercise per route."""
    import ast
    from pathlib import Path
    heavy = {"_list_scans", "storage_summary", "read_audit", "prune_old_scans", "read_traffic_log",
             "_list_context_chat_scopes", "_resolve_server_scope_policy", "_load_migration_source_config",
             "_load_crawl_graph_data_from_dir", "load_scan_observation_data", "read_text", "rmtree"}
    root = Path(__file__).resolve().parents[1]
    offenders = []
    for rel in ("wscan/monitor.py", "wscan/advisor_api.py", "wscan/workspace_api.py",
                "wscan/assessment_memory_api.py", "main.py"):
        tree = ast.parse((root / rel).read_text(encoding="utf-8"))
        for fn in (n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef)):
            def visit(node, offloaded=False):
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, (ast.FunctionDef, ast.Lambda)) and not offloaded:
                        continue  # nested sync helpers run only where they are passed
                    inside = offloaded or (isinstance(child, ast.Call) and ast.unparse(child.func) == "asyncio.to_thread")
                    if isinstance(child, ast.Call) and not offloaded and not inside:
                        name = ast.unparse(child.func).rsplit(".", 1)[-1]
                        first = ast.unparse(child.args[0]) if child.args else ""
                        # A directory that does not exist is a cheap 404 projection, not an archive read.
                        if name in heavy and "nonexistent_dir" not in first:
                            offenders.append(f"{rel}:{child.lineno} {fn.name} -> {name}")
                    visit(child, inside)
            visit(fn)
    assert not offenders, offenders


def test_context_chat_concurrent_turns_are_all_stored(tmp_path, monkeypatch):
    """Routes run in worker threads, so one shared store must serialize read-modify-write."""
    import wscan.monitor as module
    monkeypatch.setattr(module, "OUTPUT_BASE", tmp_path)
    (tmp_path / "0").mkdir()
    (tmp_path / "0" / "evidence.json").write_text(json.dumps(
        {"target": "http://example.invalid", "status": "done", "findings": []}))
    monitor = MonitorServer(output_dir=tmp_path / "0", auth_token="tok")
    assert monitor._get_context_chat_store() is monitor._get_context_chat_store()
    turns = 24

    async def exercise():
        transport = httpx.ASGITransport(app=monitor.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test",
                                     headers={"Authorization": "Bearer tok"}) as api:
            created = await api.post("/api/v1/context-chat/conversations",
                                     json={"assessment_id": "default", "scan_id": "0", "title": "t"})
            conv_id = created.json()["conversation"]["id"]
            query = {"assessment_id": "default", "scan_id": "0"}
            results = await asyncio.gather(*[
                api.post(f"/api/v1/context-chat/conversations/{conv_id}/messages", params=query,
                         json={**query, "message": f"q{i}", "question": f"q{i}"})
                for i in range(turns)], return_exceptions=True)
            codes = [getattr(r, "status_code", repr(r)) for r in results]
            stored = (await api.get(f"/api/v1/context-chat/conversations/{conv_id}", params=query)).json()
            conversation = stored.get("conversation", stored)
            # Every turn is either stored (200) or reported as failed; never 200 and lost.
            assert all(code == 200 for code in codes), codes
            assert len(conversation["messages"]) == 2 * turns, (len(conversation["messages"]), codes)
            assert not list((tmp_path / "context_chat").glob("*.tmp"))
    asyncio.run(exercise())


def test_context_chat_turn_that_cannot_be_stored_is_not_reported_ok(tmp_path, monkeypatch):
    import wscan.monitor as module
    monkeypatch.setattr(module, "OUTPUT_BASE", tmp_path)
    (tmp_path / "0").mkdir()
    (tmp_path / "0" / "evidence.json").write_text(json.dumps(
        {"target": "http://example.invalid", "status": "done", "findings": []}))
    monitor = MonitorServer(output_dir=tmp_path / "0", auth_token="tok")
    monkeypatch.setattr(type(monitor._get_context_chat_store()), "append_turn", lambda self, *a, **k: None)

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=monitor.app), base_url="http://test",
                                     headers={"Authorization": "Bearer tok"}) as api:
            created = await api.post("/api/v1/context-chat/conversations",
                                     json={"assessment_id": "default", "scan_id": "0", "title": "t"})
            conv_id = created.json()["conversation"]["id"]
            query = {"assessment_id": "default", "scan_id": "0"}
            response = await api.post(f"/api/v1/context-chat/conversations/{conv_id}/messages", params=query,
                                      json={**query, "message": "q", "question": "q"})
            assert response.status_code >= 400, response.text
    asyncio.run(exercise())

