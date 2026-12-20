"""Monitor の有界配信・再同期・永続証跡分離・保持ポリシー・非ブロック性能回帰ゲートを検証する。"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import subprocess
import time
import tracemalloc
import httpx
import pytest

from fastapi.testclient import TestClient

import main
from scripts.monitor_longrun import summarize_samples
from wscan.checkpoint import CheckpointState, load_checkpoint, save_checkpoint
from wscan.llm_jobs import JobKind
from wscan.llm_runtime import AnalysisJobSpec, LLMAnalysisRuntime, LLMRuntimeConfig
from wscan.monitor import MonitorServer, select_resync_events, select_scans_to_prune
from wscan.passive_observation import ObservationConfig, PassiveObservationPipeline
from wscan.payload_gen import PayloadGenerator
from wscan.request_logger import RequestLogger
from wscan.state_paths import storage_root_dir
from wscan.storage_ports import RetentionPolicy, StorageBundle
from wscan.traffic_reader import read_traffic_log


# ── CI 性能回帰ゲート許容値（2 時間連続稼働試験の結果に基づく上限） ─────────
GATE_BURST_20K_MAX_SECONDS = 5.0
GATE_PASSIVE_OBS_EVICT_500_MAX_SECONDS = 1.0
GATE_TRAFFIC_READER_5K_MAX_SECONDS = 2.0
GATE_TRAFFIC_READER_5K_MAX_PEAK_BYTES = 8 * 1024 * 1024
GATE_MANUAL_OP_MAX_MS = 200.0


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
        (directory / "http_requests.jsonl").write_text(row * 140_000)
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
                        assert max(gaps) < .25, (path, sid, max(gaps))
                    finally:
                        ticker.cancel()
                        await asyncio.gather(ticker, return_exceptions=True)
    asyncio.run(exercise())


def test_threaded_scan_read_freezes_live_state(tmp_path, monkeypatch):
    import threading
    import wscan.knowledge_task_views as views
    entered, release = threading.Event(), threading.Event()
    def load(*args, **kwargs):
        entered.set()
        assert release.wait(3)
        return {"findings": []}
    monkeypatch.setattr(views, "load_scan_observation_data", load)
    monitor = MonitorServer(output_dir=tmp_path)
    monitor.current_scan_id = "live"
    monitor.api_findings = [{"url": "before"}]
    async def exercise():
        request = asyncio.create_task(monitor._resolve_observation_data_async("live"))
        try:
            assert await asyncio.to_thread(entered.wait, 3)
            monitor.api_findings[0]["url"] = "after"
            monitor.current_scan_id = "next"
            release.set()
            data, status = await request
            assert status == 200
            assert data["findings"] == [{"url": "before"}]
        finally:
            release.set()
            await request
    asyncio.run(exercise())


@pytest.mark.skipif(os.environ.get("WSCAN_E2E") != "1", reason="WSCAN_E2E=1 opt-in real Chromium")
def test_native_websocket_overflow_recovers():
    from tests.ui_harness import UIHarness
    with UIHarness() as harness:
        page = harness.new_page()
        page.goto(harness.server_url + "/monitor")
        page.evaluate("""async () => {
          const stream = window.overflowStream = new EventStreamClient({maxQueueSize:2, reconnectDelay:20});
          stream.connect();
          await new Promise(resolve => stream.ws.addEventListener('open', resolve));
          await new Promise(resolve => setTimeout(resolve, 100));
          window.oldOverflowSocket = stream.ws;
          for (let i=0; i<4; i++) stream.enqueueMessage({type:'status'});
        }""")
        try:
            page.wait_for_function("""() => {
              const s = window.overflowStream;
              return window.oldOverflowSocket.readyState === WebSocket.CLOSED &&
                s.ws !== window.oldOverflowSocket && s.connected && !s._queueOverflow && !s._wireStale;
            }""", timeout=5000)
            assert page.evaluate("overflowStream.droppedMessages") == 4
        finally:
            page.evaluate("overflowStream.dispose()")


def test_slow_client_does_not_block_observation_and_evidence(tmp_path: Path):
    """遅いクライアントが観測・永続証跡・手動操作を阻害せず、ドロップ件数が記録される。"""
    async def exercise():
        monitor = MonitorServer(output_dir=tmp_path)
        client = object()
        monitor.clients.add(client)
        queue = asyncio.Queue(maxsize=256)
        monitor._ws_sync_buffers[client] = queue
        logger = RequestLogger(tmp_path)
        start = time.perf_counter()
        for i in range(20000):
            if i < 300:
                assert logger.log_observation({
                    "capture_id": f"sample-{i}",
                    "source": "browser",
                    "http": {"url": f"http://example.invalid/{i}", "status": 200},
                })
            await monitor.emit("status", {"message": f"Observed {i}"})
        elapsed = time.perf_counter() - start
        assert elapsed < GATE_BURST_20K_MAX_SECONDS
        assert len(monitor.event_history) == 1000
        assert queue.qsize() == 1
        assert queue.get_nowait() is None
        assert client not in monitor.clients

        metrics = monitor.monitor_metrics()
        assert metrics["dropped_deliveries"] == 257
        assert metrics["slow_disconnects"] == 1
        assert metrics["queue_peak"] == 256
        assert metrics["history_evicted"] == 19000
        assert metrics["last_event_at"] is not None

        # UI 履歴から外れた通信も永続証跡（http_requests.jsonl）から読み直せる。
        rows = [json.loads(line) for line in logger.http_path.read_text(encoding="utf-8").splitlines()]
        assert len(rows) == 300
        assert rows[0]["id"] == "sample-0"
        archive = read_traffic_log(tmp_path, offset=0, limit=10)
        assert archive["available"]
        assert archive["total"] == 300
        assert len(archive["entries"]) == 10

        # findings と checkpoint も UI キャッシュ破棄とは独立して保持される。
        cp = CheckpointState(target_url="http://example.invalid", checks=["xss"])
        cp.mark_done("http://example.invalid/0", "q", 0, "xss")
        save_checkpoint(tmp_path, cp)
        reloaded_cp = load_checkpoint(tmp_path)
        assert reloaded_cp is not None
        assert reloaded_cp.is_done("http://example.invalid/0", "q", 0, "xss")

        with TestClient(monitor.app) as api:
            t0 = time.perf_counter()
            assert api.post("/api/v1/scan/abort").status_code == 409
            assert api.get("/api/v1/scan/findings").status_code == 200
            assert api.get("/api/v1/monitor/metrics").json()["slow_disconnects"] == 1
            assert (time.perf_counter() - t0) * 1000 < GATE_MANUAL_OP_MAX_MS

    asyncio.run(exercise())


def test_delta_and_snapshot_resync_recovery():
    """切断後の再接続で、履歴内なら seq 差分取得、履歴外なら snapshot 取り直しで回復する。"""
    monitor = MonitorServer()
    monitor.configure_retention({"event_history_limit": 100})
    monitor._begin_scan_snapshot()
    run_id = monitor._scan_run_id

    async def emit_many(count: int):
        for i in range(count):
            await monitor.emit("status", {"message": f"ev-{i}"})

    asyncio.run(emit_many(150))
    assert len(monitor.event_history) == 100
    assert monitor.monitor_metrics()["history_evicted"] == 50

    # 1. 履歴内（seq=145 -> 146..150）は差分取得できる。
    delta = select_resync_events(
        monitor.event_history,
        since_seq=145,
        run_id=run_id,
        current_run_id=run_id,
        current_seq=monitor._scan_sequence,
    )
    assert delta["mode"] == "delta"
    assert [e["sequence"] for e in delta["events"]] == [146, 147, 148, 149, 150]

    # 2. 履歴外（seq=10）は snapshot_required に倒れる。
    stale = select_resync_events(
        monitor.event_history,
        since_seq=10,
        run_id=run_id,
        current_run_id=run_id,
        current_seq=monitor._scan_sequence,
    )
    assert stale["mode"] == "snapshot_required"

    # 3. REST /api/v1/monitor/events と WS ?since_seq=... の両方で回復できる。
    with TestClient(monitor.app) as api:
        r_delta = api.get("/api/v1/monitor/events", params={"since_seq": 148, "run_id": run_id})
        assert r_delta.status_code == 200
        body_delta = r_delta.json()
        assert body_delta["mode"] == "delta"
        assert [e["sequence"] for e in body_delta["events"]] == [149, 150]

        r_snap = api.get("/api/v1/monitor/events", params={"since_seq": 5, "run_id": run_id})
        assert r_snap.status_code == 200
        body_snap = r_snap.json()
        assert body_snap["mode"] == "snapshot_required"
        assert body_snap["snapshot"]["type"] == "scan_snapshot"

        with api.websocket_connect(f"/ws?since_seq=148&run_id={run_id}") as ws:
            first = ws.receive_json()
            second = ws.receive_json()
            assert [first["sequence"], second["sequence"]] == [149, 150]

        with api.websocket_connect(f"/ws?since_seq=5&run_id={run_id}") as ws:
            snap_msg = ws.receive_json()
            assert snap_msg["type"] == "scan_snapshot"


def test_websocket_snapshot_and_disconnect_cleanup():
    monitor = MonitorServer()
    with TestClient(monitor.app) as api:
        with api.websocket_connect("/ws") as ws:
            assert ws.receive_json()["type"] == "scan_snapshot"
            ws.send_json({"action": "abort"})
        assert not monitor.clients
        assert not monitor._ws_sync_buffers


def test_browser_ingress_queue_is_bounded_without_browser():
    """ブラウザ側受信キューが溢れたらドロップ計上し、既存ソケットを 4000 で閉じて再同期へ移る。"""
    script = """
    const {EventStreamClient} = require('./templates/ui/event-stream.js');
    const stream = new EventStreamClient({backendVersion:'1', maxQueueSize: 500});
    let closedCodes = [];
    stream.ws = {readyState: 1, close(code) {
      if (code !== undefined && code !== 1000 && !(code >= 3000 && code <= 4999))
        throw new DOMException("Invalid close code", "InvalidAccessError");
      closedCodes.push(code); this.readyState = 3;
    }};
    for (let i = 0; i < 5000; i++) {
      stream.enqueueMessage({type:'status', data:{message:'hello'}});
    }
    if (stream._msgQueue.length > 500) process.exit(2);
    if (stream.droppedMessages !== 5000) process.exit(3);
    if (closedCodes.length !== 1 || closedCodes[0] !== 4000) process.exit(4);
    if (stream.resyncCount !== 1) process.exit(5);
    if (!stream.lastReceivedAt) process.exit(6);
    stream.dispose();
    """
    result = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, f"rc={result.returncode} {result.stdout} {result.stderr}"


def test_passive_observation_retention_cap_avoids_quadratic_regression(tmp_path: Path):
    """常時受動観測が保持上限に達しても 1 件あたり処理時間が劣化せず、永続ログは残る。"""
    logger = RequestLogger(tmp_path)
    cfg = ObservationConfig(
        enabled=True,
        target_urls=("http://example.invalid",),
        retention_max_events=1000,
        persist_to_audit_log=True,
        scan_id="perf-obs",
    )
    pipeline = PassiveObservationPipeline(cfg, audit_logger=logger)
    for i in range(1000):
        pipeline.process_one({
            "capture_id": f"cap-{i}",
            "source": "browser",
            "method": "GET",
            "url": f"http://example.invalid/item/{i}",
            "status": 200,
        })

    t0 = time.perf_counter()
    for i in range(1000, 1500):
        pipeline.process_one({
            "capture_id": f"cap-{i}",
            "source": "browser",
            "method": "GET",
            "url": f"http://example.invalid/item/{i}",
            "status": 200,
        })
    evict_elapsed = time.perf_counter() - t0
    assert evict_elapsed < GATE_PASSIVE_OBS_EVICT_500_MAX_SECONDS

    snap = pipeline.knowledge_snapshot()
    assert snap["retained_count"] == 1000
    assert len(snap["endpoints"]) <= 1000
    # メモリ保持上限で退避された古いイベントも永続監査ログには全 1500 件残る。
    assert logger.http_count == 1500
    first_page = read_traffic_log(tmp_path, offset=0, limit=5)
    assert first_page["total"] == 1500
    assert first_page["entries"][0]["id"] == "cap-0"


def test_traffic_reader_streaming_pagination_bounds_memory_and_latency(tmp_path: Path):
    """大量 http_requests.jsonl のページ読出しが省メモリ・許容時間内で完了する。"""
    log_path = tmp_path / "http_requests.jsonl"
    with log_path.open("w", encoding="utf-8") as f:
        for i in range(5000):
            f.write(json.dumps({
                "id": f"tr-{i}",
                "ts": 1700000000 + i,
                "method": "GET",
                "url": f"http://example.invalid/api/v1/item/{i}?q=val{i}",
                "status": 200,
                "source": "browser",
                "response_body": "a" * 200,
            }) + "\n")

    tracemalloc.start()
    t0 = time.perf_counter()
    page = read_traffic_log(tmp_path, offset=100, limit=50)
    elapsed = time.perf_counter() - t0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert page["available"] is True
    assert page["total"] == 5000
    assert len(page["entries"]) == 50
    assert page["entries"][0]["id"] == "tr-100"
    assert page["counts"]["total"] == 5000
    assert page["truncated"] is True
    assert elapsed < GATE_TRAFFIC_READER_5K_MAX_SECONDS
    assert peak_bytes < GATE_TRAFFIC_READER_5K_MAX_PEAK_BYTES


def test_retention_policy_storage_state_paths_and_settings_api(tmp_path: Path, monkeypatch):
    """保持ポリシーが state_paths / StorageBundle / config 後方互換 / Settings API に統合される。"""
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path / "state"))
    assert storage_root_dir() == tmp_path / "state" / "storage"

    # 1. 古い/最小 config でも dict.get の既定値で安全に読める。
    minimal_yaml = tmp_path / "minimal.yaml"
    minimal_yaml.write_text("monitor:\n  port: 8765\n", encoding="utf-8")
    loaded = main._load_config(minimal_yaml)
    assert loaded["retention_days"] == 0.0
    assert loaded["retention_max_scans"] == 0
    assert loaded["retention_max_bytes"] == 0
    assert loaded["ws_queue_limit"] == 256
    assert loaded["event_history_limit"] == 1000

    # 2. StorageBundle.from_state_paths で追記保存・読み出し保証・保持上限整理ができる。
    bundle = StorageBundle.from_state_paths()
    for i in range(6):
        bundle.traffic.append_entry({
            "scan_id": "scan-ret",
            "url": f"https://example.invalid/p/{i}",
            "status_code": 200,
        })
    all_rows = bundle.traffic.query_entries(scan_id="scan-ret", limit=20)
    assert len(all_rows) == 6
    policy = RetentionPolicy.from_mapping({"retention_max_bytes": 1200})
    res = bundle.enforce_retention(policy)
    assert res["traffic_bytes_pruned"]["pruned_count"] > 0
    remaining = bundle.traffic.query_entries(scan_id="scan-ret", limit=20)
    assert len(remaining) < 6

    # 3. select_scans_to_prune が max_total_bytes と保護対象を両立する。
    doomed = select_scans_to_prune(
        [
            {"id": "1003", "size_bytes": 500},
            {"id": "1002", "size_bytes": 500},
            {"id": "1001", "size_bytes": 500},
        ],
        max_total_bytes=1000,
        protected_ids={"1001"},
    )
    assert "1001" not in doomed
    assert "1002" in doomed

    # 4. Settings API (/api/v1/settings/retention) で読取・保存・即時反映できる。
    monitor = MonitorServer(output_dir=tmp_path / "out")
    monkeypatch.setattr("wscan.monitor.OUTPUT_BASE", tmp_path / "out")
    with TestClient(monitor.app) as api:
        r0 = api.get("/api/v1/settings/retention")
        assert r0.status_code == 200
        assert r0.json()["retention"]["ws_queue_limit"] == 256

        r1 = api.post("/api/v1/settings/retention", json={
            "retention": {
                "retention_days": 14,
                "retention_max_scans": 50,
                "retention_max_bytes": 104857600,
                "ws_queue_limit": 512,
                "event_history_limit": 2000,
            }
        })
        assert r1.status_code == 200
        assert r1.json()["retention"]["ws_queue_limit"] == 512
        assert monitor.retention_days == 14.0
        assert monitor.retention_max_scans == 50
        assert monitor.retention_max_bytes == 104857600
        assert monitor._ws_queue_limit == 512
        assert monitor.event_history.maxlen == 2000


def test_llm_stall_and_queue_full_do_not_block_observation_or_manual_ops(tmp_path: Path):
    """LLM 遅延・切断・キュー満杯・大量通信が同時発生しても、観測と手動操作がブロックされない。"""
    async def exercise():
        release_llm = asyncio.Event()
        llm_started = asyncio.Event()

        async def stalled_llm(pg, prompt, **kwargs):
            llm_started.set()
            await release_llm.wait()
            return ("", "transient")

        pg = PayloadGenerator(provider="ollama")
        rt_cfg = LLMRuntimeConfig(
            enabled=True,
            queue_capacity=4,
            max_concurrency=1,
            background_concurrency=1,
            default_timeout_seconds=5.0,
        )
        runtime = LLMAnalysisRuntime(
            pg,
            config=rt_cfg,
            complete_fn=stalled_llm,
        )
        monitor = MonitorServer(output_dir=tmp_path)
        monitor.context_chat_runtime = runtime
        logger = RequestLogger(tmp_path)
        obs = PassiveObservationPipeline(
            ObservationConfig(
                enabled=True,
                target_urls=("http://example.invalid",),
                retention_max_events=200,
                persist_to_audit_log=True,
                scan_id="nonblock",
            ),
            audit_logger=logger,
        )
        monitor.observation_pipeline = obs
        await obs.start()
        try:
            # LLM キューをバックグラウンドジョブで満杯にし、さらに溢れさせる。
            overflow_omitted = 0
            for i in range(8):
                sub = runtime.submit(AnalysisJobSpec(
                    kind=JobKind.PAGE_SUMMARY,
                    subject_id=f"page-{i}",
                    subject_version="v1",
                    prompt=f"Summarize {i}",
                    evidence_refs=(f"nb-{i}",),
                ))
                if not sub.accepted:
                    overflow_omitted += 1
            assert overflow_omitted == 4
            runtime.dispatch_available()
            await asyncio.wait_for(llm_started.wait(), timeout=2.0)

            # LLM が詰まっていても、通信観測と Monitor イベント配信は即座に完了する。
            t0 = time.perf_counter()
            for i in range(300):
                assert obs.ingest({
                    "capture_id": f"nb-{i}",
                    "source": "browser",
                    "method": "GET",
                    "url": f"http://example.invalid/nb/{i}",
                    "status": 200,
                })
                await monitor.emit("status", {"message": f"nb {i}"})
            await obs.drain(timeout=3.0)
            obs_elapsed = time.perf_counter() - t0
            assert obs_elapsed < 3.0
            assert logger.http_count == 300

            # monitor_metrics に未解析件数と保留件数が正直に出る。
            metrics = monitor.monitor_metrics()
            assert metrics["llm_analysis"]["active"] is True
            assert metrics["unanalyzed_known"] is True
            assert metrics["unanalyzed_count"] > 0
            assert metrics["pending_total"] > 0

            # 手動操作 API（abort / findings / traffic / metrics）がブロックされず応答する。
            with TestClient(monitor.app) as api:
                t_ops = time.perf_counter()
                assert api.post("/api/v1/scan/abort").status_code == 409
                assert api.get("/api/v1/scan/findings").status_code == 200
                tr = api.get("/api/v1/scan/traffic", params={"offset": 0, "limit": 20})
                assert tr.status_code == 200
                assert tr.json()["total"] == 300
                m_res = api.get("/api/v1/monitor/metrics")
                assert m_res.status_code == 200
                assert m_res.json()["unanalyzed_count"] > 0
                assert (time.perf_counter() - t_ops) * 1000 < GATE_MANUAL_OP_MAX_MS
        finally:
            release_llm.set()
            await obs.stop()
            await asyncio.gather(*list(runtime._running_tasks.values()), return_exceptions=True)

    asyncio.run(exercise())


def test_summarize_samples_helper():
    """長時間試験サンプル集計の純粋関数が期待どおり統計を算出する。"""
    summary = summarize_samples([
        {
            "elapsed": 1.0,
            "cpu_percent": 5.0,
            "rss_bytes": 100_000_000,
            "disk_bytes": 10_000,
            "server_ms": 2.0,
            "findings_ms": 1.0,
            "stop_ms": 1.5,
            "navigation_ms": 20.0,
            "browser": {"searchMs": 0.5, "dom": 500, "stored": 1000, "urlDom": 20, "wire": {"delayMs": 3.0}},
            "performance": {"JSHeapUsedSize": 4_000_000, "Nodes": 5000},
            "server": {"produced": 200, "persisted": 20, "dropped_deliveries": 0, "slow_disconnects": 0, "history_evicted": 0},
        },
        {
            "elapsed": 61.0,
            "cpu_percent": 7.0,
            "rss_bytes": 110_000_000,
            "disk_bytes": 50_000,
            "server_ms": 4.0,
            "findings_ms": 3.0,
            "stop_ms": 2.5,
            "navigation_ms": 40.0,
            "browser": {"searchMs": 1.5, "dom": 500, "stored": 12000, "urlDom": 200, "wire": {"delayMs": 7.0}},
            "performance": {"JSHeapUsedSize": 6_000_000, "Nodes": 8000},
            "server": {"produced": 12200, "persisted": 1220, "dropped_deliveries": 0, "slow_disconnects": 0, "history_evicted": 11200},
        },
    ])
    assert summary["count"] == 2
    assert summary["produced_events"] == 12200
    assert summary["persisted_observations"] == 1220
    assert summary["metrics"]["navigation_ms"]["max"] == 40.0
    assert summary["metrics"]["ws_delay_ms"]["max"] == 7.0
