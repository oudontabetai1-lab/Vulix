"""合成観測を実際の serve に投入し、長時間の配信・操作性能を JSONL に記録する。"""
from __future__ import annotations

import argparse
import asyncio
import json
import hashlib
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _percentile(values: list[float], ratio: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * ratio))))
    return round(ordered[idx], 3)


def summarize_samples(samples: list[dict]) -> dict:
    """収集した samples.jsonl から要約統計（p50/p95/max 等）を計算する純粋関数。"""
    if not samples:
        return {"count": 0}

    def _series(key: str) -> list[float]:
        out = []
        for s in samples:
            v = s.get(key)
            if isinstance(v, (int, float)):
                out.append(float(v))
        return out

    def _nested(parent: str, key: str) -> list[float]:
        out = []
        for s in samples:
            p = s.get(parent)
            if isinstance(p, dict) and isinstance(p.get(key), (int, float)):
                out.append(float(p[key]))
        return out

    def _wire(key: str) -> list[float]:
        out = []
        for s in samples:
            b = s.get("browser")
            w = b.get("wire") if isinstance(b, dict) else None
            if isinstance(w, dict) and isinstance(w.get(key), (int, float)):
                out.append(float(w[key]))
        return out

    metrics = {}
    for name in (
        "server_ms", "findings_ms", "chat_status_ms", "chat_reply_ms",
        "stop_ms", "navigation_ms", "traffic_ms", "cpu_percent", "rss_bytes", "disk_bytes",
    ):
        vals = _series(name)
        if vals:
            metrics[name] = {
                "p50": _percentile(vals, 0.50),
                "p95": _percentile(vals, 0.95),
                "max": round(max(vals), 3),
                "last": round(vals[-1], 3),
            }
    for parent, key, label in (
        ("browser", "searchMs", "search_ms"),
        ("browser", "dom", "browser_dom"),
        ("browser", "stored", "browser_stored"),
        ("browser", "urlDom", "url_list_dom"),
        ("performance", "JSHeapUsedSize", "js_heap_bytes"),
        ("performance", "Nodes", "cdp_nodes"),
        ("performance", "LayoutCount", "cdp_layout_count"),
        ("performance", "RecalcStyleCount", "cdp_recalc_style_count"),
        ("performance", "TaskDuration", "cdp_task_duration_s"),
    ):
        vals = _nested(parent, key)
        if vals:
            metrics[label] = {
                "p50": _percentile(vals, 0.50),
                "p95": _percentile(vals, 0.95),
                "max": round(max(vals), 3),
                "last": round(vals[-1], 3),
            }
    wire_delay = _wire("delayMs")
    if wire_delay:
        metrics["ws_delay_ms"] = {
            "p50": _percentile(wire_delay, 0.50),
            "p95": _percentile(wire_delay, 0.95),
            "max": round(max(wire_delay), 3),
            "last": round(wire_delay[-1], 3),
        }
    last_srv = samples[-1].get("server") or {}
    return {
        "count": len(samples),
        "elapsed_seconds": round(float(samples[-1].get("elapsed") or 0.0), 2),
        "produced_events": int(last_srv.get("produced") or 0),
        "persisted_observations": int(last_srv.get("persisted") or 0),
        "dropped_deliveries": int(last_srv.get("dropped_deliveries") or 0),
        "slow_disconnects": int(last_srv.get("slow_disconnects") or 0),
        "history_evicted": int(last_srv.get("history_evicted") or 0),
        "metrics": metrics,
    }


def child(args):
    from wscan.monitor import MonitorServer
    from wscan.passive_observation import ObservationConfig
    from wscan.request_logger import RequestLogger
    original = MonitorServer.__init__

    def initialize(self, *a, **kw):
        original(self, *a, **kw)
        evidence_dir = Path.cwd() / "output" / "synthetic"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        logger = RequestLogger(evidence_dir)
        self.output_dir = evidence_dir
        self.current_scan_id = "synthetic"
        self.api_scan_id = "synthetic"
        self.llm_cfg = {"provider": "none"}
        self.default_scan_cfg = {**(self.default_scan_cfg or {}), "llm": "none"}
        self.observation_pipeline.configure(ObservationConfig(
            enabled=True,
            target_urls=("http://example.invalid",),
            retention_max_events=2000,
            persist_to_audit_log=False,
            scan_id="synthetic",
        ))
        self._begin_scan_snapshot()
        self.synthetic_count = 0
        self.synthetic_persisted = 0
        evidence_every = max(1, int(args.evidence_every))

        async def produce():
            await self.observation_pipeline.start()
            batch_size = max(1, args.rate // 10)
            while True:
                for _ in range(batch_size):
                    n = self.synthetic_count
                    url = f"http://example.invalid/item/{n}"
                    if n % evidence_every == 0:
                        saved = logger.log_observation({
                            "capture_id": f"synthetic-{n}",
                            "source": "browser",
                            "http": {"method": "GET", "url": url, "status": 200},
                        })
                        if not saved:
                            raise RuntimeError("synthetic evidence append failed")
                        self.synthetic_persisted += 1
                    self.observation_pipeline.ingest({
                        "capture_id": f"obs-{n}",
                        "source": "browser",
                        "method": "GET",
                        "url": url,
                        "status": 200,
                    })
                    if n % 50 == 0:
                        await self.emit("url_start", {"url": url})
                    else:
                        await self.emit("status", {"message": f"Observed synthetic request {n}"})
                    self.synthetic_count += 1
                await asyncio.sleep(0.1)

        @self.app.on_event("startup")
        async def start():
            # run_serve installs config after __init__; override only after setup.
            self.llm_cfg = {"provider": "none"}
            self.default_scan_cfg.update({"provider": "none", "llm": "none"})
            self.synthetic_task = asyncio.create_task(produce())

        @self.app.on_event("shutdown")
        async def stop():
            self.synthetic_task.cancel()
            await asyncio.gather(self.synthetic_task, return_exceptions=True)
            await self.observation_pipeline.stop()

        @self.app.get("/synthetic-metrics")
        async def metrics():
            base = {
                "produced": self.synthetic_count, "persisted": self.synthetic_persisted,
                "effective_llm": {
                    "provider": self.llm_cfg.get("provider"),
                    "model": self.default_scan_cfg.get("llm"),
                },
            }
            if hasattr(self, "monitor_metrics"):
                return {**base, **self.monitor_metrics()}
            return {**base, "history_events": len(self.event_history)}

    MonitorServer.__init__ = initialize
    import main
    sys.argv = ["main.py", "serve", "--host", "127.0.0.1", "--port", str(args.port), "--no-open-browser"]
    main.main()


def measure(args):
    import httpx
    import psutil
    from playwright.sync_api import sync_playwright
    from tests.ui_harness import find_free_port

    # Capture the source actually launched, even if the checkout changes during a soak.
    provenance = {
        "head": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        "tree": subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT, text=True
        ).strip(),
        "working_diff_sha256": hashlib.sha256(
            subprocess.check_output(["git", "diff", "HEAD"], cwd=ROOT)
        ).hexdigest(),
        "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    }
    args.output.mkdir(parents=True, exist_ok=True)
    args.port = find_free_port()
    env = {
        **os.environ,
        "WSCAN_NO_AUTO_OPEN": "1",
        "PLAYWRIGHT_HTML_OPEN": "never",
        "WSCAN_STATE_DIR": str(args.output / "state"),
    }
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--child",
        "--port", str(args.port),
        "--rate", str(args.rate),
        "--evidence-every", str(args.evidence_every),
    ]
    url = f"http://127.0.0.1:{args.port}"
    samples: list[dict] = []
    with (args.output / "serve.log").open("w") as log:
        process = subprocess.Popen(command, cwd=args.output, env=env, stdout=log, stderr=log)
        try:
            with httpx.Client(timeout=30) as client:
                for _ in range(120):
                    if process.poll() is not None:
                        raise RuntimeError("serve exited; inspect serve.log")
                    try:
                        if client.get(url + "/health").status_code == 200:
                            break
                    except httpx.HTTPError:
                        pass
                    time.sleep(0.25)
                else:
                    raise RuntimeError("serve did not become healthy in time")

                # Context Chat の会話を作成して応答遅延も一定間隔で計測する（LLM=none）。
                conv_id = ""
                try:
                    conv_res = client.post(
                        url + "/api/v1/context-chat/conversations",
                        json={"assessment_id": "default", "scan_id": "synthetic", "title": "soak"},
                    )
                    if conv_res.status_code == 201:
                        conv_id = str((conv_res.json().get("conversation") or {}).get("id") or "")
                except httpx.HTTPError:
                    conv_id = ""

                with sync_playwright() as pw:
                    browser = pw.chromium.launch(headless=True)
                    try:
                        page = browser.new_page(viewport={"width": 1440, "height": 900})
                        page.add_init_script("""const NativeSocket = window.WebSocket;
                        window.__wire = {count: 0, delayMs: 0, maxDelayMs: 0};
                        window.WebSocket = class extends NativeSocket {
                          constructor(...args) {
                            super(...args);
                            this.addEventListener('message', e => {
                              try {
                                const data = JSON.parse(e.data);
                                window.__wire.count++;
                                if (data.timestamp) {
                                  const d = Math.max(0, Date.now() - data.timestamp * 1000);
                                  window.__wire.delayMs = d;
                                  if (d > window.__wire.maxDelayMs) window.__wire.maxDelayMs = d;
                                }
                              } catch (_) {}
                            });
                          }
                        };""")
                        page.goto(url + "/monitor")
                        page.wait_for_selector("#eventLog")

                        app = browser.new_page(viewport={"width": 1440, "height": 900})
                        app.goto(url + "/app#/monitor")
                        app.wait_for_selector("#monitorModule")

                        cdp = page.context.new_cdp_session(page)
                        cdp.send("Performance.enable")
                        proc = psutil.Process(process.pid)
                        proc.cpu_percent()
                        start = time.monotonic()

                        with (args.output / "samples.jsonl").open("w") as output:
                            while time.monotonic() - start < args.seconds:
                                elapsed = time.monotonic() - start
                                sample: dict = {
                                    "elapsed": round(elapsed, 3),
                                    "cpu_percent": proc.cpu_percent(),
                                    "rss_bytes": proc.memory_info().rss,
                                    "disk_bytes": sum(
                                        p.stat().st_size
                                        for p in (args.output / "output").rglob("*")
                                        if p.is_file()
                                    ),
                                }
                                for path, name in [
                                    ("/synthetic-metrics", "server"),
                                    ("/api/v1/scan/findings", "findings"),
                                    ("/api/v1/context-chat/status", "chat_status"),
                                ]:
                                    t0 = time.perf_counter()
                                    response = client.get(url + path)
                                    sample[name + "_ms"] = round((time.perf_counter() - t0) * 1000, 3)
                                    sample[name + "_status"] = response.status_code
                                    if name == "server":
                                        sample["server"] = response.json()

                                if conv_id:
                                    t0 = time.perf_counter()
                                    chat_res = client.post(
                                        url + f"/api/v1/context-chat/conversations/{conv_id}/messages",
                                        json={
                                            "assessment_id": "default",
                                            "scan_id": "synthetic",
                                            "question": "現在の観測状況を要約してください",
                                        },
                                    )
                                    sample["chat_reply_ms"] = round((time.perf_counter() - t0) * 1000, 3)
                                    sample["chat_reply_status"] = chat_res.status_code

                                if args.sample_traffic:
                                    t0 = time.perf_counter()
                                    tr_res = client.get(url + "/api/v1/scan/traffic?offset=0&limit=50")
                                    sample["traffic_ms"] = round((time.perf_counter() - t0) * 1000, 3)
                                    sample["traffic_status"] = tr_res.status_code

                                t0 = time.perf_counter()
                                response = client.post(url + "/api/v1/scan/abort")
                                sample["stop_ms"] = round((time.perf_counter() - t0) * 1000, 3)
                                sample["stop_status"] = response.status_code

                                t0 = time.perf_counter()
                                app.evaluate("() => { location.hash = '#/findings'; }")
                                app.wait_for_selector("#findingsSurface:not([hidden])", timeout=15000)
                                app.evaluate("() => { location.hash = '#/monitor'; }")
                                app.wait_for_selector("#monitorModule:not([hidden])", timeout=15000)
                                sample["navigation_ms"] = round((time.perf_counter() - t0) * 1000, 3)

                                sample["browser"] = page.evaluate("""() => {
                                  const start = performance.now();
                                  const matches = _eventLogEntries.filter(e => e.message.includes('synthetic')).length;
                                  const searchMs = performance.now() - start;
                                  const healthEl = document.getElementById('monitorDeliveryHealth');
                                  return {
                                    stored: _eventLogEntries.length,
                                    dom: document.querySelectorAll('#eventLog .event-item').length,
                                    urlDom: document.querySelectorAll('#urlList .url-item').length,
                                    searchMs,
                                    matches,
                                    healthOk: Boolean(healthEl && healthEl.textContent.includes('取りこぼし') && healthEl.textContent.includes('未解析')),
                                    wire: window.__wire,
                                  };
                                }""")
                                sample["performance"] = {
                                    x["name"]: x["value"]
                                    for x in cdp.send("Performance.getMetrics")["metrics"]
                                    if x["name"] in (
                                        "JSHeapUsedSize", "Nodes", "LayoutCount",
                                        "RecalcStyleCount", "TaskDuration",
                                    )
                                }
                                samples.append(sample)
                                output.write(json.dumps(sample) + "\n")
                                output.flush()

                                remaining = args.seconds - (time.monotonic() - start)
                                if remaining <= 0:
                                    break
                                page.wait_for_timeout(min(args.interval, remaining) * 1000)

                        page.screenshot(path=str(args.output / "monitor.png"))
                        summary = summarize_samples(samples)
                        metadata = {
                            "seconds": round(time.monotonic() - start, 2),
                            "rate_requested": args.rate,
                            "evidence_every": args.evidence_every,
                            "llm": samples[-1]["server"]["effective_llm"],
                            "platform": sys.platform,
                            "machine": platform.machine(),
                            "cpu_count": os.cpu_count(),
                            "python": sys.version.split()[0],
                            **provenance,
                            "summary": summary,
                        }
                        (args.output / "metadata.json").write_text(
                            json.dumps(metadata, indent=2, ensure_ascii=False) + "\n",
                            encoding="utf-8",
                        )
                    finally:
                        browser.close()
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=float, default=30)
    parser.add_argument("--rate", type=int, default=300)
    parser.add_argument("--interval", type=float, default=30)
    parser.add_argument("--evidence-every", type=int, default=1)
    parser.add_argument("--sample-traffic", action="store_true")
    parser.add_argument("--output", type=Path, default=Path("monitor-benchmark"))
    parser.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--port", type=int, default=0, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if options.seconds <= 0 or options.rate <= 0 or options.interval <= 0 or options.evidence_every <= 0:
        parser.error("seconds, rate, interval and evidence-every must be positive")
    child(options) if options.child else measure(options)
