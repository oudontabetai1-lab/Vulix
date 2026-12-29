#!/usr/bin/env python3
"""Storage backend & projection load benchmark for docs/storage-ports-lifecycle.md.

Uses only temporary directories (cleaned up automatically) and makes no network calls.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from wscan.knowledge_task_views import (
    load_scan_observation_data,
    project_knowledge_view,
)
from wscan.scanners.base import finding_dict_confirmed
from wscan.storage_ports import (
    StorageBundle,
    _dir_size_bytes,
    measure_file_backend_profile,
)


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    k = (len(ordered) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return ordered[int(k)]
    return ordered[f] * (c - k) + ordered[c] * (k - f)


def _summarize_ms(samples: list[float]) -> dict[str, float]:
    return {
        "trials": len(samples),
        "median_ms": round(_percentile(samples, 50.0), 3),
        "p95_ms": round(_percentile(samples, 95.0), 3),
        "min_ms": round(min(samples), 3),
        "max_ms": round(max(samples), 3),
    }


def _cpu_model() -> str:
    if platform.system() == "Darwin":
        try:
            out = subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
            if out:
                return out
        except Exception:
            pass
    return platform.processor() or platform.machine()


def collect_environment() -> dict[str, Any]:
    return {
        "os": f"{platform.system()} {platform.release()}",
        "arch": platform.machine(),
        "cpu": _cpu_model(),
        "cpu_count": os.cpu_count() or 0,
        "python": sys.version.split()[0],
    }


def _populate_runs_canonical(bundle: StorageBundle, count: int) -> float:
    """Write canonical run JSON files directly and rebuild index.json."""
    runs_dir = bundle.runs.base_dir / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    base_ts = 1700000000.0
    for i in range(count):
        rec = {
            "project_id": "bench-proj",
            "inspection_id": "bench-insp",
            "scan_id": f"bench-scan-{i}",
            "run_id": f"bench-r-{i}",
            "status": "completed",
            "schema_set": {"checkpoint": "1.0.0"},
            "retention_seconds": None,
            "created_at": base_ts + i * 0.001,
            "updated_at": base_ts + i * 0.001,
        }
        (runs_dir / f"bench-r-{i}.json").write_text(
            json.dumps(rec, sort_keys=True, separators=(",", ":")),
            encoding="utf-8",
        )
    t0 = time.perf_counter()
    bundle.runs.rebuild_index()
    return (time.perf_counter() - t0) * 1000.0


def _populate_traffic_canonical(bundle: StorageBundle, count: int) -> float:
    """Write canonical traffic entry JSON files and derived index.json."""
    entries_dir = bundle.traffic.base_dir / "entries"
    entries_dir.mkdir(parents=True, exist_ok=True)
    base_ts = 1700000000.0
    index_entries: dict[str, dict[str, Any]] = {}
    for i in range(count):
        eid = f"bench-e-{i:06d}"
        ts = base_ts + i * 0.001
        url = f"https://example.invalid/item/{i}"
        rec = {
            "entry_id": eid,
            "scan_id": "bench-scan-0",
            "url": url,
            "method": "GET",
            "status_code": 200,
            "has_raw": False,
            "raw_storage_consented": False,
            "retention_seconds": None,
            "created_at": ts,
        }
        (entries_dir / f"{eid}.json").write_text(
            json.dumps(rec, sort_keys=True, separators=(",", ":")),
            encoding="utf-8",
        )
        index_entries[eid] = {
            "entry_id": eid,
            "scan_id": "bench-scan-0",
            "url": url,
            "status_code": 200,
            "created_at": ts,
            "retention_seconds": None,
            "has_raw": False,
        }
    t0 = time.perf_counter()
    (bundle.traffic.base_dir / "index.json").write_text(
        json.dumps({"version": 1, "entries": index_entries}, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )
    return (time.perf_counter() - t0) * 1000.0


def bench_runs(scales: list[int], write_trials: int, op_trials: int) -> list[dict[str, Any]]:
    results = []
    for n in scales:
        with tempfile.TemporaryDirectory(prefix=f"vulix-bench-runs-{n}-") as td:
            root = Path(td)
            full_write_ms: list[float] = []
            full_list_ms: list[float] = []
            mode = "measure_file_backend_profile"
            rebuild_ms = None
            total_bytes = 0
            index_bytes = 0

            if n <= 1000:
                last_bundle = None
                for t in range(write_trials):
                    b = StorageBundle.from_base_dir(root / f"trial-{t}")
                    prof = measure_file_backend_profile(b, num_runs=n, num_artifacts=1, num_traffic=1)
                    full_write_ms.append(prof["latency_ms"]["runs_write_total"])
                    full_list_ms.append(prof["latency_ms"]["runs_list"])
                    last_bundle = b
                assert last_bundle is not None
                b_eval = last_bundle
            else:
                mode = "canonical_seed_plus_incremental"
                b_eval = StorageBundle.from_base_dir(root / "seeded")
                rebuild_ms = round(_populate_runs_canonical(b_eval, n), 3)

            # Measure list_runs (page 100 and full N)
            list_page_ms: list[float] = []
            list_all_ms: list[float] = []
            for _ in range(op_trials):
                t0 = time.perf_counter()
                b_eval.runs.list_runs(limit=100)
                list_page_ms.append((time.perf_counter() - t0) * 1000.0)

                t1 = time.perf_counter()
                b_eval.runs.list_runs(limit=n)
                list_all_ms.append((time.perf_counter() - t1) * 1000.0)

            # Measure incremental single save_run at scale N
            inc_write_ms: list[float] = []
            for i in range(op_trials):
                t0 = time.perf_counter()
                b_eval.runs.save_run({
                    "project_id": "bench-proj",
                    "inspection_id": "bench-insp",
                    "scan_id": f"bench-scan-inc-{i}",
                    "run_id": f"bench-r-inc-{i}",
                    "status": "completed",
                })
                inc_write_ms.append((time.perf_counter() - t0) * 1000.0)

            total_bytes = _dir_size_bytes(b_eval.runs.base_dir)
            idx_path = b_eval.runs.base_dir / "index.json"
            index_bytes = idx_path.stat().st_size if idx_path.is_file() else 0

            results.append({
                "count": n,
                "mode": mode,
                "full_write": _summarize_ms(full_write_ms) if full_write_ms else None,
                "rebuild_index_ms": rebuild_ms,
                "single_write_at_n": _summarize_ms(inc_write_ms),
                "list_100": _summarize_ms(list_page_ms),
                "list_all": _summarize_ms(list_all_ms),
                "runs_dir_bytes": total_bytes,
                "index_bytes": index_bytes,
            })
    return results


def bench_traffic(scales: list[int], write_trials: int, op_trials: int) -> list[dict[str, Any]]:
    results = []
    for n in scales:
        with tempfile.TemporaryDirectory(prefix=f"vulix-bench-traffic-{n}-") as td:
            root = Path(td)
            full_write_ms: list[float] = []
            mode = "measure_file_backend_profile"
            rebuild_ms = None

            if n <= 1000:
                last_bundle = None
                for t in range(write_trials):
                    b = StorageBundle.from_base_dir(root / f"trial-{t}")
                    prof = measure_file_backend_profile(b, num_runs=1, num_artifacts=1, num_traffic=n)
                    full_write_ms.append(prof["latency_ms"]["traffic_write_total"])
                    last_bundle = b
                assert last_bundle is not None
                b_eval = last_bundle
            else:
                mode = "canonical_seed_plus_incremental"
                b_eval = StorageBundle.from_base_dir(root / "seeded")
                rebuild_ms = round(_populate_traffic_canonical(b_eval, n), 3)

            # Measure query_entries (page 100 and full N)
            query_page_ms: list[float] = []
            query_all_ms: list[float] = []
            for _ in range(op_trials):
                t0 = time.perf_counter()
                b_eval.traffic.query_entries(limit=100)
                query_page_ms.append((time.perf_counter() - t0) * 1000.0)

                if n <= 10000:
                    t1 = time.perf_counter()
                    b_eval.traffic.query_entries(limit=n)
                    query_all_ms.append((time.perf_counter() - t1) * 1000.0)
            if n > 10000:
                # Full scan at 50,000 opens 50,000 files; run 3 trials
                for _ in range(3):
                    t1 = time.perf_counter()
                    b_eval.traffic.query_entries(limit=n)
                    query_all_ms.append((time.perf_counter() - t1) * 1000.0)

            # Measure incremental single append_entry at scale N
            inc_write_ms: list[float] = []
            for i in range(op_trials):
                t0 = time.perf_counter()
                b_eval.traffic.append_entry({
                    "scan_id": "bench-scan-0",
                    "url": f"https://example.invalid/inc/{i}",
                    "status_code": 200,
                })
                inc_write_ms.append((time.perf_counter() - t0) * 1000.0)

            total_bytes = _dir_size_bytes(b_eval.traffic.base_dir)
            idx_path = b_eval.traffic.base_dir / "index.json"
            index_bytes = idx_path.stat().st_size if idx_path.is_file() else 0

            results.append({
                "count": n,
                "mode": mode,
                "full_write": _summarize_ms(full_write_ms) if full_write_ms else None,
                "rebuild_index_ms": rebuild_ms,
                "single_write_at_n": _summarize_ms(inc_write_ms),
                "query_100": _summarize_ms(query_page_ms),
                "query_all": _summarize_ms(query_all_ms),
                "traffic_dir_bytes": total_bytes,
                "index_bytes": index_bytes,
            })
    return results


def _make_evidence_payload(num_findings: int) -> dict[str, Any]:
    pages_count = max(10, min(500, num_findings // 5))
    visited_urls = [f"https://example.invalid/page/{i}" for i in range(pages_count)]
    findings = []
    check_types = ("xss", "sqli", "csrf", "open_redirect", "ssrf")
    severities = ("critical", "high", "medium", "low", "info")
    for i in range(num_findings):
        p = i % pages_count
        findings.append({
            "id": f"f-{i:06d}",
            "check_type": check_types[i % len(check_types)],
            "severity": severities[i % len(severities)],
            "url": f"https://example.invalid/page/{p}?q=test",
            "field": f"param_{i % 12}",
            "payload": f"' OR '{i}'='{i}",
            "evidence": f"Reflected marker in response body for finding #{i}",
            "verification_state": "reproduced" if i % 2 == 0 else "assumed",
            "source": "scanner",
            "cvss_score": 7.5,
            "timestamp": 1700000000.0 + i,
        })
    return {
        "scan_id": f"bench-ev-{num_findings}",
        "target": "https://example.invalid",
        "status": "done",
        "mode": "normal",
        "visited_urls": visited_urls,
        "findings": findings,
        "coverage": {"visited_pages": pages_count, "findings_total": num_findings},
    }


def bench_evidence_and_knowledge(scales: list[int], trials: int) -> list[dict[str, Any]]:
    results = []
    for n in scales:
        payload = _make_evidence_payload(n)
        with tempfile.TemporaryDirectory(prefix=f"vulix-bench-ev-{n}-") as td:
            scan_dir = Path(td)
            ev_path = scan_dir / "evidence.json"

            write_ms: list[float] = []
            read_ms: list[float] = []
            load_obs_ms: list[float] = []
            proj_ms: list[float] = []
            file_bytes = 0
            proj_meta: dict[str, Any] = {}

            for _ in range(trials):
                t0 = time.perf_counter()
                raw_text = json.dumps(payload, ensure_ascii=False)
                ev_path.write_text(raw_text, encoding="utf-8")
                write_ms.append((time.perf_counter() - t0) * 1000.0)
                file_bytes = ev_path.stat().st_size

                t1 = time.perf_counter()
                loaded = json.loads(ev_path.read_text(encoding="utf-8"))
                findings = loaded.get("findings") or []
                _ = sum(1 for f in findings if isinstance(f, dict) and finding_dict_confirmed(f))
                read_ms.append((time.perf_counter() - t1) * 1000.0)

                t2 = time.perf_counter()
                obs = load_scan_observation_data(scan_dir, scan_id=payload["scan_id"])
                load_obs_ms.append((time.perf_counter() - t2) * 1000.0)

                t3 = time.perf_counter()
                kv = project_knowledge_view(obs)
                proj_ms.append((time.perf_counter() - t3) * 1000.0)

                proj_meta = {
                    "entities": len(kv.get("entities") or []),
                    "edges": len(kv.get("edges") or []),
                    "truncated": bool(kv.get("truncated")),
                    "response_bytes": len(json.dumps(kv, ensure_ascii=False).encode("utf-8")),
                }

            results.append({
                "findings": n,
                "file_bytes": file_bytes,
                "evidence_write": _summarize_ms(write_ms),
                "evidence_read": _summarize_ms(read_ms),
                "knowledge_load_obs": _summarize_ms(load_obs_ms),
                "knowledge_project": _summarize_ms(proj_ms),
                "knowledge_meta": proj_meta,
            })
    return results


def _parse_scales(raw: str) -> list[int]:
    return [int(x.strip()) for x in raw.split(",") if x.strip()]


def main() -> int:
    ap = argparse.ArgumentParser(description="Benchmark Vulix FileBackend, evidence.json, and Knowledge projection.")
    ap.add_argument("--write-trials", type=int, default=3, help="Trials for full measure_file_backend_profile runs")
    ap.add_argument("--op-trials", type=int, default=5, help="Trials for read/list/incremental/projection operations")
    ap.add_argument("--runs-scales", default="100,1000,5000", help="Comma-separated run counts")
    ap.add_argument("--traffic-scales", default="1000,10000,50000", help="Comma-separated traffic entry counts")
    ap.add_argument("--findings-scales", default="100,1000,10000", help="Comma-separated finding counts")
    ap.add_argument("--json", action="store_true", help="Output JSON only")
    args = ap.parse_args()

    out = {
        "environment": collect_environment(),
        "runs": bench_runs(_parse_scales(args.runs_scales), write_trials=args.write_trials, op_trials=args.op_trials),
        "traffic": bench_traffic(_parse_scales(args.traffic_scales), write_trials=args.write_trials, op_trials=args.op_trials),
        "evidence_and_knowledge": bench_evidence_and_knowledge(_parse_scales(args.findings_scales), trials=args.op_trials),
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
