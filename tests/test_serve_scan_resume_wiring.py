"""serve-loop 再開受け渡し。run_serve を差し替えるため必須 smoke 外で実行する。"""
from __future__ import annotations

import httpx

from tests.test_serve_request_paths_run import _run_serve_once
from tests.test_serve_scan_resume import SOURCE, TARGET, make_source, server


def test_serve_passes_only_the_resolved_directory_to_the_engine(monkeypatch, server):
    """ID から解決した出力先だけを engine へ渡し、要求の resume_dir は無視する。"""
    _srv, _client, output = server
    make_source(output)

    async def submit(monitor):
        transport = httpx.ASGITransport(app=monitor.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765") as client:
            res = await client.post("/api/v1/scan", json={
                "url": TARGET, "checks": ["xss"], "resume_scan_id": SOURCE,
                "resume_dir": "/somewhere/else"})
            assert res.status_code == 200, res.text

    engines = _run_serve_once(monkeypatch, submit)
    assert engines[0]["resume_dir"] == str(output / SOURCE)
    assert engines[0]["output_dir"] != str(output / SOURCE)


def test_serve_checks_compatibility_again_when_it_runs(monkeypatch, server):
    """受け口を通らず届いた設定でも、不適合なら engine を作らない。"""
    _srv, _client, output = server
    make_source(output)

    async def submit(monitor):
        monitor.scan_request_data = {"url": TARGET, "checks": ["os"], "llm": "none",
                                     "resume_scan_id": SOURCE}
        monitor.scan_request_event.set()

    assert _run_serve_once(monkeypatch, submit) == []
