"""検査値カタログの選択を、実 engine・実ブラウザで通す（loopback だけ。WSCAN_E2E=1）。

脆弱な入力と安全な対を同じ検査にかける。利用者項目の値は内蔵 YAML から実行時に読み、
内蔵の候補列は試験側で空にする。
"""
import asyncio
import copy
import json
import os
import socket
import threading
import time
from pathlib import Path
from urllib.parse import parse_qsl

import pytest
import uvicorn
import yaml

from tests.fixtures import realistic_intranet, realistic_site
from tests.test_phase_send_boundary_acceptance import (  # noqa: F401  fixture
    full_browser_never_reaches_outside, make_engine, run_scan, target,
)
from wscan import notification, payload_catalog as catalog
from wscan.engine import ScanEngine
from wscan.payload_mutator import BYPASS_SEEDS
from wscan.scanners import os_injection, sqli

pytestmark = pytest.mark.skipif(os.environ.get("WSCAN_E2E") != "1", reason="WSCAN_E2E=1 で実ブラウザ")

YAML_PAYLOADS = yaml.safe_load(
    (Path(__file__).parent.parent / "config" / "default_payloads.yaml").read_text(encoding="utf-8"))
FIXED = {*sqli.AUTH_BYPASS_PAYLOADS, *sqli.TIME_BASED_PAYLOADS, *os_injection.TIME_BASED_PAYLOADS,
         *(v for pair in sqli.BOOLEAN_PAIRS for v in pair), *(v for seeds in BYPASS_SEEDS.values() for v in seeds)}
CAP = 8
# (app, [(check, path, query)], checks)。安全な対は同じ検査の中で叩く。
TARGETS = {
    "site": (realistic_site, ["xss", "sqli", "path_traversal"],
             [("xss", "/search", "q=jacket"), ("sqli", "/products", "category=outerwear"),
              ("path_traversal", "/files/download", "doc=catalog.pdf")],
             ["/help?query=returns", "/catalog?sort=price", "/files/manual?name=sizing"]),
    "intranet": (realistic_intranet, ["os"], [("os", "/tools/ping", "host=127.0.0.1")],
                 ["/tools/dns-lookup?name=intranet.local"]),
}


def _selection(checks):
    """check ごとに YAML の値 CAP+2 件（うち 1 件は無効）の replace 集合を作る。"""
    data, selected, values, disabled = catalog.empty_catalog(), {}, {}, {}
    for check in checks:
        listed = [v for v in dict.fromkeys(YAML_PAYLOADS[check]) if v not in FIXED][:CAP + 2]
        assert len(listed) == CAP + 2
        values[check], disabled[check] = listed[:-1], listed[-1]
        refs = []
        for number, value in enumerate(listed):
            entry_id = f"user-{check}-{number}".replace("_", "-")
            data = catalog.add_entry(data, {
                "id": entry_id, "version": 1, "enabled": value != disabled[check], "name": "item", "check": check,
                "category": "user", "tags": [], "purpose": "acceptance", "conditions": {}, "literal": value})
            refs.append({"entry_id": entry_id, "version": 1})
        set_id = f"set-{check}".replace("_", "-")
        data["sets"].append({"id": set_id, "check": check, "mode": "replace", "refs": refs})
        selected[check] = set_id
    request = {"current": catalog.validate(data), "revision": 1, "selection": selected}
    return request, values, disabled


def _serve(app):
    seen = []

    async def recording(scope, receive, send):
        if scope["type"] != "http":
            return await app(scope, receive, send)
        body, message = b"", {"more_body": True}
        messages = []
        while message.get("more_body"):
            message = await receive()
            messages.append(message)
            body += message.get("body", b"")
        seen.append((scope["method"], scope["path"], scope["query_string"].decode("latin-1"),
                     body.decode("latin-1")))

        async def replay():
            return messages.pop(0) if messages else await receive()

        await app(scope, replay, send)

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server = uvicorn.Server(uvicorn.Config(recording, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started:
        assert time.time() < deadline
        time.sleep(0.05)
    return server, thread, f"http://127.0.0.1:{port}", seen


def _sent(seen, value):
    """その値を入力欄の値として受けた要求の数。"""
    return sum(value in [v for _, v in parse_qsl(query) + parse_qsl(body)] for _, _, query, body in seen)


def _engine(base, urls, checks, output, **kwargs):
    engine = ScanEngine(
        base + urls[0], target_urls=[base + url for url in urls], checks=list(checks), llm_provider="none",
        headless=True, output_dir=str(output), open_report=False, depth=1, fast_mode=True, max_payloads=CAP,
        request_delay=0, use_planner=False, sarif=True, timeout=8, navigation_retries=0,
        enable_waf_detection=False, enable_ai_analysis=False, enable_adaptive_payloads=False,
        enable_sitemap_crawl=False, enable_payload_evolution=False, enable_payload_mutation=False,
        enable_payload_learning=True, webhook_url="http://127.0.0.1:9/hook", **kwargs)
    engine.default_payloads = {}  # 内蔵の列を試験側で差し替える
    return engine


@pytest.mark.parametrize("name", TARGETS)
def test_selected_values_on_vulnerable_and_safe_twins(name, tmp_path, monkeypatch):
    fixture, checks, vulnerable, safe = TARGETS[name]
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path / "state"))
    notified = []  # 通知本文を組んだ finding（確証したものだけが届く）

    async def record(self, payload):
        pass

    build = notification.NotificationManager._build_finding_payload
    monkeypatch.setattr(notification.NotificationManager, "_send", record)
    monkeypatch.setattr(notification.NotificationManager, "_build_finding_payload",
                        lambda self, finding, target: notified.append(finding) or build(self, finding, target))
    request, values, disabled = _selection(checks)
    urls = [f"{path}?{query}" for _, path, query in vulnerable] + safe
    server, thread, base, seen = _serve(fixture.create_app())
    try:
        engine = _engine(base, urls, checks, tmp_path / "scan", payload_catalog=copy.deepcopy(request))
        asyncio.run(asyncio.wait_for(engine.run(), 200))
        findings = engine.all_findings
        summary = [(f.check_type, f.url.removeprefix(base).split("?")[0], f.field_name, f.verification_state,
                    "payload_catalog" in f.evidence_details) for f in findings]
        print(name, summary, [n for n in engine.wave_errors if "payload_catalog" in n])

        for check, path, _ in vulnerable:
            hits = [f for f in findings if f.check_type == check and path in f.url]
            assert hits, (check, summary)
            for finding in hits:
                if "payload_catalog" in finding.evidence_details:
                    assert not finding.verified, summary
        # 利用者の値で当たり続けても、欄は保留にならない
        assert not [n for n in engine.wave_errors if "dialog" in n], engine.wave_errors
        marked = [f for f in findings if "payload_catalog" in f.evidence_details]
        assert marked, summary
        assert not [f for f in findings if any(path.split("?")[0] == f.url.removeprefix(base).split("?")[0]
                                               for path in safe)], summary
        for check in checks:
            assert not _sent(seen, disabled[check])
            assert f"payload_catalog_omitted:{check}:disabled:1" in engine.wave_errors
            assert f"payload_catalog_omitted:{check}:cap:1" in engine.wave_errors
        # 通知・学習・report
        assert not [f for f in notified if "payload_catalog" in f.evidence_details]
        learned = [p.read_text(encoding="utf-8") for p in (tmp_path / "state").rglob("payload_learning.json")]
        learned = "".join(json.dumps(json.loads(text)) for text in learned)
        assert not [f for f in marked if json.dumps(f.payload) in learned]
        sarif = json.loads(next((tmp_path / "scan").rglob("*.sarif")).read_text())
        noted = [r for r in sarif["runs"][0]["results"] if r.get("properties", {}).get("payload_catalog")]
        assert len(noted) == len(marked) and {r["level"] for r in noted} == {"note"}
        html = "".join(p.read_text(encoding="utf-8") for p in (tmp_path / "scan").rglob("*.html"))
        assert "assumed (unconfirmed)" in html

        # 再開: 同じ写しを使い、送り終えた列は送り直さない（復元した finding の再検証だけは送る）
        found = {f.payload for f in findings}
        before = {value: _sent(seen, value) for check in checks for value in values[check] if value not in found}
        resumed = _engine(base, urls, checks, tmp_path / "scan", resume_dir=str(tmp_path / "scan"))
        asyncio.run(asyncio.wait_for(resumed.run(), 200))
        assert resumed.payload_catalog_snapshot == engine.payload_catalog_snapshot
        assert sum(before.values()) > 0
        assert {value: _sent(seen, value) for value in before} == before

        # 壊れた写し: 対象へ何も送らない
        path = tmp_path / "scan" / "checkpoint.json"
        saved = json.loads(path.read_text())
        saved["payload_catalog"]["digest"] = "0" * len(saved["payload_catalog"]["digest"])
        path.write_text(json.dumps(saved))
        requests = len(seen)
        broken = _engine(base, urls, checks, tmp_path / "scan", resume_dir=str(tmp_path / "scan"))
        with pytest.raises(catalog.CatalogError):
            asyncio.run(asyncio.wait_for(broken.run(), 200))
        assert len(seen) == requests
    finally:
        server.should_exit = True
        thread.join(5)


@pytest.mark.parametrize("limit", [None, 12], ids=["unlimited", "capped"])
def test_selected_values_are_counted_by_the_authority_gate(target, tmp_path, limit):
    values = ["catalogsymbol1", "catalogsymbol2"]
    entries = [{"id": f"item{n}", "version": 1, "enabled": True, "name": "item", "check": "xss",
                "category": "user", "tags": [], "purpose": "", "conditions": {}, "literal": value}
               for n, value in enumerate(values)]
    data = {**catalog.empty_catalog(), "entries": entries, "sets": [
        {"id": "symbols", "check": "xss", "mode": "replace",
         "refs": [{"entry_id": e["id"], "version": 1} for e in entries]}]}
    selected = {"current": catalog.validate(data), "revision": 1, "selection": {"xss": "symbols"}}

    owner, engine, _ = run_scan(
        target, tmp_path, checks=["xss"], limits={"target_requests": limit} if limit else None,
        engine_kwargs={"payload_catalog": selected})

    budget = owner.execution_state.budget_ref
    assert len(target.hits) <= budget.used["target_requests"], (budget.used, target.hits)
    assert budget.reserved["target_requests"] == 0
    if limit:
        assert budget.used["target_requests"] <= limit, target.hits
        return
    for value in values:
        assert any(value in path for path in target.hits), target.hits
    state = json.loads((tmp_path / "scan" / "checkpoint.json").read_text())
    assert state["payload_catalog"] == engine.payload_catalog_snapshot
