"""探索投影・保存データと UI の一致・順序性の回帰。"""
import json
import os
from pathlib import Path
import subprocess

import pytest
from fastapi.testclient import TestClient

from tests.ui_harness import UIHarness, require_browser, ui_harness
from wscan.exploration_graph import classify_work_status
from wscan.knowledge_task_views import _merge_entity, project_dual_graph
from wscan.monitor import MonitorServer, SESSION_COOKIE, _session_value
from wscan.passive_observation import build_observation_envelope, compact_envelope_for_audit_log

ROOT = Path(__file__).resolve().parents[1]


def test_execution_filter_complete_excludes_incomplete():
    js = """
    const m = require('./templates/ui/crawl-module.js');
    const dual = {task_view:{work_items:['complete','incomplete','running'].map(status => ({work_id:status,status}))}};
    const ids = m.projectGraphLayer(dual,'tasks',{execution:'complete'}).nodes.map(n => n.id);
    console.log(JSON.stringify(ids));
    """
    result = subprocess.run(["node", "-e", js], cwd=ROOT, check=True, capture_output=True, text=True)
    assert json.loads(result.stdout) == ["complete"]


@pytest.mark.parametrize("filters,expected", [
    ({"kind": "age"}, []), ({"provenance": "observed"}, []),
    ({"session_id": "session-a"}, []), ({"session_id": "SESSION-AB"}, []),
    ({"actor": "CRAWL"}, ["screen"]),
])
def test_enumerated_filters_are_exact_and_actor_is_free_text(filters, expected):
    js = """
    const m = require('./templates/ui/crawl-module.js');
    const dual = {knowledge_view:{entities:[{id:'screen',kind:'page',provenance:'unobserved',session_id:'session-ab',actor:'crawler'}]}};
    console.log(JSON.stringify(m.projectGraphLayer(dual,'knowledge',FILTERS).nodes.map(n => n.id)));
    """.replace("FILTERS", json.dumps(filters))
    result = subprocess.run(["node", "-e", js], cwd=ROOT, check=True, capture_output=True, text=True)
    assert json.loads(result.stdout) == expected


@pytest.mark.parametrize("kind", ["page", "traffic"])
def test_newer_entity_keeps_nonempty_metadata_without_exploration_noise(kind):
    def entity(timestamp, metadata):
        return {"id": "entity", "kind": kind, "timestamp": timestamp, "metadata": metadata,
                "actor": "crawler", "provenance": "observed", "inspection_status": "untested", "evidence_refs": []}
    entities = {}
    old = {"input_points": {"q": 1}, "exploration_error": "denied", "exploration_status": "excluded"}
    new = {"input_points": {}, "exploration_error": "", "exploration_status": "page"}
    if kind == "page":
        old["state_key"] = new["state_key"] = "cart"
    _merge_entity(entities, entity(1, old))
    merged = _merge_entity(entities, entity(2, new))
    assert merged["metadata"]["input_points"] == {"q": 1}
    assert merged["metadata"]["exploration_error"] == "denied"
    assert "exploration_methods" not in merged["metadata"]
    assert merged["metadata"]["exploration_status"] == ("page" if kind == "page" else "excluded")
    assert merged["timestamp"] == (2 if kind == "page" else 1)
    if kind == "traffic":
        assert "actors" not in merged["metadata"]


def test_screen_label_keeps_state_key_and_redacts_secrets():
    record = observation("label", "cart")
    record["url"] += "?token=fixture-sensitive"
    screen = next(e for e in project_dual_graph({"traffic_entries": [record]})["knowledge_view"]["entities"] if e["id"].startswith("screen_"))
    assert "cart" in screen["label"]
    assert "fixture-sensitive" not in screen["label"]
    record["observation"]["state_key"] = "token=fixture-state-sensitive"
    screen = next(e for e in project_dual_graph({"traffic_entries": [record]})["knowledge_view"]["entities"] if e["id"].startswith("screen_"))
    assert "fixture-state-sensitive" not in screen["label"]


def test_observation_metadata_survives_durable_format():
    event = build_observation_envelope({"url": "https://example.test/spa", "state_key": "cart",
        "exploration_method": "browser_crawler", "exploration_status": "excluded",
        "exploration_error": "permission_denied", "evidence_provenance": "unknown"})
    compact = compact_envelope_for_audit_log(event)
    assert compact["state_key"] == "cart"
    assert compact["exploration_status"] == "excluded"
    assert compact["exploration_error"] == "permission_denied"


def observation(ident, state, method="browser_crawler", ts=1):
    return {"id": ident, "url": "https://example.test/spa", "method": "GET", "status": 200,
            "ts": ts, "timestamp": ts, "session_id": "session-a", "actor": "crawler",
            "observation": {"state_key": state, "exploration_method": method,
                            "evidence_provenance": "observed", "exploration_status": "page"}}


def test_screen_identity_merge_and_late_events():
    records = [observation("first", "cart", ts=2), observation("second", "checkout", ts=3),
               observation("alternate", "cart", "llm_browser_agent", 4), observation("late", "cart", ts=1)]
    view = project_dual_graph({"scan_id": "example", "traffic_entries": records})
    screens = [e for e in view["knowledge_view"]["entities"] if e["id"].startswith("screen_")]
    assert len(screens) == 2
    cart = next(e for e in screens if e["metadata"]["state_key"] == "cart")
    assert len(cart["evidence_refs"]) == 3
    assert cart["metadata"]["exploration_methods"] == ["browser_crawler", "llm_browser_agent"]
    assert cart["timestamp"] == 4
    assert cart["inspection_status"] == "untested"
    assert any(e["kind"] == "observed_sequence" for e in view["knowledge_view"]["edges"])
    other = observation("other-session", "cart")
    other["session_id"] = "session-b"
    split = project_dual_graph({"traffic_entries": [records[0], other]})
    assert len([e for e in split["knowledge_view"]["entities"] if e["id"].startswith("screen_")]) == 2


@pytest.mark.parametrize("raw,expected", [("planned", "waiting"), ("running", "running"),
    ("blocked", "held"), ("cancelled", "cancelled"), ("complete", "complete"), ("failed", "failed"), ("future", "unknown")])
def test_work_status(raw, expected):
    assert classify_work_status(raw) == expected


def test_graph_pure_filters_and_request_order():
    js = """
    const m = require('./templates/ui/crawl-module.js');
    const d = {knowledge_view:{entities:[{id:'a',kind:'page',actor:'crawler',metadata:{state_key:'cart',exploration_method:'http_crawler'}}]}};
    console.log(JSON.stringify([
      m.projectGraphLayer(d,'knowledge',{actor:'crawler',source:'http_crawler',kind:'page'}).nodes.length,
      m.projectGraphLayer(d,'knowledge',{source:'browser_crawler'}).nodes.length,
      m.acceptGraphResponse(1,2,'a','a',4,3),
      m.acceptGraphResponse(2,2,'a','b',4,3),
      m.acceptGraphResponse(2,2,'a','a',2,3),
      m.acceptGraphResponse(2,2,'a','a',4,3)
    ]));
    """
    result = subprocess.run(["node", "-e", js], cwd=ROOT, check=True, capture_output=True, text=True)
    assert json.loads(result.stdout) == [1, 0, False, False, False, True]


def seed(directory):
    directory.mkdir(exist_ok=True, parents=True)
    (directory / "http_requests.jsonl").write_text("\n".join(json.dumps(observation(str(i), state, ts=i+1))
        for i, state in enumerate(["cart", "checkout"])), encoding="utf-8")
    state = {"schema_version": 1, "status": "running", "checkpoint_generation": 2,
             "exploration_plan": {"revision": 2, "updated_at": 1700000000, "remaining_budget": 12,
                 "replan_reason": "new observation", "items": [{"item_id": "candidate", "target": "https://example.test/spa", "method": "browser_crawler", "status": "planned"}]}}
    (directory / "agent_state.json").write_text(json.dumps(state), encoding="utf-8")
    return state


def test_persisted_dual_graph_api(tmp_path, monkeypatch):
    monkeypatch.setattr("wscan.monitor.OUTPUT_BASE", tmp_path)
    seed(tmp_path / "example")
    client = TestClient(MonitorServer(port=0, auth_token="test-secret").app)
    assert client.get("/api/v1/scans/example/dual-graph").status_code == 401
    client.cookies.set(SESSION_COOKIE, _session_value("test-secret"))
    result = client.get("/api/v1/scans/example/dual-graph")
    assert result.status_code == 200
    value = result.json()
    assert value["exploration"]["remaining_budget"] == 12
    assert value["exploration"]["by_status"] == {"waiting": 1}
    assert value["exploration"]["denominator"] == "unknown"
    assert len([e for e in value["knowledge_view"]["entities"] if e["id"].startswith("screen_")]) == 2


@pytest.mark.skipif(os.environ.get("WSCAN_E2E") != "1", reason="opt-in browser E2E")
def test_saved_graph_ui_and_resume(ui_harness: UIHarness):
    require_browser()
    directory = ui_harness.output_dir / "exploration-example"
    state = seed(directory)
    page = ui_harness.new_page(width=1440, height=1000)
    try:
        page.goto(f"{ui_harness.server_url}/app#/crawl?scan=exploration-example")
        page.locator('[data-graph-filter="layer"]').select_option("knowledge")
        page.locator('[data-graph-filter="entityKind"]').select_option("page")
        page.wait_for_function("document.querySelectorAll('.crawl-svg-node').length === 2")
        assert "残予算 12" in page.locator('.crawl-exploration-summary').inner_text()
        assert "checkpoint時刻" in page.locator('.crawl-exploration-summary').inner_text()
        page.locator('.crawl-svg-node').first.focus()
        page.keyboard.press('Enter')
        assert page.locator('.crawl-detail-drawer a').count() > 0
        page.keyboard.press('Escape')
        if os.environ.get("UPDATE_EXPLORATION_SCREENSHOT") == "1":
            records = []
            for i in range(12):
                record = observation(f"diagram-{i}", f"screen-{i}", ts=i + 10)
                record["url"] = "https://example.test/" + "/".join(["catalog", "products", "details"][0:1 + i % 3]) + f"/item-{i}"
                records.append(record)
            with (directory / "http_requests.jsonl").open("a", encoding="utf-8") as output:
                output.write("\n" + "\n".join(json.dumps(record) for record in records))
            page.reload()
            page.locator('[data-graph-filter="layer"]').select_option("knowledge")
            page.locator('[data-graph-filter="entityKind"]').select_option("page")
            page.wait_for_function("document.querySelectorAll('.crawl-svg-node').length >= 12")
            page.locator('.crawl-svg-node').first.evaluate("el => el.blur()")
            page.screenshot(path=str(ROOT / 'docs/images/app-exploration-graph.png'), full_page=False)
        state["checkpoint_generation"] = 3
        state["exploration_plan"].update(revision=3, remaining_budget=7, replan_reason="resumed")
        (directory / 'agent_state.json').write_text(json.dumps(state), encoding='utf-8')
        page.wait_for_function("document.querySelector('.crawl-exploration-summary').textContent.includes('残予算 7')", timeout=12000)
        assert 'resumed' in page.locator('.crawl-exploration-summary').inner_text()
        page.locator('[data-graph-filter="layer"]').select_option("tasks")
        page.locator('[data-graph-filter="entityKind"]').select_option("work_item")
        page.wait_for_function("document.querySelectorAll('.crawl-svg-node').length === 1")
        for generation, (status, category) in enumerate([
            ("blocked", "held"), ("cancelled", "cancelled"), ("running", "running"),
            ("complete", "complete"), ("failed", "failed"),
        ], 4):
            state["checkpoint_generation"] = generation
            state["exploration_plan"]["items"][0]["status"] = status
            (directory / 'agent_state.json').write_text(json.dumps(state), encoding='utf-8')
            page.get_by_role('button', name='更新', exact=True).click()
            page.wait_for_function("category => document.querySelector('.crawl-exploration-summary').textContent.includes(category)", arg=category)
    finally:
        page.close()


@pytest.mark.skipif(os.environ.get("WSCAN_E2E") != "1", reason="opt-in browser benchmark")
def test_large_graph_bounded_and_responsive(ui_harness: UIHarness):
    require_browser()
    seed(ui_harness.output_dir / "large-exploration")
    page = ui_harness.new_page(width=1440, height=1000)
    try:
        page.goto(f"{ui_harness.server_url}/app#/crawl?scan=large-exploration")
        page.wait_for_selector('[data-graph-filter="layer"]')
        value = page.evaluate("""async () => {
            const container = document.createElement('div');
            document.getElementById('crawlSurface').replaceChildren(container);
            const dual = {knowledge_view:{entities:Array.from({length:10000}, (_,i) => ({
                id:'screen-'+i,kind:'page',label:'Screen '+i,actor:'crawler',provenance:'observed',
                metadata:{exploration_method:'http_crawler'}
            })),edges:[]},exploration:{candidate_count:10000}};
            const instance = VulixCrawlModule.renderCrawlView(container, {api:{get:async url => ({ok:true,data:url.includes('dual-graph')?dual:{nodes:[],edges:[]}})}});
            await new Promise(requestAnimationFrame);
            const start = performance.now();
            const layer = container.querySelector('[data-graph-filter="layer"]');
            layer.value = 'knowledge'; layer.dispatchEvent(new Event('change'));
            await new Promise(requestAnimationFrame);
            const elapsed = performance.now()-start;
            const count = container.querySelectorAll('.crawl-svg-node').length;
            container.querySelectorAll('button').forEach(b => {if(b.textContent.includes('次の 200')) b.click();});
            return {elapsed,count,expanded:container.querySelectorAll('.crawl-svg-node').length};
        }""")
        assert value["count"] == 200
        assert value["expanded"] == 400
        assert value["elapsed"] < 250, value
        for width in [1440, 1280, 768]:
            page.set_viewport_size({"width": width, "height": 1000})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 2")
        # 中断後の再取得が先に完了しても、遅延応答で新しい予算を巻き戻さない。
        race = page.evaluate("""async () => {
            const container = document.createElement('div'); document.body.appendChild(container);
            const pending = [];
            const instance = VulixCrawlModule.renderCrawlView(container, {scanId:'race',api:{get:url => {
              if(url.includes('dual-graph')) return new Promise(resolve => pending.push(resolve));
              return Promise.resolve({ok:true,data:{nodes:[],edges:[]}});
            }}});
            await new Promise(requestAnimationFrame);
            const layer = container.querySelector('[data-graph-filter="layer"]');
            layer.value='knowledge'; layer.dispatchEvent(new Event('change'));
            Array.from(container.querySelectorAll('button')).find(b => b.textContent==='更新').click();
            const snapshot = (generation,budget) => ({ok:true,data:{knowledge_view:{entities:[]},
              exploration:{checkpoint_generation:generation,remaining_budget:budget}}});
            pending[1](snapshot(3,7)); await new Promise(requestAnimationFrame);
            pending[0](snapshot(2,12)); await new Promise(requestAnimationFrame);
            const text = container.querySelector('.crawl-exploration-summary').textContent;
            instance.destroy(); container.remove(); return text;
        }""")
        assert "残予算 7" in race
        assert "残予算 12" not in race
    finally:
        page.close()


def test_knowledge_layout_uses_columns_and_wraps_tall_groups():
    js = """
    const m = require('./templates/ui/crawl-module.js');
    const entities = Array.from({length:36}, (_,i) => ({id:String(i), kind:['page','form','param'][i%3], url:i<30?'https://example.test/a':'https://example.test/a/b/c'}));
    entities.push({id:'no-url',kind:'form'});
    const nodes=m.projectGraphLayer({knowledge_view:{entities}},'knowledge').nodes;
    for (const layer of ['tasks', undefined]) {
      const original = entities.map(n => ({...n, projectionLayer:layer}));
      const placed = m.layoutGraph(original,[]).nodes;
      if (new Set(placed.map(n => n.x)).size !== 1 || Math.max(...placed.map(n => n.y)) !== 40+36*68) throw Error('other layer changed');
    }
    console.log(JSON.stringify(m.layoutGraph(nodes,[]).nodes));
    """
    result = subprocess.run(["node", "-e", js], cwd=ROOT, check=True, capture_output=True, text=True)
    nodes = json.loads(result.stdout)
    assert len({n["x"] for n in nodes}) > 1
    assert len({(n["x"], n["y"]) for n in nodes}) == 37
    assert max(n["y"] for n in nodes) <= 40 + 11 * 68
