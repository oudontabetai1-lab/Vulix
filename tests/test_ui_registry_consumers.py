"""Findings/Crawl/Traffic 画面が viewer registry を照会して表示を選ぶことの検証。

1. 純粋関数（Node）: resolveViewer の専用/汎用判定、manifest 読込の共有と失敗時の再取得、
   各画面ヘルパーが registry の結果に従うこと。
2. 実ブラウザ（ui_harness、Chromium が無ければ skip）: 既知種別は専用表示のまま、未登録種別と
   manifest 取得失敗は「専用表示なし」を明示し、秘密値を出さないこと。
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess

import pytest

from tests.ui_harness import UIHarness, require_browser, STANDARD_VIEWPORTS, ui_harness  # noqa: F401
from wscan.ui_registry import build_ui_capability_manifest

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "templates" / "ui"
SECRET = "SENTINEL_REGISTRY_CONSUMER_SECRET_4242"
NORMAL_SCAN = "20261026_100000"


def _node(body: str):
    script = f"""
class Element {{
  constructor(tag) {{ this.tagName = tag; this.children = []; this.nodeType = 1; this.className = '';
    this._text = ''; this.dataset = {{}}; this.style = {{}}; this.attrs = {{}}; }}
  appendChild(item) {{ this.children.push(item); return item; }}
  append(...items) {{ items.forEach(item => this.appendChild(item)); }}
  setAttribute(k, v) {{ this.attrs[k] = String(v); }}
  set textContent(value) {{ this._text = String(value); this.children = []; }}
  get textContent() {{ return this._text + this.children.map(item => item.textContent).join(''); }}
}}
global.window = global;
global.document = {{ createElement: tag => new Element(tag) }};
require({json.dumps(str(UI / 'feature-viewer-registry.js'))});
eval(require('fs').readFileSync({json.dumps(str(UI / 'evidence-viewer-registry.js'))}, 'utf-8'));
const R = global.VulixFeatureViewerRegistry;
const manifest = {json.dumps(build_ui_capability_manifest())};
const ready = R.viewerStateFrom(manifest);
(async () => {{ {body} }})().catch(err => {{ console.error(err); process.exit(1); }});
"""
    proc = subprocess.run(["node", "-"], input=script, text=True, capture_output=True, cwd=ROOT, check=True)
    return json.loads(proc.stdout)


def test_manifest_declares_screen_viewers():
    assert build_ui_capability_manifest()["viewers"] == ["evidence", "traffic"]


def test_resolve_viewer_dedicated_and_generic_reasons():
    result = _node("""
console.log(JSON.stringify([
  R.resolveViewer(ready, 'evidence', 'http'),
  R.resolveViewer(ready, 'evidence', 'fallback'),
  R.resolveViewer(ready, 'evidence', 'dummy_kind', {localViewer: true}),
  R.resolveViewer(ready, 'traffic'),
  R.resolveViewer(ready, 'future_viewer'),
  R.resolveViewer({status: 'unavailable', manifest: null}, 'evidence', 'http'),
  R.resolveViewer(R.viewerStateFrom({evidence_types: ['http']}), 'evidence', 'http'),
  R.resolveViewer(null, 'traffic'),
]));
""")
    assert [r["dedicated"] for r in result] == [True, False, True, True, False, False, False, False]
    assert [r["reason"] for r in result[1:2] + result[4:]] == [
        "type_unregistered", "viewer_unregistered",
        "manifest_unavailable", "manifest_unavailable", "manifest_unavailable",
    ]
    assert all(r["label"] for r in result if not r["dedicated"])


def test_manifest_load_is_shared_on_success_and_retried_after_failure():
    result = _node("""
let calls = 0;
const fail = async () => { calls += 1; throw new Error('cancelled'); };
const bad = async () => { calls += 1; return {ok: true, data: {nope: 1}}; };
const good = async (path) => { calls += 1; return {isSuccess: () => true, data: manifest, path}; };
const s1 = await R.loadViewerManifest(fail);
const s2 = await R.loadViewerManifest(bad);
const s3 = await R.loadViewerManifest(good);
const s4 = await R.loadViewerManifest(fail);
console.log(JSON.stringify({states: [s1.status, s2.status, s3.status, s4.status], calls}));
""")
    assert result == {"states": ["unavailable", "unavailable", "ready", "ready"], "calls": 3}


def test_findings_evidence_follows_registry_resolution():
    result = _node(f"""
require({json.dumps(str(UI / 'findings-module.js'))});
const FM = global.VulixFindingsModule;
const xss = {{check_type: 'xss', evidence: 'reflected'}};
const cors = {{check_type: 'cors', evidence: 'kept evidence', evidence_details: {{token: '{SECRET}', origin: '*'}}}};
console.log(JSON.stringify({{
  known: FM.renderEvidenceContent(xss, ready),
  unknown: FM.renderEvidenceContent(cors, ready),
  failed: FM.renderEvidenceContent(xss, {{status: 'unavailable', manifest: null}}),
}}));
""")
    assert 'data-evidence-kind="dom"' in result["known"] and 'data-viewer="dedicated"' in result["known"]
    assert "DOM/text evidence" in result["known"] and "専用表示なし" not in result["known"]
    assert 'data-viewer="generic"' in result["unknown"] and "未登録の証跡種別" in result["unknown"]
    assert "kept evidence" in result["unknown"]  # 汎用表示でも証跡本文は残す（空にしない）
    assert "[redacted]" in result["unknown"] and SECRET not in result["unknown"]
    assert 'data-viewer="generic"' in result["failed"] and "viewer 定義を取得できません" in result["failed"]
    assert "DOM/text evidence" not in result["failed"]


def test_crawl_finding_viewer_label_uses_registry():
    result = _node(f"""
require({json.dumps(str(UI / 'crawl-module.js'))});
const C = global.VulixCrawlModule;
console.log(JSON.stringify([
  C.describeFindingViewer({{check_type: 'xss'}}, ready),
  C.describeFindingViewer({{check_type: 'cors'}}, ready),
  C.describeFindingViewer({{check_type: 'xss'}}, null),
]));
""")
    assert result[0] == {"kind": "dom", "generic": False, "text": "証跡表示: DOM"}
    assert result[1]["generic"] is True and "専用表示なし" in result[1]["text"]
    assert result[2]["generic"] is True and "viewer 定義を取得できません" in result[2]["text"]


def test_traffic_detail_uses_registered_viewer_or_redacted_generic():
    result = _node(f"""
require({json.dumps(str(UI / 'traffic-module.js'))});
const T = global.VulixTrafficModule || require({json.dumps(str(UI / 'traffic-module.js'))});
const entry = {{method: 'GET', url: 'http://u:{SECRET}@example.local/a?token={SECRET}', status: 200,
  request_headers: {{Authorization: 'Bearer {SECRET}', Accept: 'text/html'}}, post_data_preview: 'user=a&password={SECRET}'}};
const dedicated = T.renderTrafficDetailBody(entry, ready);
const generic = T.renderTrafficDetailBody(entry, {{status: 'unavailable', manifest: null}});
console.log(JSON.stringify({{
  registered: Boolean(R.screenViewers.viewers.traffic),
  dedicated: {{viewer: dedicated.dataset.viewer, text: dedicated.textContent}},
  generic: {{cls: generic.className, role: generic.attrs.role, text: generic.textContent}},
}}));
""")
    assert result["registered"] is True
    assert result["dedicated"]["viewer"] == "traffic"
    assert "リクエスト詳細" in result["dedicated"]["text"] and "Accept" in result["dedicated"]["text"]
    assert "ui-registry-generic" in result["generic"]["cls"] and result["generic"]["role"] == "note"
    assert "専用表示なし" in result["generic"]["text"] and "viewer 定義を取得できません" in result["generic"]["text"]
    for part in ("dedicated", "generic"):
        assert SECRET not in result[part]["text"]


def _seed_traffic(harness: UIHarness) -> None:
    entry = {
        "id": "req_reg_1", "method": "GET", "status": 200, "ts": 1700000010.0,
        "url": f"http://store.internal.local/search?q=test&token={SECRET}",
        "request_headers": {"Authorization": f"Bearer {SECRET}", "Accept": "text/html"},
    }
    (harness.output_dir / NORMAL_SCAN / "http_requests.jsonl").write_text(json.dumps(entry), encoding="utf-8")


def _assert_no_secret(page) -> None:
    assert SECRET not in page.locator("body").inner_text()
    assert SECRET not in page.evaluate("() => location.href")


def test_browser_screens_select_viewers_through_registry(ui_harness: UIHarness):  # noqa: F811
    require_browser()
    ui_harness.seed_representative_scans()
    _seed_traffic(ui_harness)
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    base = ui_harness.server_url
    try:
        # Findings: 既知種別（xss→DOM）は専用表示、未登録（sqli→fallback）は専用表示なしを明示
        page.goto(f"{base}/app#/findings?scan={NORMAL_SCAN}&finding=f_xss_01", wait_until="domcontentloaded")
        page.wait_for_selector("#findingsDetailContent .evidence-viewer[data-viewer]")
        section = page.locator("#findingsDetailContent .evidence-viewer")
        assert section.get_attribute("data-viewer") == "dedicated"
        assert section.get_attribute("data-evidence-kind") == "dom"
        assert page.locator("#findingsDetailContent .evidence-viewer-generic-note").count() == 0

        page.goto(f"{base}/app#/findings?scan={NORMAL_SCAN}&finding=f_sqli_01", wait_until="domcontentloaded")
        page.wait_for_function(
            "() => document.querySelector('#findingsDetailContent .evidence-viewer')?.dataset.viewer === 'generic'")
        note = page.locator("#findingsDetailContent .evidence-viewer-generic-note")
        assert "専用表示なし" in note.inner_text() and note.get_attribute("role") == "note"
        assert "Boolean equivalence difference observed" in page.locator("#findingsDetailContent").inner_text()

        # Crawl: finding カードに registry 照会の証跡表示ラベル
        page.goto(
            f"{base}/app#/crawl?scan={NORMAL_SCAN}&url=http%3A%2F%2Fstore.internal.local%2Fsearch%3Fq%3Dtest",
            wait_until="domcontentloaded",
        )
        page.wait_for_selector(".crawl-finding-viewer")
        assert page.locator(".crawl-finding-viewer").first.inner_text() == "証跡表示: DOM"

        # Traffic: 登録済み traffic viewer で詳細を描く
        page.goto(f"{base}/app#/traffic?scan={NORMAL_SCAN}", wait_until="domcontentloaded")
        page.wait_for_selector('#trafficSurface [data-viewer="traffic"] .traffic-card')
        assert "リクエスト詳細" in page.locator("#trafficSurface").inner_text()
        _assert_no_secret(page)
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_browser_manifest_failure_falls_back_to_generic_viewers(ui_harness: UIHarness):  # noqa: F811
    require_browser()
    ui_harness.seed_representative_scans()
    _seed_traffic(ui_harness)
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[768])
    page.route("**/api/ui/feature-viewer-registry", lambda route: route.fulfill(status=503, body="{}"))
    base = ui_harness.server_url
    try:
        page.goto(f"{base}/app#/findings?scan={NORMAL_SCAN}&finding=f_xss_01", wait_until="domcontentloaded")
        page.wait_for_function(
            "() => document.querySelector('#findingsDetailContent .evidence-viewer')?.dataset.viewer === 'generic'")
        note = page.locator("#findingsDetailContent .evidence-viewer-generic-note").inner_text()
        assert "viewer 定義を取得できません" in note
        assert "Reflected parameter in HTML" in page.locator("#findingsDetailContent").inner_text()

        page.goto(f"{base}/app#/traffic?scan={NORMAL_SCAN}", wait_until="domcontentloaded")
        page.wait_for_selector("#trafficSurface .ui-registry-generic[role='note']")
        generic = page.locator("#trafficSurface .ui-registry-generic").inner_text()
        assert "専用表示なし" in generic and "viewer 定義を取得できません" in generic
        assert page.locator('#trafficSurface [data-viewer="traffic"]').count() == 0
        _assert_no_secret(page)
        ui_harness.assert_no_horizontal_overflow(page)
    finally:
        page.close()


def test_manifest_load_times_out_to_unavailable_and_pending_has_reason():
    result = _node("""
const never = () => new Promise(() => {});
const started = Date.now();
const state = await R.loadViewerManifest(never, {timeoutMs: 50});
console.log(JSON.stringify({
  status: state.status, quick: Date.now() - started < 2000,
  pending: R.resolveViewer(R.VIEWER_STATE_PENDING, 'traffic'),
}));
""")
    assert result["status"] == "unavailable" and result["quick"] is True
    assert result["pending"]["dedicated"] is False
    assert result["pending"]["reason"] == "manifest_pending" and "確認中" in result["pending"]["label"]


_SCREENS = {
    # 一覧のセレクタ、証跡表示のセレクタ、確認中/失敗の文言を読む要素、専用表示のセレクタ
    "findings": dict(
        route=f"/app#/findings?scan={NORMAL_SCAN}&finding=f_xss_01",
        list="#findingsListContent .findings-list-card",
        generic="#findingsDetailContent .evidence-viewer[data-viewer='generic']",
        note="#findingsDetailContent .evidence-viewer-generic-note",
        dedicated="#findingsDetailContent .evidence-viewer[data-viewer='dedicated']",
    ),
    "traffic": dict(
        route=f"/app#/traffic?scan={NORMAL_SCAN}",
        list="#trafficSurface .traffic-row",
        generic="#trafficSurface .ui-registry-generic[role='note']",
        note="#trafficSurface .ui-registry-generic",
        dedicated='#trafficSurface [data-viewer="traffic"] .traffic-card',
    ),
}


@pytest.mark.parametrize("screen", sorted(_SCREENS))
@pytest.mark.parametrize("outcome", ["succeeds", "fails"])
def test_browser_list_renders_while_manifest_is_pending(ui_harness: UIHarness, screen, outcome):  # noqa: F811
    """manifest が遅くても一覧はすぐ出て、届いたら（失敗なら汎用のまま）証跡表示だけ更新される。"""
    require_browser()
    ui_harness.seed_representative_scans()
    _seed_traffic(ui_harness)
    s = _SCREENS[screen]
    held = []
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    page.route("**/api/ui/feature-viewer-registry", lambda route: held.append(route))
    try:
        page.goto(ui_harness.server_url + s["route"], wait_until="domcontentloaded")
        # manifest を保留したまま、一覧と詳細（確認中の汎用表示）が出る
        page.wait_for_selector(s["list"], timeout=3000)
        page.wait_for_selector(s["generic"], timeout=3000)
        assert "確認中" in page.locator(s["note"]).first.inner_text()
        assert held, "manifest request should be in flight"

        if outcome == "succeeds":
            held[0].continue_()
            page.wait_for_selector(s["dedicated"], timeout=5000)
            assert page.locator(s["generic"]).count() == 0
        else:
            held[0].fulfill(status=503, body="{}")
            page.wait_for_function(
                "([sel]) => (document.querySelector(sel)?.innerText || '').includes('取得できません')",
                arg=[s["note"]], timeout=5000)
            assert page.locator(s["dedicated"]).count() == 0
        assert page.locator(s["list"]).count() >= 1
        _assert_no_secret(page)
    finally:
        page.close()
