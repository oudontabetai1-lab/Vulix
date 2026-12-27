"""Tests for optional bounded pagination on GET /api/v1/scans and /app#/history UI."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from wscan.monitor import (
    MonitorServer,
    SCANS_DEFAULT_LIMIT,
    SCANS_MAX_LIMIT,
    SCANS_MAX_OFFSET,
    paginate_scans,
    parse_scans_pagination,
)

ROOT = Path(__file__).resolve().parents[1]


def _make_scans(count: int, *, prefix: str = "20261201") -> list[dict]:
    """Build synthetic descending-ID scan summaries."""
    return [
        {
            "id": f"{prefix}_{i:04d}",
            "target": f"https://app{i}.example.test/path",
            "started_at": f"2026-12-01T00:{i % 60:02d}:00",
            "findings_count": i % 4,
            "status": "done",
            "report_available": True,
            "sarif_available": True,
            "json_available": True,
            "size_bytes": 100,
        }
        for i in range(count, 0, -1)
    ]


class TestParseScansPagination:
    def test_unpaginated_when_both_omitted(self):
        assert parse_scans_pagination(None, None) == (None, None)

    def test_defaults_when_only_one_bound_provided(self):
        assert parse_scans_pagination("10", None) == ((10, SCANS_DEFAULT_LIMIT), None)
        assert parse_scans_pagination(None, "25") == ((0, 25), None)
        assert parse_scans_pagination("0", str(SCANS_MAX_LIMIT)) == ((0, SCANS_MAX_LIMIT), None)
        assert parse_scans_pagination(str(SCANS_MAX_OFFSET), "1") == ((SCANS_MAX_OFFSET, 1), None)

    @pytest.mark.parametrize(
        "offset_raw,limit_raw",
        [
            ("-1", "10"),
            ("abc", "10"),
            ("1.5", "10"),
            ("", "10"),
            ("   ", "10"),
            (str(SCANS_MAX_OFFSET + 1), "10"),
            ("9" * 25, "10"),
            ("9" * 5000, "10"),
            ("0", "0"),
            ("0", "-5"),
            ("0", str(SCANS_MAX_LIMIT + 1)),
            ("0", "9" * 5000),
            ("0", "NaN"),
            ("0", "1e2"),
            ("0", ""),
        ],
    )
    def test_rejects_malformed_or_out_of_bounds_without_echoing_input(self, offset_raw, limit_raw):
        bounds, err = parse_scans_pagination(offset_raw, limit_raw)
        assert bounds is None
        assert err is not None
        if offset_raw and not offset_raw.strip().isdigit():
            assert offset_raw not in err
        if limit_raw and not limit_raw.strip().isdigit():
            assert limit_raw not in err


def test_paginate_scans_boundaries():
    items = _make_scans(5)
    assert paginate_scans(items, 0, 2) == (items[:2], True)
    assert paginate_scans(items, 4, 2) == (items[4:], False)
    assert paginate_scans(items, 5, 2) == ([], False)
    assert paginate_scans([], 0, 25) == ([], False)


class TestApiScansPagination:
    def _client_with_scans(self, scans: list[dict], assessment_map: dict[str, str] | None = None) -> TestClient:
        srv = MonitorServer(auth_token=None)
        srv._list_scans = lambda: list(scans)
        srv.storage_summary = lambda items=None: {
            "total_bytes": sum(int(s.get("size_bytes", 0)) for s in (items or [])),
            "scan_count": len(items or []),
        }
        if assessment_map is not None:
            srv._scan_dir = lambda sid: Path(sid)
            srv._read_scan_assessment_id = lambda d, _cfg: assessment_map.get(d.name, "default")
        return TestClient(srv.app, base_url="http://127.0.0.1")

    def test_unpaginated_preserves_legacy_behavior_with_additive_total(self):
        scans = _make_scans(6)
        client = self._client_with_scans(scans)
        res = client.get("/api/v1/scans")
        assert res.status_code == 200
        body = res.json()
        assert [s["id"] for s in body["scans"]] == [s["id"] for s in scans]
        assert body["total"] == 6
        assert body["storage"]["scan_count"] == 6
        assert "offset" not in body and "limit" not in body and "has_more" not in body
        assert res.headers.get("X-Total-Count") == "6"

    def test_paginated_stable_order_next_prev_and_full_storage(self):
        scans = _make_scans(7)
        client = self._client_with_scans(scans)

        p1 = client.get("/api/v1/scans", params={"offset": 0, "limit": 3})
        assert p1.status_code == 200
        d1 = p1.json()
        assert [s["id"] for s in d1["scans"]] == ["20261201_0007", "20261201_0006", "20261201_0005"]
        assert d1["total"] == 7 and d1["offset"] == 0 and d1["limit"] == 3 and d1["has_more"] is True
        assert d1["storage"]["scan_count"] == 7
        assert p1.headers.get("X-Total-Count") == "7"

        p2 = client.get("/api/v1/scans", params={"offset": 3, "limit": 3})
        assert p2.status_code == 200
        d2 = p2.json()
        assert [s["id"] for s in d2["scans"]] == ["20261201_0004", "20261201_0003", "20261201_0002"]
        assert d2["has_more"] is True

        p3 = client.get("/api/v1/scans", params={"offset": 6, "limit": 3})
        assert p3.status_code == 200
        d3 = p3.json()
        assert [s["id"] for s in d3["scans"]] == ["20261201_0001"]
        assert d3["has_more"] is False

        p4 = client.get("/api/v1/scans", params={"offset": 10, "limit": 3})
        assert p4.status_code == 200
        d4 = p4.json()
        assert d4["scans"] == [] and d4["total"] == 7 and d4["has_more"] is False

    def test_empty_scans_paginated_and_unpaginated(self):
        client = self._client_with_scans([])
        r_all = client.get("/api/v1/scans")
        assert r_all.status_code == 200
        assert r_all.json()["scans"] == [] and r_all.json()["total"] == 0

        r_page = client.get("/api/v1/scans", params={"offset": 0, "limit": 25})
        assert r_page.status_code == 200
        body = r_page.json()
        assert body["scans"] == [] and body["total"] == 0 and body["has_more"] is False

    def test_malformed_bounds_return_400_without_reflecting_input(self):
        client = self._client_with_scans(_make_scans(3))
        canary = "<script>bad_offset</script>"
        r1 = client.get("/api/v1/scans", params={"offset": canary, "limit": 5})
        assert r1.status_code == 400
        assert canary not in r1.text

        r2 = client.get("/api/v1/scans", params={"offset": 0, "limit": SCANS_MAX_LIMIT + 1})
        assert r2.status_code == 400
        assert "error" in r2.json()

        r3 = client.get("/api/v1/scans", params={"offset": -2})
        assert r3.status_code == 400

        r4 = client.get("/api/v1/scans", params={"offset": str(SCANS_MAX_OFFSET + 1), "limit": 10})
        assert r4.status_code == 400
        assert str(SCANS_MAX_OFFSET + 1) not in r4.text

        r5 = client.get("/api/v1/scans", params={"offset": "9" * 5000, "limit": 10})
        assert r5.status_code == 400
        assert "error" in r5.json()

        r6 = client.get("/api/v1/scans", params={"offset": 0, "limit": "9" * 5000})
        assert r6.status_code == 400
        assert "error" in r6.json()

    def test_assessment_filter_combines_with_pagination(self):
        scans = _make_scans(5)
        amap = {
            "20261201_0005": "projA",
            "20261201_0004": "projB",
            "20261201_0003": "projA",
            "20261201_0002": "projB",
            "20261201_0001": "projA",
        }
        client = self._client_with_scans(scans, assessment_map=amap)
        r = client.get("/api/v1/scans", params={"assessment_id": "projA", "offset": 1, "limit": 2})
        assert r.status_code == 200
        body = r.json()
        assert [s["id"] for s in body["scans"]] == ["20261201_0003", "20261201_0001"]
        assert body["total"] == 3
        assert body["has_more"] is False
        assert r.headers.get("X-Total-Count") == "3"


def test_history_ui_pagination_next_prev_empty_filter_delete_and_assessment_reset():
    """Verify /app#/history pagination, empty state, filter, delete clamp, and Portal compatibility in Node."""
    node = shutil.which("node")
    assert node is not None, "node is required for UI module contract tests"
    script = r"""
    const fs = require('fs'), vm = require('vm');
    class Element {
      constructor(tag) {
        this.tagName = tag;
        this.children = [];
        this.events = {};
        this.attributes = {};
        this.hidden = false;
        this.disabled = false;
        this.value = '';
        this._text = '';
      }
      append(...items) { this.children.push(...items); }
      prepend(item) { this.children.unshift(item); }
      appendChild(item) { this.append(item); return item; }
      replaceChildren(...items) { this.children = items; this._text = ''; }
      addEventListener(name, fn) { (this.events[name] ||= []).push(fn); }
      setAttribute(k, v) { this.attributes[k] = String(v); }
      removeAttribute(k) { delete this.attributes[k]; }
      set disabled(v) {
        this._disabled = Boolean(v);
        if (this._disabled && global.document && global.document.activeElement === this) {
          global.document.activeElement = global.document.body;
        }
      }
      get disabled() { return Boolean(this._disabled); }
      focus() {
        global.__focused = this;
        if (global.document) global.document.activeElement = this;
      }
      set textContent(value) { this._text = String(value); this.children = []; }
      get textContent() { return this._text || this.children.map(x => x.textContent).join(''); }
      set className(value) { this._className = value; }
    }
    const findAll = (root, pred, out = []) => {
      if (pred(root)) out.push(root);
      for (const c of root.children || []) findAll(c, pred, out);
      return out;
    };
    const byTestId = (root, id) => findAll(root, n => n.attributes && n.attributes['data-testid'] === id)[0];
    const fire = async (el, evt) => { for (const fn of (el.events[evt] || [])) await fn({ target: el }); };

    const bodyEl = new Element('body');
    global.document = {
      body: bodyEl,
      documentElement: new Element('html'),
      activeElement: bodyEl,
      createElement: tag => new Element(tag),
      addEventListener() {},
      removeEventListener() {},
    };
    global.window = global;
    globalThis.confirm = () => true;
    vm.runInThisContext(fs.readFileSync('templates/ui/summary-reader.js', 'utf8'));
    vm.runInThisContext(fs.readFileSync('templates/ui/history-labels.js', 'utf8'));
    vm.runInThisContext(fs.readFileSync('templates/ui/summary-modules.js', 'utf8'));

    let assessment = 'default';
    global.VulixWorkspace = {
      getActiveAssessmentId: () => assessment,
      scansEndpoint: () => assessment === 'default' ? '/api/v1/scans' : `/api/v1/scans?assessment_id=${encodeURIComponent(assessment)}`,
    };

    // Synthetic 26 scans (page 1 = 25, page 2 = 1)
    let store = Array.from({ length: 26 }, (_, i) => {
      const n = 26 - i;
      return {
        id: `scan_${String(n).padStart(3, '0')}`,
        target: `https://user:dummy-pw@app${n}.example.test/?token=dummy-tok`,
        started_at: '2026-12-01T10:00:00',
        findings_count: n % 3,
        status: 'done',
        report_available: true,
        size_bytes: 10,
      };
    });
    const requests = [];
    let failNextGet = false;
    let holdNextGet = null;
    const api = {
      get: async path => {
        requests.push(['GET', path]);
        if (holdNextGet) {
          const gate = holdNextGet;
          holdNextGet = null;
          await gate.promise;
        }
        if (failNextGet) { failNextGet = false; return { ok: false, status: 500, data: { error: 'down' } }; }
        if (path.startsWith('/api/v1/scans')) {
          const u = new URL('http://local' + path);
          const off = u.searchParams.has('offset') ? Number(u.searchParams.get('offset')) : null;
          const lim = u.searchParams.has('limit') ? Number(u.searchParams.get('limit')) : null;
          if (off === null && lim === null) {
            return { ok: true, data: { scans: store.slice(), storage: { total_bytes: store.length * 10 }, total: store.length } };
          }
          const slice = store.slice(off, off + lim);
          return {
            ok: true,
            data: {
              scans: slice,
              storage: { total_bytes: store.length * 10 },
              total: store.length,
              offset: off,
              limit: lim,
              has_more: off + slice.length < store.length,
            },
          };
        }
        if (path === '/api/v1/scan/status') return { ok: true, data: { status: 'idle' } };
        if (path === '/api/v1/schedules') return { ok: true, data: { schedules: [] } };
        throw Error('unexpected GET ' + path);
      },
      post: async (path, body) => ({ ok: true, data: {} }),
      delete: async path => {
        requests.push(['DELETE', path]);
        const id = path.split('/').pop();
        store = store.filter(s => s.id !== id);
        return { ok: true, data: { status: 'deleted' } };
      },
    };

    const surface = new Element('div'), title = new Element('h1'), context = new Element('span');
    const modules = VulixSummaryModules.createSummaryModules({
      api, surfaceEl: surface, titleEl: title, contextEl: context, clearMessage() {}, hideOthers() {},
    });

    (async () => {
      // 1. Portal still calls unpaginated /api/v1/scans
      await modules[0].mount();
      const portalGets = requests.filter(r => r[0] === 'GET' && r[1].startsWith('/api/v1/scans')).map(r => r[1]);

      // 2. History mounts page 1 (25 items) and uses scoped div[role=navigation].history-pagination
      await modules[1].mount();
      const paginationEl = byTestId(surface, 'history-pagination');
      const prevBtn = byTestId(surface, 'history-prev');
      const nextBtn = byTestId(surface, 'history-next');
      const pageInfo = byTestId(surface, 'history-page-info');
      const searchInput = findAll(surface, n => n.tagName === 'input' && n.type === 'search')[0];
      const rows = () => findAll(surface, n => n.tagName === 'tr').slice(1);
      const layoutContract = {
        tag: paginationEl.tagName,
        role: paginationEl.attributes.role,
        className: paginationEl._className,
        prevClass: prevBtn._className,
        nextClass: nextBtn._className,
      };

      const p1State = {
        rows: rows().length,
        info: pageInfo.textContent,
        prevDisabled: prevBtn.disabled,
        nextDisabled: nextBtn.disabled,
        leakedSecret: surface.textContent.includes('dummy-pw') || surface.textContent.includes('dummy-tok'),
      };

      // 3. Search filters current page and updates page info
      searchInput.value = 'scan_026';
      await fire(searchInput, 'input');
      const filteredState = { rows: rows().length, info: pageInfo.textContent };

      // 3b. Failed Next navigation (500) preserves Page 1 offset, filtered count, valid buttons, and restores focus
      failNextGet = true;
      nextBtn.focus();
      await fire(nextBtn, 'click');
      const failedNextState = {
        rows: rows().length,
        info: pageInfo.textContent,
        prevDisabled: prevBtn.disabled,
        nextDisabled: nextBtn.disabled,
        focusedTestId: global.__focused && global.__focused.attributes && global.__focused.attributes['data-testid'],
        staleAttr: findAll(surface, n => n.tagName === 'table')[0].attributes['data-stale'] || null,
      };
      searchInput.value = '';
      await fire(searchInput, 'input');

      // 4. Next page -> page 2 (1 item: scan_001); focus restores to prevBtn on last boundary page
      nextBtn.focus();
      const nextClickPromise = fire(nextBtn, 'click');
      // Pending state must not show impossible range (e.g., 26-50) before response commits
      const pendingInfo = pageInfo.textContent;
      await nextClickPromise;
      const p2State = {
        rows: rows().length,
        info: pageInfo.textContent,
        pendingInfo,
        prevDisabled: prevBtn.disabled,
        nextDisabled: nextBtn.disabled,
        hasScan001: surface.textContent.includes('scan_001'),
        focusedTestId: global.__focused && global.__focused.attributes && global.__focused.attributes['data-testid'],
      };

      // 4b. Prev page -> page 1; focus restores to nextBtn on first boundary page
      prevBtn.focus();
      await fire(prevBtn, 'click');
      const backToP1Focus = global.__focused && global.__focused.attributes && global.__focused.attributes['data-testid'];

      // 4c. User moves focus into search during slow pending Next (success) -> focus must stay in search
      const flush = () => new Promise(r => setImmediate(r));
      let releaseSuccess;
      holdNextGet = { promise: new Promise(r => { releaseSuccess = r; }) };
      nextBtn.focus();
      await fire(nextBtn, 'click');
      searchInput.focus();
      releaseSuccess();
      await flush();
      const focusAfterSlowSuccess = global.document.activeElement === searchInput ? 'search' : (global.document.activeElement.attributes['data-testid'] || global.document.activeElement.tagName);

      // 4d. User moves focus into search during slow pending Prev (500 error) -> focus must stay in search
      let releaseError;
      holdNextGet = { promise: new Promise(r => { releaseError = r; }) };
      failNextGet = true;
      prevBtn.focus();
      await fire(prevBtn, 'click');
      searchInput.focus();
      releaseError();
      await flush();
      const focusAfterSlowError = global.document.activeElement === searchInput ? 'search' : (global.document.activeElement.attributes['data-testid'] || global.document.activeElement.tagName);

      // 5. Delete last item on page 2 -> auto-clamps back to page 1 (25 items) and focuses historyStatus
      const delBtn = findAll(surface, n => n.tagName === 'button' && n.attributes['data-scan-delete'] === 'scan_001')[0];
      delBtn.focus();
      await fire(delBtn, 'click');
      const afterDeleteClamp = {
        rows: rows().length,
        info: pageInfo.textContent,
        prevDisabled: prevBtn.disabled,
        nextDisabled: nextBtn.disabled,
        statusText: byTestId(surface, 'history-status').textContent,
        focusedTestId: global.__focused && global.__focused.attributes && global.__focused.attributes['data-testid'],
      };

      // 6. Assessment change resets offset and composes &offset=0&limit=25
      assessment = 'projX';
      await modules[1].mount();
      const lastScanGet = requests.filter(r => r[0] === 'GET' && r[1].startsWith('/api/v1/scans')).pop()[1];

      // 7. Empty state
      store = [];
      await modules[1].mount();
      const emptyState = {
        info: byTestId(surface, 'history-page-info').textContent,
        prevDisabled: byTestId(surface, 'history-prev').disabled,
        nextDisabled: byTestId(surface, 'history-next').disabled,
      };

      console.log(JSON.stringify({
        portalGets, layoutContract, p1State, filteredState, failedNextState, p2State, backToP1Focus, focusAfterSlowSuccess, focusAfterSlowError, afterDeleteClamp, lastScanGet, emptyState,
      }));
    })().catch(e => { console.error(e); process.exitCode = 1; });
    """
    res = subprocess.run([node, "-"], input=script, text=True, capture_output=True, cwd=ROOT, timeout=20)
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)

    assert data["portalGets"] == ["/api/v1/scans"]
    assert data["layoutContract"] == {
        "tag": "div",
        "role": "navigation",
        "className": "history-pagination",
        "prevClass": "history-btn history-page-btn",
        "nextClass": "history-btn history-page-btn",
    }
    assert data["p1State"] == {
        "rows": 25,
        "info": "全 26 件中 1–25 件を表示（1 / 2 ページ）",
        "prevDisabled": True,
        "nextDisabled": False,
        "leakedSecret": False,
    }
    assert data["filteredState"]["rows"] == 1
    assert "このページ内の一致: 1 / 25 件" in data["filteredState"]["info"]
    assert data["failedNextState"] == {
        "rows": 1,
        "info": "全 26 件中 1–25 件を表示（1 / 2 ページ）（このページ内の一致: 1 / 25 件）",
        "prevDisabled": True,
        "nextDisabled": False,
        "focusedTestId": "history-next",
        "staleAttr": "true",
    }
    assert data["p2State"] == {
        "rows": 1,
        "info": "全 26 件中 26–26 件を表示（2 / 2 ページ）",
        "pendingInfo": "全 26 件中 1–25 件を表示（1 / 2 ページ）",
        "prevDisabled": False,
        "nextDisabled": True,
        "hasScan001": True,
        "focusedTestId": "history-prev",
    }
    assert data["backToP1Focus"] == "history-next"
    assert data["focusAfterSlowSuccess"] == "search"
    assert data["focusAfterSlowError"] == "search"
    assert data["afterDeleteClamp"]["rows"] == 25
    assert data["afterDeleteClamp"]["info"] == "全 25 件中 1–25 件を表示（1 / 1 ページ）"
    assert data["afterDeleteClamp"]["prevDisabled"] is True
    assert data["afterDeleteClamp"]["nextDisabled"] is True
    assert "削除しました" in data["afterDeleteClamp"]["statusText"]
    assert data["afterDeleteClamp"]["focusedTestId"] == "history-status"
    assert data["lastScanGet"] == "/api/v1/scans?assessment_id=projX&offset=0&limit=25"
    assert data["emptyState"] == {"info": "全 0 件", "prevDisabled": True, "nextDisabled": True}
