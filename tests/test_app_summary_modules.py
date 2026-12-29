import json
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def test_app_summary_modules_contracts():
    node = shutil.which("node")
    if not node:
        return
    script = r"""
    const fs = require('fs'), vm = require('vm');
    class Element {
      constructor(tag) { this.tagName = tag; this.children = []; this.events = {}; this.hidden = false; this.value = ''; }
      append(...items) { this.children.push(...items); }
      prepend(item) { this.children.unshift(item); }
      appendChild(item) { this.append(item); return item; }
      replaceChildren(...items) { this.children = items; }
      addEventListener(name, fn) { this.events[name] = fn; }
      set textContent(value) { this._text = String(value); this.children = []; }
      get textContent() { return this._text || this.children.map(x => x.textContent).join(''); }
      set className(value) { this._className = value; }
    }
    global.document = { createElement: tag => new Element(tag) };
    globalThis.confirm = () => true;
    const dashboard = fs.readFileSync('templates/dashboard.html', 'utf8');
    const legacyIpGuard = dashboard.match(/function validateAndSanitizeClientIp\(ipStr\) \{[\s\S]*?\n\}/)[0];
    const legacyIpContext = {};
    vm.runInNewContext(dashboard.match(/const STRICT_IPV4_RE = .*?;\nconst STRICT_IPV6_RE = .*?;/)[0].replace(/const /g, 'var '), legacyIpContext);
    vm.runInNewContext(legacyIpGuard, legacyIpContext);
    legacyIpContext.validateAndSanitizeClientIp = legacyIpContext.validateAndSanitizeClientIp.bind(legacyIpContext);
    vm.runInThisContext(fs.readFileSync('templates/ui/summary-reader.js', 'utf8'));
    vm.runInThisContext(fs.readFileSync('templates/ui/history-labels.js', 'utf8'));
    vm.runInThisContext(fs.readFileSync('templates/ui/summary-modules.js', 'utf8'));
    const reader = VulixSummaryReader.createSummaryReader({ get: async () => ({ ok: true, data: { scans: [{ findings_count: null }, { findings_count: 0 }], storage: {} } }) });
    const calls = [];
    const api = {
      get: async path => {
        calls.push(['GET', path]);
        if (path === '/api/v1/scans') return { ok: true, data: { scans: [
          { id: 'safe', target: 'https://user:pass@example.test/?return=%3Ftoken%3Dsecret', findings_count: null, report_available: true },
          { id: 'zero', target: 'example.test/a?key=secret', findings_count: 0, report_available: false },
          { id: 'live', target: 'example.test/live', findings_count: 3, partial: true, status: 'scanning', report_available: false }
        ], storage: { total_bytes: 0, retention_days: 3 } } };
        if (path === '/api/v1/audit') return { ok: true, data: { audit: [{ ts: '2026-11-03T00:00:00Z', action: '<img src=x onerror=alert(1)>', ip: '<svg onload=alert(1)>', detail: '<script>alert(1)</script>' }] } };
        if (path === '/api/v1/scan/status') return { ok: true, data: { status: 'idle' } };
        if (path === '/api/v1/schedules') return { ok: true, data: { schedules: [{ id: 'sched1', url: 'example.test', interval_hours: 24, enabled: true }] } };
        if (path.endsWith('/diff')) return { ok: true, data: { new: ['<img src=x>'], fixed: [], persistent: [] } };
        throw Error(path);
      },
      post: async (path, body) => { calls.push(['POST', path, body]); return { ok: true, data: {} }; },
      delete: async path => { calls.push(['DELETE', path]); return { ok: true, data: {} }; },
    };
    const surface = new Element('div'), title = new Element('h1'), context = new Element('span');
    const modules = VulixSummaryModules.createSummaryModules({ api, surfaceEl: surface, titleEl: title, contextEl: context, clearMessage() {}, hideOthers() {} });
    (async () => {
      const counts = await reader.scans(); await modules[0].mount();
      const report = []; const walk = node => { if (node.tagName === 'a') report.push(node.href); for (const child of node.children) walk(child); }; walk(surface);
      const rendered = surface.textContent; const routes = modules.map(m => [m.id, m.route]);
      const ipCases = ['192.168.1.1', '256.1.1.1', '2001:db8::1', '1:2:3:4:5:6:7:8:9', '<svg onload=alert(1)>'];
      const ipParity = ipCases.map(ip => [VulixSummaryModules.validIp(ip), legacyIpContext.validateAndSanitizeClientIp(ip), (ip.match(/:/g) || []).length]);
      const all = []; const collect = node => { all.push(node); for (const child of node.children) collect(child); }; collect(surface);
      const click = async label => { const item = all.find(n => n.tagName === 'button' && n.textContent === label); if (item && item.events.click) await item.events.click(); };
      const clickAttr = async (attr, val) => { const item = all.find(n => n.tagName === 'button' && n.attributes && n.attributes[attr] === val); if (item && item.events.click) await item.events.click(); };
      const scheduleUrl = all.find(n => n.tagName === 'input' && n.placeholder === 'https://example.com'); scheduleUrl.value = 'https://scheduled.example';
      await click('追加'); await click('差分'); await clickAttr('data-schedule-toggle', 'sched1'); await clickAttr('data-schedule-delete', 'sched1'); await clickAttr('data-scan-delete', 'safe'); await click('整理');
      await modules[2].mount(); const auditText = surface.textContent;
      console.log(JSON.stringify({ counts: counts.scans.map(s => s.findings_count), routes,
        urls: [
          VulixSummaryReader.redactDisplayUrl('https://user:pass@example.test/p?token=secret#auth=secret'),
          VulixSummaryReader.redactDisplayUrl('example.test/p?password=secret'),
          VulixSummaryReader.redactDisplayUrl('https://example.test/?next=%3Ftoken%3Dsecret'),
          VulixSummaryReader.redactDisplayUrl('https://example.test/#next=%3Fkey%3Dsecret'),
          VulixSummaryReader.redactErrorText('Failed https://user:dummy-pw@example.test/p?token=dummy-tok&ok=1 (password=dummy-p2).')
        ], report, rendered, auditText, inert: surface.innerHTML === undefined,
        ipParity, apiReads: calls.map(c => c.slice(0, 2)) }));
    })().catch(e => { console.error(e); process.exitCode = 1; });
    """
    result = subprocess.run([node, "-"], input=script, text=True, capture_output=True, cwd=ROOT, timeout=20)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["counts"] == [None, 0]
    assert data["routes"] == [["portal", "#/portal"], ["history", "#/history"], ["audit", "#/audit"]]
    assert data["ipParity"] == [["192.168.1.1", "192.168.1.1", 0], ["—", "—", 0], ["2001:db8::1", "2001:db8::1", 3], ["—", "—", 8], ["—", "—", 0]]
    assert "<redacted>@example.test" in data["urls"][0] and "token=<redacted>" in data["urls"][0]
    assert data["urls"][1] == "http://example.test/p?password=<redacted>"
    assert "secret" not in data["urls"][2] and "secret" not in data["urls"][3]
    assert "dummy-pw" not in data["urls"][4] and "dummy-tok" not in data["urls"][4] and "dummy-p2" not in data["urls"][4] and "ok=1" in data["urls"][4]
    assert "/reports/safe/report.html" in data["report"]
    assert "未取得" in data["rendered"] and "0" in data["rendered"]
    # /app 履歴も生 status（scanning）ではなく日本語ラベルと途中件数を示す。
    assert "実行中" in data["rendered"] and "件（実行中・途中）" in data["rendered"]
    assert "scanning" not in data["rendered"]
    assert "<img src=x onerror=alert(1)>" not in data["auditText"]
    assert "（詳細非表示）" in data["auditText"] and "—" in data["auditText"]
    assert data["inert"] is True
    requested = {(call[0], call[1]) for call in data["apiReads"]}
    assert ("GET", "/api/v1/scans/safe/diff") in requested
    assert ("POST", "/api/v1/schedules") in requested
    assert ("POST", "/api/v1/schedules/sched1/toggle") in requested
    assert ("DELETE", "/api/v1/schedules/sched1") in requested
    assert ("POST", "/api/v1/scans/prune") in requested


def test_app_routes_keep_legacy_handlers_and_register_summary_routes():
    entry = (ROOT / "templates/ui/app-entry.js").read_text()
    monitor = (ROOT / "wscan/monitor.py").read_text()
    app_html = (ROOT / "templates/app.html").read_text()
    assert "'/history', '/audit'" in entry
    assert "summaryModules.forEach((module) => registry.register(module))" in entry
    assert 'data-route="history"' in app_html and 'data-route="audit"' in app_html
    assert '@app.get("/", response_class=HTMLResponse)' in monitor
    assert '@app.get("/monitor", response_class=HTMLResponse)' in monitor
    assert '@app.get("/api/v1/scans")' in monitor and '@app.get("/api/v1/audit")' in monitor


def test_redact_error_text_rules_preservation_truncation_and_linear_time():
    """Verify redactErrorText redacts all secret forms, keeps normal messages intact, truncates first, and runs in <50ms on 100k adversarial inputs."""
    node = shutil.which("node")
    assert node is not None
    script = r"""
    const fs = require('fs'), vm = require('vm');
    vm.runInThisContext(fs.readFileSync('templates/ui/summary-reader.js', 'utf8'));
    const R = VulixSummaryReader.redactErrorText;

    // 1. Normal error texts must remain byte-for-byte identical
    const unchanged = [
      'HTTP 502 Bad Gateway',
      'status=500 code=x',
      '対象: https://a.test/x が見つかりません',
      'Connection refused: 127.0.0.1:8080',
      'Timeout after 30s (retry=3, attempt=1)',
      'エラー (404): 見つかりません。',
      '対象: https://a.test/p?page=2&sort=asc、確認してください。',
      'JSON parse error at line 1: unexpected end of input',
      'HTTP 401 Unauthorized',
      '{"status": "ok", "code": 200}',
    ];
    const unchangedDiffs = unchanged
      .map(s => [s, R(s)])
      .filter(([a, b]) => a !== b);

    // 2. Redaction cases (URL, Auth/Bearer/Basic/Cookie, key=val, key:val, JSON, quoted, unclosed, %3D, fullwidth punct, 1000-char cut)
    const cases = [
      ['HTTP 401: Authorization: Bearer dummy-bearer-secret-123', ['dummy-bearer-secret-123'], ['Authorization: Bearer <redacted>']],
      ['Auth failed Authorization: Basic dXNlcjpkdW1teS1wdw==', ['dXNlcjpkdW1teS1wdw=='], ['Authorization: Basic <redacted>']],
      ['Standalone Bearer dummy-bare-bearer next', ['dummy-bare-bearer'], ['Bearer <redacted> next']],
      ['Standalone Basic dXNlcjpkdW1teQ== next', ['dXNlcjpkdW1teQ=='], ['Basic <redacted> next']],
      ['Cookie: sid=dummy-sid; other=dummy-other', ['dummy-sid', 'dummy-other'], ['Cookie: <redacted>']],
      ['Set-Cookie: wscan_session=dummy-sc; HttpOnly; Path=/', ['dummy-sc'], ['Set-Cookie: <redacted>']],
      ['HTTP 401 (Cookie: a=dummy-c1; b=dummy-c2)。再試行してください', ['dummy-c1', 'dummy-c2'], ['(Cookie: <redacted>)。再試行してください']],
      ['Upstream error: {"token": "dummy-json-tok", "password": "dummy-json-pw", "api_key": "dummy-k", "Cookie": "a=dummy-c", "ok": "1"}',
        ['dummy-json-tok', 'dummy-json-pw', 'dummy-k', 'dummy-c'], ['"ok": "1"']],
      ['Failed with token="dummy-quoted-tok" and password=\'dummy-quoted-pw\'',
        ['dummy-quoted-tok', 'dummy-quoted-pw'], ['token="<redacted>"', "password='<redacted>'"]],
      ['Unclosed token="dummy-unclosed-secret', ['dummy-unclosed-secret'], ['token="<redacted>']],
      ['Unclosed JSON {"token": "dummy-unclosed-json', ['dummy-unclosed-json'], ['"token": "<redacted>']],
      ['Header api_key: dummy-colon-val, status: 500', ['dummy-colon-val'], ['api_key: <redacted>, status: 500']],
      ['redirect=https%3A%2F%2Fexample.test%2F%3Ftoken%3Ddummy-enc-tok&next=%3Fpassword%3Ddummy-enc-pw',
        ['dummy-enc-tok', 'dummy-enc-pw'], ['token%3D<redacted>', 'password%3D<redacted>']],
      ['bad param token%3Ddummy-bare-enc', ['dummy-bare-enc'], ['token%3D<redacted>']],
      ['接続失敗: https://u:pw@a.test/p?token=secret。再試行してください', ['u:pw', 'secret'], ['。再試行してください']],
      ['対象 https://a.test/p?token=secret、確認してください', ['secret'], ['、確認してください']],
      ['URL（https://a.test/p?token=secret）の確認！', ['secret'], ['）の確認！']],
      ['URL「https://a.test/p?token=secret」？次；補足：終', ['secret'], ['」？次；補足：終']],
      ['IMAP error imaps://user:dummy-imap-pw@imap.test:993/INBOX。確認してください', ['dummy-imap-pw'], ['（URL非表示）。確認してください']],
      ['a'.repeat(990) + ' token=dummy-split-secret', ['dummy-split'], ['token=<redacted>…']],
      ['a'.repeat(988) + ' token="dummy-split-quoted"', ['dummy-split'], ['token="<redacted>…']],
      ['a'.repeat(988) + ' Bearer dummy-split-bearer', ['dummy-split'], ['Bearer <redacted>…']],
      ['a'.repeat(985) + ' token%3Ddummy-split-enc', ['dummy-split'], ['token%3D<redacted>…']],
      // Colon-prefixed non-secret words & JSON string prefixes before secrets
      ['Error: token=dummy-secret', ['dummy-secret'], ['Error: token=<redacted>']],
      ['HTTP 401: token=dummy-secret', ['dummy-secret'], ['HTTP 401: token=<redacted>']],
      ['Failed: password=dummy-pw', ['dummy-pw'], ['Failed: password=<redacted>']],
      ['Reason: api_key=dummy-k', ['dummy-k'], ['Reason: api_key=<redacted>']],
      ['Error: token="dummy-2"', ['dummy-2'], ['Error: token="<redacted>"']],
      ['HTTP 401: api_key: dummy-4', ['dummy-4'], ['HTTP 401: api_key: <redacted>']],
      ['{"error": "token=dummy-in-json-str"}', ['dummy-in-json-str'], ['{"error": "token=<redacted>"}']],
      // Quoted Cookie / Set-Cookie values and RFC 6265 quoted cookie values
      ['Cookie: "sid=dummy-cookie-q"', ['dummy-cookie-q'], ['Cookie: "<redacted>"']],
      ["Cookie: 'sid=dummy-sq'", ['dummy-sq'], ["Cookie: '<redacted>'"]],
      ['Set-Cookie: "wscan_session=dummy-sc-q"', ['dummy-sc-q'], ['Set-Cookie: "<redacted>"']],
      ['Set-Cookie: wscan_session="dummy-live-sc"; HttpOnly; Path=/', ['dummy-live-sc'], ['Set-Cookie: <redacted>']],
      ['Cookie: a=1; sid="dummy-cookie-quoted"', ['dummy-cookie-quoted'], ['Cookie: <redacted>']],
      ['Error: token=dummy-live-tok, Set-Cookie: wscan_session="dummy-live-sc"; HttpOnly',
        ['dummy-live-tok', 'dummy-live-sc'], ['Error: token=<redacted>, Set-Cookie: <redacted>']],
      // Colon / fullwidth punctuation before Authorization: Token
      ['認証エラー：Authorization: Token dummy-jp-token', ['dummy-jp-token'], ['認証エラー：Authorization: Token <redacted>']],
      ['接続失敗:Authorization: Token dummy-colon-token', ['dummy-colon-token'], ['接続失敗:Authorization: Token <redacted>']],
    ];
    const caseFailures = [];
    for (const [inp, forbid, expect] of cases) {
      const got = R(inp);
      for (const f of forbid) if (got.includes(f)) caseFailures.push(['LEAK', f, got]);
      for (const e of expect) if (!got.includes(e)) caseFailures.push(['MISSING', e, got]);
    }

    // 3. Adversarial 100k inputs (12 kinds) must finish in < 50ms each and truncate to <= 1001 chars with trailing ellipsis
    const adversarial = {
      no_delim: 'a'.repeat(100000),
      dots: 'https://example.test/' + '.'.repeat(100000) + 'x',
      quotes: '"'.repeat(100000),
      percents: '%'.repeat(100000),
      spaces: ' '.repeat(100000),
      token_spaces: 'token:' + ' '.repeat(100000),
      unclosed_quote: 'token="' + 'a'.repeat(100000),
      encoded_long: 'token%3D' + 'a'.repeat(100000),
      cookie_spaces: 'Cookie:' + ' '.repeat(100000) + '"x"',
      cookie_eq: 'Cookie: ' + '='.repeat(100000) + '"',
      auth_spaces: 'Authorization: Bearer ' + ' '.repeat(100000),
      escaped_quotes: 'token="' + '\\"'.repeat(50000),
    };
    const timings = {};
    for (const [name, s] of Object.entries(adversarial)) {
      const t0 = performance.now();
      const out = R(s);
      const ms = performance.now() - t0;
      timings[name] = { ms, len: out.length, ellipsis: out.endsWith('…') };
    }
    console.log(JSON.stringify({ unchangedDiffs, caseFailures, timings }));
    """
    result = subprocess.run([node, "-"], input=script, text=True, capture_output=True, cwd=ROOT, timeout=20)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["unchangedDiffs"] == []
    assert data["caseFailures"] == []
    for name, info in data["timings"].items():
        assert info["ms"] < 50.0, f"{name} took {info['ms']:.2f}ms"
        assert info["ellipsis"] is True
        assert info["len"] <= 1001


def test_audit_actions_covers_all_backend_audit_detail_actions():
    """summary-modules.js の auditActions が wscan/audit_detail.py の全操作名を網羅し、server_intel_test が日本語表示されること。"""
    from wscan.audit_detail import AUDIT_DETAIL_ACTIONS

    node = shutil.which("node")
    if not node:
        return
    script = r"""
    const fs = require('fs'), vm = require('vm');
    class Element {
      constructor(tag) { this.tagName = tag; this.children = []; this.events = {}; this.hidden = false; }
      append(...items) { this.children.push(...items); }
      appendChild(item) { this.append(item); return item; }
      replaceChildren(...items) { this.children = items; }
      addEventListener(name, fn) { this.events[name] = fn; }
      set textContent(value) { this._text = String(value); this.children = []; }
      get textContent() { return this._text || this.children.map(x => x.textContent).join(''); }
      set className(value) { this._className = value; }
    }
    global.document = { createElement: tag => new Element(tag) };
    vm.runInThisContext(fs.readFileSync('templates/ui/summary-reader.js', 'utf8'));
    vm.runInThisContext(fs.readFileSync('templates/ui/history-labels.js', 'utf8'));
    vm.runInThisContext(fs.readFileSync('templates/ui/summary-modules.js', 'utf8'));
    const surface = new Element('div'), title = new Element('h1'), context = new Element('span');
    const api = {
      get: async () => ({ ok: true, data: { audit: [
        { ts: '2026-12-29T00:00:00Z', action: 'server_intel_test', ip: '127.0.0.1', detail: 'service=nvd result=success', detail_suppressed: false },
      ] } }),
    };
    const modules = VulixSummaryModules.createSummaryModules({ api, surfaceEl: surface, titleEl: title, contextEl: context, clearMessage() {}, hideOthers() {} });
    (async () => {
      await modules[2].mount();
      console.log(JSON.stringify({ actions: VulixSummaryModules.auditActions, rendered: surface.textContent }));
    })().catch(e => { console.error(e); process.exitCode = 1; });
    """
    result = subprocess.run([node, "-"], input=script, text=True, capture_output=True, cwd=ROOT, timeout=20)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert set(data["actions"].keys()) == set(AUDIT_DETAIL_ACTIONS)
    assert all(isinstance(v, str) and v.strip() and v != "その他操作" for v in data["actions"].values())
    assert data["actions"]["server_intel_test"] in data["rendered"]
    assert "その他操作" not in data["rendered"]
