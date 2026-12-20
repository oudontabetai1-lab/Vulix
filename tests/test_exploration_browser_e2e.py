"""ローカル送信境界を実 Adapter で検証する。"""
import asyncio
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import httpx
import pytest

from wscan.exploration_adapters import BrowserCrawlerAdapter, HttpCrawlerAdapter
from wscan.permission_boundary import PermissionBoundary, BoundaryBudget
from wscan.runtime_scope_guard import ScopePolicy


@pytest.fixture
def servers():
    hits = [[], []]
    servers = []
    for index in range(2):
        def handler_factory(index):
            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_POST(self):
                    hits[index].append((self.command, self.path, bool(self.headers.get('Cookie'))))
                    self.send_response(200)
                    self.end_headers()

                def do_GET(self):
                    hits[index].append((self.command, self.path, bool(self.headers.get('Cookie'))))
                    if self.path in {'/redir', '/asset-redir', '/data-redir'}:
                        self.send_response(302)
                        self.send_header('Location', f'http://127.0.0.1:{servers[1].server_port}/steal')
                        self.end_headers()
                        return
                    body = '<a href="/linked">next</a>'
                    if self.path == '/failure':
                        body += f'<img src="http://127.0.0.1:{servers[1].server_port}/forbidden">'
                    if self.path == '/hidden':
                        body = '<button hidden type="button" role="tab">hidden tab</button>'
                    if self.path == '/spa':
                        other = f'http://127.0.0.1:{servers[1].server_port}'
                        body += f'''<img src="{other}/pixel"><img src="/asset-redir"><script>
                        fetch('{other}/fetch', {{credentials:'include'}}).catch(()=>{{}});
                        fetch('/data-redir', {{credentials:'include'}}).catch(()=>{{}});
                        fetch('/mutate', {{method:'POST',body:'change'}}).catch(()=>{{}});
                        fetch('/read');
                        new WebSocket('ws://127.0.0.1:{servers[1].server_port}/ws');
                        </script><button type="button" role="tab" onclick="document.querySelector('#view').textContent='tab'">Tab</button>
                        <button type="button" aria-haspopup="dialog" onclick="document.querySelector('dialog').showModal()">Dialog</button>
                        <button type="button" aria-haspopup="menu" onclick="document.querySelector('#menu').hidden=false">Menu</button>
                        <dialog>dialog state</dialog><div id="menu" hidden>menu state</div>
                        <div id="view">initial</div>'''
                    self.send_response(500 if self.path == '/failure' else 401 if self.path == '/expired' else 200)
                    self.send_header('Content-Type', 'text/html')
                    self.end_headers()
                    self.wfile.write(body.encode())
            return Handler
        server = ThreadingHTTPServer(('127.0.0.1', 0), handler_factory(index))
        servers.append(server)
    threads = [Thread(target=s.serve_forever, daemon=True) for s in servers]
    for thread in threads:
        thread.start()
    yield [f'http://127.0.0.1:{s.server_port}' for s in servers], hits
    for server in servers:
        server.shutdown()
        server.server_close()
    for thread in threads:
        thread.join()


def boundary_for(base, limit=20):
    return PermissionBoundary('exploration_only', feature_enabled=True,
        scope_policy=ScopePolicy(target_urls=(base,)), budget=BoundaryBudget(max_requests=limit))


@pytest.mark.asyncio
@pytest.mark.parametrize('include_other', [False, True])
async def test_real_http_redirect_does_not_escape_or_leak(servers, include_other):
    bases, hits = servers
    async with httpx.AsyncClient(follow_redirects=True, cookies={'fixture': 'local'}) as client:
        adapter = HttpCrawlerAdapter(client=client, approved=True,
            in_scope=lambda u: include_other or u.startswith(bases[0] + '/'), permission=lambda *args: True,
            boundary=PermissionBoundary('exploration_only', feature_enabled=True,
                scope_policy=ScopePolicy(target_urls=tuple(bases) if include_other else (bases[0],))))
        events = await adapter.run([bases[0] + '/redir'])
    assert hits[1] == []
    assert any(e.kind == 'excluded' for e in events)


@pytest.mark.asyncio
@pytest.mark.skipif(os.environ.get('WSCAN_E2E') != '1', reason='WSCAN_E2E=1 required')
async def test_real_browser_guards_all_traffic_and_observes_spa(servers, tmp_path):
    from wscan.browser import BrowserManager
    from wscan.request_logger import RequestLogger
    from wscan.passive_observation import PassiveObservationPipeline, ObservationConfig
    import json
    bases, hits = servers
    browser = BrowserManager(headless=True, target_url=bases[0])
    logger = RequestLogger(tmp_path)
    pipeline = PassiveObservationPipeline(ObservationConfig.from_mapping({
        'enabled': True, 'target_urls': [bases[0]], 'sources': ['browser']}))
    await pipeline.start()
    try:
        await browser.init()
        await browser.page.context.add_cookies([{'name': 'fixture', 'value': 'local', 'url': bases[0]}])
        boundary = boundary_for(bases[0])
        browser.browser_session.permission_boundary = boundary
        adapter = BrowserCrawlerAdapter(browser=browser, approved=True,
            selected_session_id=browser.browser_session.session_id, authenticated=True,
            in_scope=lambda u: u.startswith(bases[0] + '/'), permission=lambda *args: True,
            boundary=boundary, request_logger=logger, pipeline=pipeline)
        events = await adapter.run([bases[0] + '/redir', bases[0] + '/spa'])
        assert hits[1] == []
        assert not any(method == 'POST' for method, *_ in hits[0])
        assert len({e.state_key for e in events if e.kind == 'page' and '/spa' in e.url}) >= 4, [(e.kind, e.error) for e in events][-4:] + [adapter.state.stopped_reason]
        assert any('/read' in str(e.evidence.get('traffic')) for e in events if e.kind == 'page')
        await pipeline.drain()
        pages = [e for e in pipeline.list_envelopes() if e.get('state_key')]
        assert len({e['state_key'] for e in pages}) >= 4
        assert all(e['session_id'] == browser.browser_session.session_id for e in pages)
        assert all(e['http'].get('dom_preview') for e in pages)
        blocks = [json.loads(line) for line in (tmp_path / 'scope_blocks.jsonl').read_text().splitlines()]
        assert {'out_of_scope', 'unsafe_or_unknown_method', 'websocket_unsupported'} <= {r['reason'] for r in blocks}
    finally:
        await browser.close()
        await pipeline.stop()


@pytest.mark.asyncio
async def test_real_http_audit_pipeline_discovery_and_resume(servers, tmp_path):
    from wscan.request_logger import RequestLogger
    from wscan.passive_observation import PassiveObservationPipeline, ObservationConfig
    from wscan.exploration_adapters import CrawlState
    bases, hits = servers
    logger = RequestLogger(tmp_path)
    pipeline = PassiveObservationPipeline(ObservationConfig.from_mapping({
        'enabled': True, 'target_urls': [bases[0]], 'sources': ['httpx']}))
    await pipeline.start()
    try:
        async with httpx.AsyncClient() as client:
            adapter = HttpCrawlerAdapter(client=client, approved=True, boundary=boundary_for(bases[0], 1),
                in_scope=lambda u: u.startswith(bases[0] + '/'), permission=lambda *args: True,
                pipeline=pipeline, request_logger=logger)
            await adapter.run([bases[0] + '/'])
            assert adapter.state.stopped_reason == 'budget_exhausted'
            checkpoint = adapter.state.checkpoint()
            assert checkpoint['pending'] == [bases[0] + '/linked']
            resumed = HttpCrawlerAdapter(client=client, approved=True, boundary=boundary_for(bases[0]),
                in_scope=lambda u: u.startswith(bases[0] + '/'), permission=lambda *args: True,
                pipeline=pipeline, request_logger=logger)
            await resumed.run([], state=CrawlState.restore(checkpoint))
            assert [path for _, path, _ in hits[0]] == ['/', '/linked']
            assert all(r.provenance == ('http_crawler',) for r in resumed.candidates)
        await pipeline.drain()
        envelopes = pipeline.list_envelopes()
        assert len([e for e in envelopes if e.get('exploration_status') == 'http_exchange']) == 2
        assert any(e.get('exploration_status') == 'unobserved' for e in envelopes)
        assert list(tmp_path.glob('*.jsonl'))
    finally:
        await pipeline.stop()


@pytest.mark.asyncio
@pytest.mark.skipif(os.environ.get('WSCAN_E2E') != '1', reason='WSCAN_E2E=1 required')
async def test_browser_expiry_hands_off_and_retains_pending(servers):
    from wscan.browser import BrowserManager
    bases, hits = servers
    browser = BrowserManager(headless=True, target_url=bases[0])
    try:
        await browser.init()
        boundary = boundary_for(bases[0])
        browser.browser_session.permission_boundary = boundary
        adapter = BrowserCrawlerAdapter(browser=browser, approved=True, boundary=boundary,
            selected_session_id=browser.browser_session.session_id, authenticated=True,
            in_scope=lambda u: u.startswith(bases[0] + '/'), permission=lambda *args: True)
        await adapter.run([bases[0] + '/expired', bases[0] + '/later'])
        assert adapter.state.stopped_reason == 'session_expired'
        assert browser.browser_session.state == 'handed_off'
        assert browser.browser_session.actor == 'human'
        assert len(adapter.state.pending) == 2
        assert not adapter.state.visited
        assert [path for _, path, _ in hits[0]] == ['/expired']
        assert boundary.budget.running_workers == 0
        assert browser.browser_session.operation_owner == ''
    finally:
        await browser.close()


@pytest.mark.asyncio
@pytest.mark.skipif(os.environ.get('WSCAN_E2E') != '1', reason='WSCAN_E2E=1 required')
@pytest.mark.parametrize('failure', ['connection_refused', 'server_error'])
async def test_browser_transport_and_500_failures_keep_pending(servers, failure):
    import socket
    from wscan.browser import BrowserManager
    bases, hits = servers
    # listen しない予約済み port で接続拒否を決定論的に作る。
    with socket.socket() as reserved:
        reserved.bind(('127.0.0.1', 0))
        base = f'http://127.0.0.1:{reserved.getsockname()[1]}' if failure == 'connection_refused' else bases[0]
        urls = [base + '/failure', base + '/later']
        browser = BrowserManager(headless=True, target_url=base)
        boundary = boundary_for(base)
        try:
            await browser.init()
            browser.browser_session.permission_boundary = boundary
            adapter = BrowserCrawlerAdapter(browser=browser, approved=True, boundary=boundary,
                selected_session_id=browser.browser_session.session_id, authenticated=True,
                in_scope=lambda u: u.startswith(base + '/'), permission=lambda *args: True,
                failure_limit=1)
            events = await adapter.run(urls)
            assert adapter.state.failures == 1
            assert adapter.state.stopped_reason == 'failure_limit'
            assert adapter.state.pending == urls
            assert not adapter.state.visited
            assert any(e.kind == 'failed' and e.url == urls[0] for e in events)
            assert not any(e.kind == 'excluded' and e.url == urls[0] for e in events)
            assert not any(path == '/later' for _, path, _ in hits[0])
            assert hits[1] == []
            assert boundary.budget.running_workers == 0
        finally:
            await browser.close()


@pytest.mark.asyncio
@pytest.mark.skipif(os.environ.get('WSCAN_E2E') != '1', reason='WSCAN_E2E=1 required')
async def test_hidden_controls_do_not_consume_step_budget(servers):
    from wscan.browser import BrowserManager
    bases, _ = servers
    base = bases[0]
    browser = BrowserManager(headless=True, target_url=base)
    boundary = PermissionBoundary('exploration_only', feature_enabled=True,
        scope_policy=ScopePolicy(target_urls=(base,)),
        budget=BoundaryBudget(max_steps=1, request_interval=0))
    try:
        await browser.init()
        browser.browser_session.permission_boundary = boundary
        adapter = BrowserCrawlerAdapter(browser=browser, approved=True, boundary=boundary,
            selected_session_id=browser.browser_session.session_id, authenticated=True,
            in_scope=lambda u: u.startswith(base + '/'), permission=lambda *args: True)
        await adapter.run([base + '/hidden'])
        assert adapter.state.visited == {base + '/hidden'}
        assert adapter.state.pending == []
        assert adapter.state.stopped_reason == ''
        assert boundary.budget.used_steps == 1
    finally:
        await browser.close()
