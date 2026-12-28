"""Regression tests for page-check proxy forwarding, probe execution counting, and evidence plan alignment.

All tests in this file are pure / synthetic / MockTransport only (no real browser,
no server sockets, no live scans) and are eligible for the required CI allowlist.
"""
from __future__ import annotations

import asyncio
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from wscan.checkpoint import CheckpointState, unit_key
from wscan.engine import ScanEngine
from wscan.injection_point import InjectionPoint
from wscan.probe_ledger import Transport
from wscan.probe_recorder import completion_identity
from wscan.request_logger import RequestLogger
from wscan.scanners import SCANNERS
from wscan.scanners.base import (
    BaseScanner,
    PageDocumentUnavailable,
    ProxyRejectionError,
    _is_proxy_generated_rejection,
)
from wscan.scanners.header_injection import CRLF_PAYLOADS, HeaderInjectionScanner


SAFE_HEADERS = {
    "content-type": "text/html; charset=utf-8",
    "x-frame-options": "DENY",
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": "default-src 'self'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "same-origin",
    "permissions-policy": "camera=()",
    "cross-origin-opener-policy": "same-origin",
}


# ---------------------------------------------------------------------------
# Fix 1: Pure helper tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "status,headers,expected_flag,expected_reason",
    [
        (407, {}, True, "proxy_auth_required"),
        (407, {"proxy-authenticate": 'Basic realm="proxy"'}, True, "proxy_auth_required"),
        (403, {"x-squid-error": "ERR_ACCESS_DENIED 0"}, True, "proxy_rejected_403"),
        (403, {"proxy-status": "squid; error=http_request_denied"}, True, "proxy_rejected_403"),
        (403, {"proxy-authenticate": 'Basic realm="corp"'}, True, "proxy_rejected_403"),
        (502, {"proxy-status": "squid; error=connection_refused"}, True, "proxy_rejected_502"),
        (503, {"x-squid-error": "ERR_CONNECT_FAIL 111"}, True, "proxy_rejected_503"),
        (504, {"x-proxy-error": "upstream_timeout"}, True, "proxy_rejected_504"),
        # Proxy-Status without RFC 9209 error= parameter (relayed response) MUST NOT trigger.
        (403, {"proxy-status": "edge; received-status=403"}, False, ""),
        (502, {"proxy-status": "edge; next-hop=origin"}, False, ""),
        # X-Squid-Error starting with 0 (no error) MUST NOT trigger.
        (403, {"x-squid-error": "0"}, False, ""),
        (403, {"x-squid-error": "0 OK"}, False, ""),
        # Via alone is added when relaying target responses; MUST NOT be treated as proxy rejection.
        (403, {"via": "1.1 squid.local"}, False, ""),
        # Unmarked 403 (indistinguishable from target 403) MUST NOT be flagged as proxy rejection.
        (403, {"content-type": "text/html"}, False, ""),
        (502, {"content-type": "text/html"}, False, ""),
        # 200 OK with Proxy-Status or Via is never a rejection.
        (200, {"proxy-status": "squid", "via": "1.1 squid"}, False, ""),
    ],
)
def test_is_proxy_generated_rejection(status, headers, expected_flag, expected_reason):
    flag, reason = _is_proxy_generated_rejection(status, headers, url="http://app.test/")
    assert (flag, reason) == (expected_flag, expected_reason)
    # https の応答は CONNECT の内側から来るので、同じ印があっても proxy の拒否とは見なさない。
    assert _is_proxy_generated_rejection(status, headers, url="https://app.test/") == (False, "")


@pytest.mark.asyncio
@pytest.mark.parametrize("status,headers", [(407, {}), (403, {"x-cache-error": "x"})])
@pytest.mark.parametrize("url,rejected", [("https://app.test/p", False), ("http://app.test/p", True)])
async def test_proxy_markers_are_trusted_only_on_plain_http(tmp_path, url, rejected, status, headers):
    def handler(hop_url, _headers):
        return _pw_response(status, headers, hop_url, "body-to-inspect")

    proxy_transport = httpx.MockTransport(
        lambda request: httpx.Response(status, headers=headers, text="body-to-inspect"))
    engine, _, _, _, _ = _make_mock_engine(tmp_path, handler, httpx_transport=proxy_transport)
    scanner = SCANNERS["info_disclosure"](engine)
    for kwargs in ({}, {"follow_redirects": False}):  # 共有取得と httpx の直接取得
        if rejected:
            with pytest.raises(ProxyRejectionError):
                await scanner._get(url, **kwargs)
        else:
            assert (await scanner._get(url, **kwargs)).text == "body-to-inspect"


@pytest.mark.asyncio
async def test_proxy_markers_follow_each_redirect_hop_scheme(tmp_path):
    def handler(hop_url, _headers):
        if hop_url.startswith("http://"):
            return _pw_response(302, {"location": "https://app.test/p"}, hop_url, "")
        return _pw_response(403, {"x-squid-error": "ERR"}, hop_url, "body-to-inspect")

    engine, _, _, _, _ = _make_mock_engine(tmp_path, handler)
    response = await SCANNERS["clickjacking"](engine)._get("http://app.test/p")
    assert (response.status_code, response.text) == (403, "body-to-inspect")


# ---------------------------------------------------------------------------
# Fix 1: BaseScanner._get uses Playwright context.request + proxy rejection
# ---------------------------------------------------------------------------


def _pw_response(status=200, headers=None, url="", text="<html>ok</html>", *, body=None):
    async def _text():
        return text

    async def _body():
        return body if body is not None else text.encode("utf-8")

    async def _dispose():
        return None

    return SimpleNamespace(
        status=status,
        headers=dict(headers or {}),
        url=url,
        text=_text,
        body=_body,
        dispose=_dispose,
    )


def _make_mock_engine(
    tmp_path,
    handler,
    *,
    proxy="http://puser:ppass@127.0.0.1:8888",
    auth_headers=None,
    timeout=12,
    header_scope_origins=None,
    httpx_transport=None,
):
    tmp_path.mkdir(parents=True, exist_ok=True)
    logger = RequestLogger(tmp_path)
    logger.configured_proxy = "http://127.0.0.1:8888" if proxy else ""
    await_calls: list[dict] = []

    async def _get(hop_url, **kwargs):
        await_calls.append({"url": hop_url, **kwargs})
        result = handler(hop_url, kwargs.get("headers"))
        if hasattr(result, "__await__"):
            result = await result
        if isinstance(result, BaseException):
            raise result
        if not getattr(result, "url", ""):
            result.url = hop_url
        return result

    pw_request = SimpleNamespace(get=AsyncMock(side_effect=_get))
    ctx = SimpleNamespace(
        request=pw_request,
        cookies=AsyncMock(return_value=[]),
        add_cookies=AsyncMock(),
    )
    browser = SimpleNamespace(
        _context=ctx,
        DEFAULT_USER_AGENT="VulixTestUA/1.0",
        network=SimpleNamespace(pairs=[]),
        screenshot_b64=AsyncMock(return_value=""),
    )
    synced_calls: list[str] = []

    async def _sync(b, u):
        synced_calls.append(u)
        return True

    engine = SimpleNamespace(
        browser=browser,
        monitor=None,
        payload_gen=None,
        wave_errors=[],
        request_logger=logger,
        proxy=proxy,
        timeout=timeout,
        _sync_cookies_from_browser=_sync,
        _header_scope_origins=header_scope_origins or set(),
        _finding_dedup=set(),
        all_findings=[],
    )
    if auth_headers is not None:
        engine.auth_headers = lambda extra=None, include_cookie=True: {**dict(auth_headers), **(extra or {})}
    if httpx_transport is not None:
        def _httpx_client_kwargs(**overrides):
            kw = {"transport": httpx_transport}
            kw.update(overrides)
            return kw
        engine.httpx_client_kwargs = _httpx_client_kwargs
    return engine, pw_request, await_calls, synced_calls, logger


def _page_scope(engine, scanner, url):
    key = unit_key(url, "(page)", 0, scanner.CHECK_TYPE)
    return ScanEngine._evidence_scope(engine, key, scanner.CHECK_TYPE, rules=scanner.PASSIVE_RULES, url=url)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url,proxy",
    [
        ("http://app.test/dashboard", "http://puser:ppass@127.0.0.1:8888"),
        ("https://app.test/secure", "http://puser:ppass@127.0.0.1:8888"),
        ("http://app.test/direct", ""),
    ],
)
async def test_get_uses_playwright_context_request_in_all_proxy_modes(tmp_path, url, proxy):
    seen: list[str] = []

    def handler(hop_url, headers):
        seen.append(hop_url)
        return _pw_response(200, SAFE_HEADERS, hop_url, "<html><body>ok</body></html>")

    engine, pw_request, await_calls, synced_calls, _ = _make_mock_engine(tmp_path, handler, proxy=proxy)
    scanner = SCANNERS["clickjacking"](engine)
    resp = await scanner._get(url)
    assert resp.status_code == 200
    assert pw_request.get.await_count == 1
    assert seen == [url]
    assert await_calls[0]["max_redirects"] == 0
    assert await_calls[0]["headers"]["User-Agent"] == "VulixTestUA/1.0"
    assert synced_calls == [url]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "status,headers,expected_note",
    [
        (403, {"x-squid-error": "ERR_ACCESS_DENIED 0", "content-type": "text/html"}, "proxy_rejected_403"),
        (403, {"proxy-status": "squid; error=http_request_denied"}, "proxy_rejected_403"),
        (407, {"proxy-authenticate": 'Basic realm="proxy"'}, "proxy_auth_required"),
        (502, {"proxy-status": "squid; error=connection_refused"}, "proxy_rejected_502"),
        (503, {"x-squid-error": "ERR_CONNECT_FAIL 111"}, "proxy_rejected_503"),
        (504, {"x-proxy-error": "timeout"}, "proxy_rejected_504"),
    ],
)
async def test_proxy_marked_rejection_never_completes_page_checks(tmp_path, status, headers, expected_note):
    url = "http://app.test/page"

    def handler(hop_url, request_headers):
        return _pw_response(status, headers, hop_url, "<html>Proxy Denied</html>")

    engine, _, _, _, _ = _make_mock_engine(tmp_path, handler)
    scanners = {c: SCANNERS[c](engine) for c in ("clickjacking", "security_headers")}

    for scanner in scanners.values():
        with pytest.raises(PageDocumentUnavailable), _page_scope(engine, scanner, url):
            await scanner.scan_page(url)

    assert any(expected_note in n for n in engine.wave_errors), engine.wave_errors
    summary = engine.request_logger.probe_ledger.completion_summary(["clickjacking", "security_headers"])
    assert summary["status"] != "COMPLETE"


@pytest.mark.asyncio
async def test_target_403_with_via_is_inspected_not_misclassified_as_proxy_rejection(tmp_path):
    url = "http://app.test/secret-403"
    # Vulnerable target returns 403 with leaked AWS key and a proxy Via header (no proxy error marker).
    vuln_body = "<html>Forbidden: AWS_ACCESS_KEY_ID=AKIA9876543210ZYXWVU</html>"

    def vuln_handler(hop_url, request_headers):
        return _pw_response(403, {"content-type": "text/html", "via": "1.1 squid"}, hop_url, vuln_body)

    engine_vuln, _, _, _, _ = _make_mock_engine(tmp_path / "vuln", vuln_handler)
    secret_scanner = SCANNERS["secret_leak"](engine_vuln)
    findings_vuln = await secret_scanner.scan_page(url)
    assert len(findings_vuln) >= 1
    assert not any("proxy_rejected" in n for n in engine_vuln.wave_errors)

    # Safe target returns 403 with no secrets.
    def safe_handler(hop_url, request_headers):
        return _pw_response(403, {"content-type": "text/html", "via": "1.1 squid"}, hop_url, "<html>Forbidden</html>")

    engine_safe, _, _, _, _ = _make_mock_engine(tmp_path / "safe", safe_handler)
    secret_scanner_safe = SCANNERS["secret_leak"](engine_safe)
    findings_safe = await secret_scanner_safe.scan_page(url)
    assert findings_safe == []
    assert not any("proxy_rejected" in n for n in engine_safe.wave_errors)


@pytest.mark.asyncio
async def test_get_http_proxy_redirect_scope_and_https_upgrade_handoff(tmp_path):
    seen: list[str] = []

    def handler(hop_url, request_headers):
        seen.append(hop_url)
        if hop_url == "http://app.test/start":
            return _pw_response(302, {"location": "http://app.test/step2"}, hop_url)
        if hop_url == "http://app.test/step2":
            return _pw_response(302, {"location": "http://evil.external/leak"}, hop_url)
        raise AssertionError(f"Unexpected redirect hop: {hop_url}")

    engine, pw_request, _, _, _ = _make_mock_engine(tmp_path, handler, auth_headers={"X-Secret": "top"})
    scanner = SCANNERS["clickjacking"](engine)
    resp = await scanner._get("http://app.test/start")
    # Same-host hop followed; out-of-scope redirect NOT followed.
    assert seen == ["http://app.test/start", "http://app.test/step2"]
    assert resp.status_code == 302
    assert pw_request.get.await_count == 2


# ---------------------------------------------------------------------------
# Fix 2: Probe execution counting (unexecutable input vs transient failure)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_header_injection_form_input_type_unexecutable_vs_transient(tmp_path):
    url = "http://app.test/"
    ip = InjectionPoint.for_form(url, "q", 0)
    logger = RequestLogger(tmp_path)

    class _FakeBrowser:
        def __init__(self, *, transient=False):
            self.transient = transient
            self.last_probe_delivered = True
            self.last_probe_delivery_reason = "delivered"
            self.sent_payloads: list[str] = []

        async def submit_form(self, target_url, form_index, field_name, payload, **_kw):
            # Simulate HTML5 <input type="text"> rejecting raw CR/LF payloads
            if "\r" in payload or "\n" in payload:
                self.last_probe_delivered = False
                self.last_probe_delivery_reason = (
                    "timeout" if self.transient else "target_value_not_successful"
                )
                from wscan.request_logger import current_probe
                ctx = current_probe(logger)
                if ctx is not None:
                    ctx["form_delivery"] = False
                    ctx["form_delivery_reason"] = self.last_probe_delivery_reason
                return "<html></html>", {}
            self.last_probe_delivered = True
            self.last_probe_delivery_reason = "delivered"
            self.sent_payloads.append(payload)
            from wscan.request_logger import current_probe
            ctx = current_probe(logger)
            req = {"method": "GET", "url": f"{target_url}search?q={payload}", "headers": {}}
            aid = logger.begin_request(ctx, req, Transport.PLAYWRIGHT) if ctx else ""
            req["_probe_attempt_id"] = aid
            req["_probe_context"] = ctx
            return "<html>ok</html>", {"request": req, "response": {"status": 200, "headers": {}, "body": "ok"}}

    # Case A: permanent input-control constraint (target_value_not_successful) -> NO count_mismatch,
    # 3 sent requests in ledger, 3 unexecutable decisions with reason.
    browser_ok = _FakeBrowser(transient=False)
    engine_ok = SimpleNamespace(
        browser=browser_ok,
        monitor=None,
        payload_gen=None,
        wave_errors=[],
        request_logger=logger,
        sleep_factor=0.0,
        enable_checkpoint=False,
    )
    scanner_ok = HeaderInjectionScanner(engine_ok)
    scanner_ok._apply_payload = lambda u, fi, fn, p, is_url: browser_ok.submit_form(u, fi, fn, p)
    key = CheckpointState._candidate_unit_key(ip, "header_injection")
    with ScanEngine._evidence_scope(engine_ok, key, "header_injection"):
        findings = await scanner_ok.scan_injection_point(ip, {"name": "q"})

    assert findings == []
    assert len(browser_ok.sent_payloads) == 3
    assert not any("count_mismatch" in n for n in engine_ok.wave_errors), engine_ok.wave_errors
    assert sum(1 for n in engine_ok.wave_errors if "unexecutable_input:header_injection:target_value_not_successful" in n) == 3
    unexec_decisions = [
        e for e in logger.probe_ledger.events.values()
        if e.get("record_kind") == "decision"
        and e.get("outcome") == "unexecutable"
        and "target_value_not_successful" in (e.get("rationale") or "")
    ]
    assert len(unexec_decisions) == 3

    # Case B: transient failure (timeout) -> MUST still flag count_mismatch (incomplete).
    logger_tr = RequestLogger(tmp_path / "transient")
    browser_tr = _FakeBrowser(transient=True)
    engine_tr = SimpleNamespace(
        browser=browser_tr,
        monitor=None,
        payload_gen=None,
        wave_errors=[],
        request_logger=logger_tr,
        sleep_factor=0.0,
        enable_checkpoint=False,
    )
    scanner_tr = HeaderInjectionScanner(engine_tr)

    async def _submit_tr(u, fi, fn, p, is_url):
        if "\r" in p or "\n" in p:
            browser_tr.last_probe_delivered = False
            browser_tr.last_probe_delivery_reason = "timeout"
            from wscan.request_logger import current_probe
            ctx = current_probe(logger_tr)
            if ctx is not None:
                ctx["form_delivery"] = False
                ctx["form_delivery_reason"] = "timeout"
            return "<html></html>", {}
        browser_tr.last_probe_delivered = True
        browser_tr.last_probe_delivery_reason = "delivered"
        from wscan.request_logger import current_probe
        ctx = current_probe(logger_tr)
        req = {"method": "GET", "url": f"{u}search?q={p}", "headers": {}}
        aid = logger_tr.begin_request(ctx, req, Transport.PLAYWRIGHT) if ctx else ""
        req["_probe_attempt_id"] = aid
        req["_probe_context"] = ctx
        return "<html>ok</html>", {"request": req, "response": {"status": 200, "headers": {}, "body": "ok"}}

    scanner_tr._apply_payload = _submit_tr
    with ScanEngine._evidence_scope(engine_tr, key, "header_injection"):
        await scanner_tr.scan_injection_point(ip, {"name": "q"})

    assert "probe_ledger_incomplete:header_injection:standard:count_mismatch" in engine_tr.wave_errors


def test_reconcile_probe_ledger_wave_unexecutable_accounting_all_scanners(tmp_path):
    """Verify _reconcile_probe_ledger_wave distinguishes unexecutable_count from transient shortfalls."""
    url = "http://app.test/form"
    ip = InjectionPoint.for_form(url, "q", 0)
    for check_name in (
        "header_injection", "xss", "sqli", "os", "ssti",
        "nosql", "path_traversal", "ldap", "ssrf", "open_redirect",
    ):
        d = tmp_path / check_name
        d.mkdir(parents=True, exist_ok=True)
        logger = RequestLogger(d)
        engine = SimpleNamespace(
            browser=None, monitor=None, payload_gen=None,
            wave_errors=[], request_logger=logger,
        )
        scanner = SCANNERS[check_name](engine)
        key = CheckpointState._candidate_unit_key(ip, check_name)
        with ScanEngine._evidence_scope(engine, key, check_name):
            # Simulate 2 sent requests in manifest out of 3 planned (1 unexecutable)
            for idx in range(2):
                with logger.probe_scope(ip, check_name, role="attack", wave="standard") as ctx:
                    logger.begin_request(ctx, {"method": "GET", "url": f"{url}?i={idx}", "headers": {}}, Transport.PLAYWRIGHT)
            scanner._reconcile_probe_ledger_wave(
                ip, "standard", planned_count=3, executed_count=2,
                unexecutable_count=1, findings_count=0,
            )
            assert not any("count_mismatch" in n for n in engine.wave_errors), (check_name, engine.wave_errors)

            # Transient shortfall (planned=3, executed=2, unexecutable=0) MUST flag count_mismatch.
            scanner._reconcile_probe_ledger_wave(
                ip, "standard", planned_count=3, executed_count=2,
                unexecutable_count=0, findings_count=0,
            )
            assert f"probe_ledger_incomplete:{check_name}:standard:count_mismatch" in engine.wave_errors


# ---------------------------------------------------------------------------
# Fix 3: Evidence plan & scope alignment (mail_header, exclude_fields, exclude_urls)
# ---------------------------------------------------------------------------


def _make_plan_engine(tmp_path, *, checks, exclude_fields=(), exclude_urls=()):
    tmp_path.mkdir(parents=True, exist_ok=True)
    logger = RequestLogger(tmp_path)
    scanners = {c: SCANNERS[c](SimpleNamespace(browser=None, monitor=None, payload_gen=None)) for c in checks}
    engine = SimpleNamespace(
        browser=None,
        monitor=None,
        payload_gen=None,
        checks=list(checks),
        scanners=scanners,
        request_logger=logger,
        exclude_fields={f.lower() for f in exclude_fields},
        exclude_urls=set(exclude_urls),
        max_forms=50,
        visited_urls=[],
        reached_urls=set(),
        api_seed_requests=[],
        wave_errors=[],
    )
    engine._is_url_excluded = lambda u: ScanEngine._is_url_excluded(engine, u)
    return engine


def test_evidence_plan_and_scope_alignment_mail_header_and_exclusions(tmp_path):
    page = SimpleNamespace(
        url="http://app.test/search",
        forms=[{"inputs": [{"name": "q"}, {"name": "email"}, {"name": "csrf_token"}]}],
        url_params=[],
    )
    excluded_page = SimpleNamespace(
        url="http://app.test/admin/panel",
        forms=[{"inputs": [{"name": "q"}]}],
        url_params=[],
    )
    engine = _make_plan_engine(
        tmp_path,
        checks=["mail_header", "nosql", "sqli"],
        exclude_fields=["csrf_token"],
        exclude_urls=["/admin/"],
    )
    ScanEngine._plan_evidence(engine, [page, excluded_page])
    ledger = engine.request_logger.probe_ledger
    assert not ledger.manifest.had_write_error

    # 1. mail_header on non-mail field 'q' -> planned reason 'field_not_targeted' matches scope
    ip_q = InjectionPoint.for_form(page.url, "q", 0)
    with ScanEngine._evidence_scope(engine, CheckpointState._candidate_unit_key(ip_q, "mail_header"), "mail_header", url=page.url):
        pass
    assert not ledger.manifest.had_write_error
    assert "completion_plan_changed" not in ledger.manifest.gaps

    # 2. mail_header on mail field 'email' -> planned rules ('mail_header_oob',) & reason '' matches scope
    ip_email = InjectionPoint.for_form(page.url, "email", 0)
    with ScanEngine._evidence_scope(engine, CheckpointState._candidate_unit_key(ip_email, "mail_header"), "mail_header", url=page.url):
        pass
    assert not ledger.manifest.had_write_error

    # 3. exclude_fields ('csrf_token') -> planned reason 'excluded_by_configuration' matches scope
    ip_csrf = InjectionPoint.for_form(page.url, "csrf_token", 0)
    with ScanEngine._evidence_scope(
        engine, CheckpointState._candidate_unit_key(ip_csrf, "sqli"), "sqli",
        rules=("sqli_payload_oracle",), url=page.url,
    ):
        pass
    assert not ledger.manifest.had_write_error

    # 4. exclude_urls ('/admin/') -> planned reason 'excluded_by_configuration' matches scope
    ip_admin = InjectionPoint.for_form(excluded_page.url, "q", 0)
    with ScanEngine._evidence_scope(
        engine, CheckpointState._candidate_unit_key(ip_admin, "nosql"), "nosql",
        url=excluded_page.url,
    ):
        pass
    assert not ledger.manifest.had_write_error
    assert "completion_plan_changed" not in ledger.manifest.gaps

    # 5. Subsequent nosql check MUST NOT see write_failed
    nosql_scanner = SCANNERS["nosql"](engine)
    with ScanEngine._evidence_scope(engine, CheckpointState._candidate_unit_key(ip_q, "nosql"), "nosql", url=page.url):
        nosql_scanner._reconcile_probe_ledger_wave(
            ip_q, "standard", planned_count=0, executed_count=0, findings_count=0
        )
    assert not any("write_failed" in n for n in engine.wave_errors), engine.wave_errors


def test_real_plan_mutation_and_write_failure_are_still_detected(tmp_path):
    page = SimpleNamespace(
        url="http://app.test/search",
        forms=[{"inputs": [{"name": "q"}]}],
        url_params=[],
    )
    engine = _make_plan_engine(tmp_path / "mut", checks=["sqli"])
    ScanEngine._plan_evidence(engine, [page])
    ledger = engine.request_logger.probe_ledger
    assert not ledger.manifest.had_write_error

    # Real plan mutation: passing wrong rules for sqli MUST still trigger completion_plan_changed.
    ip_q = InjectionPoint.for_form(page.url, "q", 0)
    with ScanEngine._evidence_scope(
        engine, CheckpointState._candidate_unit_key(ip_q, "sqli"), "sqli",
        rules=("wrong_rule",), url=page.url,
    ):
        pass
    assert "completion_plan_changed" in ledger.manifest.gaps
    assert ledger.manifest.had_write_error

    # Real write failure (quarantined ledger) MUST still record write_failed.
    engine2 = _make_plan_engine(tmp_path / "quar", checks=["nosql"])
    engine2.request_logger.probe_ledger._quarantined = True
    nosql_scanner = SCANNERS["nosql"](engine2)
    with ScanEngine._evidence_scope(engine2, CheckpointState._candidate_unit_key(ip_q, "nosql"), "nosql", url=page.url):
        nosql_scanner._reconcile_probe_ledger_wave(
            ip_q, "standard", planned_count=0, executed_count=0, findings_count=0
        )
    assert "probe_ledger_incomplete:nosql:standard:write_failed" in engine2.wave_errors


# ---------------------------------------------------------------------------
# Review follow-up regressions (Items 2, 3, 4, 6, 7, 8, 9)
# ---------------------------------------------------------------------------


def test_evidence_plan_and_scope_consistent_with_volatile_query_exclude_url(tmp_path):
    page = SimpleNamespace(
        url="http://app.test/search?cachebuster=123&q=1",
        forms=[{"inputs": [{"name": "q"}]}],
        url_params=[],
    )
    engine = _make_plan_engine(
        tmp_path,
        checks=["mail_header", "nosql"],
        exclude_urls=["http://app.test/search?cachebuster=*"],
    )
    ScanEngine._plan_evidence(engine, [page])
    ledger = engine.request_logger.probe_ledger
    # Actual exclusion is true for the raw URL; plan and scope must record that reason
    # even though the normalized unit key drops the volatile query.
    ip_q = InjectionPoint.for_form(page.url, "q", 0)
    unit = completion_identity(CheckpointState._candidate_unit_key(ip_q, "nosql"))
    assert ledger.planned[unit]["reason"] == "excluded_by_configuration"
    with ScanEngine._evidence_scope(
        engine, CheckpointState._candidate_unit_key(ip_q, "nosql"), "nosql", url=page.url
    ):
        pass
    assert not ledger.manifest.had_write_error
    assert "completion_plan_changed" not in ledger.manifest.gaps


def test_evidence_expectation_takes_excluded_flag_not_normalized_key(tmp_path):
    engine = _make_plan_engine(tmp_path, checks=["clickjacking"], exclude_urls=["/admin"])
    assert ScanEngine._evidence_expectation(
        engine, "(page)", "clickjacking",
        rules=("x_frame_options",), excluded=False,
    ) == (("x_frame_options",), "")
    assert ScanEngine._evidence_expectation(
        engine, "(page)", "clickjacking",
        rules=("x_frame_options",), excluded=True,
    ) == (("x_frame_options",), "excluded_by_configuration")
    assert ScanEngine._evidence_expectation(
        engine, "q", "mail_header", excluded=True,
    )[1] == "excluded_by_configuration"


def test_evidence_plan_keeps_inspected_page_when_same_normalized_url_is_partly_excluded(tmp_path):
    excluded_page = SimpleNamespace(
        url="http://app.test/search?cachebuster=123&q=1",
        forms=[{"inputs": [{"name": "q"}, {"name": "email"}]}],
        url_params=[],
    )
    included_page = SimpleNamespace(
        url="http://app.test/search?q=1",
        forms=[{"inputs": [{"name": "q"}, {"name": "email"}]}],
        url_params=[],
    )
    for idx, pages in enumerate(([excluded_page, included_page], [included_page, excluded_page])):
        engine = _make_plan_engine(
            tmp_path / f"order{idx}",
            checks=["mail_header", "nosql", "clickjacking"],
            exclude_urls=["http://app.test/search?cachebuster=*"],
        )
        ScanEngine._plan_evidence(engine, pages)
        ledger = engine.request_logger.probe_ledger
        assert not ledger.manifest.had_write_error
        assert "completion_plan_changed" not in ledger.manifest.gaps

        page_unit = completion_identity(unit_key(included_page.url, "(page)", 0, "clickjacking"))
        assert ledger.planned[page_unit]["rules"] == list(SCANNERS["clickjacking"].PASSIVE_RULES)
        assert ledger.planned[page_unit]["reason"] == ""
        field_unit = completion_identity(unit_key(included_page.url, "email", 0, "mail_header"))
        assert ledger.planned[field_unit]["rules"] == ["mail_header_oob"]
        assert ledger.planned[field_unit]["reason"] == ""

        key = unit_key(included_page.url, "(page)", 0, "clickjacking")
        with ScanEngine._evidence_scope(
            engine, key, "clickjacking", rules=SCANNERS["clickjacking"].PASSIVE_RULES, url=included_page.url
        ):
            pass
        assert not ledger.manifest.had_write_error
        assert "completion_plan_changed" not in ledger.manifest.gaps


def test_proxy_rejection_error_message_omits_url_secrets():
    exc = ProxyRejectionError(403, "proxy_rejected_403")
    assert str(exc) == "Proxy rejected request (403, proxy_rejected_403)"
    assert "http://" not in str(exc)
    assert not hasattr(exc, "url")


@pytest.mark.asyncio
async def test_proxy_rejection_does_not_expose_query_or_userinfo_in_exception_or_notes(tmp_path):
    secret = "SUPER_SECRET_QUERY_TOKEN_777"
    url = f"http://user:pass@example.test/page?token={secret}#frag-secret"
    # httpx MockTransport is used only for InfoDisclosureScanner's non-shared fetch path;
    # the shared _get path is exercised through the Playwright mock below.
    engine, pw_request, _, _, _ = _make_mock_engine(
        tmp_path,
        lambda hop_url, headers: _pw_response(
            403, {"x-squid-error": "ERR_ACCESS_DENIED 0"}, hop_url, "Proxy Denied"
        ),
    )
    scanner = SCANNERS["clickjacking"](engine)
    with pytest.raises(ProxyRejectionError) as excinfo:
        await scanner._get(url)
    assert secret not in str(excinfo.value)
    assert "user" not in str(excinfo.value)
    assert "#frag-secret" not in str(excinfo.value)
    assert excinfo.value.status_code == 403
    assert excinfo.value.reason == "proxy_rejected_403"
    assert all(secret not in n for n in engine.wave_errors)
    assert all("frag-secret" not in n for n in engine.wave_errors)


@pytest.mark.asyncio
async def test_raw_document_cached_cancelled_leader_cleans_future_and_waiter_retries(tmp_path):
    import asyncio

    engine = SimpleNamespace(browser=None, monitor=None, payload_gen=None, wave_errors=[],
                             request_logger=RequestLogger(tmp_path), _page_obs_raw_cache={})
    scanner = SCANNERS["clickjacking"](engine)
    calls = 0
    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def _compute(url):
        nonlocal calls
        calls += 1
        if calls == 1:
            started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.set()
                raise
        return {"status": 200, "headers": {}, "body": "ok", "url": url}

    scanner._compute_raw_document = _compute
    url = "http://app.test/shared"
    leader = asyncio.create_task(scanner._raw_document_cached(url))
    await started.wait()
    waiter = asyncio.create_task(scanner._raw_document_cached(url))
    await asyncio.sleep(0)  # let the waiter attach to the in-flight Future
    leader.cancel()
    with pytest.raises(asyncio.CancelledError):
        await leader
    assert cancelled.is_set()
    result = await asyncio.wait_for(waiter, timeout=2)
    assert result["body"] == "ok"
    assert calls == 2
    assert engine._page_obs_raw_cache[url] == result


@pytest.mark.asyncio
async def test_raw_document_cached_leader_failure_reaches_waiter_and_cleans_cache(tmp_path):
    import asyncio

    engine = SimpleNamespace(browser=None, monitor=None, payload_gen=None, wave_errors=[],
                             request_logger=RequestLogger(tmp_path), _page_obs_raw_cache={})
    scanner = SCANNERS["clickjacking"](engine)
    calls = 0
    started = asyncio.Event()

    async def _compute(url):
        nonlocal calls
        calls += 1
        started.set()
        await asyncio.sleep(0.01)
        raise ValueError("fetch failed")

    scanner._compute_raw_document = _compute
    url = "http://app.test/fail"
    leader = asyncio.create_task(scanner._raw_document_cached(url))
    await started.wait()
    waiter = asyncio.create_task(scanner._raw_document_cached(url))
    with pytest.raises(ValueError, match="fetch failed"):
        await leader
    with pytest.raises(ValueError, match="fetch failed"):
        await waiter
    assert url not in engine._page_obs_raw_cache
    assert calls == 1


@pytest.mark.asyncio
async def test_concurrent_workers_do_not_leak_delivery_reason_across_probes(tmp_path):
    import asyncio

    logger = RequestLogger(tmp_path)
    shared_browser = SimpleNamespace(
        last_probe_delivered=False,
        last_probe_delivery_reason="target_value_not_successful",
    )
    engine = SimpleNamespace(
        browser=shared_browser,
        monitor=None,
        payload_gen=None,
        wave_errors=[],
        request_logger=logger,
        sleep_factor=0.0,
        enable_checkpoint=False,
    )
    scanner = HeaderInjectionScanner(engine)
    ip_a = InjectionPoint.for_form("http://app.test/a", "q", 0)
    ip_b = InjectionPoint.for_form("http://app.test/b", "q", 0)

    async def _worker(ip, reason):
        from wscan.request_logger import current_probe

        async def _fake_send():
            # Worker A sets target_value_not_successful; Worker B yields so shared_browser
            # gets overwritten, proving context-bound form_delivery_reason is isolated.
            shared_browser.last_probe_delivery_reason = reason
            ctx = current_probe(logger)
            ctx["form_delivery"] = False
            ctx["form_delivery_reason"] = reason
            await asyncio.sleep(0.02 if reason == "timeout" else 0.0)
            # Simulate shared_browser being clobbered by another worker while yielding
            shared_browser.last_probe_delivery_reason = "target_value_not_successful"
            return "<html></html>", {}

        scanner._reset_standard_probe_execution()
        await scanner._send_probe(ip, _fake_send, role="attack", wave="standard")
        return scanner._consume_standard_probe_execution()

    res_a, res_b = await asyncio.gather(
        _worker(ip_a, "target_value_not_successful"),
        _worker(ip_b, "timeout"),
    )
    # Worker A (input constraint) -> (0, 1) unexecutable; Worker B (transient timeout) -> (0, 0) incomplete!
    assert res_a == (0, 1)
    assert res_b == (0, 0)


@pytest.mark.asyncio
async def test_proxy_rejection_in_security_headers_verify_and_info_disclosure(tmp_path):
    url = "http://app.test/page"

    def handler(hop_url, headers):
        return _pw_response(403, {"x-squid-error": "ERR_ACCESS_DENIED 0"}, hop_url, "Proxy Denied")

    # 1. SecurityHeadersScanner.verify_finding -> returns None (not True/False) and records reason
    engine_sh, _, _, _, _ = _make_mock_engine(tmp_path / "sh", handler)
    sh = SCANNERS["security_headers"](engine_sh)
    finding = SimpleNamespace(
        url=url,
        field_name="(Header: x-frame-options)",
        evidence_type="security_header_missing",
        evidence_details={"header": "x-frame-options", "probe_attempt_id": ""},
    )
    verdict = await sh.verify_finding(finding)
    assert verdict is None
    assert any("proxy_rejected_403" in n for n in engine_sh.wave_errors), engine_sh.wave_errors

    # 2a. InfoDisclosureScanner shared _get uses Playwright and rejects marked proxy response
    engine_id, _, _, _, _ = _make_mock_engine(tmp_path / "id", handler)
    id_scanner = SCANNERS["info_disclosure"](engine_id)
    with pytest.raises(ProxyRejectionError):
        await id_scanner._get(url)
    assert any("proxy_rejected_403" in n for n in engine_id.wave_errors)
    engine_id.wave_errors.clear()
    assert await id_scanner._raw_document_cached(url) is None
    assert sum("proxy_rejected_403" in n for n in engine_id.wave_errors) == 1, engine_id.wave_errors

    # 2b. Non-shared follow_redirects=False path still rejects marked proxy response
    proxy_transport = httpx.MockTransport(
        lambda request: httpx.Response(
            403, headers={"x-squid-error": "ERR_ACCESS_DENIED 0"}, text="Proxy Denied"
        )
    )
    engine_id2, _, _, _, _ = _make_mock_engine(tmp_path / "id2", handler, httpx_transport=proxy_transport)
    id_scanner2 = SCANNERS["info_disclosure"](engine_id2)
    with pytest.raises(ProxyRejectionError):
        await id_scanner2._get(url, follow_redirects=False)
    assert any("proxy_rejected_403" in n for n in engine_id2.wave_errors)


# ---------------------------------------------------------------------------
# 各 scanner 自身の loop を通る未送信の数え方
# ---------------------------------------------------------------------------

_STANDARD_SCANNERS = (
    "header_injection", "xss", "sqli", "os", "ssti",
    "nosql", "path_traversal", "ldap", "ssrf", "open_redirect",
)


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["first_unsendable", "first_transient", "all_delivered"])
@pytest.mark.parametrize("check_name", _STANDARD_SCANNERS)
async def test_scanner_loop_counts_undelivered_candidates(tmp_path, check_name, case):
    from wscan.request_logger import current_probe

    url = "http://app.test/"
    ip = InjectionPoint.for_form(url, "url", 0)  # SSRF / redirect は URL 風の欄だけ検査する
    logger = RequestLogger(tmp_path)
    standard_calls = []

    async def _apply(*_args, **_kwargs):
        ctx = current_probe(logger)
        standard = bool(ctx) and ctx["role"] == "attack" and ctx["wave"] == "standard"
        if standard:
            standard_calls.append(1)
        engine.browser.last_probe_delivered = True
        if standard and len(standard_calls) == 1 and case != "all_delivered":
            engine.browser.last_probe_delivered = False
            ctx["form_delivery"] = False
            ctx["form_delivery_reason"] = (
                "target_value_not_successful" if case == "first_unsendable" else "timeout"
            )
            return "<html></html>", {}
        req = {"method": "GET", "url": f"{url}?n={len(standard_calls)}", "headers": {}}
        if ctx:
            req["_probe_attempt_id"] = logger.begin_request(ctx, req, Transport.PLAYWRIGHT)
            req["_probe_context"] = ctx
        pair = {"request": req, "response": {"status": 200, "headers": {}, "body": "ok"}}
        # 一時的な失敗の直後に打ち切っても、未完の記録が残ることを確かめる。
        if case == "first_transient" and standard:
            pair["_authentication_lost"] = True
        return "<html>ok</html>", pair

    # AsyncMock() だと同期メソッドまで coroutine になるので、await する呼び出しだけを置く。
    browser = MagicMock(dialog_fired=False, dialog_message="")
    browser.page = SimpleNamespace(url=url)
    browser.get_page_source = AsyncMock(return_value="<html></html>")
    browser.navigate = AsyncMock(return_value=True)
    browser.snapshot_dialog_handlers = AsyncMock(return_value=[])
    browser.trigger_injected_handlers = AsyncMock(return_value=False)
    browser.screenshot_b64 = AsyncMock(return_value="")
    engine = SimpleNamespace(
        browser=browser, monitor=None, wave_errors=[],
        payload_gen=SimpleNamespace(generate=AsyncMock(return_value=["a", "b", "c"])),
        request_logger=logger, sleep_factor=0.0, enable_checkpoint=False,
        _finding_dedup=set(), all_findings=[], custom_payloads={},
    )
    scanner = SCANNERS[check_name](engine)
    scanner._apply_payload = _apply
    with ScanEngine._evidence_scope(engine, CheckpointState._candidate_unit_key(ip, check_name), check_name):
        await scanner.scan_injection_point(ip, {"name": "url"})

    assert standard_calls, "standard sweep did not run"
    mismatch = f"probe_ledger_incomplete:{check_name}:standard:count_mismatch"
    unsendable = [n for n in engine.wave_errors if n.startswith(f"unexecutable_input:{check_name}:")]
    assert (mismatch in engine.wave_errors) is (case == "first_transient"), engine.wave_errors
    assert len(unsendable) == (1 if case == "first_unsendable" else 0), engine.wave_errors


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error,reason",
    [
        ("form changed", "form_changed"),
        ("form not found", "form_not_found"),
        ("target value not successful", "target_value_not_successful"),
        ("something new", "delivery_unknown"),
    ],
)
async def test_form_delivery_reason_is_unsendable_only_when_value_not_kept(error, reason):
    from wscan.browser import BrowserManager

    browser = BrowserManager.__new__(BrowserManager)
    browser._check_phase_fence = lambda *a, **k: None
    browser.reset_dialog = lambda: None
    browser.page = None
    browser.network = SimpleNamespace(clear=lambda: None, pairs=[])
    browser._evaluate_value_form = AsyncMock(return_value={"success": False, "error": error})
    browser.get_page_source = AsyncMock(return_value="")

    await browser._fill_and_submit_form_once(0, "q", "x")
    assert browser.last_probe_delivery_reason == reason
    await browser.fill_and_submit_form_multi(0, {"q": "x"})
    assert browser.last_probe_delivery_reason == reason


def test_unexecutable_input_row_is_not_exercised():
    from wscan.benchmark_scan import _degraded_checks, _field_budget_degraded_ips, _row_exercised

    row = {"status": "tested", "check": "header_injection", "url": "http://app.test/contact",
           "field_name": "email", "location": "form"}
    other = {**row, "field_name": "body"}
    notes = ["unexecutable_input:header_injection:/contact|email|form:target_value_not_successful"]
    degraded, ips = _degraded_checks(notes), _field_budget_degraded_ips(notes)
    assert not _row_exercised(row, degraded, ips)
    assert _row_exercised(other, degraded, ips)


# ---------------------------------------------------------------------------
# 一時的な未送信の印は、その検査単位の実行だけに閉じる
# ---------------------------------------------------------------------------

_MARK_MISMATCH = "probe_ledger_incomplete:header_injection:standard:count_mismatch"


def _header_sweep(tmp_path):
    """header_injection の standard sweep を台帳つきで回す。``mode`` で 1 件目の失敗を選ぶ。"""
    from wscan.request_logger import current_probe

    logger = RequestLogger(tmp_path)
    engine = SimpleNamespace(
        browser=SimpleNamespace(last_probe_delivered=True), monitor=None, payload_gen=None,
        wave_errors=[], request_logger=logger, sleep_factor=0.0, enable_checkpoint=False,
    )
    scanner = HeaderInjectionScanner(engine)

    async def run(url, mode="ok", *, scoped=True, gate=None):
        ip = InjectionPoint.for_form(url, "q", 0)
        calls = []

        async def _apply(*_args, **_kwargs):
            calls.append(1)
            if mode == "raise":
                raise RuntimeError("before send")
            ctx = current_probe(logger)
            if mode == "transient" and len(calls) == 1:
                ctx["form_delivery"] = False
                ctx["form_delivery_reason"] = "timeout"
                return "", {}
            if gate is not None:
                await gate.wait()
            req = {"method": "GET", "url": f"{url}&n={len(calls)}", "headers": {}}
            req["_probe_attempt_id"] = logger.begin_request(ctx, req, Transport.PLAYWRIGHT)
            req["_probe_context"] = ctx
            return "ok", {"request": req, "response": {"status": 200, "headers": {}, "body": "ok"}}

        scanner._apply_payload = _apply
        key = CheckpointState._candidate_unit_key(ip, "header_injection")
        scope = ScanEngine._evidence_scope(engine, key, "header_injection") if scoped else nullcontext()
        with scope:
            await scanner.scan_injection_point(ip, {"name": "q"})

    return engine, scanner, run


@pytest.mark.asyncio
@pytest.mark.parametrize("scoped", [True, False], ids=["same_normalized_url", "outside_ledger_scope"])
async def test_transient_mark_does_not_survive_an_aborted_sweep(tmp_path, scoped):
    engine, _, run = _header_sweep(tmp_path)
    with pytest.raises(RuntimeError):
        await run("http://app.test/s?cachebuster=1", "raise", scoped=scoped)
    await run("http://app.test/s?cachebuster=2", scoped=scoped)
    assert _MARK_MISMATCH not in engine.wave_errors


@pytest.mark.asyncio
async def test_transient_mark_stays_with_its_own_parallel_task(tmp_path):
    engine, scanner, run = _header_sweep(tmp_path)
    reconciled: dict[str, bool] = {}
    original = scanner._reconcile_probe_ledger_wave

    def _spy(ip, *args, **kwargs):
        before = engine.wave_errors.count(_MARK_MISMATCH)
        original(ip, *args, **kwargs)
        reconciled[ip.url[-1]] = engine.wave_errors.count(_MARK_MISMATCH) > before

    scanner._reconcile_probe_ledger_wave = _spy
    gate = asyncio.Event()
    # A は 1 件目が失敗した状態で止まり、同じ単位の B が先に照合する。
    task_a = asyncio.create_task(run("http://app.test/s?cachebuster=1", "transient", gate=gate))
    await asyncio.sleep(0.05)
    await run("http://app.test/s?cachebuster=2")
    gate.set()
    await task_a
    assert reconciled == {"2": False, "1": True}


@pytest.mark.asyncio
async def test_transient_mark_from_child_task_reaches_parent_reconcile(tmp_path):
    logger = RequestLogger(tmp_path)
    engine = SimpleNamespace(browser=None, monitor=None, payload_gen=None,
                             wave_errors=[], request_logger=logger)
    scanner = HeaderInjectionScanner(engine)

    async def _send_in_child():
        scanner._record_standard_probe_execution(False)

    ip = InjectionPoint.for_form("http://app.test/", "q", 0)
    with ScanEngine._evidence_scope(engine, "child-unit", "header_injection"):
        await asyncio.create_task(_send_in_child())
        # 別の wave の照合では消えず、standard の照合で 1 度だけ使う。
        kwargs = dict(planned_count=0, executed_count=0, findings_count=1)
        scanner._reconcile_probe_ledger_wave(ip, "evolution", **kwargs)
        assert engine.wave_errors == []
        scanner._reconcile_probe_ledger_wave(ip, "standard", **kwargs)
        scanner._reconcile_probe_ledger_wave(ip, "standard", **kwargs)
    assert engine.wave_errors == [_MARK_MISMATCH]


@pytest.mark.asyncio
@pytest.mark.parametrize("url,rejected", [("https://app.test/p", False), ("http://app.test/p", True)])
async def test_captured_document_proxy_markers_are_trusted_only_on_plain_http(tmp_path, url, rejected):
    def handler(_hop_url, _headers):
        return RuntimeError("direct GET failed")

    engine, _, _, _, _ = _make_mock_engine(tmp_path, handler)
    engine.browser.network.pairs = [{
        "request": {"method": "GET", "resource_type": "document", "url": url,
                    "_req_id": 1, "_capture_sequence": 1},
        "response": {"url": url, "status": 403, "headers": {"x-squid-error": "ERR"},
                     "body": "body-to-inspect", "_req_id": 1},
    }]
    raw = await SCANNERS["clickjacking"](engine)._compute_raw_document(url)
    assert raw is None if rejected else raw["body"] == "body-to-inspect"
