"""常時受動観測（共通 Envelope・非同期パイプライン・fail closed・再送ゼロ・秘匿値伏字）のテスト。"""
from __future__ import annotations

import asyncio
from html import escape
import json
from pathlib import Path
import time
from urllib.parse import quote

import httpx
import pytest
from fastapi.testclient import TestClient

from wscan.browser import NetworkCapture
from wscan.manual_crawl import ManualCrawlSession
from wscan.monitor import MonitorServer
from wscan.passive_observation import (
    ADAPTER_CAPABILITIES,
    OBSERVATION_ENVELOPE_VERSION,
    ObservationConfig,
    PassiveObservationPipeline,
    build_observation_envelope,
    detect_protocol,
    from_manual_crawl_event,
    from_network_capture_pair,
    from_proxy_item,
    analyze_passive_reflections,
    trace_passive_marker,
    sanitize_raw_event_for_queue,
    summarize_token_headers,
)
from wscan.request_logger import RequestLogger
from wscan.runtime_scope_guard import ScopePolicy
from wscan.tls_config import TLSConfig
from wscan.traffic_reader import project_traffic_entry, read_traffic_log

SENTINELS = (
    "SENTINEL_OBS_USERINFO_11111",
    "SENTINEL_OBS_QUERY_TOKEN_22222",
    "SENTINEL_OBS_BEARER_33333",
    "SENTINEL_OBS_COOKIE_44444",
    "SENTINEL_OBS_SETCOOKIE_55555",
    "SENTINEL_OBS_APIKEY_66666",
    "SENTINEL_OBS_BODY_PASS_77777",
    "SENTINEL_OBS_REDIRECT_TOK_88888",
    "SENTINEL_OBS_CERT_PASS_99999",
)


def _assert_secrets_redacted(obj) -> None:
    dumped = json.dumps(obj, ensure_ascii=False)
    for token in SENTINELS:
        assert token not in dumped, f"secret leaked: {token}"


def test_observation_config_backward_compatible_and_fail_closed():
    """未設定・空 dict は fail closed（enabled=False、scope 未設定）。"""
    cfg_default = ObservationConfig.from_mapping(None)
    assert cfg_default.enabled is False
    assert cfg_default.paused is False
    assert cfg_default.scope_policy().is_configured is False

    cfg_partial = ObservationConfig.from_mapping({"enabled": True})
    assert cfg_partial.enabled is True
    assert cfg_partial.scope_policy().is_configured is False
    assert cfg_partial.retention_max_events == 5000
    assert cfg_partial.persist_to_audit_log is True


def test_passive_reflection_exact_and_escaped_safe_twin_are_observations_only():
    marker_secret = "SENTINEL_REFLECT_SECRET_12345"
    reflected = analyze_passive_reflections(
        url="https://app.example.test/search?q=%3Ctag%3E", request_body=None,
        request_headers={}, response_body="<p><tag></p>", scope_id="assessment-a",
    )
    safe_twin = analyze_passive_reflections(
        url="https://app.example.test/search?q=%3Ctag%3E", request_body=None,
        request_headers={}, response_body="<p>&lt;tag&gt;</p>", scope_id="assessment-a",
    )
    assert reflected and reflected[0]["match_kind"] == "exact"
    assert safe_twin and safe_twin[0]["match_kind"] == "html_escaped"
    assert all(item["confidence"] == "text_match_observation" for item in reflected + safe_twin)
    secret_obs = analyze_passive_reflections(
        url="https://app.example.test/search?q=" + marker_secret, request_body=None,
        request_headers={}, response_body="echo " + marker_secret,
    )
    assert secret_obs and marker_secret not in json.dumps(secret_obs)


def test_passive_marker_trace_orders_occurrences_and_keeps_assessments_separate():
    cfg = ObservationConfig(enabled=True, target_urls=("https://app.example.test",), scan_id="assessment-a")
    pipeline = PassiveObservationPipeline(cfg)
    first = pipeline.process_one({"source": "browser", "url": "https://app.example.test/a", "status": 200,
                                 "captured_at": 10, "response_body": "first SAFE_MARK"})
    second = pipeline.process_one({"source": "browser", "url": "https://app.example.test/b", "status": 200,
                                  "captured_at": 20, "response_body": "second SAFE_MARK", "dom_snapshot": "<p>SAFE_MARK</p>"})
    assert first and second
    result = pipeline.trace_marker("SAFE_MARK", scan_id="assessment-a")
    assert len(result["occurrences"]) == 3
    assert result["first_seen"]["observation_id"] == first["capture_id"]
    assert {item["response_source"] for item in result["occurrences"]} == {"http_body_preview", "dom_preview"}
    other = pipeline.process_one({"source": "browser", "scan_id": "assessment-b", "url": "https://app.example.test/c",
                                  "status": 200, "captured_at": 30, "response_body": "SAFE_MARK"})
    assert other and len(pipeline.trace_marker("SAFE_MARK", scan_id="assessment-b")["occurrences"]) == 1
    assert len(pipeline.trace_marker("SAFE_MARK", scan_id="assessment-a")["occurrences"]) == 3


def test_passive_token_observation_uses_refs_and_reports_rotation_and_expiry():
    cfg = ObservationConfig(enabled=True, target_urls=("https://app.example.test",), scan_id="assessment-token")
    pipeline = PassiveObservationPipeline(cfg)
    secret1, secret2 = "SENTINEL_COOKIE_VALUE_11111", "SENTINEL_COOKIE_VALUE_22222"
    observations = []
    for idx, (cookie, response_headers) in enumerate(((secret1, {}), (secret2, {}), ("", {"Set-Cookie": "sid=; Max-Age=0"})), 1):
        event = pipeline.process_one({"source": "browser", "url": f"https://app.example.test/{idx}", "status": 200,
                                      "captured_at": idx, "request_headers": {"Cookie": f"sid={cookie}"} if cookie else {},
                                      "response_headers": response_headers, "response_body": cookie or "cleared",
                                      "dom_snapshot": cookie or "cleared", "capture_id": f"token-{idx}"})
        observations.extend((event or {}).get("http", {}).get("token_lifecycle", []))
    assert [row["state"] for row in observations] == ["first_seen", "updated", "expired"]
    dumped = json.dumps(pipeline.list_envelopes())
    assert secret1 not in dumped and secret2 not in dumped
    assert all(row["authentication_status"] == "unconfirmed" for row in observations)


def test_passive_reflection_reports_truncated_response_without_finding():
    result = analyze_passive_reflections(url="https://app.example.test/?q=needle", request_body=None,
                                         request_headers={}, response_body="needle", truncated=True)
    assert result[0]["truncated"] is True
    assert "finding" not in json.dumps(result).lower()


def test_passive_redaction_masks_header_body_url_and_encoded_secret_forms():
    secrets = ["COOKIE_SECRET_ABC123", "BASIC+SECRET/ABC123==", "SETCOOKIE<&SECRET_123",
               "RESPONSE_CSRF_SECRET_123", 'BODY"CSRF\\SECRET_123', "URL+TOKEN/SECRET123"]
    request_headers = {"Cookie": f"sid = {secrets[0]}", "Authorization": f"Basic {secrets[1]}",
                       "csrf-token": secrets[4], "Content-Type": "application/json"}
    response_headers = {"Set-Cookie": f"rot = {secrets[2]}; Path=/", "csrf-token": secrets[3]}
    body = json.dumps({"echo": secrets[0], "escaped": escape(secrets[2]), "csrf": secrets[3],
                       "post": secrets[4], "url": quote(secrets[5], safe="")})
    safe = sanitize_raw_event_for_queue({"source": "proxy", "scan_id": "redact-scan",
        "url": "https://app.example.test/?access_token=" + quote(secrets[5], safe=""),
        "request_headers": request_headers, "response_headers": response_headers,
        "post_data": json.dumps({"csrf_token": secrets[4]}), "response_body": body}, scan_id="redact-scan")
    dumped = json.dumps(safe)
    assert all(value not in dumped for value in secrets)
    assert safe["request_headers"]["csrf-token"] == "<redacted>"
    assert safe["response_headers"]["csrf-token"] == "<redacted>"
    short = sanitize_raw_event_for_queue({"request_headers": {"Cookie": "theme=a"},
                                          "response_body": "before <redacted> after a"})
    assert "<redacted> after a" in short["response_body"]


def test_set_cookie_attributes_are_not_masked_as_cookie_values():
    body = "Domain=example.test Path=/persistent SameSite=Lax Max-Age=3600"
    safe = sanitize_raw_event_for_queue({
        "request_headers": {},
        "response_headers": {"Set-Cookie": "sid=COOKIE_SECRET_12345; Domain=example.test; Path=/persistent; SameSite=Lax; Max-Age=3600"},
        "response_body": body,
    })
    assert safe["response_body"] == body


def test_reflection_limits_dom_only_surface_identity_and_marker_cap():
    short = analyze_passive_reflections(url="https://app.example.test/?q=a", request_body=None,
        request_headers={}, response_body="a")
    assert short == []
    many_inputs = "&".join(f"p{i}=LONGVALUE" for i in range(150))
    matches = analyze_passive_reflections(url="https://app.example.test/?" + many_inputs,
        request_body=None, request_headers={}, response_body="LONGVALUE " * 10000)
    assert len(matches) <= 200 and all(row["truncated"] for row in matches)
    per_field = analyze_passive_reflections(url="https://app.example.test/?q=FIELDVALUE",
        request_body=None, request_headers={}, response_body="FIELDVALUE " * 30)
    assert len(per_field) == 20 and all(row["truncated"] for row in per_field)
    dom_only = analyze_passive_reflections(url="https://app.example.test/?q=DOM_MARKER", request_body=None,
        request_headers={}, response_body="", dom_body="<p>DOM_MARKER</p>")
    assert dom_only and dom_only[0]["response_source"] == "dom"
    distinct = analyze_passive_reflections(url="https://app.example.test/", request_body=None,
        request_headers={"Cookie": "sid=SAMEVALUE", "X-Test": "SAMEVALUE"}, response_body="SAMEVALUE")
    assert len({row["surface_ref_id"] for row in distinct}) == 2
    same_form_get = analyze_passive_reflections(url="https://app.example.test/form", request_body="q=SAMEVALUE",
        request_headers={"Content-Type": "application/x-www-form-urlencoded"}, response_body="SAMEVALUE", method="GET")
    same_form_post = analyze_passive_reflections(url="https://app.example.test/form", request_body="q=SAMEVALUE",
        request_headers={"Content-Type": "application/x-www-form-urlencoded"}, response_body="SAMEVALUE", method="POST")
    assert same_form_get[0]["surface_ref_id"] != same_form_post[0]["surface_ref_id"]
    trace = trace_passive_marker([{"capture_id": "many", "http": {"response_body_preview": "X" * 600}}], "X")
    assert len(trace["occurrences"]) == 500 and trace["truncated"] is True
    large_scan = trace_passive_marker(({"http": {}} for _ in range(5001)), "missing")
    assert large_scan["coverage"]["observations_scanned"] == 5000 and large_scan["truncated"] is True


def test_token_refs_follow_retention_and_max_age_whitespace():
    pipeline = PassiveObservationPipeline(ObservationConfig(enabled=True,
        target_urls=("https://app.example.test",), scan_id="retained-scan", retention_max_events=2))
    for index in range(5):
        pipeline.process_one({"source": "browser", "capture_id": f"token-{index}",
            "url": f"https://app.example.test/{index}", "captured_at": index + 1,
            "request_headers": {"Cookie": f"sid{index}=TOKEN_VALUE_{index}"}})
    assert len(pipeline._token_refs) == 2
    expired = summarize_token_headers({}, {"Set-Cookie": "sid =; Max-Age = -5"})
    assert expired[0]["state"] == "expired"
    spaced_cookie = summarize_token_headers({"Cookie": " sid = TOKEN_VALUE_12345 "}, {})[0]
    plain_cookie = summarize_token_headers({"Cookie": "sid=TOKEN_VALUE_12345"}, {})[0]
    assert spaced_cookie["name"] == "sid"
    assert spaced_cookie["token_ref_id"] == plain_cookie["token_ref_id"]


def test_async_ingest_propagates_scan_scope_and_body_capture_policy():
    async def run():
        pipeline = PassiveObservationPipeline(ObservationConfig(enabled=True,
            target_urls=("https://app.example.test",), scan_id="configured-scan", capture_bodies=False))
        await pipeline.start()
        try:
            assert pipeline.ingest({"source": "browser", "url": "https://app.example.test/?q=LONGVALUE",
                                    "status": 200, "response_body": "LONGVALUE"})
            await pipeline.drain()
            event = pipeline.list_envelopes()[0]
            assert event["scan_id"] == "configured-scan"
            assert event["http"]["passive_reflections"] == []
            assert event["http"]["response_body_preview"] is None
        finally:
            await pipeline.stop()
        pipeline_on = PassiveObservationPipeline(ObservationConfig(enabled=True,
            target_urls=("https://app.example.test",), scan_id="captured-scan", capture_bodies=True))
        await pipeline_on.start()
        try:
            assert pipeline_on.ingest({"source": "browser", "url": "https://app.example.test/?q=LONGVALUE",
                                       "status": 200, "response_body": "LONGVALUE"})
            await pipeline_on.drain()
            event = pipeline_on.list_envelopes()[0]
            assert event["scan_id"] == "captured-scan"
            assert event["http"]["passive_reflections"]
            assert pipeline_on.ingest({"source": "browser", "capture_id": "binary-capture",
                "url": "https://app.example.test/image", "status": 200,
                "response_headers": {"Content-Type": "image/png"}, "response_body": b"\x89PNG\r\n\x1a\n"})
            await pipeline_on.drain()
            binary_event = next(row for row in pipeline_on.list_envelopes() if row["capture_id"] == "binary-capture")
            assert binary_event["http"]["passive_reflections"] == []
        finally:
            await pipeline_on.stop()
    asyncio.run(run())


@pytest.mark.parametrize("case", ["capture_bodies_false", "session_id_only", "long_json_post", "secret_crosses_preview"])
def test_sync_and_async_observation_paths_share_prepared_envelopes(case):
    secret = "BOUNDARY_SECRET_VALUE_12345"
    max_preview = 80
    session_only = case == "session_id_only"
    cfg = ObservationConfig(enabled=True, target_urls=("https://app.example.test",),
        scan_id="" if session_only else "shared-scan",
        session_id="shared-session" if session_only else "",
        capture_bodies=case != "capture_bodies_false", max_body_preview_chars=max_preview)
    raw = {"source": "browser", "capture_id": f"shared-{case}", "url": "https://app.example.test/",
           "method": "POST", "status": 200, "captured_at": 1000}
    if case == "capture_bodies_false":
        raw.update({"post_data": '{"csrf_token":"' + secret + '"}',
                    "request_headers": {"Content-Type": "application/json"},
                    "response_body": secret, "dom_snapshot": secret})
    elif session_only:
        raw.update({"url": "https://app.example.test/?q=SESSION_MARKER_12345",
                    "response_body": "SESSION_MARKER_12345"})
    elif case == "long_json_post":
        raw.update({"post_data": json.dumps({"csrf_token": secret, "padding": "x" * 256}),
                    "request_headers": {"Content-Type": "application/json"},
                    "response_body": "echo " + secret})
    else:
        raw.update({"request_headers": {"csrf-token": secret},
                    "response_body": "x" * 73 + secret,
                    "dom_snapshot": "x" * 73 + secret})

    sync_pipeline = PassiveObservationPipeline(cfg)
    sync_event = sync_pipeline.process_one(raw)
    assert sync_event is not None

    async def run_async():
        pipeline = PassiveObservationPipeline(cfg)
        await pipeline.start()
        try:
            assert pipeline.ingest(raw)
            await pipeline.drain()
            return pipeline.list_envelopes()[0]
        finally:
            await pipeline.stop()

    async_event = asyncio.run(run_async())
    assert secret not in json.dumps(sync_event) and secret not in json.dumps(async_event), "secret escaped shared preparation"
    if case == "capture_bodies_false":
        assert sync_event["http"]["passive_reflections"] == []
        assert sync_event["http"]["input_points"]["json"]["present"] is True
        assert "request_body" in sync_event["capture_status"]["omitted_fields"]
        assert "response_body" in sync_event["capture_status"]["omitted_fields"]
        assert "dom_snapshot" in sync_event["capture_status"]["omitted_fields"]
    if session_only:
        assert sync_event["scan_id"] == "" and sync_event["session_id"] == "shared-session"
        assert sync_event["http"]["passive_reflections"]
    if case == "long_json_post":
        assert sync_event["capture_status"]["request_body_status"] == "truncated"
    if case == "secret_crosses_preview":
        assert sync_event["capture_status"]["response_body_status"] == "truncated"
    if json.dumps(sync_event, sort_keys=True) != json.dumps(async_event, sort_keys=True):
        pytest.fail(f"{case}: synchronous and asynchronous envelopes differ")


def test_dedup_preserves_token_lifecycle_and_skips_repeated_observations():
    pipeline = PassiveObservationPipeline(ObservationConfig(enabled=True,
        target_urls=("https://app.example.test",), scan_id="lifecycle-scan"))
    common = {"source": "browser", "capture_id": "same-observation", "url": "https://app.example.test/",
              "status": 200}
    first = pipeline.process_one({**common, "captured_at": 1, "request_headers": {"Cookie": "sid=TOKEN_A_12345"}})
    updated = pipeline.process_one({**common, "captured_at": 2, "request_headers": {"Cookie": "sid=TOKEN_B_12345"}})
    repeated = pipeline.process_one({**common, "captured_at": 3, "request_headers": {"Cookie": "sid=TOKEN_B_12345"}})
    assert first and updated and repeated
    lifecycle = repeated["http"]["token_lifecycle"]
    assert [row["state"] for row in lifecycle] == ["first_seen", "updated"]


def test_merge_enrichment_updates_token_lifecycle_and_dom_truncation():
    merged = PassiveObservationPipeline._merge_enrichment(
        {"capture_status": {"response_body_status": "missing", "dom_truncated": False},
         "http": {"response_body_preview": None, "dom_preview": None,
                  "token_lifecycle": [{"kind": "cookie", "state": "first_seen", "token_ref_id": "tok_ref_first"}]}},
        {"capture_status": {"response_body_status": "captured", "dom_truncated": True},
         "http": {"response_body_preview": "body", "dom_preview": "dom",
                  "token_lifecycle": [{"kind": "cookie", "state": "updated", "token_ref_id": "tok_ref_safe"}]}})
    assert [row["state"] for row in merged["http"]["token_lifecycle"]] == ["first_seen", "updated"]
    assert merged["capture_status"]["dom_truncated"] is True


def test_envelope_http_compression_binary_redirect_and_tls_alignment():
    """HTTP/HTTPS・圧縮ヘッダ・バイナリ metadata・redirect・TLS 方針整合を確認する。"""
    policy = ScopePolicy(target_urls=("https://app.example.test",))
    tls = TLSConfig(
        client_cert="/nonexistent/client.pem",
        client_key="/nonexistent/client.key",
        client_cert_password=SENTINELS[8],
        ca_cert="/nonexistent/ca.pem",
        verify_tls=True,
    )

    # 1. 圧縮ヘッダ + リダイレクト
    redir_env = build_observation_envelope(
        {
            "source": "proxy",
            "actor": "proxy",
            "method": "GET",
            "url": "https://app.example.test/old",
            "request_headers": {"Accept-Encoding": "gzip, br"},
            "status": 302,
            "response_headers": {
                "Content-Encoding": "gzip",
                "Location": f"https://app.example.test/new?token={SENTINELS[7]}",
                "Content-Type": "text/html",
            },
            "response_body": "<html>redirect</html>",
        },
        scope_policy=policy,
        tls_config=tls,
        scan_id="scan_01",
        session_id="sess_01",
    )
    assert redir_env["schema_version"] == OBSERVATION_ENVELOPE_VERSION
    assert redir_env["source"] == "proxy"
    assert redir_env["protocol"] == "https"
    assert redir_env["protocol_supported"] is True
    assert redir_env["http"]["response_encoding"] == "gzip"
    assert redir_env["http"]["is_redirect"] is True
    assert "<redacted>" in (redir_env["http"]["redirect_location"] or "")
    assert redir_env["tls_policy"] == {
        "verify_tls": True,
        "has_custom_ca": True,
        "has_client_cert": True,
        "policy_aligned": True,
    }
    assert redir_env["capture_status"]["state"] == "captured"
    _assert_secrets_redacted(redir_env)

    # 2. バイナリ応答は生本文を展開せず metadata のみ保持し omitted_binary を明示
    bin_env = build_observation_envelope(
        {
            "source": "scanner",
            "method": "GET",
            "url": "https://app.example.test/logo.png",
            "request_headers": {"Accept": "image/png"},
            "status": 200,
            "response_headers": {"Content-Type": "image/png", "Content-Length": "4"},
            "response_body": b"\x89PNG",
        },
        scope_policy=policy,
    )
    assert bin_env["http"]["is_binary"] is True
    assert bin_env["http"]["binary_metadata"]["content_type"] == "image/png"
    assert bin_env["http"]["binary_metadata"]["size_bytes"] == 4
    assert bin_env["http"]["binary_metadata"]["sha256_prefix"]
    assert bin_env["http"]["response_body_preview"] is None
    assert bin_env["capture_status"]["response_body_status"] == "omitted_binary"
    assert bin_env["capture_status"]["state"] == "omitted"


def test_unsupported_protocols_are_explicitly_marked():
    """WebSocket / gRPC など未対応プロトコルは明示される。"""
    proto, supported, reason = detect_protocol("wss://app.example.test/ws")
    assert proto == "wss"
    assert supported is False
    assert reason and "websocket" in reason

    proto_g, supported_g, reason_g = detect_protocol(
        "https://app.example.test/svc.Method",
        {"Content-Type": "application/grpc"},
    )
    assert proto_g == "grpc"
    assert supported_g is False
    assert reason_g and "grpc" in reason_g

    policy = ScopePolicy(target_urls=("https://app.example.test",))
    env = build_observation_envelope(
        {"source": "browser", "url": "wss://app.example.test/live", "method": "GET"},
        scope_policy=policy,
    )
    assert env["event_kind"] == "unsupported_protocol"
    assert env["protocol_supported"] is False
    assert env["scope"]["allowed"] is True
    assert env["capture_status"]["state"] == "unsupported"

    # スコープ外ホストの未対応プロトコルは fail closed で拒否する
    env_oos = build_observation_envelope(
        {"source": "browser", "url": "wss://other.example.net/live", "method": "GET"},
        scope_policy=policy,
    )
    assert env_oos["protocol_supported"] is False
    assert env_oos["scope"]["allowed"] is False

    assert "manual_browser" in ADAPTER_CAPABILITIES
    assert "ws" in ADAPTER_CAPABILITIES["manual_browser"]["unsupported_protocols"]


def test_fail_closed_when_disabled_paused_or_out_of_scope():
    """OFF・停止中・未設定スコープ・スコープ外・除外 URL は一切記録されない。"""
    # 1. enabled=False (既定)
    p_off = PassiveObservationPipeline(ObservationConfig(enabled=False, target_urls=("https://app.example.test",)))
    assert p_off.ingest({"source": "browser", "url": "https://app.example.test/home", "method": "GET"}) is False
    assert p_off.status()["stats"]["retained"] == 0

    # 2. scope 未設定
    p_unscoped = PassiveObservationPipeline(ObservationConfig(enabled=True))
    assert p_unscoped.ingest({"source": "browser", "url": "https://app.example.test/home", "method": "GET"}) is False
    assert p_unscoped.status()["stats"]["retained"] == 0
    assert p_unscoped.status()["stats"]["ignored_out_of_scope"] == 1

    # 3. スコープ外・除外 URL・一時停止
    cfg = ObservationConfig(
        enabled=True,
        target_urls=("https://app.example.test",),
        exclude_urls=("https://app.example.test/logout",),
    )
    p = PassiveObservationPipeline(cfg)
    assert p.ingest({"source": "browser", "url": "https://other.example.net/api", "method": "GET"}) is False
    assert p.ingest({"source": "browser", "url": "https://app.example.test/logout", "method": "GET"}) is False
    assert p.status()["stats"]["retained"] == 0

    assert p.ingest({"source": "browser", "url": "https://app.example.test/items", "method": "GET", "status": 200}) is True
    assert p.status()["stats"]["retained"] == 1

    p.pause()
    assert p.ingest({"source": "browser", "url": "https://app.example.test/items2", "method": "GET"}) is False
    assert p.status()["stats"]["retained"] == 1


def test_async_pipeline_idempotent_dedup_and_enrichment_merge():
    """非同期パイプラインが重複イベントを冪等処理し、後着ボディを統合する。"""
    async def _run():
        cfg = ObservationConfig(
            enabled=True,
            target_urls=("https://app.example.test",),
            scan_id="scan_async",
            session_id="sess_async",
            max_body_preview_chars=64,
        )
        pipeline = PassiveObservationPipeline(cfg)
        notified = []
        pipeline.subscribe(lambda env: notified.append(env["capture_id"]))
        await pipeline.start()
        try:
            # 1 回目: レスポンス本文なし（partial）
            base_ev = {
                "capture_id": "net_100_1",
                "source": "browser",
                "actor": "browser",
                "method": "GET",
                "url": "https://app.example.test/search?q=hello",
                "request_headers": {"Accept": "text/html"},
                "status": 200,
                "response_headers": {"Content-Type": "text/html"},
            }
            assert pipeline.ingest(base_ev) is True
            # 全く同じ重複イベントを複数回投入しても重複しない
            assert pipeline.ingest(base_ev) is True
            await pipeline.drain()

            items = pipeline.list_envelopes()
            assert len(items) == 1
            assert items[0]["capture_status"]["state"] == "partial"
            assert "response_body" in items[0]["capture_status"]["missing_fields"]

            # 後着の enrich_response で本文到着（長文 -> truncated へ遷移）
            enriched_ev = dict(base_ev, response_body="A" * 200)
            assert pipeline.ingest(enriched_ev) is True
            await pipeline.drain()

            items2 = pipeline.list_envelopes()
            assert len(items2) == 1
            assert items2[0]["capture_status"]["state"] == "truncated"
            assert items2[0]["capture_status"]["response_body_status"] == "truncated"
            assert "response_body" in items2[0]["capture_status"]["truncated_fields"]
            assert pipeline.dedup_merged_count == 2
            assert len(notified) >= 1

            # LLM なしで知識サマリが生成される
            knowledge = pipeline.knowledge_snapshot()
            assert knowledge["retained_count"] == 1
            assert len(knowledge["endpoints"]) == 1
            assert "query" in knowledge["endpoints"][0]["input_point_kinds"]
        finally:
            await pipeline.stop()

    asyncio.run(_run())


def test_secret_redaction_across_envelope_audit_log_and_traffic_reader(tmp_path: Path):
    """秘匿値が Envelope・http_requests.jsonl・traffic_reader 出力のどこにも漏れない。"""
    req_logger = RequestLogger(tmp_path, enabled=True)
    cfg = ObservationConfig(
        enabled=True,
        target_urls=("https://app.example.test",),
        persist_to_audit_log=True,
        scan_id=tmp_path.name,
    )
    pipeline = PassiveObservationPipeline(cfg, audit_logger=req_logger)

    env = pipeline.process_one({
        "source": "manual_browser",
        "actor": "human",
        "method": "POST",
        "url": f"https://admin:{SENTINELS[0]}@app.example.test/login?token={SENTINELS[1]}&page=1",
        "request_headers": {
            "Authorization": f"Bearer {SENTINELS[2]}",
            "Cookie": f"sid={SENTINELS[3]}",
            "X-Api-Key": SENTINELS[5],
            "Content-Type": "application/x-www-form-urlencoded",
        },
        "post_data": f"user=alice&password={SENTINELS[6]}",
        "status": 302,
        "response_headers": {
            "Set-Cookie": f"sid={SENTINELS[4]}; HttpOnly",
            "Location": f"https://app.example.test/next?token={SENTINELS[7]}",
        },
        "response_body": f"Authorization: Bearer {SENTINELS[2]}",
    })
    assert env is not None
    assert env["capture_status"]["storage_status"] == "persisted"
    _assert_secrets_redacted(env)
    _assert_secrets_redacted(pipeline.status())

    # 既存の単一正本 http_requests.jsonl に永続化されている（新規 DB は作らない）
    log_file = tmp_path / "http_requests.jsonl"
    assert log_file.is_file()
    raw_log = log_file.read_text(encoding="utf-8")
    for token in SENTINELS:
        assert token not in raw_log

    # traffic_reader が capture_status を区別して読み出せる
    traffic = read_traffic_log(tmp_path, scan_id=tmp_path.name)
    assert traffic["available"] is True
    assert traffic["total"] == 1
    entry = traffic["entries"][0]
    assert entry["source"] == "manual_browser"
    assert entry["capture_status"]["storage_status"] == "persisted"
    _assert_secrets_redacted(traffic)


def test_zero_resend_for_httpx_network_capture_and_manual_crawl(tmp_path: Path):
    """観測を有効にしても httpx / NetworkCapture / ManualCrawl で余計な再送が一切起きない。"""
    sent_requests: list[tuple[str, str]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        sent_requests.append((request.method, str(request.url)))
        return httpx.Response(200, headers={"Content-Type": "application/json"}, json={"ok": True})

    async def _run():
        req_logger = RequestLogger(tmp_path, enabled=True)
        cfg = ObservationConfig(
            enabled=True,
            target_urls=("https://app.example.test",),
            persist_to_audit_log=True,
        )
        pipeline = PassiveObservationPipeline(cfg, audit_logger=req_logger)
        req_logger.observation_pipeline = pipeline
        await pipeline.start()
        try:
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(_handler),
                event_hooks={
                    "request": [req_logger.log_httpx_submission],
                    "response": [req_logger.log_httpx_response],
                },
            ) as client:
                resp = await client.get("https://app.example.test/api/profile")
                assert resp.status_code == 200
            await pipeline.drain()

            # 1 リクエスト送信に対してトランスポート到達は厳密に 1 回（再送ゼロ）
            assert len(sent_requests) == 1
            assert pipeline.status()["stats"]["retained"] == 1

            # NetworkCapture 経由も送信数を増やさない
            net = NetworkCapture(logger=req_logger, observation_pipeline=pipeline)
            class _FakeReq:
                url = "https://app.example.test/dashboard"
                method = "GET"
                resource_type = "document"
                headers = {"Accept": "text/html"}
                post_data = None
                redirected_from = None
            class _FakeResp:
                request = _FakeReq()
                url = "https://app.example.test/dashboard"
                status = 200
                headers = {"Content-Type": "text/html"}
            net.on_request(_FakeResp.request)
            net.on_response(_FakeResp())
            await pipeline.drain()
            assert len(sent_requests) == 1
            assert pipeline.status()["stats"]["retained"] == 2

            # ManualCrawlSession の fill/click も送信数を増やさず、生入力値を残さない
            mc = ManualCrawlSession(observation_pipeline=pipeline)
            mc.start_url = "https://app.example.test/"
            mc._record_fill({"url": "https://app.example.test/login", "selector": "#pw", "name": "password", "type": "password"})
            mc._record_click({"url": "https://app.example.test/login", "selector": "#submit", "text": "Login", "href": ""})
            await pipeline.drain()
            assert len(sent_requests) == 1
            assert pipeline.status()["stats"]["retained"] == 4
            action_envs = [e for e in pipeline.list_envelopes() if e["event_kind"] == "browser_action"]
            assert len(action_envs) == 2
            assert all(e["capture_status"]["storage_status"] == "memory_only" for e in action_envs)
        finally:
            await pipeline.stop()

    asyncio.run(_run())


def test_retention_and_purge():
    """保持上限・TTL・明示削除（purge）が正しく動作する。"""
    cfg = ObservationConfig(
        enabled=True,
        target_urls=("https://app.example.test",),
        retention_max_events=2,
        scan_id="scan_ret",
    )
    p = PassiveObservationPipeline(cfg)
    for i in range(4):
        p.process_one({
            "capture_id": f"c_{i}",
            "source": "proxy",
            "method": "GET",
            "url": f"https://app.example.test/p/{i}",
            "status": 200,
        })
    assert p.status()["stats"]["retained"] == 2
    assert p.status()["stats"]["purged"] == 2

    removed = p.purge(scan_id="scan_ret")
    assert removed == 2
    assert p.status()["stats"]["retained"] == 0


def test_monitor_observation_api_endpoints():
    """MonitorServer の観測設定・状態・削除 API が LLM なしで動作し fail closed を守る。"""
    mon = MonitorServer()
    client = TestClient(mon.app)

    # 既定は OFF（fail closed）
    st0 = client.get("/api/v1/observation/status")
    assert st0.status_code == 200
    body0 = st0.json()
    assert body0["config"]["enabled"] is False
    assert body0["config"]["scope_configured"] is False

    # スコープと ON を設定
    st1 = client.post(
        "/api/v1/observation/config",
        json={
            "enabled": True,
            "target_urls": ["https://app.example.test"],
            "sources": ["manual_browser", "proxy", "scanner"],
            "retention_max_events": 100,
            "scan_id": "api-scan",
        },
    )
    assert st1.status_code == 200
    body1 = st1.json()
    assert body1["config"]["enabled"] is True
    assert body1["config"]["scope_configured"] is True

    # proxy item を 1 件処理して状態確認
    mon.observation_pipeline.process_one(
        {"source": "proxy", "capture_id": "p1", "method": "POST", "url": "https://app.example.test/api/v1",
         "status": 201, "response_body": "observed API_MARK_12345"}
    )
    st2 = client.get("/api/v1/observation/status").json()
    assert st2["stats"]["retained"] == 1
    traced = client.post("/api/v1/observation/marker-trace", json={"marker": "API_MARK_12345", "scan_id": "api-scan"}).json()
    assert traced["first_seen"]["observation_id"] == "p1"
    assert traced["authentication_status"] == "unconfirmed"
    assert "API_MARK_12345" not in json.dumps(traced)
    assert client.post("/api/v1/observation/marker-trace", json={"marker": "API_MARK_12345"}).status_code == 400
    assert client.post("/api/v1/observation/marker-trace", json={"marker": "", "scan_id": "api-scan"}).status_code == 400
    assert client.post("/api/v1/observation/marker-trace", json={"marker": "   ", "scan_id": "api-scan"}).status_code == 400
    assert client.post("/api/v1/observation/marker-trace",
                       json={"marker": "X" * 257, "scan_id": "api-scan"}).status_code == 400

    # purge で削除
    pr = client.post("/api/v1/observation/purge", json={})
    assert pr.status_code == 200
    assert pr.json()["removed"] == 1
    assert pr.json()["status"]["stats"]["retained"] == 0

    # 停止（OFF）
    st3 = client.post("/api/v1/observation/config", json={"enabled": False})
    assert st3.status_code == 200
    assert st3.json()["config"]["enabled"] is False


def test_proxy_and_manual_adapter_helpers():
    """アダプタ変換ヘルパーが共通 Envelope に整合する。"""
    p_raw = from_proxy_item({"id": "z1", "method": "GET", "url": "https://app.example.test/a", "status": 200})
    assert p_raw["source"] == "proxy"
    m_raw = from_manual_crawl_event(event_kind="navigation", url="https://app.example.test/b", action_type="navigate")
    assert m_raw["source"] == "manual_browser"
    assert m_raw["browser_action"]["action_type"] == "navigate"
    n_raw = from_network_capture_pair({
        "request": {"_req_id": 1, "_capture_sequence": 1, "method": "GET", "url": "https://app.example.test/c"},
        "response": {"_req_id": 1, "url": "https://app.example.test/c", "status": 200},
    })
    assert n_raw["capture_id"] == "net_1_1"

    # legacy レコードでも traffic_reader が capture_status を導出する
    legacy = project_traffic_entry({"method": "POST", "url": "https://app.example.test/c", "status": 200})
    assert legacy["capture_status"]["state"] == "partial"
    assert "response_body" in legacy["capture_status"]["missing_fields"]
    assert legacy["capture_status"]["storage_status"] == "persisted"


def test_scan_engine_pipeline_is_isolated_from_monitor_pipeline(tmp_path: Path):
    """Scan pipeline lifecycle must not reset the Monitor/Manual inspection pipeline."""
    from wscan.engine import ScanEngine
    from dataclasses import replace
    from wscan.passive_observation import PassiveObservationPipeline
    from wscan.manual_crawl import ManualCrawlSession

    mon = MonitorServer()
    manual = ManualCrawlSession()
    manual.observation_pipeline = PassiveObservationPipeline(replace(mon.observation_pipeline.config, enabled=True))
    out1 = tmp_path / "scan1"
    engine1 = ScanEngine(
        "https://app.example.test",
        output_dir=str(out1),
        monitor=mon,
        passive_observation=True,
        exclude_urls=["https://app.example.test/logout"],
        tls_verify=True,
        llm_provider="none",
    )
    assert engine1.observation_pipeline is not mon.observation_pipeline
    assert manual.observation_pipeline is not engine1.observation_pipeline
    assert engine1._browser.network.observation_pipeline is engine1.observation_pipeline
    assert engine1.request_logger.observation_pipeline is engine1.observation_pipeline

    # Monitor 再利用時にも tls_config と audit_logger が束縛される
    st = engine1.observation_pipeline.status()
    assert st["config"]["enabled"] is True
    assert st["tls_policy"]["verify_tls"] is True
    assert "https://app.example.test/logout" in st["config"]["exclude_urls"]

    # 除外 URL は fail closed、スコープ内は監査ログへ永続化される
    assert engine1.observation_pipeline.ingest({"source": "proxy", "url": "https://app.example.test/logout", "method": "GET"}) is False
    assert engine1.observation_pipeline.ingest({"source": "proxy", "url": "https://app.example.test/ok", "method": "GET", "status": 200}) is True
    assert (out1 / "http_requests.jsonl").is_file()
    entries = read_traffic_log(out1, scan_id=out1.name)["entries"]
    assert len(entries) == 1
    assert entries[0]["capture_status"]["storage_status"] == "persisted"

    # Later scan setup must not reset the independently owned Monitor pipeline.
    out2 = tmp_path / "scan2"
    engine2 = ScanEngine(
        "https://app.example.test",
        output_dir=str(out2),
        monitor=mon,
        passive_observation=False,
        llm_provider="none",
    )
    assert engine2.observation_pipeline is None
    assert engine1.observation_pipeline.config.enabled is True
    assert manual.observation_pipeline.config.enabled is True
    assert mon.observation_pipeline.config.enabled is False


def test_action_id_survives_envelope_and_audit_compaction():
    from wscan.passive_observation import build_observation_envelope, compact_envelope_for_audit_log, from_network_capture_pair

    action_id = "act_" + "a" * 32
    envelope = build_observation_envelope({
        "source": "manual_browser", "event_kind": "http_exchange",
        "url": "https://app.example.test/", "action_id": action_id,
    })
    assert envelope["action_id"] == action_id
    assert compact_envelope_for_audit_log(envelope)["action_id"] == action_id
    pair_raw = from_network_capture_pair({"action_id": action_id, "request": {"url": "https://app.example.test/"}, "response": {}})
    assert build_observation_envelope(pair_raw)["action_id"] == action_id
    invalid = build_observation_envelope({
        "source": "manual_browser", "url": "https://app.example.test/", "action_id": "secret",
    })
    assert invalid["action_id"] == ""


def test_network_capture_authentication_active_omitted_without_false_alert(tmp_path: Path):
    """authentication_active=True 中の通信（未マッチ応答含む）は omitted となり誤アラートを出さない。"""
    req_logger = RequestLogger(tmp_path, enabled=True)
    pipeline = PassiveObservationPipeline(
        ObservationConfig(enabled=True, target_urls=("https://app.example.test",)),
        audit_logger=req_logger,
    )
    net = NetworkCapture(logger=req_logger, observation_pipeline=pipeline)
    net.authentication_active = True

    class _AuthReq:
        url = f"https://app.example.test/login?token={SENTINELS[1]}"
        method = "POST"
        resource_type = "document"
        headers = {"Authorization": f"Bearer {SENTINELS[2]}", "Cookie": f"sid={SENTINELS[3]}"}
        post_data = f"password={SENTINELS[6]}"
        redirected_from = None

    class _AuthResp:
        request = _AuthReq()
        url = f"https://app.example.test/login?token={SENTINELS[1]}"
        status = 302
        headers = {"Set-Cookie": f"sid={SENTINELS[4]}"}

    # 1. 通常マッチ
    net.on_request(_AuthResp.request)
    net.on_response(_AuthResp())

    # 2. _pending 未マッチのまま到着した応答
    class _UnmatchedResp:
        request = _AuthReq()
        url = f"https://app.example.test/sso/callback?token={SENTINELS[7]}"
        status = 200
        headers = {"Set-Cookie": f"sid={SENTINELS[4]}"}

    net.on_response(_UnmatchedResp())

    envs = pipeline.list_envelopes()
    assert len(envs) == 2
    for env in envs:
        assert env["event_kind"] == "http_exchange"
        assert env["protocol_supported"] is True
        assert env["capture_status"]["state"] == "omitted"
        assert env["http"]["url"] == "[authentication]"
    assert pipeline.status()["stats"]["unsupported_protocol"] == 0
    assert pipeline.knowledge_snapshot()["alerts"] == []
    _assert_secrets_redacted(envs)


def test_httpx_scoped_probe_and_unscoped_both_persist_to_http_requests_jsonl(tmp_path: Path):
    """scoped_probe 経由・非経由の双方の httpx 通信が観測され http_requests.jsonl へ実永続化される。"""
    from wscan.probe_ledger import ProbeRole

    sent_count = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal sent_count
        sent_count += 1
        return httpx.Response(200, headers={"Content-Type": "application/json"}, json={"ok": True})

    async def _run():
        req_logger = RequestLogger(tmp_path, enabled=True)
        pipeline = PassiveObservationPipeline(
            ObservationConfig(enabled=True, target_urls=("https://app.example.test",), persist_to_audit_log=True),
            audit_logger=req_logger,
        )
        req_logger.observation_pipeline = pipeline
        await pipeline.start()
        try:
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(_handler),
                event_hooks={
                    "request": [req_logger.log_httpx_submission],
                    "response": [req_logger.log_httpx_response],
                },
            ) as client:
                # 1. probe_scope（scoped probe）経路
                with req_logger.probe_scope(None, "sqli"):
                    r1 = await client.get("https://app.example.test/items?id=1")
                    assert r1.status_code == 200
                # 2. 非 scoped 経路
                r2 = await client.get("https://app.example.test/health")
                assert r2.status_code == 200
            await pipeline.drain()

            # 2 リクエストに対して実送信は厳密に 2 回（再送ゼロ）
            assert sent_count == 2
            assert pipeline.status()["stats"]["retained"] == 2
            assert all(e["capture_status"]["storage_status"] == "persisted" for e in pipeline.list_envelopes())

            # http_requests.jsonl に 2 行とも実際に永続化され Traffic Reader から読める
            traffic = read_traffic_log(tmp_path, scan_id=tmp_path.name)
            assert traffic["available"] is True
            assert traffic["total"] == 2
            urls = {e["url"] for e in traffic["entries"]}
            assert "https://app.example.test/items?id=1" in urls
            assert "https://app.example.test/health" in urls
        finally:
            await pipeline.stop()

    asyncio.run(_run())


def test_async_queue_pre_redacts_secrets_and_partial_purge_cleans_knowledge():
    """非同期キュー投入前に生秘匿値が伏字化され、部分 purge/retention で endpoints・alerts も整合削除される。"""
    from wscan import url_scope

    async def _run():
        secret_pw = "CONFIGURED_RUNTIME_SECRET_XYZ"
        url_scope.register_secret_values([("password", secret_pw)])
        pipeline = PassiveObservationPipeline(
            ObservationConfig(
                enabled=True,
                target_urls=("https://app.example.test",),
                retention_max_events=3,
                scan_id="scan_a",
            )
        )
        await pipeline.start()
        try:
            # ワーカーがまだ処理していない状態で投入し、キュー内要素に生秘密が無いことを確認
            pipeline.ingest({
                "capture_id": "q1",
                "source": "proxy",
                "method": "POST",
                "url": f"https://admin:{SENTINELS[0]}@app.example.test/a?token={SENTINELS[1]}",
                "request_headers": {
                    "Authorization": f"Bearer {SENTINELS[2]}",
                    "Cookie": f"sid={SENTINELS[3]}",
                },
                "post_data": f"pw={secret_pw}&password={SENTINELS[6]}",
                "status": 200,
                "response_headers": {"Set-Cookie": f"sid={SENTINELS[4]}"},
                "response_body": f"echo {secret_pw}",
                "scan_id": "scan_a",
            })
            # 投入直後に秘密値レジストリをクリアしても、キュー前伏字済みなので漏れない
            url_scope.clear_secret_values()
            await pipeline.drain()

            envs = pipeline.list_envelopes()
            assert len(envs) == 1
            dumped = json.dumps(envs, ensure_ascii=False)
            assert secret_pw not in dumped
            _assert_secrets_redacted(envs)

            # scan_a の未対応プロトコルアラートと scan_b の通常イベントを追加
            pipeline.process_one({
                "capture_id": "ws_a",
                "source": "browser",
                "method": "GET",
                "url": "wss://app.example.test/ws-a",
                "scan_id": "scan_a",
            })
            pipeline.process_one({
                "capture_id": "b1",
                "source": "proxy",
                "method": "GET",
                "url": "https://app.example.test/b",
                "status": 200,
                "scan_id": "scan_b",
            })
            assert len(pipeline.knowledge_snapshot()["alerts"]) == 1

            # scan_a だけ部分 purge すると scan_a の endpoints と alerts が消え scan_b のみ残る
            removed = pipeline.purge(scan_id="scan_a")
            assert removed == 2
            ks = pipeline.knowledge_snapshot()
            assert ks["retained_count"] == 1
            assert ks["alerts"] == []
            assert [ep["url"] for ep in ks["endpoints"]] == ["https://app.example.test/b"]
        finally:
            url_scope.clear_secret_values()
            await pipeline.stop()

    asyncio.run(_run())


def test_timestamp_normalization_and_monitor_scope_enforcement():
    """ミリ秒/ISO タイムスタンプ正規化と MonitorServer 許可スコープ照合を確認する。"""
    policy = ScopePolicy(target_urls=("https://app.example.test",))
    env_ms = build_observation_envelope(
        {"source": "proxy", "url": "https://app.example.test/ms", "captured_at": 1700000100000},
        scope_policy=policy,
    )
    assert env_ms["captured_at"] == pytest.approx(1700000100.0)
    assert env_ms["captured_at_iso"].startswith("2023-11-14T")

    env_iso = build_observation_envelope(
        {"source": "proxy", "url": "https://app.example.test/iso", "captured_at": "2026-01-02T03:04:05Z"},
        scope_policy=policy,
    )
    assert env_iso["captured_at_iso"].startswith("2026-01-02T03:04:05")

    mon = MonitorServer()
    mon.allowed_target_hosts = ["allowed.example.test"]
    client = TestClient(mon.app)
    resp = client.post(
        "/api/v1/observation/config",
        json={"enabled": True, "target_urls": ["https://blocked.example.net"]},
    )
    assert resp.status_code == 403
    assert mon.observation_pipeline.config.enabled is False
