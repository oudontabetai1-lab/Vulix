"""常時受動観測（共通 Envelope・非同期パイプライン・fail closed・再送ゼロ・秘匿値伏字）のテスト。"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import time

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
        },
    )
    assert st1.status_code == 200
    body1 = st1.json()
    assert body1["config"]["enabled"] is True
    assert body1["config"]["scope_configured"] is True

    # proxy item を 1 件処理して状態確認
    mon.observation_pipeline.process_one(
        from_proxy_item({"id": "p1", "method": "POST", "url": "https://app.example.test/api/v1", "status": 201})
    )
    st2 = client.get("/api/v1/observation/status").json()
    assert st2["stats"]["retained"] == 1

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
