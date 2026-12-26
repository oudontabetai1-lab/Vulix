"""保存 LLM 接続の宛先検査（SSRF/proxy）・要求境界（llm_connection）・全経路配線・秘密隔離のテスト。

通信は 127.0.0.1 の port 0 模擬サーバーまたは MockTransport のみ。実 Ollama・外部へは送らない。
"""
from __future__ import annotations

import asyncio, json, socket, threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, quote_plus

import httpx, pytest
from fastapi.testclient import TestClient

from wscan import (attack_planner, checkpoint as checkpoint_mod, llm_client, llm_gate, llm_privacy,
                   llm_profiles, llm_settings, monitor as monitor_mod, output_masks, request_logger, url_scope)
from wscan.engine import ScanEngine
from wscan.llm_agent_browser import _agent_llm_problem, _build_llm, agent_saved_connection_error
from wscan.monitor import MonitorServer
from wscan.payload_gen import PayloadGenerator

BASE_API, CONNS_API = "/api/v1/settings/llm", "/api/v1/settings/llm/connections"
SAVED_KEY, SAVED_HDR, ENV_KEY = 'sk-saved/key+99="q"&88', 'hdr-saved/val+55="p"&66', "sk-env-must-never-leak-112233"


@contextmanager
def _mock_llm_server():
    """127.0.0.1:0 で 4 provider 応答 + 307 転送を返す実 HTTP 模擬サーバー。"""
    hits: list[dict] = []
    fail_once, lock = {"left": 0}, threading.Lock()
    routes = {
        "/models": {"data": [{"id": "saved-m1"}]},
        "/api/tags": {"models": [{"name": "saved-ollama"}]},
        "/chat/completions": {"id": "c1", "object": "chat.completion", "created": 1, "model": "m-oai",
                              "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok-openai"}, "finish_reason": "stop"}],
                              "usage": {"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3}},
        "/api/chat": {"model": "m-oll", "created_at": "2026-01-01T00:00:00Z", "message": {"role": "assistant", "content": "ok-chat"}, "done": True},
        "/v1/messages": {"id": "m1", "type": "message", "role": "assistant", "model": "claude-saved",
                         "content": [{"type": "text", "text": "ok-claude"}], "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 2}},
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_a): pass
        def _send(self, code: int, data: bytes, ctype: str = "application/json"):
            self.send_response(code); self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
        def _handle(self, method: str):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
            with lock:
                hits.append({"method": method, "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": raw})
                if fail_once["left"] > 0:
                    fail_once["left"] -= 1
                    if fail_once.get("delay"):
                        import time
                        time.sleep(fail_once["delay"])
                    self.send_response(fail_once.get("status", 503)); self.end_headers(); return
            if self.path.startswith("/redir/"):
                self.send_response(307); self.send_header("Location", f"http://127.0.0.1:{srv.server_address[1]}/redirected-target"); self.end_headers(); return
            if self.path.endswith("/api/generate"):
                if json.loads(raw or "{}").get("stream"):
                    self._send(200, (json.dumps({"response": '{"fields":[{"name":"q","priority":1}],"page_purpose":"t"}', "done": True}) + "\n").encode(), "application/x-ndjson"); return
                payload = {"response": "ok-ollama"}
            elif ":generateContent" in self.path:
                payload = {"candidates": [{"content": {"parts": [{"text": "ok-gemini"}]}}]}
            else:
                payload = next((v for k, v in routes.items() if self.path.endswith(k)), None)
                if payload is None:
                    self.send_response(404); self.end_headers(); return
            self._send(200, json.dumps(payload).encode())
        do_GET = lambda self: self._handle("GET")
        do_POST = lambda self: self._handle("POST")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}", hits, fail_once
    finally:
        srv.shutdown(); srv.server_close(); t.join(timeout=2)


@pytest.fixture
def monitor(tmp_path, monkeypatch):
    for var in ("WSCAN_LLM_BASE_URL", "OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "WSCAN_LLM_API_KEY", "OPENAI_API_KEY",
                "OPENAI_ORG_ID", "OPENAI_PROJECT_ID", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_CUSTOM_HEADERS",
                "GEMINI_API_KEY", "OLLAMA_API_KEY", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
                "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    srv = MonitorServer(port=0); srv.server_configured = {}; return srv

@pytest.mark.parametrize("addr,expected", [
    ("::ffff:127.0.0.1", "loopback"), ("::ffff:10.0.0.1", "private"), ("::ffff:169.254.169.254", "metadata"),
    ("64:ff9b::10.0.0.1", "private"), ("2002:c0a8:0101::1", "private"), ("2001:0000:4136:e378:8000:63bf:3fff:fdd2", "reserved"),
    ("2001:0000:0102:0304:0000:0000:f5ff:fffe", "private"), ("fd12:3456::1", "ula"), ("100.64.0.1", "cgnat"),
    ("0.0.0.0", "unspecified"), ("169.254.169.254", "metadata"), ("169.254.1.2", "link_local"), ("fe80::1", "link_local"),
    ("224.0.0.1", "multicast"), ("ff02::1", "multicast"), ("255.255.255.255", "broadcast"),
    ("2130706433", "loopback"), ("0177.0.0.1", "loopback"), ("0x7f000001", "loopback"), ("127.1", "loopback"),
    ("2852039166", "metadata"), ("0251.0376.0251.0376", "metadata"), ("93.184.216.34", "public"),
])
def test_classify_ip_covers_embedded_and_nonstandard_ipv4_ranges(addr, expected):
    assert llm_gate.classify_ip(addr) == expected

@pytest.mark.parametrize("allow_private", [False, True])
@pytest.mark.parametrize("send_policy,allow_ext,url,resolved,ok", [
    ("disabled", False, "http://127.0.0.1:8080/v1/chat/completions", (), False),
    ("local_only", False, "http://127.0.0.1:8080/v1/chat/completions", (), True),
    ("local_only", False, "http://10.0.0.5:8080/v1/chat/completions", (), False),
    ("external_explicit", True, "http://10.0.0.5:8080/v1/chat/completions", (), True),
    ("external_explicit", True, "http://169.254.169.254/v1/chat/completions", (), False),
    ("external_explicit", True, "http://0.0.0.0/v1/chat/completions", (), False),
    ("external_explicit", True, "http://2130706433/v1/chat/completions", (), False),
    ("external_explicit", True, "http://localhost:8080/v1/chat/completions", ("127.0.0.1",), True),
    ("external_explicit", True, "http://localhost:8080/v1/chat/completions", ("127.0.0.1", "10.0.0.1"), False),
    ("external_explicit", True, "https://api.example.test/v1/chat/completions", ("93.184.216.34", "10.0.0.5"), False),
    ("external_explicit", True, "https://api.example.test/v1/chat/completions", ("10.0.0.5",), False),
    ("external_explicit", True, "https://api.example.test/v1/chat/completions", ("93.184.216.34",), True),
])
def test_saved_destination_matrix_allow_private_by_policy_and_dns(allow_private, send_policy, allow_ext, url, resolved, ok):
    base = url.rsplit("/chat/completions", 1)[0]
    spec = llm_gate.ConnectionSpec("s1", "openai", base, saved=True, allow_private=allow_private, revision=1, allowed_ops=("POST /chat/completions",), auth_type="none")
    pol = llm_privacy.LLMPrivacyPolicy(send_policy, allow_ext, (base,) if allow_ext else ())
    reason = llm_gate.check_request(llm_gate.Bind(spec, "", "t", "POST /chat/completions", pol), "POST", url, {}, resolved=resolved, proxy_active=False)
    is_priv = any(k in base for k in ("127.0.0.1", "10.0.0.5", "localhost")) and "10.0.0.1" not in resolved
    assert (reason == "") is (ok and (allow_private if is_priv else True)), (allow_private, send_policy, url, reason)


def test_per_send_dns_recheck_sync_and_async_nonblocking(monkeypatch):
    answers = iter([[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
                    [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.9", 443))]])
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_kw: next(answers))
    spec = llm_gate.ConnectionSpec("s1", "openai", "https://rebind.example/v1", saved=True, allowed_ops=("POST /chat/completions",), auth_type="none")
    pol = llm_privacy.LLMPrivacyPolicy("external_explicit", True, ("https://rebind.example/v1",))
    tr = httpx.MockTransport(lambda _r: httpx.Response(200, json={"ok": True}))
    with llm_gate.sync_client(transport=tr) as http:
        with llm_gate.bind_spec(spec, purpose="t", operation="POST /chat/completions", policy=pol):
            assert http.post("https://rebind.example/v1/chat/completions").status_code == 200
        with llm_gate.bind_spec(spec, purpose="t", operation="POST /chat/completions", policy=pol) as b2:
            with pytest.raises(llm_gate.LLMDenied): http.post("https://rebind.example/v1/chat/completions")
            assert b2.denied == "ssrf_private"

    async def _check_async():
        loop, called = asyncio.get_running_loop(), []
        a_ans = iter([[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
                      [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.5", 443))]])
        async def fake_gai(host, port, **kw): called.append(host); await asyncio.sleep(0); return next(a_ans)
        monkeypatch.setattr(loop, "getaddrinfo", fake_gai)
        async with llm_gate.async_client(transport=tr) as ahttp:
            with llm_gate.bind_spec(spec, purpose="t", operation="POST /chat/completions", policy=pol):
                assert (await ahttp.post("https://rebind.example/v1/chat/completions")).status_code == 200
            with llm_gate.bind_spec(spec, purpose="t", operation="POST /chat/completions", policy=pol) as b3:
                with pytest.raises(llm_gate.LLMDenied): await ahttp.post("https://rebind.example/v1/chat/completions")
                assert b3.denied == "ssrf_private"
        assert len(called) == 2
    asyncio.run(_check_async())


def test_proxy_interaction_on_save_and_send_with_no_proxy(monitor, monkeypatch):
    proxy_val = "http://secret-proxy-host.internal:8888"
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"): monkeypatch.setenv(k, proxy_val)
    body = {"id": "p1", "provider": "openai_compatible", "base_url": "http://127.0.0.1:18080/v1", "allow_private": True, "auth": {"type": "none"}}
    with TestClient(monitor.app, base_url="http://127.0.0.1") as client:
        r = client.post(CONNS_API, json=body)
        assert r.status_code == 400 and "proxy_with_allow_private" in r.json()["error"] and proxy_val not in r.text
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
        assert client.post(CONNS_API, json=body).status_code == 200
    monkeypatch.delenv("NO_PROXY")
    pol = llm_privacy.LLMPrivacyPolicy("external_explicit", True, ("http://127.0.0.1:18080/v1", "https://pub-only.invalid/v1", "http://169.254.169.254/v1"))
    for base, ap, want in (("http://127.0.0.1:18080/v1", True, "proxy_with_allow_private"), ("https://pub-only.invalid/v1", False, ""), ("http://169.254.169.254/v1", False, "ssrf_metadata")):
        s = llm_gate.ConnectionSpec("p", "openai", base, saved=True, allow_private=ap, allowed_ops=("POST /chat/completions",), auth_type="none")
        assert llm_gate.check_request(llm_gate.Bind(s, "", "t", "POST /chat/completions", pol), "POST", f"{base}/chat/completions", {}, resolved=()) == want


def test_real_loopback_server_all_4_providers_settings_env_isolation_and_redirects(monitor, tmp_path, monkeypatch):
    pytest.importorskip("anthropic")
    for k, v in (("OPENAI_API_KEY", ENV_KEY), ("OPENAI_ORG_ID", "org-env-leak"), ("OPENAI_PROJECT_ID", "proj-env-leak"),
                 ("ANTHROPIC_API_KEY", ENV_KEY), ("ANTHROPIC_AUTH_TOKEN", "auth-tok-env-leak"),
                 ("ANTHROPIC_CUSTOM_HEADERS", "X-Env-Injected: env-custom-leak"), ("OLLAMA_API_KEY", ENV_KEY), ("GEMINI_API_KEY", ENV_KEY)):
        monkeypatch.setenv(k, v)
    with _mock_llm_server() as (base_url, hits, fail_once):
        saved_conns = [llm_settings.build_saved_connection(d) for d in (
            {"id": "c_oai", "provider": "openai_compatible", "base_url": f"{base_url}/v1", "model": "m-oai", "allow_private": True,
             "auth": {"type": "bearer"}, "api_key": SAVED_KEY, "headers": {"X-Tenant": SAVED_HDR, "X-Stream": "true", "X-Deployment": "gpt-4o"},
             "allow": ["GET /models", "POST /chat/completions"], "timeout": 5.0, "max_retries": 1, "max_output": 32, "concurrency": 1, "tls_verify": False},
            {"id": "c_oll", "provider": "ollama", "base_url": base_url, "model": "m-oll", "allow_private": True,
             "auth": {"type": "none"}, "headers": {"X-Api-Token": "tok9999"}, "allow": ["GET /api/tags", "POST /api/generate", "POST /api/chat"],
             "timeout": 5.0, "max_retries": 0, "max_output": 48, "concurrency": 1},
            {"id": "c_cld", "provider": "claude", "base_url": base_url, "model": "claude-saved", "allow_private": True,
             "auth": {"type": "header", "header": "x-api-key"}, "api_key": SAVED_KEY, "headers": {"X-Tenant": SAVED_HDR},
             "allow": ["GET /v1/models", "POST /v1/messages"], "timeout": 5.0, "max_retries": 0, "max_output": 64},
            {"id": "c_gem", "provider": "gemini", "base_url": base_url, "model": "gemini-saved", "allow_private": True,
             "auth": {"type": "header", "header": "x-goog-api-key"}, "api_key": SAVED_KEY, "allow": [llm_gate.GEMINI_GENERATE],
             "timeout": 5.0, "max_retries": 0, "max_output": 50},
            {"id": "c_redir", "provider": "openai_compatible", "base_url": f"{base_url}/redir", "model": "m-r",
             "allow_private": True, "auth": {"type": "none"}, "allow": ["GET /models", "POST /chat/completions"]},
        )]
        monitor._save_settings({"llm": {"connections": saved_conns, "revisions": {c["id"]: 1 for c in saved_conns}}})
        monitor.default_scan_cfg = {"llm_send_policy": "local_only"}
        with TestClient(monitor.app, base_url="http://127.0.0.1") as client:
            for cid, want_m in (("c_oai", "saved-m1"), ("c_oll", "saved-ollama")):
                assert client.post(f"{BASE_API}/test", json={"llm_connection": cid}).status_code == 200
                assert client.post(f"{BASE_API}/models", json={"llm_connection": cid}).json()["models"] == [want_m]
            deny_before = len(hits)
            assert client.post(f"{BASE_API}/test", json={"llm_connection": "c_cld"}).status_code == 403 and len(hits) == deny_before
            monitor.default_scan_cfg = {"llm_send_policy": "external_explicit", "allow_external_llm": True, "allowed_llm_endpoints": [base_url]}
            assert client.post(f"{BASE_API}/test", json={"llm_connection": "c_cld"}).status_code == 200
            assert client.post(f"{BASE_API}/test", json={"llm_connection": "c_redir"}).status_code == 502 and not any(h["path"] == "/redirected-target" for h in hits)

        for cid, want in (("c_oai", "ok-openai"), ("c_oll", "ok-ollama"), ("c_cld", "ok-claude"), ("c_gem", "ok-gemini")):
            res = llm_profiles.resolve_request_connection({"llm_connection": cid}, yaml_cfg={}, default_scan_cfg=monitor.default_scan_cfg, saved_raw=monitor._load_settings().get("llm"), mode="scan")
            log_dir = tmp_path / f"scan_{cid}"; log_dir.mkdir()
            pg = PayloadGenerator(provider=res.provider, openai_base_url=res.base_url, ollama_url=res.ollama_url, llm_send_policy="external_explicit",
                                  allow_external_llm=True, allowed_llm_endpoints=[base_url], config_snapshot=res.snapshot, secret_store=res.secret_store)
            pg.request_logger = request_logger.RequestLogger(log_dir)
            if cid == "c_oai": fail_once["left"] = 1
            with pg.secret_scope():
                assert asyncio.run(llm_client.complete_text(pg, "hello", max_tokens=500)) == want
                if cid == "c_oll":
                    planner = attack_planner.AttackPlanner(payload_gen=pg, enabled_checks=["xss"])
                    with llm_gate.bind_pg(pg, purpose="attack_planner", provider="ollama"):
                        assert asyncio.run(planner._call_ollama("plan")) is not None
                masked = output_masks.mask(json.dumps({"ok": True, "model": "gpt-4o", "raw": SAVED_KEY, "enc": quote(SAVED_KEY, safe=""), "hdr": SAVED_HDR, "tok": "tok9999"}))
                assert json.loads(masked)["ok"] is True and json.loads(masked)["model"] == "gpt-4o"
                assert all(f not in masked for f in (SAVED_KEY, quote(SAVED_KEY, safe=""), quote_plus(SAVED_KEY), SAVED_HDR, "tok9999"))
                assert SAVED_KEY not in json.dumps(url_scope.redact_event_data({"msg": output_masks.mask(f"k={SAVED_KEY}")}))
                asyncio.run(pg.aclose())
            assert res.secret_store.all_secret_values() == () and SAVED_KEY in output_masks.mask(SAVED_KEY)
            calls_log = (log_dir / "llm_calls.jsonl").read_text(encoding="utf-8")
            assert SAVED_KEY not in calls_log and SAVED_HDR not in calls_log

        oai_post = [h for h in hits if h["path"].endswith("/chat/completions") and h["body"]]
        gem_post = [h for h in hits if ":generateContent" in h["path"]]
        assert oai_post and json.loads(oai_post[-1]["body"])["max_tokens"] == 32
        assert gem_post and json.loads(gem_post[-1]["body"])["generationConfig"]["maxOutputTokens"] == 50
        assert gem_post[-1]["headers"].get("x-goog-api-key") == SAVED_KEY and ENV_KEY not in gem_post[-1]["path"]
        leaks = (ENV_KEY, "org-env-leak", "proj-env-leak", "auth-tok-env-leak", "env-custom-leak", "openai-organization", "openai-project", "x-env-injected")
        for h in hits:
            assert all(f not in json.dumps(h["headers"]) for f in leaks), (h["path"], h["headers"])

        pg_env = PayloadGenerator(provider="openai_compatible", openai_base_url=f"{base_url}/v1", llm_send_policy="external_explicit", allow_external_llm=True, allowed_llm_endpoints=[base_url])
        env_idx = len(hits)
        assert asyncio.run(llm_client.complete_text(pg_env, "hi")) == "ok-openai"
        assert SAVED_KEY not in json.dumps(hits[env_idx]["headers"]) and hits[env_idx]["headers"].get("authorization") == f"Bearer {ENV_KEY}"

        for cid, expect_err in (("c_oll", False), ("c_gem", True)):
            ra = llm_profiles.resolve_request_connection({"llm_connection": cid}, yaml_cfg={}, default_scan_cfg=monitor.default_scan_cfg, saved_raw=monitor._load_settings().get("llm"), mode="agent")
            assert bool(agent_saved_connection_error(ra.saved_connection, ra.secret_store)) is expect_err
            if not expect_err:
                assert asyncio.run(_agent_llm_problem("ollama", "", base_url, None, ra.policy, 5.0, saved_connection=ra.saved_connection, secret_store=ra.secret_store)) is None
        no_chat = llm_settings.build_saved_connection({"id": "nc", "provider": "ollama", "base_url": base_url, "allow_private": True, "allow": ["POST /api/generate"]})
        assert "POST /api/chat" in (agent_saved_connection_error(llm_profiles.resolve_llm_config({}, {}, {"connections": [no_chat], "revisions": {"nc": 1}}).get_connection("nc"), None) or "")
        try: from browser_use.llm.messages import UserMessage
        except ImportError: UserMessage = None
        if UserMessage is not None:
            for cid in ("c_oai", "c_cld", "c_oll"):
                ra = llm_profiles.resolve_request_connection({"llm_connection": cid}, yaml_cfg={}, default_scan_cfg=monitor.default_scan_cfg, saved_raw=monitor._load_settings().get("llm"), mode="agent")
                m = _build_llm(ra.provider, ra.model, ra.ollama_url, base_url=ra.base_url, max_retries=0, llm_send_policy="external_explicit",
                               allow_external_llm=True, allowed_llm_endpoints=[base_url], saved_connection=ra.saved_connection, secret_store=ra.secret_store)
                before_sdk = len(hits)
                with ra.secret_store:
                    assert asyncio.run(m.ainvoke([UserMessage(content="hi")])) and len(hits) > before_sdk
                assert all(f not in json.dumps(h["headers"]) for h in hits[before_sdk:] for f in leaks[:5])


def test_request_boundary_corrupt_gate_mid_scan_isolation_and_role_errors(monitor, tmp_path):
    with TestClient(monitor.app, base_url="http://127.0.0.1") as client:
        assert client.post(CONNS_API, json={"id": "c_ok", "provider": "openai_compatible", "base_url": "http://127.0.0.1:18080/v1", "model": "m1", "allow_private": True, "auth": {"type": "bearer"}, "api_key": SAVED_KEY}).status_code == 200
        assert client.post(CONNS_API, json={"id": "c_dis", "provider": "openai_compatible", "base_url": "http://127.0.0.1:18081/v1", "enabled": False, "allow_private": True, "auth": {"type": "none"}}).status_code == 200
        monitor.default_scan_cfg = {"llm_send_policy": "local_only", "allow_external_llm": False}
        for bad in ({"llm_connection": "missing"}, {"llm_connection": "c_dis"}, {"llm_connection": "c_ok", "provider": "ollama"},
                    {"llm_connection": "c_ok", "openai_base_url": "http://127.0.0.1:19999/v1"},
                    {"llm_connection": "c_ok", "llm_send_policy": "external_explicit"}, {"llm_connection": "c_ok", "allow_external_llm": True}):
            assert client.post("/api/v1/scan/check", json={"config": {"url": "http://127.0.0.1:9", **bad}}).status_code == 400, bad
        assert client.post("/api/v1/scan/check", json={"config": {"url": "http://127.0.0.1:9", "llm_connection": "c_ok", "openai_model": "override-m"}}).status_code == 200
        snap_role = llm_profiles.resolve_llm_config({"provider": "ollama", "role_connections": {"planner": "c_dis"}}, {}, monitor._load_settings().get("llm"))
        assert snap_role.resolve_role("planner").provider == "none" and snap_role.resolve_role("planner").source == "unusable" and "c_dis:disabled" in snap_role.role_error("planner")
        res_start = llm_profiles.resolve_request_connection({"llm_connection": "c_ok"}, yaml_cfg={}, default_scan_cfg=monitor.default_scan_cfg, saved_raw=monitor._load_settings().get("llm"), mode="scan")
        assert client.delete(f"{CONNS_API}/c_ok?revision=1").status_code == 200 and res_start.secret_store.get_secrets("c_ok", 1) == (SAVED_KEY,)
        assert SAVED_KEY not in checkpoint_mod.save_checkpoint(tmp_path, checkpoint_mod.CheckpointState(target_url="http://127.0.0.1:9", checks=["xss"])).read_text(encoding="utf-8")
        corrupt_path = tmp_path / "wscan_settings.json.corrupt"
        corrupt_path.write_text("{broken", encoding="utf-8")
        assert llm_profiles.resolve_llm_config({}, {}, None, corrupt_backup=True).corrupt_blocked is True
        assert llm_profiles.resolve_llm_config({"provider": "ollama"}, {}, None, corrupt_backup=True).corrupt_blocked is False
        assert client.post(f"{BASE_API}/test", json={}).status_code == 409
        chk_c = client.delete(f"{BASE_API}/unreadable?check=true").json()
        assert any(t.get("target") == "corrupt_backup" for t in chk_c["targets"]) and corrupt_path.exists()
        assert client.delete(f"{BASE_API}/unreadable").status_code == 200 and not corrupt_path.exists()


def test_no_saved_settings_file_created_for_users_without_saved_connections(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    srv = MonitorServer(port=0); srv.server_configured = {}; srv.default_scan_cfg = {"llm_send_policy": "local_only"}
    with TestClient(srv.app, base_url="http://127.0.0.1") as client:
        assert client.get(BASE_API).status_code == 200
    ScanEngine(url="http://127.0.0.1:9/", output_dir=str(tmp_path / "scan"), llm_provider="none")
    assert not (tmp_path / "wscan_settings.json").exists()
