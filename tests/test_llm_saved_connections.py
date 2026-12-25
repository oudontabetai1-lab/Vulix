"""保存 LLM 接続（検証・API・秘密保護・origin 固定・同時更新・境界・解決・未配線固定）。通信は MockTransport のみ。"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import logging
import os
import pickle
from urllib.parse import quote, quote_plus

import httpx
import pytest
from fastapi.testclient import TestClient

from wscan import llm_gate, llm_privacy, llm_profiles, llm_settings, monitor as monitor_mod, output_masks, url_scope
from wscan.agent_engine import AgentEngine
from wscan.engine import ScanEngine
from wscan.monitor import MonitorServer

BASE_API = "/api/v1/settings/llm"
CONNS_API = f"{BASE_API}/connections"
EXPLICIT = llm_privacy.LLMPrivacyPolicy(send_policy="external_explicit", allow_external_llm=True)
LOCAL_URL = "http://127.0.0.1:18080/v1"
EXT_URL = "https://api.example.invalid/v1"
DUMMY_KEY = "sk-dummy/key+1=\"q\"&z=9"
DUMMY_HDR = "hdr-dummy/val+2=\"p\"&y=8"
DUMMY_KEY_2 = "sk-dummy/key-second-9999"
DUMMY_HDR_2 = "hdr-dummy/val-second-8888"


@pytest.fixture
def monitor(tmp_path, monkeypatch):
    for var in ("WSCAN_LLM_BASE_URL", "OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "WSCAN_LLM_API_KEY",
                "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "WSCAN_LLM_MODEL", "WSCAN_LLM_SEND_POLICY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    srv = MonitorServer(port=0)
    srv.server_configured = {}
    return srv


def _client(monitor):
    return TestClient(monitor.app, base_url="http://127.0.0.1")


def _secret_forms(*values: str) -> list[str]:
    out = []
    for v in values:
        out.extend([v, quote(v, safe=""), quote_plus(v), json.dumps(v)[1:-1]])
    return out


def _assert_no_secret_anywhere(text: str, *secrets: str) -> None:
    for form in _secret_forms(*secrets):
        assert form not in text, f"secret form leaked: {form!r}"


def _sample_conn(cid="c1", **extra):
    return {
        "id": cid, "name": "Local OpenAI", "provider": "openai_compatible", "base_url": LOCAL_URL,
        "model": "gpt-local", "auth": {"type": "bearer"}, "headers": {"X-Tenant": DUMMY_HDR},
        "api_key": DUMMY_KEY, **extra,
    }


# ── 1. 検証・未知キー・env 名・origin 正規化 ───────────────────────────────


@pytest.mark.parametrize("left,right,same", [
    ("https://API.Example.COM/v1", "https://api.example.com/v2", True),
    ("https://api.example.com:443/v1", "https://api.example.com/v1", True),
    ("http://127.0.0.1:80/v1", "http://127.0.0.1/v1", True),
    ("https://api.example.com./v1", "https://api.example.com/v1", True),
    ("http://localhost.:11434", "http://localhost:11434", True),
    ("http://[0:0:0:0:0:0:0:1]:80/v1", "http://[::1]/v1", True),
    ("https://[2001:0DB8::0001]:443/v1", "https://[2001:db8::1]/v1", True),
    ("http://api.example.com:443/v1", "https://api.example.com/v1", False),
    ("http://127.0.0.1:8080/v1", "http://127.0.0.1:8081/v1", False),
    ("http://[::1]:80/v1", "http://[::1]:8080/v1", False),
    ("https://a.example.com/v1", "https://b.example.com/v1", False),
])
def test_origin_normalization_handles_case_default_port_trailing_dot_and_ipv6(left, right, same):
    assert llm_settings.same_origin(left, right) is same


@pytest.mark.parametrize("bad_patch", [
    {"id": "Bad Upper"}, {"id": "a" * 41}, {"id": ""},
    {"provider": "none"}, {"provider": "unknown"},
    {"base_url": "https://user:secret@api.example.invalid/v1"},
    {"base_url": "http://127.0.0.1:8080/v1/../v2"},
    {"base_url": "http://127.0.0.1:8080/%2e%2e/v1"},
    {"base_url": "http://127.0.0.1:8080/v1%2fchat"},
    {"base_url": "http://127.0.0.1:8080/v1\\chat"},
    {"base_url": ""},  # openai_compatible requires base_url
    {"api_key_env": "OPENAI_API_KEY"}, {"key_env": "MY_KEY"}, {"custom_env": "X"},
    {"rpm": 60}, {"tpm": 10000}, {"price": {"input": 1}}, {"params": {"temperature": 0.2}},
    {"budget": {"tokens": 100}}, {"disabled_roles": ["planner"]},
    {"api_key_destination": LOCAL_URL}, {"revision": 1},
    {"allow": ["POST /responses"]}, {"allow": ["POST /embeddings"]}, {"allow": ["GET /api/tags"]},
    {"headers": {"Host": "evil.test"}}, {"headers": {"Cookie": "a=b"}},
    {"headers": {"Proxy-Authorization": "Basic x"}}, {"headers": {"Authorization": "Bearer x"}},
    {"headers": {"X-Bad\r\nName": "v"}}, {"headers": {"X-Bad": "line1\nline2"}},
    {"headers": {"X-" + "a" * 63: "v"}}, {"headers": {"X-Big": "x" * 4097}},
    {"headers": {f"X-H{i}": "v" for i in range(21)}},
    {"headers": {"X-Dup": "a", "x-dup": "b"}},
    {"api_key": "bad\nkey"}, {"auth": {"type": "none"}, "api_key": DUMMY_KEY},
    {"auth": {"type": "header", "header": "Host"}}, {"auth": {"type": "bearer", "header": "X-Foo"}},
    {"timeout": 0}, {"timeout": True}, {"max_retries": -1}, {"max_output": 0}, {"concurrency": 0},
])
def test_api_rejects_invalid_and_unsupported_inputs_400_without_leaking_secrets(monitor, bad_patch):
    with _client(monitor) as client:
        body = {**_sample_conn(), **bad_patch}
        resp = client.post(CONNS_API, json=body)
        assert resp.status_code == 400, (bad_patch, resp.status_code, resp.text)
        _assert_no_secret_anywhere(resp.text, DUMMY_KEY, DUMMY_HDR)


def test_default_allow_is_inference_only_and_connection_limit_is_20(monitor):
    with _client(monitor) as client:
        for i in range(20):
            r = client.post(CONNS_API, json={"id": f"c{i}", "provider": "ollama"})
            assert r.status_code == 200
            if i == 0:
                assert r.json()["connection"]["allow"] == ["POST /api/generate"]
        assert client.post(CONNS_API, json={"id": "c20", "provider": "ollama"}).status_code == 400


# ── 2. 秘密非漏洩・伏せ込み・0600・監査ログ ───────────────────────────────


def test_dummy_secrets_never_leak_in_responses_errors_console_audit_or_other_files(monitor, tmp_path, capsys, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    settings_file = tmp_path / "wscan_settings.json"
    with _client(monitor) as client:
        # 作成
        r_create = client.post(CONNS_API, json=_sample_conn("sec1"))
        assert r_create.status_code == 200
        conn = r_create.json()["connection"]
        assert conn["api_key_set"] is True and conn["headers"] == ["X-Tenant"] and "api_key" not in conn
        if os.name == "posix":
            assert (settings_file.stat().st_mode & 0o777) == 0o600

        # 一覧・失敗(400/404/409/415/不正JSON)・更新・複製・秘密削除・500失敗・削除
        responses = [
            r_create,
            client.get(BASE_API),
            client.post(CONNS_API, json={**_sample_conn("sec_bad"), "headers": {"X-Tenant": DUMMY_HDR, "Host": "x"}}),
            client.post(CONNS_API, content="{bad-json:" + DUMMY_KEY, headers={"content-type": "application/json"}),
            client.post(CONNS_API, content=DUMMY_KEY, headers={"content-type": "text/plain"}),
            client.put(f"{CONNS_API}/sec1", json={"revision": 99, "api_key": DUMMY_KEY_2, "headers": {"X-Tenant": DUMMY_HDR_2}}),
            client.put(f"{CONNS_API}/missing", json={"revision": 1, "api_key": DUMMY_KEY_2}),
            client.put(f"{CONNS_API}/sec1", json={"revision": 1, "name": "Renamed", "api_key": "", "headers": {"X-Tenant": ""}}),
            client.post(f"{CONNS_API}/sec1/duplicate", json={"id": "sec2", "copy_secret": True}),
            client.post(f"{CONNS_API}/sec1/duplicate", json={"id": "sec3"}),  # default copy_secret=False
            client.delete(f"{CONNS_API}/sec1/secret?revision=2"),
        ]
        # 500 書き込み失敗でも秘密は漏洩せず、元ファイルが残る
        before_bytes = settings_file.read_bytes()
        with monkeypatch.context() as mp:
            mp.setattr(os, "replace", lambda *_a, **_kw: (_ for _ in ()).throw(OSError(f"disk full {DUMMY_KEY}")))
            r_500 = client.put(f"{CONNS_API}/sec2", json={"revision": 1, "api_key": DUMMY_KEY_2, "headers": {"X-Tenant": DUMMY_HDR_2}})
        assert r_500.status_code == 500
        responses.append(r_500)
        assert settings_file.read_bytes() == before_bytes

        r_del = client.delete(f"{CONNS_API}/sec1?revision=3")
        assert r_del.status_code == 200
        responses.append(r_del)
        for r in responses:
            _assert_no_secret_anywhere(r.text, DUMMY_KEY, DUMMY_HDR, DUMMY_KEY_2, DUMMY_HDR_2)

    captured = capsys.readouterr()
    _assert_no_secret_anywhere(captured.out + captured.err + caplog.text, DUMMY_KEY, DUMMY_HDR, DUMMY_KEY_2, DUMMY_HDR_2)

    # wscan_settings.json 以外の全ファイル（監査ログを含む）に秘密が無いこと
    audit_path = monitor._audit_path()
    assert audit_path.is_file()
    audit_text = audit_path.read_text(encoding="utf-8")
    assert "llm_connection_create" in audit_text and "id=sec1" in audit_text
    assert "llm_connection_delete" in audit_text and "llm_connection_secret_delete" in audit_text
    for path in tmp_path.rglob("*"):
        if path.is_file() and path.name != "wscan_settings.json":
            _assert_no_secret_anywhere(path.read_text(encoding="utf-8", errors="ignore"), DUMMY_KEY, DUMMY_HDR, DUMMY_KEY_2, DUMMY_HDR_2)


def test_output_masks_registers_and_unregisters_saved_secrets(tmp_path, capsys):
    store = llm_gate.RuntimeSecretStore()
    store.register("c1", 1, api_key=DUMMY_KEY, api_key_destination=LOCAL_URL, auth_type="bearer",
                   headers={"X-Tenant": DUMMY_HDR, "X-Short": "abc"})
    out_file = tmp_path / "report.txt"
    with store:
        output_masks.add_output_dir(tmp_path)
        for form in _secret_forms(DUMMY_KEY, DUMMY_HDR):
            assert form not in output_masks.mask(f"msg={form}")
        print(f"stdout {DUMMY_KEY} {DUMMY_HDR}")
        assert output_masks.mask("abc") == "abc"  # 4 文字未満は対象外（既存限界）
        out_file.write_text(f"{DUMMY_KEY} {quote(DUMMY_HDR, safe='')}", encoding="utf-8")
    # 範囲外では解除・秘密表も消去・console と出力ファイルも伏せ込み済み
    _assert_no_secret_anywhere(capsys.readouterr().out, DUMMY_KEY, DUMMY_HDR)
    assert output_masks.mask(DUMMY_KEY) == DUMMY_KEY
    assert not store.has("c1", 1)
    _assert_no_secret_anywhere(out_file.read_text(encoding="utf-8"), DUMMY_KEY, DUMMY_HDR)


# ── 3. revision・宛先/認証変更・複製・模擬送信・境界チェック ──────────────


def test_revision_lifecycle_and_recreate_never_reuses_old_revision(monitor):
    with _client(monitor) as client:
        c = client.post(CONNS_API, json=_sample_conn("r1")).json()["connection"]
        assert c["revision"] == 1
        # 変更なし更新は revision を上げない
        same = client.put(f"{CONNS_API}/r1", json={"revision": 1, "name": "Local OpenAI"}).json()["connection"]
        assert same["revision"] == 1
        # 変更あり更新は +1
        upd = client.put(f"{CONNS_API}/r1", json={"revision": 1, "name": "Updated"}).json()["connection"]
        assert upd["revision"] == 2
        # 古い revision は 409
        assert client.put(f"{CONNS_API}/r1", json={"revision": 1, "name": "Stale"}).status_code == 409
        assert client.delete(f"{CONNS_API}/r1?revision=1").status_code == 409
        # 削除→同名再作成でも前の revision に戻らない
        assert client.delete(f"{CONNS_API}/r1?revision=2").status_code == 200
        recreated = client.post(CONNS_API, json=_sample_conn("r1")).json()["connection"]
        assert recreated["revision"] == 3


def test_origin_or_auth_change_blocks_secret_carryover_and_mock_send_enforces_destination(monitor):
    with _client(monitor) as client:
        c = client.post(CONNS_API, json=_sample_conn("dest1")).json()["connection"]
        # 同一 origin（表記揺れ: 既定ポート/大小）なら再入力不要
        r_same_path = client.put(f"{CONNS_API}/dest1", json={"revision": c["revision"], "base_url": "http://127.0.0.1:18080/v2"})
        assert r_same_path.status_code == 200
        rev = r_same_path.json()["connection"]["revision"]

        # 別 origin への変更: キー省略・ヘッダ省略・ヘッダ空欄はすべて 400
        new_origin = "http://127.0.0.1:19090/v1"
        assert client.put(f"{CONNS_API}/dest1", json={"revision": rev, "base_url": new_origin}).status_code == 400
        assert client.put(f"{CONNS_API}/dest1", json={"revision": rev, "base_url": new_origin, "api_key": DUMMY_KEY_2}).status_code == 400
        assert client.put(f"{CONNS_API}/dest1", json={"revision": rev, "base_url": new_origin, "api_key": DUMMY_KEY_2, "headers": {"X-Tenant": ""}}).status_code == 400
        assert client.put(f"{CONNS_API}/dest1", json={"revision": rev, "base_url": new_origin, "headers": {"X-Tenant": DUMMY_HDR_2}}).status_code == 400
        # 認証方式 / ヘッダ名変更もキー入れ直し必須
        assert client.put(f"{CONNS_API}/dest1", json={"revision": rev, "auth": {"type": "header", "header": "X-Api-Key"}}).status_code == 400

        # 複製: 既定は秘密なし、別 origin で copy_secret=True は 400
        d_plain = client.post(f"{CONNS_API}/dest1/duplicate", json={"id": "dest_plain"}).json()["connection"]
        assert d_plain["api_key_set"] is False and d_plain["headers"] == []
        assert client.post(f"{CONNS_API}/dest1/duplicate", json={"id": "dest_diff", "base_url": new_origin, "copy_secret": True}).status_code == 400

        # 両方入れ直せば更新成功
        r_ok = client.put(f"{CONNS_API}/dest1", json={
            "revision": rev, "base_url": new_origin, "api_key": DUMMY_KEY_2, "headers": {"X-Tenant": DUMMY_HDR_2},
        })
        assert r_ok.status_code == 200
        assert r_ok.json()["connection"]["api_key_destination"] == "http://127.0.0.1:19090"

    # 模擬送信: 新しい接続に古いキー/ヘッダが付かず、origin 不一致・別接続ヘッダ値は denied で送信 0 件
    saved = llm_settings.load_saved_llm(monitor._load_settings().get("llm")).connections
    store = llm_gate.RuntimeSecretStore.snapshot_from_saved(saved)
    with pytest.raises(TypeError):
        pickle.dumps(store)
    _assert_no_secret_anywhere(repr(store), DUMMY_KEY_2, DUMMY_HDR_2)

    conn = next(x for x in saved if x["id"] == "dest1")
    spec = llm_gate.spec_for_saved(conn, store)
    sent: list[httpx.Request] = []
    transport = httpx.MockTransport(lambda req: (sent.append(req), httpx.Response(200, json={"ok": True}))[1])

    with store:
        # 1) 正しい origin: 新キー・新ヘッダだけが付いて送信成功
        hdrs = llm_gate.apply_saved_headers(spec, store, "http://127.0.0.1:19090/v1/chat/completions")
        assert hdrs == {"Authorization": f"Bearer {DUMMY_KEY_2}", "X-Tenant": DUMMY_HDR_2}
        with llm_gate.bind_spec(spec, purpose="t", operation="POST /chat/completions", policy=EXPLICIT):
            with llm_gate.sync_client(transport=transport) as http:
                assert http.post("http://127.0.0.1:19090/v1/chat/completions", headers=hdrs).status_code == 200
        assert len(sent) == 1 and sent[0].headers["authorization"] == f"Bearer {DUMMY_KEY_2}"
        assert sent[0].headers["x-tenant"] == DUMMY_HDR_2 and DUMMY_KEY not in str(sent[0].headers)

        # 2) origin 不一致: apply_saved_headers が即 LLMDenied
        with pytest.raises(llm_gate.LLMDenied, match="destination_mismatch"):
            llm_gate.apply_saved_headers(spec, store, "http://127.0.0.1:18080/v1/chat/completions")

        # 3) 誤ったヘッダ値（旧キー / 旧ヘッダ値 / 別接続カスタムヘッダ）: hook が送信前に denied（到達 0 件）
        for bad_headers in (
            {"Authorization": f"Bearer {DUMMY_KEY}", "X-Tenant": DUMMY_HDR_2},
            {"Authorization": f"Bearer {DUMMY_KEY_2}", "X-Tenant": DUMMY_HDR},
            {"Authorization": f"Bearer {DUMMY_KEY_2}", "X-Tenant": DUMMY_HDR_2, "X-Other-Conn": "leaked"},
        ):
            with llm_gate.bind_spec(spec, purpose="t", operation="POST /chat/completions", policy=EXPLICIT) as bound:
                with llm_gate.sync_client(transport=transport) as http:
                    with pytest.raises(llm_gate.LLMDenied):
                        http.post("http://127.0.0.1:19090/v1/chat/completions", headers=bad_headers)
            assert bound.denied == "auth_header_mismatch"
        assert len(sent) == 1  # 追加到達 0 件


def test_running_snapshot_keeps_secrets_after_saved_delete_and_next_scan_sees_change(monitor):
    with _client(monitor) as client:
        c = client.post(CONNS_API, json=_sample_conn("live1")).json()["connection"]
        saved_at_start = llm_settings.load_saved_llm(monitor._load_settings().get("llm")).connections
        running_store = llm_gate.RuntimeSecretStore.snapshot_from_saved(saved_at_start)
        spec_start = llm_gate.spec_for_saved(saved_at_start[0], running_store)

        # 実行中に保存側を削除しても、開始時スナップショットは秘密を保持し続ける
        assert client.delete(f"{CONNS_API}/live1?revision={c['revision']}").status_code == 200
        assert running_store.auth_headers_for("live1", c["revision"], LOCAL_URL + "/chat/completions")["Authorization"] == f"Bearer {DUMMY_KEY}"
        assert spec_start.secrets == (DUMMY_KEY, DUMMY_HDR)

        # 次の検査は新しい保存状態（削除済み）を読む
        next_saved = llm_settings.load_saved_llm(monitor._load_settings().get("llm")).connections
        next_store = llm_gate.RuntimeSecretStore.snapshot_from_saved(next_saved)
        assert not next_store.has("live1", c["revision"])


# ── 4. env / YAML 優先・破損時・resolve_llm_config・確認 ──────────────────


def test_operator_precedence_shadowing_unreadable_and_resolve_llm_config(monitor, tmp_path, monkeypatch):
    monitor.llm_cfg = {"connections": [{"id": "corp", "provider": "openai_compatible",
                                        "base_url": "https://u:yaml-secret@corp.example.invalid/v1", "model": "corp-m"}]}
    monkeypatch.setenv("WSCAN_LLM_BASE_URL", "https://u:env-secret@env.example.invalid/v1")
    with _client(monitor) as client:
        listing = client.get(BASE_API)
        assert listing.status_code == 200
        assert "yaml-secret" not in listing.text and "env-secret" not in listing.text
        # env / YAML と同じ ID は 409、変更・削除も 409
        assert client.post(CONNS_API, json=_sample_conn("corp")).status_code == 409
        assert client.post(CONNS_API, json=_sample_conn("default")).status_code == 409
        assert client.put(f"{CONNS_API}/corp", json={"revision": 1, "name": "x"}).status_code == 409
        assert client.delete(f"{CONNS_API}/corp?revision=1").status_code == 409
        # 先に保存した ID が後から YAML に足されたら YAML が勝ち、一覧で未使用表示
        assert client.post(CONNS_API, json=_sample_conn("late_yaml")).status_code == 200
        monitor.llm_cfg["connections"].append({"id": "late_yaml", "provider": "ollama", "base_url": "http://127.0.0.1:11434"})
        items = client.get(BASE_API).json()["connections"]
        saved_row = next(x for x in items if x["id"] == "late_yaml" and x["source"] == "saved")
        assert saved_row["unused"] is True and saved_row["shadowed_by"] == "yaml"

    # 不正・読めない保存接続: 黙って捨てず一覧と resolve_llm_config(usable=False) に反映、他設定は維持
    raw_file = monitor._load_settings()
    raw_file["retention"] = {"retention_days": 7}
    raw_file["llm"]["connections"].append({"id": "broken1", "provider": "ollama", "api_key_env": "BAD", "revision": 1})
    monitor._save_settings(raw_file)
    with _client(monitor) as client:
        data = client.get(BASE_API).json()
        assert data["usable"] is False
        assert any(x.get("unreadable") and x["id"] == "broken1" for x in data["connections"])
        assert monitor._load_settings()["retention"] == {"retention_days": 7}

    snap_bad = llm_profiles.resolve_llm_config(monitor.llm_cfg, environ=os.environ, saved=raw_file["llm"])
    assert snap_bad.usable is False and snap_bad.unusable_reasons
    assert ("late_yaml", "yaml") in snap_bad.shadowed_connections

    # 保存が無いとき to_public_dict は 1 バイトも変わらない
    base_cfg = {"provider": "ollama", "ollama_url": "http://127.0.0.1:11434", "ollama_model": "llama3"}
    assert json.dumps(llm_profiles.resolve_llm_config(base_cfg, environ={}, saved=None).to_public_dict(), sort_keys=True) == \
           json.dumps(llm_profiles.build_config_snapshot(base_cfg).to_public_dict(), sort_keys=True)

    # 優先順位: 要求/CLI > env > YAML > 保存 > 内蔵、項目ごとの出所、秘密なし
    saved_only = {"connections": [llm_settings.build_saved_connection(_sample_conn("default"))], "revisions": {"default": 1}}
    snap_saved = llm_profiles.resolve_llm_config({}, environ={}, saved=saved_only)
    assert snap_saved.usable is True and snap_saved.source_of("provider") == "saved"
    _assert_no_secret_anywhere(repr(snap_saved) + json.dumps(snap_saved.to_public_dict()), DUMMY_KEY, DUMMY_HDR)
    snap_req = llm_profiles.resolve_llm_config(base_cfg, environ={"WSCAN_LLM_SEND_POLICY": "disabled"},
                                               saved=saved_only, request={"provider": "openai", "openai_model": "req-m"},
                                               request_source="cli")
    assert snap_req.source_of("provider") == "cli" and snap_req.source_of("send_policy") == "env"


def test_confirm_warnings_cover_all_risky_operations_and_non_serve_is_409(monitor):
    monitor.llm_cfg = {"role_connections": {"planner": "risk1"}}
    with _client(monitor) as client:
        # check=True は保存せず warnings のみ返す
        chk = client.post(CONNS_API, json={
            "id": "risk1", "provider": "openai_compatible", "base_url": EXT_URL,
            "allow": ["POST /chat/completions", "GET /models"], "allow_private": True,
            "tls_verify": False, "check": True,
        })
        assert chk.status_code == 200
        keys = {w["key"] for w in chk.json()["warnings"]}
        assert keys == {"llm_connection_destination", "llm_connection_allow", "llm_connection_allow_private", "tls_verify"}
        assert client.get(BASE_API).json()["connections"] == []

        # 実際の保存は 400 にせず受け付けて warnings を返す
        saved = client.post(CONNS_API, json={
            "id": "risk1", "provider": "openai_compatible", "base_url": EXT_URL, "api_key": DUMMY_KEY,
            "allow": ["POST /chat/completions", "GET /models"], "allow_private": True, "tls_verify": False,
        })
        assert saved.status_code == 200 and len(saved.json()["warnings"]) == 4

        # 複製(copy_secret=True)・使用中の無効化/削除も warnings（confirm で消える）
        dup_chk = client.post(f"{CONNS_API}/risk1/duplicate", json={"id": "risk2", "copy_secret": True, "check": True})
        assert "llm_connection_copy_secret" in {w["key"] for w in dup_chk.json()["warnings"]}
        dis_chk = client.put(f"{CONNS_API}/risk1", json={"revision": 1, "enabled": False, "check": True})
        assert "llm_connection_in_use" in {w["key"] for w in dis_chk.json()["warnings"]}
        del_chk = client.delete(f"{CONNS_API}/risk1?revision=1&check=true")
        assert "llm_connection_in_use" in {w["key"] for w in del_chk.json()["warnings"]}
        del_ok = client.delete(f"{CONNS_API}/risk1?revision=1&confirm=llm_connection_in_use")
        assert del_ok.status_code == 200 and "warnings" not in del_ok.json()

    # serve 以外（server_configured is None）は全エンドポイント 409
    non_serve = MonitorServer(port=0)
    with _client(non_serve) as c2:
        assert c2.get(BASE_API).status_code == 409
        assert c2.post(CONNS_API, json=_sample_conn()).status_code == 409
        assert c2.put(f"{CONNS_API}/c1", json={"revision": 1}).status_code == 409
        assert c2.delete(f"{CONNS_API}/c1?revision=1").status_code == 409
        assert c2.post(f"{CONNS_API}/c1/duplicate", json={"id": "c2"}).status_code == 409
        assert c2.delete(f"{CONNS_API}/c1/secret?revision=1").status_code == 409


# ── 5. 同時更新・認証/Origin/Host・未配線固定 ──────────────────────────────


def test_concurrent_updates_preserve_both_connections_and_other_settings(monitor):
    # 1) スレッド並行の _update_settings（接続2件同時）でどちらも消えない
    def _add(cid):
        def m(s):
            llm = s.setdefault("llm", {"connections": [], "revisions": {}})
            llm["connections"].append(llm_settings.build_saved_connection({"id": cid, "provider": "ollama"}))
            llm["revisions"][cid] = 1
        monitor._update_settings(m)

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1, f2 = pool.submit(_add, "thr_a"), pool.submit(_add, "thr_b")
        f1.result()
        f2.result()
    ids = {c["id"] for c in monitor._load_settings()["llm"]["connections"]}
    assert {"thr_a", "thr_b"} <= ids

    # 2) ASGI 並行: 接続保存どうし & 接続保存 + サーバー設定保存の同時実行でどちらも残る
    async def run_parallel():
        transport = httpx.ASGITransport(app=monitor.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as ac:
            r1, r2, r3 = await asyncio.gather(
                ac.post(CONNS_API, json={"id": "par_a", "provider": "ollama"}),
                ac.post(CONNS_API, json={"id": "par_b", "provider": "ollama"}),
                ac.post("/api/v1/settings/server", json={"values": {"mfa_code_length": 8}}),
            )
            return r1.status_code, r2.status_code, r3.status_code

    assert asyncio.run(run_parallel()) == (200, 200, 200)
    saved_all = monitor._load_settings()
    assert {"par_a", "par_b"} <= {c["id"] for c in saved_all["llm"]["connections"]}
    assert saved_all["server"]["mfa_code_length"] == 8


def test_auth_origin_and_host_checks_apply_to_all_llm_settings_routes(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    monkeypatch.setattr(url_scope, "LOCAL_HOST_NAMES", frozenset({"localhost"}))
    secured = MonitorServer(port=0, auth_token="dummy-tok")
    secured.server_configured = {}
    routes = [
        ("GET", BASE_API, None),
        ("POST", CONNS_API, _sample_conn()),
        ("PUT", f"{CONNS_API}/c1", {"revision": 1}),
        ("DELETE", f"{CONNS_API}/c1?revision=1", None),
        ("POST", f"{CONNS_API}/c1/duplicate", {"id": "c2"}),
        ("DELETE", f"{CONNS_API}/c1/secret?revision=1", None),
    ]
    with _client(secured) as client:
        for method, path, body in routes:
            assert client.request(method, path, json=body).status_code == 401
            if method != "GET":
                hdr = {"Authorization": "Bearer dummy-tok", "Origin": "http://evil.example"}
                assert client.request(method, path, json=body, headers=hdr).status_code == 403
    unauth = MonitorServer(port=0)
    unauth.server_configured = {}
    with TestClient(unauth.app, raise_server_exceptions=False) as client:
        for method, path, body in routes:
            assert client.request(method, path, json=body, headers={"host": "evil.example:8765"}).status_code == 403


def test_saved_connections_are_not_yet_used_by_scan_agent_or_llm_probe_endpoints(monitor, tmp_path, monkeypatch):
    """2b-1 の境目固定: 保存接続があっても scan / agent / /llm/test / /llm/models はそれを使わない。"""
    with _client(monitor) as client:
        assert client.post(CONNS_API, json=_sample_conn("default", model="saved-only-model")).status_code == 200

    # 1) ScanEngine / PayloadGenerator は保存接続を使わない
    engine = ScanEngine(url="http://127.0.0.1:9/", output_dir=str(tmp_path / "scan"), llm_provider="ollama")
    assert engine.payload_gen.provider == "ollama"
    assert engine.payload_gen.ollama_model != "saved-only-model"
    assert engine.payload_gen.openai_base_url != LOCAL_URL

    # 2) AgentEngine も保存接続を使わない
    agent = AgentEngine("http://127.0.0.1:9/", checks=["xss"], output_dir=str(tmp_path / "agent"), llm_provider="ollama")
    assert agent.llm_provider == "ollama" and agent.llm_model != "saved-only-model" and agent.llm_base_url != LOCAL_URL

    # 3) /llm/test と /llm/models も保存接続の URL / キーを使わない
    seen_urls: list[tuple[str, str]] = []
    orig_async = httpx.AsyncClient
    transport = httpx.MockTransport(lambda req: (
        seen_urls.append((str(req.url), req.headers.get("authorization", ""))),
        httpx.Response(200, json={"models": [{"name": "llama3"}]}),
    )[1])
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig_async(transport=transport, timeout=kw.get("timeout", 5.0)))
    monitor.default_scan_cfg = {"llm_send_policy": "local_only", "ollama_url": "http://127.0.0.1:11434"}
    with _client(monitor) as client:
        assert client.post("/api/v1/settings/llm/test", json={"provider": "ollama", "ollama_url": "http://127.0.0.1:11434"}).status_code == 200
        assert client.post("/api/v1/settings/llm/models", json={"provider": "ollama", "ollama_url": "http://127.0.0.1:11434"}).status_code == 200
    assert len(seen_urls) == 2
    assert all(url.startswith("http://127.0.0.1:11434/api/tags") and DUMMY_KEY not in auth for url, auth in seen_urls)
