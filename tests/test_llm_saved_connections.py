"""保存 LLM 接続（検証・API・秘密保護・origin 固定・同時更新・境界・解決・未配線固定）。通信は MockTransport のみ。"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import itertools
import json
import logging
import os
import pickle
import random
import sys
from urllib.parse import quote, quote_plus

import httpx
import pytest
from fastapi.testclient import TestClient

import main
from wscan import audit_detail, llm_gate, llm_privacy, llm_profiles, llm_settings, monitor as monitor_mod, output_masks, request_paths, url_scope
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

        # 両方入れ直せば更新成功（loopback は allow_private=True で送信許可）
        r_ok = client.put(f"{CONNS_API}/dest1", json={
            "revision": rev, "base_url": new_origin, "allow_private": True,
            "api_key": DUMMY_KEY_2, "headers": {"X-Tenant": DUMMY_HDR_2},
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
    monitor.llm_cfg = {"provider": "openai_compatible",
                       "connections": [{"id": "corp", "provider": "openai_compatible",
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
        assert c2.delete(f"{BASE_API}/unreadable").status_code == 409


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

    # 2) HTTP 並行: 接続保存どうし & 接続保存 + サーバー設定保存の同時実行でどちらも残る
    with _client(monitor) as client, ThreadPoolExecutor(max_workers=3) as pool:
        f1 = pool.submit(client.post, CONNS_API, json={"id": "par_a", "provider": "ollama"})
        f2 = pool.submit(client.post, CONNS_API, json={"id": "par_b", "provider": "ollama"})
        f3 = pool.submit(client.post, "/api/v1/settings/server", json={"values": {"mfa_code_length": 8}})
        assert (f1.result().status_code, f2.result().status_code, f3.result().status_code) == (200, 200, 200)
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
        ("DELETE", f"{BASE_API}/unreadable", None),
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
    """保存接続は現段階では scan / agent / /llm/test / /llm/models の送信に使われない。"""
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


# ── 6. 修正回帰テスト（項目 1〜8） ──────────────────────────────────────────


def test_fix1_settings_tmp_uses_protected_name_and_output_routes_hide_settings_files(monitor, tmp_path, monkeypatch):
    seen_tmp = []
    real_replace = os.replace

    def spy_replace(src, dst):
        seen_tmp.append(os.path.basename(str(src)))
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", spy_replace)
    monitor._save_settings({"llm": {"connections": [], "revisions": {}}})
    assert seen_tmp == ["wscan_settings.json.tmp"]
    for name in ("wscan_settings.json", "wscan_settings.json.tmp", "wscan_settings.json.corrupt"):
        p = tmp_path / name
        p.write_text('{"secret":"x"}', encoding="utf-8")
        with pytest.raises(request_paths.RequestPathError):
            request_paths.resolve_request_path("payloads_file", str(p), base=tmp_path)
        assert monitor._scan_dir(name) is None
    assert monitor._list_scans() == []
    assert monitor.prune_old_scans() == []
    with _client(monitor) as client:
        assert client.get("/api/v1/scans/wscan_settings.json/download").status_code == 404
        assert client.get("/reports/wscan_settings.json.tmp/x").status_code == 404


def test_fix2_audit_actions_allowed_and_bad_detail_suppressed():
    for act in ("llm_connection_create", "llm_connection_update", "llm_connection_delete",
                "llm_connection_duplicate", "llm_connection_secret_delete"):
        assert act in audit_detail.AUDIT_DETAIL_ACTIONS
        assert audit_detail.sanitize_audit_detail(act, "id=conn_1") == ("id=conn_1", False)
        assert audit_detail.sanitize_audit_detail(act, f"id=conn_1 key={DUMMY_KEY}")[1] is True


def test_fix3_inherited_headers_revalidated_against_new_auth_and_rechecked_before_save(monitor):
    with _client(monitor) as client:
        r = client.post(CONNS_API, json={
            "id": "hdr_auth", "provider": "openai_compatible", "base_url": LOCAL_URL,
            "auth": {"type": "none"}, "headers": {"Authorization": DUMMY_HDR, "X-Custom": DUMMY_HDR_2},
        })
        assert r.status_code == 200
        # headers 省略のまま bearer へ変更すると Authorization と衝突するため 400（保存→読込破損しない）
        r_bad1 = client.put(f"{CONNS_API}/hdr_auth", json={"revision": 1, "auth": {"type": "bearer"}, "api_key": DUMMY_KEY})
        assert r_bad1.status_code == 400
        # auth.header と既存ヘッダ X-Custom が衝突しても 400
        r_bad2 = client.put(f"{CONNS_API}/hdr_auth", json={
            "revision": 1, "auth": {"type": "header", "header": "X-Custom"}, "api_key": DUMMY_KEY,
        })
        assert r_bad2.status_code == 400
        assert client.get(BASE_API).json()["usable"] is True


def test_fix4_mismatched_api_key_destination_blocks_rebind_on_rename_and_secret_delete(monitor):
    # 保存ファイル上で base_url と api_key_destination が異なる状態を作る
    conn = llm_settings.build_saved_connection(_sample_conn("reb1"))
    conn["api_key_destination"] = "http://127.0.0.1:19999"
    monitor._save_settings({"llm": {"connections": [conn], "revisions": {"reb1": 1}}})
    with _client(monitor) as client:
        # 名前だけ変えても api_key_destination が base_url へ付け替わらず 400
        r_name = client.put(f"{CONNS_API}/reb1", json={"revision": 1, "name": "Renamed"})
        assert r_name.status_code == 400
        # 秘密削除で残るヘッダも base_url へ付け替えない（旧 api_key_destination を保つ）
        r_sec = client.delete(f"{CONNS_API}/reb1/secret?revision=1")
        assert r_sec.status_code == 200
        assert r_sec.json()["connection"]["api_key_destination"] == "http://127.0.0.1:19999"


def test_fix5_resolve_never_mixes_connections_and_supports_yaml_role_to_saved_id(monitor):
    yaml_cfg = {"provider": "ollama", "ollama_url": "http://127.0.0.1:11434", "ollama_model": "llama3"}
    saved_default = llm_settings.build_saved_connection({
        "id": "default", "provider": "claude", "model": "claude-3-5-sonnet", "api_key": DUMMY_KEY,
    })
    saved_alt = llm_settings.build_saved_connection({
        "id": "alt_claude", "provider": "claude", "model": "claude-3-5-haiku", "api_key": DUMMY_KEY_2,
    })
    saved = {"connections": [saved_default, saved_alt], "revisions": {"default": 1, "alt_claude": 1}}

    # YAML が provider: ollama を持つとき default は YAML のみ（claude モデルを混ぜない）
    snap = llm_profiles.resolve_llm_config(yaml_cfg, environ={}, saved=saved)
    eff = snap.resolve_role("planner")
    assert eff.provider == "ollama" and eff.model == "llama3" and eff.connection_id == "default"
    assert snap.get_connection("default").provider == "ollama" and snap.get_connection("default").saved is False
    assert ("default", "yaml") in snap.shadowed_connections
    assert snap.get_connection("alt_claude").saved is True

    # 一覧 API も同じ判定で saved default を未使用と示す
    monitor.llm_cfg = dict(yaml_cfg)
    monitor._save_settings({"llm": saved})
    with _client(monitor) as client:
        rows = client.get(BASE_API).json()["connections"]
        s_def = next(x for x in rows if x["id"] == "default" and x["source"] == "saved")
        assert s_def["unused"] is True and s_def["shadowed_by"] == "yaml"

    # 要求が base_url だけ上書きしても保存 default のキー付き接続と混ざらない
    saved_only = {"connections": [llm_settings.build_saved_connection(_sample_conn("default"))], "revisions": {"default": 1}}
    snap_ov = llm_profiles.resolve_llm_config({}, environ={}, saved=saved_only, request={"openai_base_url": "http://127.0.0.1:19999/v1"})
    assert ("default", "request") in snap_ov.shadowed_connections
    assert snap_ov.get_connection("default").saved is False and snap_ov.get_connection("default").api_key_set is False

    # YAML の role_connections / fallback_connections が保存接続 id を指しても黙って default へ落とさない
    yaml_ref = {**yaml_cfg, "role_connections": {"planner": "alt_claude"}, "fallback_connections": ["alt_claude"]}
    snap_ref = llm_profiles.resolve_llm_config(yaml_ref, environ={}, saved=saved)
    assert snap_ref.resolve_role("planner").connection_id == "alt_claude"
    assert snap_ref.resolve_role("planner").provider == "claude" and snap_ref.resolve_role("planner").api_key_env == ""
    assert snap_ref.fallback_ids("report") == ("alt_claude",)
    assert not snap_ref.warnings


def test_fix6_unreadable_llm_preserved_duplicate_index_targeted_and_cleanup_works(monitor):
    # 1) llm が壊れて配列等になっている場合は 409 で拒否し破壊しない
    monitor._save_settings({"llm": "broken-top", "retention": {"retention_days": 5}})
    with _client(monitor) as client:
        assert client.post(CONNS_API, json=_sample_conn("c1")).status_code == 409
        assert monitor._load_settings()["llm"] == "broken-top"
        # 片付け API で壊れ設定を解消し、他設定を残す
        assert client.delete(f"{BASE_API}/unreadable").status_code == 200
        assert client.get(BASE_API).json()["usable"] is True
        assert monitor._load_settings()["retention"] == {"retention_days": 5}

    # 2) 未知上位キーを保ちつつ保存でき、読めない行 + 同 ID の読める行では読める行を更新する
    good = llm_settings.build_saved_connection(_sample_conn("dup_id", name="Good"))
    bad_same_id = {"id": "dup_id", "provider": "ollama", "api_key_env": "BAD", "revision": 1}
    bad_no_id = {"provider": "ollama", "revision": 1}
    monitor._save_settings({"llm": {"connections": [bad_same_id, good, bad_no_id], "revisions": {"dup_id": 1}, "future_key": 42}})
    with _client(monitor) as client:
        assert client.get(BASE_API).json()["usable"] is False
        r_upd = client.put(f"{CONNS_API}/dup_id", json={"revision": 1, "name": "Good2"})
        assert r_upd.status_code == 200 and r_upd.json()["connection"]["name"] == "Good2"
        raw_after = monitor._load_settings()["llm"]
        assert raw_after["future_key"] == 42 and raw_after["connections"][0] == bad_same_id
        assert raw_after["connections"][1]["name"] == "Good2" and raw_after["connections"][2] == bad_no_id
        # id 無し・重複行だけを片付け、未知上位キーは残る（usable=False のまま fail closed）
        r_clean = client.delete(f"{BASE_API}/unreadable")
        assert r_clean.status_code == 200 and r_clean.json()["usable"] is False
        assert [c["id"] for c in monitor._load_settings()["llm"]["connections"]] == ["dup_id"]
        assert monitor._load_settings()["llm"]["future_key"] == 42


def test_fix7_error_messages_do_not_reflect_input_values(monitor):
    with _client(monitor) as client:
        for body in (
            {**_sample_conn("e1"), "allow": [DUMMY_KEY]},
            {**_sample_conn("e2"), DUMMY_KEY: 1},
            {**_sample_conn("e3"), "headers": {f"Proxy-{DUMMY_KEY[:8]}": "v"}},
        ):
            r = client.post(CONNS_API, json=body)
            assert r.status_code == 400
            _assert_no_secret_anywhere(r.text, DUMMY_KEY, DUMMY_KEY[:8], DUMMY_HDR)


def test_fix8_output_masks_concurrent_tasks_do_not_mix_or_clobber_parent_scope():
    scan_secret = "scan_pw_9999"
    api_a, api_b = "api_secret_alpha_1111", "api_secret_beta_2222"

    async def scenario():
        with output_masks.scope({"proxy": f"http://u:{scan_secret}@127.0.0.1:8080"}):
            async def api_task(val, other):
                with output_masks.values_scope([val]):
                    await asyncio.sleep(0.01)
                    assert val not in output_masks.mask(val)
                    assert other in output_masks.mask(other)  # 並行タスクの秘密が混ざらない
                    assert scan_secret not in output_masks.mask(f"http://u:{scan_secret}@127.0.0.1:8080")
                assert val in output_masks.mask(val)  # 抜けたら外れる

            await asyncio.gather(api_task(api_a, api_b), api_task(api_b, api_a))
            # 親の検査スコープは壊れず、API の秘密も残らない
            assert scan_secret not in output_masks.mask(f"http://u:{scan_secret}@127.0.0.1:8080")
            assert api_a in output_masks.mask(api_a) and api_b in output_masks.mask(api_b)
            # 従来の入れ子 scope(urls) は内側で足した URL を外側でも保ち続ける
            inner_secret = "inner_tok_7777"
            with output_masks.scope({"login_url": f"http://127.0.0.1/l?token={inner_secret}"}):
                pass
            assert inner_secret not in output_masks.mask(f"http://127.0.0.1/l?token={inner_secret}")

    asyncio.run(scenario())


# ── 7. 境界・異常入力・並行性・整合性の詳細テスト ───────────────────────────


def test_unreadable_cleanup_check_preserves_valid_ids_and_unknown_keys(monitor, tmp_path):
    c1 = {**llm_settings.build_saved_connection(_sample_conn("fut1")), "rpm": 60}
    c2 = {**llm_settings.build_saved_connection(_sample_conn("fut2")), "rpm": 30}
    bad_invalid_id = {"id": f"BAD {DUMMY_KEY}", "provider": "ollama", "api_key": DUMMY_KEY_2, "revision": 1}
    raw_llm = {"connections": [c1, c2, bad_invalid_id], "revisions": {"fut1": 1, "fut2": 1, f"BADREV {DUMMY_KEY_2}": 1},
               "role_connections": {"planner": "fut1"}}
    monitor._save_settings({"llm": raw_llm})
    before = (tmp_path / "wscan_settings.json").read_bytes()
    with _client(monitor) as client:
        # GET の一覧と notices でも不正な id の値は出さず、空 + index で示す
        r_get = client.get(BASE_API)
        assert r_get.status_code == 200
        _assert_no_secret_anywhere(r_get.text, DUMMY_KEY, DUMMY_KEY_2)
        bad_items = [c for c in r_get.json()["connections"] if c.get("unreadable") and c.get("index") == 2]
        assert len(bad_items) == 1 and bad_items[0]["id"] == ""
        assert any(n.get("key") == "" and n.get("index") == 2 for n in r_get.json()["notices"])

        # check=true（query / body 両方）は何も書かず対象（不正 id は反射せず index+理由+api_key_set）と warnings を返す
        for kwargs in ({"params": {"check": "true"}}, {"json": {"check": True}}):
            r_chk = client.request("DELETE", f"{BASE_API}/unreadable", **kwargs)
            assert r_chk.status_code == 200
            _assert_no_secret_anywhere(r_chk.text, DUMMY_KEY, DUMMY_KEY_2)
            assert len(r_chk.json()["targets"]) == 2
            row_t = [t for t in r_chk.json()["targets"] if t.get("index") == 2]
            assert len(row_t) == 1 and "id" not in row_t[0] and row_t[0]["api_key_set"] is True
            assert [w["key"] for w in r_chk.json()["warnings"]] == ["llm_unreadable_cleanup"]
            assert (tmp_path / "wscan_settings.json").read_bytes() == before
        # 実行: 不正 id 行と不正 revision だけ消し、正当 id の未知項目行（fut1/fut2）と未知上位キーは残し、控えファイルも作らない
        r_run = client.delete(f"{BASE_API}/unreadable")
        assert r_run.status_code == 200 and r_run.json()["removed"] == 2 and r_run.json()["usable"] is False
        assert [w["key"] for w in r_run.json()["warnings"]] == ["llm_unreadable_cleanup"]
        after = monitor._load_settings()["llm"]
        assert [c["id"] for c in after["connections"]] == ["fut1", "fut2"]
        assert after["role_connections"] == {"planner": "fut1"}
        assert list(tmp_path.glob("wscan_settings.json*")) == [tmp_path / "wscan_settings.json"]

        # 形が壊れていて中を判定できない場合は api_key_set: null
        for broken in ([{"api_key": DUMMY_KEY}], {"connections": {"c1": {"api_key": DUMMY_KEY}}}, {"connections": [["nested"]]}):
            monitor._save_settings({"llm": broken})
            r_brk = client.delete(f"{BASE_API}/unreadable?check=true")
            assert r_brk.status_code == 200 and r_brk.json()["targets"][0]["api_key_set"] is None


def test_concurrent_api_scope_does_not_flush_split_scan_secret(monitor, capsys):
    scan_secret = "SCANSECRET-0123456789abcdef"
    with _client(monitor) as client:
        with output_masks.scope({"login_url": f"http://127.0.0.1/x?token={scan_secret}"}):
            sys.stdout.write("line1\n")
            sys.stdout.write(f"token={scan_secret[:12]}")
            # 秘密の途中で別リクエストが scope を開閉しても、途中フラッシュで秘密が漏れない
            assert client.post(CONNS_API, json=_sample_conn("h2_c1")).status_code == 200
            sys.stdout.write(f"{scan_secret[12:]}\nline2\n")
        out = capsys.readouterr().out
        assert scan_secret not in out
        assert "line1\n" in out and "line2\n" in out and out.index("line1") < out.index("line2")


def test_disabled_saved_default_never_mixes_with_implicit_default():
    for prov, extra in (("claude", {"model": "claude-3-5-sonnet"}),
                        ("openai_compatible", {"base_url": LOCAL_URL, "model": "local-x"})):
        disabled = llm_settings.build_saved_connection({
            "id": "default", "provider": prov, "enabled": False, "api_key": DUMMY_KEY, **extra,
        })
        snap = llm_profiles.resolve_llm_config({}, environ={}, saved={"connections": [disabled], "revisions": {"default": 1}})
        eff = snap.resolve_role("planner")
        assert (eff.provider, eff.base_url, eff.model) == ("ollama", "http://localhost:11434", "llama3")
        def_conn = snap.get_connection("default")
        assert def_conn.provider == "ollama" and def_conn.saved is False and def_conn.api_key_set is False


def test_env_rules_and_exhaustive_to_public_dict_parity(monkeypatch):
    # env の base URL は provider を決めない、WSCAN_LLM_MODEL は効かない
    env_all = {"OPENAI_BASE_URL": "http://127.0.0.1:18888/v1", "ANTHROPIC_BASE_URL": "http://127.0.0.1:18889",
               "WSCAN_LLM_MODEL": "tsuzumi-2"}
    for k, v in env_all.items():
        monkeypatch.setenv(k, v)
    snap_ollama = llm_profiles.resolve_llm_config({"provider": "ollama"}, environ=os.environ, saved=None)
    assert snap_ollama.resolve_role("planner").provider == "ollama"
    assert snap_ollama.source_of("provider") == "yaml" and snap_ollama.source_of("base_url") == "default"
    assert llm_settings.operator_connections({"provider": "ollama"}, os.environ)[0]["source"] == "yaml"

    snap_official = llm_profiles.resolve_llm_config({"provider": "openai"}, environ=os.environ, saved=None)
    assert snap_official.resolve_role("planner").model == "gpt-4o-mini"
    assert snap_official.resolve_role("planner").base_url == "https://api.openai.com/v1"
    assert snap_official.source_of("model") == "default" and snap_official.source_of("base_url") == "default"

    # YAML connections の default: env base URL があっても provider/model の出所は yaml、無ければ base_url も yaml
    yaml_def_cfg = {"connections": [{"id": "default", "provider": "openai_compatible", "model": "yaml-m"}]}
    snap_y_env = llm_profiles.resolve_llm_config(yaml_def_cfg, environ=os.environ, saved=None)
    assert (snap_y_env.source_of("provider"), snap_y_env.source_of("base_url"), snap_y_env.source_of("model")) == ("yaml", "env", "yaml")
    snap_y_only = llm_profiles.resolve_llm_config(
        {"connections": [{"id": "default", "provider": "openai_compatible", "base_url": LOCAL_URL, "model": "yaml-m"}]},
        environ={}, saved=None,
    )
    assert (snap_y_only.source_of("provider"), snap_y_only.source_of("base_url"), snap_y_only.source_of("model")) == ("yaml", "yaml", "yaml")

    snap_empty = llm_profiles.resolve_llm_config({}, environ=os.environ, saved=None)
    assert snap_empty.resolve_role("planner").provider == "ollama"
    assert llm_settings.operator_connections({}, os.environ) == []

    # 総当たり: 保存なしの to_public_dict が build_config_snapshot と 1 バイトも変わらない
    providers = (None, "ollama", "openai", "openai_compatible", "claude", "gemini", "none")
    oai_bases = (None, "", "http://127.0.0.1:18081/v1")
    oll_urls = (None, "http://127.0.0.1:11435")
    env_combos = (
        {},
        {"WSCAN_LLM_BASE_URL": "http://127.0.0.1:18082/v1"},
        {"OPENAI_BASE_URL": "http://127.0.0.1:18083/v1", "WSCAN_LLM_MODEL": "ignored-m"},
        {"ANTHROPIC_BASE_URL": "http://127.0.0.1:18084"},
    )
    for env_set in env_combos:
        for k in ("WSCAN_LLM_BASE_URL", "OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "WSCAN_LLM_MODEL"):
            monkeypatch.delenv(k, raising=False)
        for k, v in env_set.items():
            monkeypatch.setenv(k, v)
        for prov, obase, ourl in itertools.product(providers, oai_bases, oll_urls):
            cfg = {k: v for k, v in (("provider", prov), ("openai_base_url", obase), ("ollama_url", ourl)) if v is not None}
            a = json.dumps(llm_profiles.resolve_llm_config(cfg, environ=os.environ, saved=None).to_public_dict(), sort_keys=True)
            b = json.dumps(llm_profiles.build_config_snapshot(cfg).to_public_dict(), sort_keys=True)
            assert a == b, (env_set, cfg)


def test_serve_uses_raw_yaml_llm_section_and_ignores_scan_mutations(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    # 1) llm 節の無い YAML: default を保存でき、scan 要求による monitor.llm_cfg 更新に影響されない
    empty_yaml = tmp_path / "empty.yaml"
    empty_yaml.write_text("scan:\n  depth: 1\n", encoding="utf-8")
    cfg_empty = main._load_config(empty_yaml)
    srv = MonitorServer(port=0)
    srv.server_configured = {}
    main._configure_serve_llm(srv, cfg_empty)
    # 検査 1 回ぶんの要求で monitor.llm_cfg が書き換わっても一覧の YAML 側には影響しない
    srv.llm_cfg.update({"provider": "openai_compatible", "openai_base_url": "https://req.example.invalid/v1"})
    with _client(srv) as client:
        assert client.get(BASE_API).json()["connections"] == []
        assert client.post(CONNS_API, json=_sample_conn("default")).status_code == 200
        assert all(c["source"] == "saved" for c in client.get(BASE_API).json()["connections"])

    # 2) 配布 config/wscan.yaml（provider: ollama あり）: default は 409（「別の id なら保存できます」）、別 id は 200
    cfg_bundled = main._load_config()
    srv2 = MonitorServer(port=0)
    srv2.server_configured = {}
    main._configure_serve_llm(srv2, cfg_bundled)
    with _client(srv2) as client:
        r_409 = client.post(CONNS_API, json=_sample_conn("default"))
        assert r_409.status_code == 409 and "別の id なら保存できます" in r_409.json()["error"]
        assert client.post(CONNS_API, json=_sample_conn("custom_1")).status_code == 200


def test_check_consistency_across_all_mutating_endpoints_and_secret_delete_notice(monitor, tmp_path):
    settings_file = tmp_path / "wscan_settings.json"
    with _client(monitor) as client:
        assert client.post(CONNS_API, json=_sample_conn("m4c")).status_code == 200
        snap = settings_file.read_bytes()
        # 全 6 変更系 API で check=true は書き込まず、不正な check は 400
        calls = [
            ("POST", CONNS_API, _sample_conn("m4new")),
            ("PUT", f"{CONNS_API}/m4c", {"revision": 1, "name": "Changed"}),
            ("DELETE", f"{CONNS_API}/m4c?revision=1", {}),
            ("POST", f"{CONNS_API}/m4c/duplicate", {"id": "m4dup"}),
            ("DELETE", f"{CONNS_API}/m4c/secret?revision=1", {}),
            ("DELETE", f"{BASE_API}/unreadable", {}),
        ]
        for method, path, body in calls:
            sep = "&" if "?" in path else "?"
            r_chk = client.request(method, f"{path}{sep}check=true", json=body or None)
            assert r_chk.status_code == 200, (method, path, r_chk.text)
            assert settings_file.read_bytes() == snap
            if path.endswith("/secret?revision=1"):
                assert r_chk.json()["will_clear_api_key"] is True and r_chk.json()["remaining_headers"] == ["X-Tenant"]
                assert any("追加ヘッダの値は残ります" in n["reason"] for n in r_chk.json()["notices"])
            assert client.request(method, f"{path}{sep}check=yes", json=body or None).status_code == 400
            assert client.request(method, f"{path}{sep}check=true&check=false", json=body or None).status_code == 400
            assert client.request(method, path, json={**body, "check": "true"}).status_code == 400
            assert settings_file.read_bytes() == snap

        # 実際の DELETE /secret も残るヘッダの notice を返す
        r_del = client.delete(f"{CONNS_API}/m4c/secret?revision=1")
        assert r_del.status_code == 200 and r_del.json()["connection"]["api_key_set"] is False
        assert any("追加ヘッダの値は残ります" in n["reason"] for n in r_del.json()["notices"])


def test_idna_mismatch_malformed_inputs_and_secret_in_metadata_rejected(monitor):
    with _client(monitor) as client:
        # IDNA2003 と httpx (IDNA2008) の host が食い違う URL（ß / ς）は 400
        assert client.post(CONNS_API, json=_sample_conn("idna1", base_url="https://faß.example/v1")).status_code == 400
        assert client.post(CONNS_API, json=_sample_conn("idna2", base_url="https://βόλος.example/v1")).status_code == 400

        # 巨大 revision・非 ASCII 数字・孤立サロゲート・壊れた保存 revisions でも 500 にならない
        assert client.post(CONNS_API, json=_sample_conn("l2c")).status_code == 200
        assert client.delete(f"{CONNS_API}/l2c?revision={'9' * 5000}").status_code == 400
        assert client.delete(f"{CONNS_API}/l2c?revision=\u00b2").status_code == 400
        raw_surrogate = '{"id":"l2s","provider":"openai_compatible","base_url":"http://127.0.0.1:18080/v1","api_key":"\\ud800abcd"}'
        assert client.post(CONNS_API, content=raw_surrogate, headers={"content-type": "application/json"}).status_code == 400
        raw_settings = monitor._load_settings()
        raw_settings["llm"]["revisions"]["l2c"] = "not-an-int"
        monitor._save_settings(raw_settings)
        assert client.put(f"{CONNS_API}/l2c", json={"revision": 1, "name": "Ok"}).status_code == 200

        # 下線付きホスト名（Docker Compose サービス名）は保存でき、httpx と不一致の URL や不正ラベルは 400
        r_us = client.post(CONNS_API, json=_sample_conn("us1", provider="ollama", auth={"type": "none"}, headers={}, api_key="",
                                                        base_url="http://ollama_server:11434"))
        assert r_us.status_code == 200 and r_us.json()["connection"]["base_url"] == "http://ollama_server:11434"
        assert llm_settings.same_origin("http://ollama_server.:11434", "http://ollama_server:11434")
        assert client.post(CONNS_API, json=_sample_conn("us2", base_url="http://my_llm_1.internal:8000/v1")).status_code == 200
        assert client.post(CONNS_API, json=_sample_conn("us_bad1", base_url="http://faß_x.example/v1")).status_code == 400
        assert client.post(CONNS_API, json=_sample_conn("us_bad2", base_url="http://-bad:11434")).status_code == 400

        # 通常の短いヘッダ値・仮キー・デプロイ名一致は保存でき、長いキー(8+)/ヘッダ値(16+)の誤貼付のみ 400（欄名と出所あり、値なし）
        ok_cases = [
            {"id": "ok1", "headers": {"X-Deployment": "gpt-4o"}, "model": "gpt-4o"},
            {"id": "ok2", "headers": {"X-Deployment": "azure-gpt-4o-deployment"}, "model": "azure-gpt-4o-deployment"},
            {"id": "ok3", "headers": {"api-version": "v1beta"}, "base_url": "http://127.0.0.1:18080/v1beta"},
            {"id": "ok4", "headers": {"X-Tenant": "acme"}, "base_url": "https://acme.example.invalid/v1"},
            {"id": "ok5", "headers": {"X-Org": "team"}, "name": "team llm"},
            {"id": "ok6", "headers": {"X-Stream": "true"}, "name": "true local"},
            {"id": "ok7", "api_key": "ollama", "headers": {}, "model": "ollama-llama3"},
            {"id": "ok8", "api_key": "none", "headers": {}, "name": "none-auth local"},
        ]
        for case in ok_cases:
            assert client.post(CONNS_API, json={**_sample_conn(case["id"]), **case}).status_code == 200, case
        k_tok, h_tok = "sk-live+token=9988", "hdr-long+secret=12345678"
        for patch, field, src_label in (
            ({"api_key": k_tok, "name": f"conn-{k_tok}"}, "name", "API キー"),
            ({"api_key": k_tok, "model": f"m-{k_tok}"}, "model", "API キー"),
            ({"api_key": k_tok, "base_url": f"http://127.0.0.1:18080/{quote(k_tok, safe='')}"}, "base_url", "API キー"),
            ({"headers": {"X-Tenant": h_tok}, "name": f"conn-{h_tok}"}, "name", "ヘッダ X-Tenant"),
            ({"headers": {"X-Tenant": h_tok}, "base_url": f"http://127.0.0.1:18080/{quote(h_tok, safe='')}"}, "base_url", "ヘッダ X-Tenant"),
        ):
            r = client.post(CONNS_API, json={**_sample_conn("l3x"), **patch})
            assert r.status_code == 400 and field in r.json()["error"] and src_label in r.json()["error"]
            _assert_no_secret_anywhere(r.text, k_tok, h_tok)
        # 読み込み・保存前再検証では誤貼付チェックを行わない（既存保存行を壊さない）
        stored_legacy = {**llm_settings.build_saved_connection(_sample_conn("leg1")), "name": f"legacy-{DUMMY_KEY}"}
        loaded_leg = llm_settings.load_saved_llm({"connections": [stored_legacy], "revisions": {"leg1": 1}})
        assert loaded_leg.usable and len(loaded_leg.connections) == 1


def test_direct_unit_guards_for_every_defense_layer(monitor, tmp_path, monkeypatch, capsys):
    # 1) resolve_connection_api_key は saved 接続で env キーを返さない
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env-must-not-be-used")
    saved_conn = llm_profiles.LLMConnection(
        id="s1", provider="openai", raw_provider="openai", base_url=LOCAL_URL,
        model="m", api_key_env="OPENAI_API_KEY", saved=True,
    )
    assert llm_profiles.resolve_connection_api_key(saved_conn) is None

    # 2) check_request の destination_mismatch 直接検証（base_url 一致・api_key_destination 不一致）
    spec_mis = llm_gate.ConnectionSpec(
        "s1", "openai", LOCAL_URL, secrets=(DUMMY_KEY,), allowed_ops=("POST /chat/completions",),
        saved=True, revision=1, auth_type="bearer", api_key_destination="http://127.0.0.1:19999",
        header_secrets=(("authorization", f"Bearer {DUMMY_KEY}"),),
    )
    bound_mis = llm_gate.Bind(spec_mis, "", "t", "POST /chat/completions", EXPLICIT)
    assert llm_gate.check_request(bound_mis, "POST", LOCAL_URL + "/chat/completions",
                                  {"Authorization": f"Bearer {DUMMY_KEY}"}) == "destination_mismatch"

    # 3) match_operation の saved origin 正規化（末尾ドット・IPv6 展開一致、別 origin 拒否）
    spec_v6 = llm_gate.ConnectionSpec("v6", "openai", "http://[::1]/v1", saved=True, allowed_ops=("POST /chat/completions",))
    assert llm_gate.match_operation(spec_v6, "POST", "http://[0:0:0:0:0:0:0:1]:80/v1/chat/completions") == ("POST /chat/completions", "")
    assert llm_gate.match_operation(spec_v6, "POST", "http://[::1]:8080/v1/chat/completions") == ("", "url_outside_connection")

    # 4) 要求中の _body_secrets 伏せ込み（ハンドラ実行中の出力がマスクされる）
    orig_update = monitor._update_settings

    def noisy_update(mutator):
        print(f"debug {DUMMY_KEY} {DUMMY_HDR}")
        return orig_update(mutator)

    monkeypatch.setattr(monitor, "_update_settings", noisy_update)
    with _client(monitor) as client:
        assert client.post(CONNS_API, json=_sample_conn("l5m")).status_code == 200
    _assert_no_secret_anywhere(capsys.readouterr().out, DUMMY_KEY, DUMMY_HDR)

    # 5) 書き込み失敗で wscan_settings.json.tmp が残らない
    with monkeypatch.context() as mp:
        mp.setattr(os, "replace", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("fail")))
        with pytest.raises(OSError):
            monitor._save_settings({"llm": {}})
    assert not (tmp_path / "wscan_settings.json.tmp").exists()

    # 6) build_saved_connection 末尾の _validate_stored_entry 再検証が呼ばれる
    with monkeypatch.context() as mp:
        mp.setattr(llm_settings, "_validate_stored_entry",
                   lambda _c: (_ for _ in ()).throw(llm_settings.ValidationError("forced-recheck")))
        with pytest.raises(llm_settings.ValidationError, match="forced-recheck"):
            llm_settings.build_saved_connection(_sample_conn("l5r"))


def test_origin_parts_matches_httpx_scheme_host_port_on_edge_and_random_urls(monitor):
    def _httpx_dest(url: str):
        u = httpx.URL(url)
        raw_host = u.raw_host.decode("ascii")
        host = ipaddress.IPv6Address(raw_host).compressed if ":" in raw_host else raw_host.lower().rstrip(".")
        scheme = u.scheme.lower()
        return scheme, host, u.port or {"http": 80, "https": 443}[scheme]

    # 括弧付き IPv6 直後のポート欠落（: なし）は作成・更新とも 400、送信検査も拒否
    with _client(monitor) as client:
        assert client.post(CONNS_API, json=_sample_conn("v6bad1", base_url="http://[::1]9999/v1")).status_code == 400
        assert client.post(CONNS_API, json=_sample_conn("v6bad2", base_url="https://[2001:db8::1]8443/v1")).status_code == 400
        assert client.post(CONNS_API, json=_sample_conn("v6ok", base_url="http://[::1]:80/v1")).status_code == 200
        assert client.put(f"{CONNS_API}/v6ok", json={"revision": 1, "base_url": "http://[::1]9999/v1"}).status_code == 400
    spec_v6 = llm_gate.ConnectionSpec(
        "v6ok", "openai", "http://[::1]:80/v1", secrets=(DUMMY_KEY,), allowed_ops=("POST /chat/completions",),
        saved=True, revision=1, auth_type="bearer", api_key_destination="http://[::1]",
        header_secrets=(("authorization", f"Bearer {DUMMY_KEY}"),),
    )
    bound_v6 = llm_gate.Bind(spec_v6, "", "t", "POST /chat/completions", EXPLICIT)
    assert llm_gate.check_request(bound_v6, "POST", "http://[::1]9999/v1/chat/completions",
                                  {"Authorization": f"Bearer {DUMMY_KEY}"}) != ""

    # 既定ポートの同一性は維持
    assert llm_settings.same_origin("http://h:80", "http://h")
    assert llm_settings.same_origin("https://h:443", "https://h")

    # 境界ケース: ] の後の文字、空 port、先頭 0、全角数字、範囲外
    edge_urls = [
        "http://[::1]9999/v1", "https://[2001:db8::1]8443/v1", "http://[::1]abc/v1", "http://[::1]:80a/v1",
        "http://h:/v1", "https://h:/v1", "http://h:0080/v1", "http://h:08080/v1", "http://h:000/v1",
        "http://h:８０/v1", "http://h:８０８０/v1", "http://h:0/v1", "http://h:65536/v1", "http://h:99999/v1",
        "http://h:-1/v1",
    ]
    for bad in ("http://[::1]9999/v1", "https://[2001:db8::1]8443/v1", "http://[::1]abc/v1",
                "http://h:８０/v1", "http://h:0/v1", "http://h:65536/v1", "http://h:99999/v1"):
        assert llm_settings.origin_parts(bad) is None
    for u in edge_urls:
        got = llm_settings.origin_parts(u)
        if got is not None:
            assert got == _httpx_dest(u), u

    # 乱数生成 URL（固定 seed）でも受理した URL は必ず httpx の (scheme, host, port) と一致
    rng = random.Random(20261225)
    schemes = ("http", "https", "HTTP", "HTTPS", "ftp")
    hosts = ("h", "127.0.0.1", "ollama_server", "api.example.com.", "[::1]", "[2001:0DB8::1]", "faß.example", "日本語.example")
    ports = ("", ":", ":80", ":443", ":0080", ":08080", ":0", ":65536", ":99999", ":８０", "9999", "8443", "abc", ":80a")
    paths = ("", "/", "/v1", "/v1/chat")
    accepted = rejected = 0
    for _ in range(1500):
        u = f"{rng.choice(schemes)}://{rng.choice(hosts)}{rng.choice(ports)}{rng.choice(paths)}"
        got = llm_settings.origin_parts(u)
        if got is None:
            rejected += 1
        else:
            accepted += 1
            assert got == _httpx_dest(u), u
    assert accepted > 100 and rejected > 100
    alphabet = "ab019:[]/.?@#%_-+８０ß "
    for _ in range(500):
        u = f"{rng.choice(('http', 'https'))}://{''.join(rng.choices(alphabet, k=rng.randint(1, 20)))}"
        got = llm_settings.origin_parts(u)
        if got is not None:
            assert got == _httpx_dest(u), u


