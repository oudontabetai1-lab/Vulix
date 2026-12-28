"""検査値カタログの保存・履歴・API・境界保護のテスト。値は無害な記号文字列のみ。"""
from __future__ import annotations

from copy import deepcopy
import json
import os
from pathlib import Path
import threading

from fastapi.testclient import TestClient
import pytest

import wscan.monitor as monitor_mod
from wscan.monitor import MonitorServer
from wscan import payload_catalog as catalog
from wscan import test_values_api as tv_api


URL = "/api/v1/settings/payload-catalog"


def entry(**changes):
    return {
        "id": "sym-one", "version": 1, "enabled": True, "name": "Symbol One",
        "check": "xss", "category": "symbols", "tags": ["alpha"],
        "purpose": "Harmless symbol for catalog tests", "conditions": {"carrier": "query"},
        "literal": "harmless-symbol-1", **changes,
    }


def make_catalog(*entries, sets=None, active=None):
    return {
        "schema_version": 1,
        "entries": list(entries),
        "sets": list(sets or []),
        "active_selection": dict(active or {}),
    }


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    srv = MonitorServer(port=0)
    srv.server_configured = {}
    return srv


def test_get_is_readonly_projects_sources_and_supports_search_and_pagination(server):
    with TestClient(server.app, base_url="http://127.0.0.1") as client:
        res = client.get(URL)
        assert res.status_code == 200
        data = res.json()
        assert data["revision"] == 0
        assert data["not_applied_to_scans"] is True
        assert data["current"] == catalog.empty_catalog()
        # 読み取り専用 GET で設定ファイル・ロックファイルを作らない。
        assert not server._settings_path().exists()
        assert not server._settings_path().with_suffix(".json.lock").exists()

        # 組み込み出どころは件数と参照のみ（本文なし）。未対応は supported=False と理由あり。
        sources = data["sources"]
        default_xss = next(s for s in sources if s["source_ref"]["source"] == "default" and s["source_ref"]["key"] == "xss")
        assert default_xss["supported"] is True and default_xss["count"] > 0
        scanner_srcs = [s for s in sources if s["source_ref"]["source"] == "scanner"]
        assert scanner_srcs and all(not s["supported"] for s in scanner_srcs)
        assert "literal" not in json.dumps(sources)

        # 3 件保存して検索・絞り込み・ページ分割を確認。
        e1 = entry(id="sym-a", check="xss", category="cat-a", tags=["t1"], purpose="alpha purpose",
                   conditions={"carrier": "query"}, literal="plain-a")
        e2 = entry(id="sym-b", check="sqli", category="cat-b", tags=["t2"], purpose="beta purpose",
                   conditions={"carrier": "json"}, literal="plain-b")
        e3 = entry(id="sym-c", check="ssti", category="cat-a", tags=["t1"], purpose="gamma purpose",
                   conditions={}, literal="plain-c")
        put = client.put(URL, json={"revision": 0, "current": make_catalog(e1, e2, e3)})
        assert put.status_code == 200 and put.json()["revision"] == 1

        assert [i["entry"]["id"] for i in client.get(f"{URL}?category=cat-a").json()["entries_page"]["items"]] == ["sym-a", "sym-c"]
        assert [i["entry"]["id"] for i in client.get(f"{URL}?tag=t2").json()["entries_page"]["items"]] == ["sym-b"]
        assert [i["entry"]["id"] for i in client.get(f"{URL}?purpose=beta").json()["entries_page"]["items"]] == ["sym-b"]
        assert [i["entry"]["id"] for i in client.get(f"{URL}?check=sqli").json()["entries_page"]["items"]] == ["sym-b"]
        assert [i["entry"]["id"] for i in client.get(f"{URL}?condition=carrier=json").json()["entries_page"]["items"]] == ["sym-b"]
        assert [i["entry"]["id"] for i in client.get(f"{URL}?source=literal").json()["entries_page"]["items"]] == ["sym-a", "sym-b", "sym-c"]
        assert [i["entry"]["id"] for i in client.get(f"{URL}?compatibility=unsupported").json()["entries_page"]["items"]] == ["sym-c"]

        page1 = client.get(f"{URL}?limit=2&offset=0").json()["entries_page"]
        assert page1["total"] == 3 and len(page1["items"]) == 2 and page1["has_more"] is True
        page2 = client.get(f"{URL}?limit=2&offset=2").json()["entries_page"]
        assert len(page2["items"]) == 1 and page2["has_more"] is False
        assert client.get(f"{URL}?limit=201").status_code == 400


def test_revision_conflict_concurrent_save_and_os_file_lock(server):
    # D5: 保存部の OS ファイルロックが実際に排他取得されることを確認。
    fcntl = monitor_mod.fcntl
    if fcntl is not None:
        with server._settings_guard(create=True):
            lock_path = server._settings_path().with_suffix(".json.lock")
            assert lock_path.exists()
            assert lock_path.stat().st_mode & 0o777 == 0o600
            fd = os.open(lock_path, os.O_RDWR)
            try:
                with pytest.raises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)

    with TestClient(server.app, base_url="http://127.0.0.1") as client:
        # bool / 負数 / 文字列 revision は 400。
        for bad_rev in (True, False, -1, "0", None):
            r = client.put(URL, json={"revision": bad_rev, "current": make_catalog()})
            assert r.status_code == 400 and r.json()["code"] == "invalid_revision"

        # 並列 PUT で 1 つだけ 200、もう 1 つは 409 競合。
        statuses = []
        barrier = threading.Barrier(2)

        def worker(idx):
            with TestClient(server.app, base_url="http://127.0.0.1") as c:
                barrier.wait()
                resp = c.put(URL, json={"revision": 0, "current": make_catalog(entry(id=f"sym-{idx}"))})
                statuses.append(resp.status_code)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert sorted(statuses) == [200, 409]
        assert server._settings_path().stat().st_mode & 0o777 == 0o600


def test_history_20_limit_storage_8mb_limit_and_restore_new_revision(server, monkeypatch):
    with TestClient(server.app, base_url="http://127.0.0.1") as client:
        # 21 回保存して履歴が 20 件で頭打ち（最古 rev 0 が落ちる）ことを確認。
        for rev in range(21):
            cur = make_catalog(entry(id=f"sym-{rev}", literal=f"val-{rev}"))
            res = client.put(URL, json={"revision": rev, "current": cur})
            assert res.status_code == 200
            if rev == 19:
                assert res.json()["history_count"] == 20
                assert res.json()["next_dropped_revisions"] == [0]
        hist = client.get(f"{URL}/history").json()
        assert hist["revision"] == 21
        assert len(hist["history"]) == 20
        assert [h["revision"] for h in hist["history"]][-1] == 1  # rev 0 は落ち、最古は rev 1

        # 復元は新しい revision (22) として保存し、restored_from=5 を残す。
        restored = client.post(f"{URL}/restore", json={"revision": 21, "target_revision": 5})
        assert restored.status_code == 200
        assert restored.json()["revision"] == 22
        assert restored.json()["current"]["entries"][0]["id"] == "sym-4"
        assert client.post(f"{URL}/restore", json={"revision": 22, "target_revision": 0}).status_code == 404
        assert client.post(f"{URL}/restore", json={"revision": 21, "target_revision": 5}).status_code == 409

        # 8 MB 保存全体上限: ちょうどは成功、1 byte 超過は拒否（追加で履歴を勝手に消さない）。
        raw_store = server._load_settings()["payload_catalog"]
        next_cur = make_catalog(entry(id="sym-exact", literal="exact-value"))
        candidate, _ = catalog.commit_store(
            raw_store, next_cur, expected_revision=22, actor="testclient",
            operation="save", saved_at="2026-12-29T00:00:00+00:00",
        )
        exact_size = len(catalog._bytes(candidate))
        monkeypatch.setattr(catalog, "MAX_STORAGE_BYTES", exact_size - 1)
        too_big = client.put(URL, json={"revision": 22, "current": next_cur})
        assert too_big.status_code == 400 and too_big.json()["code"] == "storage_limit"
        assert server._load_settings()["payload_catalog"]["revision"] == 22
        assert len(server._load_settings()["payload_catalog"]["history"]) == 20

        monkeypatch.setattr(catalog, "MAX_STORAGE_BYTES", exact_size)
        ok_exact = client.put(URL, json={"revision": 22, "current": next_cur})
        assert ok_exact.status_code == 200 and ok_exact.json()["revision"] == 23


def test_corrupt_section_corrupt_file_and_mid_write_failure_preserve_data(server, monkeypatch):
    with TestClient(server.app, base_url="http://127.0.0.1") as client:
        # 他設定を残したまま payload_catalog 節だけ壊す。
        server._save_settings({"notifications": {"enabled": True}, "payload_catalog": {"schema_version": 999}})
        assert client.get(URL).status_code == 409
        assert client.get(URL).json()["code"] == "catalog_corrupt"
        assert client.put(URL, json={"revision": 0, "current": make_catalog()}).status_code == 409
        assert client.get(f"{URL}/export?format=json").status_code == 409
        assert client.get(f"{URL}/history").status_code == 409

        # 破損時でも下見はでき、invalid 節を上書きする旨が返る。recover=False では確定拒否。
        recovered_cat = make_catalog(entry(id="recovered-1", literal="recovered-sym"))
        prev = client.post(f"{URL}/import", json={"format": "json", "mode": "replace", "data": recovered_cat}).json()
        assert prev["valid"] is True and prev["corrupt_recovery"] is True and prev["overwrites_invalid_section"] is True
        refused = client.post(f"{URL}/import", json={
            "format": "json", "mode": "replace", "data": recovered_cat, "confirm": True,
            "revision": prev["base_revision"], "digest": prev["digest"],
            "source_digest": prev["source_digest"], "schema_version": 1,
        })
        assert refused.status_code == 409 and refused.json()["code"] == "catalog_corrupt"
        ok = client.post(f"{URL}/import", json={
            "format": "json", "mode": "replace", "data": recovered_cat, "confirm": True, "recover": True,
            "revision": prev["base_revision"], "digest": prev["digest"],
            "source_digest": prev["source_digest"], "schema_version": 1,
        })
        assert ok.status_code == 200 and ok.json()["revision"] == 1
        assert server._load_settings()["notifications"] == {"enabled": True}

        # 書き込み途中の失敗（os.replace 失敗）で旧版が保持される。
        def boom(src, dst):
            raise OSError("disk full")

        with monkeypatch.context() as mp:
            mp.setattr(os, "replace", boom)
            fail_res = client.put(URL, json={"revision": 1, "current": make_catalog(entry(id="lost-1"))})
            assert fail_res.status_code == 500
        assert server._load_settings()["payload_catalog"]["revision"] == 1
        assert server._load_settings()["payload_catalog"]["current"]["entries"][0]["id"] == "recovered-1"

        # ファイル全体破損: .corrupt へ退避され、空として上書きしない。
        server._settings_path().write_text("{broken json", encoding="utf-8")
        res_corrupt = client.get(URL)
        assert res_corrupt.status_code == 409 and res_corrupt.json()["code"] == "catalog_corrupt"
        assert res_corrupt.json()["corrupt_kind"] == "file"
        backup = server._settings_path().with_suffix(".json.corrupt")
        assert backup.exists()
        assert client.put(URL, json={"revision": 0, "current": make_catalog()}).status_code == 409
        prev2 = client.post(f"{URL}/import", json={"format": "json", "mode": "replace", "data": recovered_cat}).json()
        assert prev2["backup_preserved"] is True and prev2["corrupt_recovery"] is True
        ok2 = client.post(f"{URL}/import", json={
            "format": "json", "mode": "replace", "data": recovered_cat, "confirm": True, "recover": True,
            "revision": prev2["base_revision"], "digest": prev2["digest"],
            "source_digest": prev2["source_digest"], "schema_version": 1,
        })
        assert ok2.status_code == 200 and backup.exists()


def test_import_preview_confirm_staleness_export_formats_and_no_leak(server, monkeypatch):
    monkeypatch.setenv("WSCAN_TV_CATALOG_FIXTURE", "TOP_SECRET_CATALOG_VALUE_999")
    secret_entry = {
        "id": "sec-1", "version": 1, "enabled": True, "name": "Secret Ref",
        "check": "xss", "category": "secrets", "tags": ["priv-tag"],
        "purpose": "Private purpose text", "conditions": {}, "secret_ref": "WSCAN_TV_CATALOG_FIXTURE",
    }
    lit_entry = entry(id="lit-1", literal="MARKER_BODY_DO_NOT_LEAK_42")
    cat = make_catalog(lit_entry, secret_entry, sets=[{
        "id": "set-1", "check": "xss", "mode": "append",
        "refs": [{"entry_id": "lit-1", "version": 1}, {"entry_id": "sec-1", "version": 1}],
    }], active={"xss": "set-1"})

    with TestClient(server.app, base_url="http://127.0.0.1") as client:
        # 下見は副作用なし。
        prev = client.post(f"{URL}/import", json={"format": "json", "mode": "replace", "data": cat}).json()
        assert prev["valid"] is True and client.get(URL).json()["revision"] == 0

        # 下見の後にデータが変わった場合は 409 preview_mismatch。
        altered = deepcopy(cat)
        altered["entries"][0]["literal"] = "different-body"
        mismatch = client.post(f"{URL}/import", json={
            "format": "json", "mode": "replace", "data": altered, "confirm": True,
            "revision": prev["base_revision"], "digest": prev["digest"],
            "source_digest": prev["source_digest"], "schema_version": 1,
        })
        assert mismatch.status_code == 409 and mismatch.json()["code"] == "preview_mismatch"

        # 下見の後に source_digest が変わった場合は 409 preview_stale。
        stale_src = client.post(f"{URL}/import", json={
            "format": "json", "mode": "replace", "data": cat, "confirm": True,
            "revision": prev["base_revision"], "digest": prev["digest"],
            "source_digest": "0" * 64, "schema_version": 1,
        })
        assert stale_src.status_code == 409 and stale_src.json()["code"] == "preview_stale"

        # 下見の後に別操作で revision が進んだ場合は 409 revision_conflict。
        assert client.put(URL, json={"revision": 0, "current": make_catalog(entry(id="other"))}).status_code == 200
        stale_rev = client.post(f"{URL}/import", json={
            "format": "json", "mode": "replace", "data": cat, "confirm": True,
            "revision": prev["base_revision"], "digest": prev["digest"],
            "source_digest": prev["source_digest"], "schema_version": 1,
        })
        assert stale_rev.status_code == 409 and stale_rev.json()["code"] == "revision_conflict"

        # 新しい下見で確定成功。
        prev2 = client.post(f"{URL}/import", json={"format": "json", "mode": "replace", "data": cat}).json()
        confirmed = client.post(f"{URL}/import", json={
            "format": "json", "mode": "replace", "data": cat, "confirm": True,
            "revision": prev2["base_revision"], "digest": prev2["digest"],
            "source_digest": prev2["source_digest"], "schema_version": 1,
        })
        assert confirmed.status_code == 200 and confirmed.json()["revision"] == 2
        assert "WSCAN_TV_CATALOG_FIXTURE" in confirmed.json()["available_secret_refs"]
        assert "TOP_SECRET_CATALOG_VALUE_999" not in confirmed.text

        # Export 3 形式の確認（秘密値・履歴なし）。
        ej = client.get(f"{URL}/export?format=json")
        ec = client.get(f"{URL}/export?format=csv")
        et = client.get(f"{URL}/export?format=text")
        assert ej.status_code == ec.status_code == et.status_code == 200
        assert ej.json() == cat
        assert ec.headers["X-Catalog-Exact-Roundtrip"] == "false"
        assert et.text == "MARKER_BODY_DO_NOT_LEAK_42\n" and et.headers["X-Catalog-Missing"] == "1"
        assert "TOP_SECRET_CATALOG_VALUE_999" not in (ej.text + ec.text + et.text)

        # 秘密環境変数が消えたら compatibility は unavailable になる。
        monkeypatch.delenv("WSCAN_TV_CATALOG_FIXTURE")
        after_del = client.get(URL).json()
        assert after_del["entry_compatibility"]["sec-1@1"]["status"] == "unavailable"

        # 無効な入力エラーに本文が漏れない。
        bad = client.put(URL, json={"revision": 2, "current": make_catalog(entry(id="bad", literal="LEAK_ERR_BODY_77", enabled=123))})
        assert bad.status_code == 400 and "LEAK_ERR_BODY_77" not in bad.text

    # 監査ログに誰が・何を・どの revision かが残り、本文・秘密・ローカルパスは出ない。
    audit_text = (monitor_mod.OUTPUT_BASE / "management_audit.jsonl").read_text(encoding="utf-8")
    for forbidden in ("MARKER_BODY_DO_NOT_LEAK_42", "TOP_SECRET_CATALOG_VALUE_999", "LEAK_ERR_BODY_77", "Private purpose"):
        assert forbidden not in audit_text
    entries = server.read_audit(50)
    catalog_events = [a for a in entries if a["action"].startswith("payload_catalog_")]
    assert catalog_events and all(not a["detail_suppressed"] for a in catalog_events)
    assert any(a["action"] == "payload_catalog_import" and "old_rev=1 new_rev=2" in a["detail"] for a in catalog_events)
    assert any(a["action"] == "payload_catalog_reject" and "reason=preview_mismatch" in a["detail"] for a in catalog_events)


def test_auth_origin_content_type_serve_only_and_streaming_body_limit(server, monkeypatch):
    server.auth_token = "fixture-token"
    headers = {"Authorization": "Bearer fixture-token"}
    with TestClient(server.app, base_url="http://127.0.0.1") as client:
        # 認証: GET / export / history / PUT すべて 401。
        for path in (URL, f"{URL}/export?format=json", f"{URL}/history"):
            assert client.get(path).status_code == 401
        assert client.put(URL, json={"revision": 0, "current": make_catalog()}).status_code == 401

        # Origin / Content-Type 保護。
        assert client.get(URL, headers=headers).status_code == 200
        assert client.put(URL, headers={**headers, "Origin": "http://evil.test"},
                          json={"revision": 0, "current": make_catalog()}).status_code == 403
        assert client.put(URL, headers={**headers, "Content-Type": "text/plain"}, content=b"{}").status_code == 415

        # 本文の大きさ制限: 読み切る前に 413 で止める（Content-Length とストリームの両方）。
        monkeypatch.setattr(catalog, "MAX_BYTES", 64)
        cl_res = client.put(URL, headers={**headers, "Content-Type": "application/json"}, content=b"{" + b" " * 80 + b"}")
        assert cl_res.status_code == 413 and cl_res.json()["code"] == "payload_too_large"

        import asyncio
        chunks_read = 0
        events = []

        async def next_chunk():
            nonlocal chunks_read
            chunks_read += 1
            return {"type": "http.request", "body": b" " * 30, "more_body": chunks_read < 10}

        async def emit_event(msg):
            events.append(msg)

        req_env = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": "PUT", "scheme": "http", "path": URL, "raw_path": URL.encode(),
            "query_string": b"", "server": ("127.0.0.1", 80), "client": ("127.0.0.1", 12345),
            "headers": [
                (b"host", b"127.0.0.1"),
                (b"authorization", b"Bearer fixture-token"),
                (b"content-type", b"application/json"),
                (b"transfer-encoding", b"chunked"),
            ],
        }
        asyncio.run(server.app(req_env, next_chunk, emit_event))
        start_ev = next(e for e in events if e["type"] == "http.response.start")
        assert start_ev["status"] == 413
        assert chunks_read == 3  # 30*3=90 > 64 の時点で即停止し、残り 7 chunk を読まない

        # serve 専用ガード。
        server.server_configured = None
        assert client.get(URL, headers=headers).status_code == 409
