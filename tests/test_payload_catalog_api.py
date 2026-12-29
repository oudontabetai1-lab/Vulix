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
        assert not server._settings_path().with_name(".wscan_settings.lock").exists()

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
            lock_path = server._settings_path().with_name(".wscan_settings.lock")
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
        monkeypatch.setattr(tv_api, "MAX_CATALOG_REQUEST_BYTES", 64)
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


def test_c1_readonly_dir_load_and_corrupt_quarantine_rechecks_under_lock(tmp_path, monkeypatch):
    """C1: 読取専用ディレクトリで _load_settings が lock を作らず成功し、破損退避は lock 後に再検証する。"""
    ro_dir = tmp_path / "ro_out"
    ro_dir.mkdir()
    settings_path = ro_dir / "wscan_settings.json"
    settings_path.write_text(json.dumps({"notifications": {"enabled": True}}), encoding="utf-8")
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", ro_dir)
    srv = MonitorServer(port=0)

    os.chmod(ro_dir, 0o500)
    try:
        loaded = srv._load_settings()
        assert loaded == {"notifications": {"enabled": True}}
        assert not (ro_dir / ".wscan_settings.lock").exists()
    finally:
        os.chmod(ro_dir, 0o700)

    # 読取専用ディレクトリで破損ファイルを読んでも PermissionError を出さず空 dict を返す。
    settings_path.write_text("{corrupt", encoding="utf-8")
    os.chmod(ro_dir, 0o500)
    try:
        assert srv._load_settings() == {}
        assert not (ro_dir / "wscan_settings.json.corrupt").exists()
    finally:
        os.chmod(ro_dir, 0o700)

    # 破損検出後に lock 待ちの間で別プロセスが正常ファイルへ置換した場合、正常ファイルを退避しない。
    from contextlib import contextmanager
    orig_guard = srv._settings_guard

    @contextmanager
    def guard_simulating_concurrent_repair(*, create=True):
        with orig_guard(create=create):
            settings_path.write_text(json.dumps({"notifications": {"enabled": False}}), encoding="utf-8")
            yield

    monkeypatch.setattr(srv, "_settings_guard", guard_simulating_concurrent_repair)
    repaired = srv._load_settings()
    assert repaired == {"notifications": {"enabled": False}}
    assert settings_path.exists()
    assert not (ro_dir / "wscan_settings.json.corrupt").exists()


def test_c2_cross_writer_settings_updates_do_not_clobber_payload_catalog(tmp_path, monkeypatch):
    """C2: 別 MonitorServer が各種設定を書く間にカタログを保存しても両方の更新が残る。"""
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    srv_a = MonitorServer(port=0)
    srv_b = MonitorServer(port=0)
    srv_a.server_configured = {}
    srv_b.server_configured = {}

    def run_interleaved(label, op_b, check_b):
        # 初期状態を作成
        cat_rev = srv_a._load_settings().get("payload_catalog", {}).get("revision", 0)
        catalog_written = threading.Event()
        entered_thread = threading.Event()
        errors = []

        def worker_b():
            entered_thread.set()
            try:
                op_b()
            except Exception as exc:
                errors.append(exc)

        with srv_a._settings_guard(create=True):
            th = threading.Thread(target=worker_b)
            th.start()
            assert entered_thread.wait(timeout=5)
            # srv_b が lock 待ちに入るまで少し待ってから、srv_a がカタログを保存する（同一スレッドで再入）。
            import time
            time.sleep(0.05)

            def write_catalog(settings):
                store = settings.get("payload_catalog") or catalog.empty_store()
                ns, _ = catalog.commit_store(
                    store,
                    make_catalog(entry(id=f"keep-{label}", literal=f"val-{label}")),
                    expected_revision=cat_rev,
                    actor="test-a",
                    operation="save",
                    saved_at="2026-12-29T00:00:00+00:00",
                )
                settings["payload_catalog"] = ns

            srv_a._update_settings(write_catalog)
            catalog_written.set()
        th.join(timeout=5)
        assert not errors, f"{label}: {errors}"
        final = srv_a._load_settings()
        assert final["payload_catalog"]["revision"] == cat_rev + 1, f"{label}: catalog clobbered"
        assert final["payload_catalog"]["current"]["entries"][0]["id"] == f"keep-{label}"
        check_b(final)

    with TestClient(srv_b.app, base_url="http://127.0.0.1") as cb:
        def _must_ok(resp):
            assert resp.status_code == 200, resp.text

        run_interleaved(
            "notifications",
            lambda: _must_ok(cb.post("/api/v1/settings", json={"notifications": {"enabled": True, "min_severity": "high"}})),
            lambda s: s["notifications"]["enabled"] is True,
        )
        run_interleaved(
            "retention",
            lambda: _must_ok(cb.post("/api/v1/settings/retention", json={"retention_days": 7})),
            lambda s: s["retention"]["retention_days"] == 7,
        )
        run_interleaved(
            "oob",
            lambda: _must_ok(cb.post("/api/v1/settings/oob", json={"host": "mail.example.test", "port": 993})),
            lambda s: s["oob"]["host"] == "mail.example.test",
        )
        run_interleaved(
            "mfa",
            lambda: _must_ok(cb.post("/api/v1/settings/mfa-email", json={
                "host": "imap.example.test", "port": "993", "address": "u@example.test", "password": "pw",
            })),
            lambda s: s["mfa_email"]["host"] == "imap.example.test",
        )
        run_interleaved(
            "server",
            lambda: _must_ok(cb.post("/api/v1/settings/server", json={"values": {"scan_timeout_minutes": 30}})),
            lambda s: s["server"]["scan_timeout_minutes"] == 30,
        )
        run_interleaved(
            "schedules",
            lambda: srv_b.add_schedule("http://127.0.0.1/", ["xss"], 1, 24),
            lambda s: len(s["schedules"]) == 1,
        )


def test_c3_exact_1mb_catalog_roundtrip_put_export_and_string_import(server):
    """C3 (D9): 正規化 JSON ちょうど 1,000,000 bytes のカタログを PUT -> JSON 書き出し -> 文字列 data で下見・確定できる。"""
    # 1 エントリ ~4000 bytes × 234 件 + 最後の 1 件で厳密に 1,000,000 bytes に合わせる（引用符を含む）。
    entries = [
        entry(id=f"big-{i:04d}", literal=('"' * 50) + ("x" * 3950))
        for i in range(234)
    ]
    filler = entry(id="big-last", literal="")
    cur = make_catalog(*entries, filler)
    base_len = len(catalog._bytes(cur))
    pad_needed = catalog.MAX_BYTES - base_len
    assert 0 < pad_needed <= catalog.MAX_VALUE_BYTES
    cur["entries"][-1]["literal"] = "z" * pad_needed
    assert len(catalog._bytes(cur)) == catalog.MAX_BYTES

    with TestClient(server.app, base_url="http://127.0.0.1") as client:
        # 1. ちょうど 1,000,000 bytes のカタログを PUT で保存できる。
        put_ok = client.put(URL, json={"revision": 0, "current": cur})
        assert put_ok.status_code == 200 and put_ok.json()["revision"] == 1

        # 2. JSON で書き出す。
        exported = client.get(f"{URL}/export?format=json")
        assert exported.status_code == 200
        exported_text = exported.text
        assert len(exported_text.encode("utf-8")) == catalog.MAX_BYTES

        # 3. 画面と同じ形（data は文字列。エスケープで HTTP 本文は 1 MB を超える）で下見と確定。
        prev = client.post(f"{URL}/import", json={"format": "json", "mode": "replace", "data": exported_text})
        assert prev.status_code == 200 and prev.json()["valid"] is True
        p = prev.json()
        confirmed = client.post(f"{URL}/import", json={
            "format": "json", "mode": "replace", "data": exported_text, "confirm": True,
            "revision": p["base_revision"], "digest": p["digest"],
            "source_digest": p["source_digest"], "schema_version": 1,
        })
        assert confirmed.status_code == 200 and confirmed.json()["revision"] == 2
        assert confirmed.json()["current"] == cur

        # 4. カタログ本体が 1 byte 超過（1,000,001 bytes）は PUT・import ともに拒否。
        over = deepcopy(cur)
        over["entries"][-1]["literal"] = cur["entries"][-1]["literal"] + "a"
        assert len(catalog._bytes(over)) == catalog.MAX_BYTES + 1
        put_over = client.put(URL, json={"revision": 2, "current": over})
        assert put_over.status_code == 400 and put_over.json()["code"] == "catalog_limit"
        over_text = catalog._bytes(over).decode("utf-8")
        prev_over = client.post(f"{URL}/import", json={"format": "json", "mode": "replace", "data": over_text})
        assert prev_over.status_code == 200 and prev_over.json()["valid"] is False
        assert prev_over.json()["errors"][0]["code"] in ("import_limit", "invalid_text")


def test_d1_trigger_due_schedules_skips_lock_on_empty_or_future_readonly_dir(tmp_path, monkeypatch):
    """D1: 予約なし・期限前では、出力先が書込不可でも None を返し .wscan_settings.lock を作らない。"""
    ro_dir = tmp_path / "ro_sched"
    ro_dir.mkdir()
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", ro_dir)
    srv = MonitorServer(port=0)

    # 1. 予約なし（設定ファイル無し）+ 書込不可ディレクトリ。
    os.chmod(ro_dir, 0o500)
    try:
        assert srv.trigger_due_schedules() is None
        assert list(ro_dir.iterdir()) == []
    finally:
        os.chmod(ro_dir, 0o700)

    # 2. 期限前の予約あり + 書込不可ディレクトリ。
    future = {"id": "future-1", "url": "http://127.0.0.1/", "checks": ["xss"], "depth": 1,
              "interval_hours": 24, "enabled": True, "created_at": 1, "last_run": 0, "next_run": 9_999_999_999}
    (ro_dir / "wscan_settings.json").write_text(json.dumps({"schedules": [future]}), encoding="utf-8")
    os.chmod(ro_dir, 0o500)
    try:
        assert srv.trigger_due_schedules() is None
        assert not (ro_dir / ".wscan_settings.lock").exists()
        # 存在しない予約の削除・切替も main と同じく 404（lock を作らず False/None）。
        assert srv.delete_schedule("absent") is False
        assert srv.toggle_schedule("absent") is None
        assert not (ro_dir / ".wscan_settings.lock").exists()
    finally:
        os.chmod(ro_dir, 0o700)


def test_d2_server_settings_readonly_returns_500_json_and_keeps_settings(tmp_path, monkeypatch):
    """D2: 書込不可ディレクトリで server_settings の保存・削除は 500 JSON を返し、設定を変えない。"""
    ro_dir = tmp_path / "ro_srv"
    ro_dir.mkdir()
    settings_path = ro_dir / "wscan_settings.json"
    initial = {"server": {"scan_timeout_minutes": 15}}
    settings_path.write_text(json.dumps(initial), encoding="utf-8")
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", ro_dir)
    srv = MonitorServer(port=0)
    srv.server_configured = {}

    os.chmod(ro_dir, 0o500)
    try:
        with TestClient(srv.app, base_url="http://127.0.0.1") as client:
            r_post = client.post("/api/v1/settings/server", json={"values": {"scan_timeout_minutes": 20}})
            assert r_post.status_code == 500 and r_post.json() == {"error": "保存に失敗しました。"}
            r_del = client.delete("/api/v1/settings/server/scan_timeout_minutes")
            assert r_del.status_code == 500 and r_del.json() == {"error": "保存に失敗しました。"}
            # 存在しない schedule の削除・切替は書込不可でも main と同じく 404 JSON。
            assert client.delete("/api/v1/schedules/missing-id").status_code == 404
            assert client.post("/api/v1/schedules/missing-id/toggle").status_code == 404
        assert json.loads(settings_path.read_text(encoding="utf-8")) == initial
    finally:
        os.chmod(ro_dir, 0o700)


def test_f3_catalog_lock_wait_nonblocking_event_loop_timeout_and_thread_safety(tmp_path, monkeypatch):
    """F3: ロック待ち中も event loop が止まらず、上限超過で 503 非秘密エラー・設定無傷、並列スレッドも安全。"""
    import asyncio
    import time

    fcntl = monitor_mod.fcntl
    if fcntl is None:
        pytest.skip("POSIX flock test")

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    srv = MonitorServer(port=0)
    srv.server_configured = {}
    lock_path = tmp_path / ".wscan_settings.lock"
    lock_path.touch()

    # 1. 別 fd で 0.25s ロック保持中に PUT を呼んでも同一 event loop の heartbeat が止まらない。
    async def run_nonblocking():
        fd = os.open(lock_path, os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX)

        def release_later():
            time.sleep(0.25)
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

        releaser = threading.Thread(target=release_later)
        releaser.start()

        gaps = []
        stop = asyncio.Event()

        async def heartbeat():
            last = time.monotonic()
            while not stop.is_set():
                await asyncio.sleep(0.02)
                now = time.monotonic()
                gaps.append(now - last)
                last = now

        body_bytes = json.dumps({"revision": 0, "current": make_catalog(entry(id="nb-1"))}).encode("utf-8")
        sent = False
        events = []

        async def pull_body():
            nonlocal sent
            if sent:
                return {"type": "http.request", "body": b"", "more_body": False}
            sent = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}

        async def push_event(msg):
            events.append(msg)

        req_env = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": "PUT", "scheme": "http", "path": URL, "raw_path": URL.encode(),
            "query_string": b"", "server": ("127.0.0.1", 80), "client": ("127.0.0.1", 12345),
            "headers": [
                (b"host", b"127.0.0.1"),
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body_bytes)).encode()),
            ],
        }
        hb = asyncio.create_task(heartbeat())
        await srv.app(req_env, pull_body, push_event)
        stop.set()
        await hb
        releaser.join(timeout=5)
        start = next(e for e in events if e["type"] == "http.response.start")
        return start["status"], max(gaps) if gaps else 0.0

    status, max_gap = asyncio.run(run_nonblocking())
    assert status == 200
    assert max_gap < 0.15, f"event loop stalled during lock wait: max_gap={max_gap:.3f}s"

    # 2. ロック待ちが上限を超えたら 503 lock_timeout、設定は無傷、秘密やローカルパスを含まない。
    before_bytes = (tmp_path / "wscan_settings.json").read_bytes()
    srv._settings_lock_timeout = 0.12
    fd = os.open(lock_path, os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        with TestClient(srv.app, base_url="http://127.0.0.1") as client:
            res = client.put(URL, json={"revision": 1, "current": make_catalog(entry(id="timeout-1"))})
            assert res.status_code == 503
            assert res.json()["code"] == "lock_timeout"
            assert str(tmp_path) not in res.text
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    assert (tmp_path / "wscan_settings.json").read_bytes() == before_bytes

    # 3. 同一 MonitorServer 上の複数スレッドによるネスト _settings_guard / _update_settings の整合。
    srv._settings_lock_timeout = 2.0
    barrier = threading.Barrier(2)
    thread_errors = []

    def thread_write(key, val):
        try:
            barrier.wait()
            with srv._settings_guard():
                srv._update_settings(lambda s: s.__setitem__(key, val))
        except Exception as exc:
            thread_errors.append(exc)

    t1 = threading.Thread(target=thread_write, args=("extra_a", 1))
    t2 = threading.Thread(target=thread_write, args=("extra_b", 2))
    t1.start(); t2.start(); t1.join(); t2.join()
    assert not thread_errors
    after = srv._load_settings()
    assert after["extra_a"] == 1 and after["extra_b"] == 2


def test_f4_readonly_dir_delete_unsaved_oob_and_mfa_returns_200_without_files(tmp_path, monkeypatch):
    """F4: 未保存の OOB / MFA 削除は読取専用ディレクトリでも 200 を返しファイルを作らない。"""
    ro_dir = tmp_path / "ro_oob_mfa"
    ro_dir.mkdir()
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", ro_dir)
    srv = MonitorServer(port=0)

    os.chmod(ro_dir, 0o500)
    try:
        with TestClient(srv.app, base_url="http://127.0.0.1") as client:
            assert client.delete("/api/v1/settings/oob").status_code == 200
            assert client.delete("/api/v1/settings/mfa-email").status_code == 200
        assert list(ro_dir.iterdir()) == []
    finally:
        os.chmod(ro_dir, 0o700)

    # 保存済みの OOB / MFA は通常通り削除でき、読取専用なら 500 で設定が保たれる。
    srv._save_settings({"oob": {"host": "imap.example.test"}, "mfa_email": {"host": "imap.example.test"}})
    os.chmod(ro_dir, 0o500)
    try:
        with TestClient(srv.app, base_url="http://127.0.0.1") as client:
            assert client.delete("/api/v1/settings/oob").status_code == 500
            assert client.delete("/api/v1/settings/mfa-email").status_code == 500
    finally:
        os.chmod(ro_dir, 0o700)
    with TestClient(srv.app, base_url="http://127.0.0.1") as client:
        assert client.delete("/api/v1/settings/oob").status_code == 200
        assert client.delete("/api/v1/settings/mfa-email").status_code == 200
    assert "oob" not in srv._load_settings() and "mfa_email" not in srv._load_settings()
