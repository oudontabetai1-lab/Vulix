"""検査メモリの lifecycle・隔離。通信、ブラウザ、スキャンは使わない。"""
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import threading
from urllib.parse import quote
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from wscan.assessment_memory import (
    AssessmentContext, AssessmentMemory, belongs_to, expired, feedback_experience,
    sharing_allowed, validate_provenance,
    sanitize,
)
from wscan.monitor import MonitorServer
from wscan.storage_ports import FileKnowledgeStore, StorageValidationError

_JSON = {"Content-Type": "application/json"}


@pytest.fixture
def memory(tmp_path):
    return AssessmentMemory(FileKnowledgeStore(tmp_path / "knowledge"))


@pytest.fixture
def ctx():
    return AssessmentContext("account", "project", "assessment")


def test_resume_scans_conversations_and_isolation(memory, ctx):
    a = memory.put(ctx, {"kind": "observation", "scan_id": "scan-a", "content": "interrupted"})
    memory.put(ctx, {"kind": "observation", "scan_id": "scan-b", "content": "resumed"})
    for conversation in ("one", "two"):
        memory.put(ctx, {"kind": "conversation", "conversation_id": conversation, "content": conversation})
    restarted = AssessmentMemory(FileKnowledgeStore(memory.store.base_dir))
    assert len(restarted.list(ctx)) == 4
    assert restarted.list(ctx, scan_id="scan-a") == [a]
    assert len(restarted.list(ctx, conversation_id="one")) == 1
    for other in (AssessmentContext("other", "project", "assessment"),
                  AssessmentContext("account", "other", "assessment"),
                  AssessmentContext("account", "project", "other")):
        assert restarted.list(other) == []
        assert restarted.get(other, a["id"]) is None
        assert not restarted.delete(other, a["id"])
    assert restarted.get(ctx, a["id"]) == a


def test_update_history_delete_and_retention(memory, ctx):
    a = memory.put(ctx, {"kind": "note", "content": "first", "provenance": "ai_generated"})
    b = memory.put(ctx, {"content": "edited", "provenance": "human_edited"}, item_id=a["id"])
    assert b["history"][0]["content"] == "first"
    c = memory.put(ctx, {"provenance": "rejected"}, item_id=a["id"])
    assert [r["provenance"] for r in c["history"]] == ["ai_generated", "human_edited"]
    assert memory.delete(ctx, a["id"])
    assert memory.list(ctx) == []
    with patch("time.time", return_value=100):
        a = memory.put(ctx, {"kind": "attachment", "content": "text", "retention_seconds": 10})
    assert expired(a, 110)
    with patch("time.time", return_value=111):
        assert memory.list(ctx) == []
        assert memory.store.get_record(memory._key(ctx, a["id"])) is None


def test_failed_write_preserves_old_record(memory, ctx):
    a = memory.put(ctx, {"kind": "note", "content": "saved"})
    with patch("wscan.storage_ports.os.replace", side_effect=OSError("interrupted")):
        with pytest.raises(OSError):
            memory.put(ctx, {"content": "lost"}, item_id=a["id"])
    assert memory.get(ctx, a["id"])["content"] == "saved"


def test_export_omits_arbitrary_secrets_and_redacts_storage(memory, ctx):
    a = memory.put(ctx, {"kind": "note", "content": "private opaque fixture\nCookie: session=fixture-secret",
                         "references": ["https://user:pass@example.test/?token=fixture-secret"]})
    assert "fixture-secret" not in json.dumps(a)
    text = json.dumps(memory.export(ctx))
    assert "opaque" not in text and "example.test" not in text and "content" not in text


@pytest.mark.parametrize("flag", [None, False, 1, "true", True])
def test_opt_in_is_strict(memory, ctx, flag):
    a = memory.put(ctx, {"kind": "knowledge", "provenance": "human_edited", "reviewed": True,
                         "share_requested": True, "generalized": "Review missing controls manually"})
    assert sharing_allowed(a, {}) is False
    assert not sharing_allowed({**a, "generalized": "https://private.example.test"}, {"share_generalized": True})
    assert sharing_allowed(a, {"share_generalized": flag}) is (flag is True)
    for field, value in (("reviewed", False), ("share_requested", False), ("provenance", "ai_generated")):
        assert not sharing_allowed({**a, field: value}, {"share_generalized": True})
    memory.config = {"share_generalized": True}
    assert memory.shared(ctx) == [a["generalized"]]
    memory.put(ctx, {"content": "changed"}, item_id=a["id"])
    assert memory.shared(ctx) == []


def test_feedback_is_advisory_and_disappears_with_source(memory, ctx):
    a = memory.put(ctx, {"kind": "review", "provenance": "false_positive", "content": "private"})
    record = feedback_experience(a)
    assert record.human_correction and record.confidence == 0 and record.verification_ref == ""
    rows = memory.feedback(ctx)
    assert rows[0]["hint_only"] and "private" not in json.dumps(rows)
    assert rows[0]["metadata"] == {"advisory_only": True}
    memory.delete(ctx, a["id"])
    assert memory.feedback(ctx) == []


@pytest.mark.parametrize("data", [
    {"kind": "invalid"}, {"kind": "note", "provenance": "verified"},
    {"kind": "observation"}, {"kind": "conversation"},
    {"kind": "note", "retention_seconds": False}, {"kind": "note", "retention_seconds": float("inf")},
    {"kind": "note", "scope": "approved"}, {"kind": "note", "reviewed": "true"},
    {"kind": "note", "generalized": "https://private.example.test"},
    {"kind": "note", "references": "invalid"},
])
def test_validation(memory, ctx, data):
    with pytest.raises((ValueError, StorageValidationError)):
        memory.put(ctx, data)


def test_pure_provenance_and_scope(ctx):
    validate_provenance("note", "unconfirmed")
    assert not belongs_to({"scope_key": ctx.scope_key, "payload": {"context": {}}}, ctx)
    with pytest.raises(StorageValidationError):
        validate_provenance("note", "approved")


def test_api_restart_switch_delete_auth(tmp_path, monkeypatch):
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path))
    url = "/api/v1/projects/project/assessments/assessment/memory"
    headers = {"Authorization": "Bearer fixture-account-one"}
    server = MonitorServer(auth_token="fixture-account-one")
    with TestClient(server.app) as client:
        assert client.get(url).status_code == 401
        a = client.post(url, headers=headers, json={"kind": "note", "content": "saved"}).json()
        assert a["id"]
        assert client.patch(url + "/" + a["id"], headers=headers, json={"content": "edited"}).status_code == 200
        assert client.get(url.replace("/assessment/", "/other/"), headers=headers).json() == []
        assert client.post(url, headers=headers, json={"kind": "note", "account_id": "other"}).status_code == 400
    with TestClient(MonitorServer(auth_token="fixture-account-two").app) as client:
        assert client.get(url, headers={"Authorization": "Bearer fixture-account-two"}).json() == []
    with TestClient(MonitorServer(auth_token="fixture-account-one").app) as client:
        assert client.get(url, headers=headers).json()[0]["content"] == "edited"
        assert "content" not in client.get(url + "/export", headers=headers).json()[0]
        assert client.delete(url + "/" + a["id"], headers=headers).json() == {"deleted": True}
    with TestClient(MonitorServer().app) as client:
        assert client.get(url).status_code == 403


def test_api_conversation_scan_feedback_share_and_expiry(tmp_path, monkeypatch):
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path))
    url = "/api/v1/projects/project/assessments/assessment/memory"
    server = MonitorServer(auth_token="fixture", assessment_memory_config={"share_generalized": True})
    with TestClient(server.app, headers={"Authorization": "Bearer fixture"}) as client:
        for scan in ("scan-one", "scan-two"):
            for chat in ("chat-one", "chat-two"):
                assert client.post(url, json={"kind": "conversation", "scan_id": scan,
                                              "conversation_id": chat}).status_code == 200
        assert len(client.get(url, params={"scan_id": "scan-one", "conversation_id": "chat-two"}).json()) == 1
        review = client.post(url, json={"kind": "review", "provenance": "human_edited", "reviewed": True,
                                        "share_requested": True, "generalized": "Review generic missing controls"}).json()
        assert client.get(url + "/shared").json() == [review["generalized"]]
        assert client.get(url + "/feedback").json()[0]["hint_only"]
        assert client.patch(url + "/" + review["id"], json={"provenance": "false_positive"}).status_code == 200
        assert client.get(url + "/shared").json() == []
        assert client.get(url + "/feedback").json()[0]["outcome"] == "false_positive"
        with patch("time.time", return_value=review["expires_at"] + 5):
            assert client.get(url + "/feedback").json() == []
            assert client.get(url + "/export").json() == []
        assert client.post(url, content="broken", headers=_JSON).status_code == 400
        assert client.post(url, json={"kind": []}).status_code == 400


@pytest.mark.parametrize("section, expected", [("", {}), ("assessment_memory: null", {}),
                                                ("assessment_memory:\n  share_generalized: true", {"share_generalized": True})])
def test_config_backward_compatibility(tmp_path, section, expected):
    from main import _load_config
    path = tmp_path / "config.yaml"
    path.write_text(section)
    assert _load_config(path).get("assessment_memory", {}) == expected


def test_feedback_scope_stable_across_disk_and_key_order(memory, ctx):
    item = memory.put(ctx, {"kind": "review", "provenance": "human_edited"})
    before = feedback_experience(item).target_scope_id
    assert memory.feedback(ctx)[0]["target_scope_id"] == before
    reordered = {**item, "context": dict(reversed(list(item["context"].items())))}
    assert feedback_experience(reordered).target_scope_id == before
    swapped = {**item, "context": {"account_id": ctx.account_id,
                                    "project_id": ctx.assessment_id, "assessment_id": ctx.project_id}}
    assert feedback_experience(swapped).target_scope_id != before


@pytest.mark.parametrize("text", [
    "sk-" + "synthetic" * 4, "AIza" + "synthetic" * 4,
    "ws://fixture.test/", "wss://fixture.test/", "socket at 2001:db8::1 is private",
    "socket at [2001:db8::1]:443 is private", "private-fixture-credential",
    "Cookie: opaque-cookie", "prefix X-API-Key: opaque-key",
])
@pytest.mark.parametrize("operation", ["decision", "put"])
def test_generalized_rejects_secret_and_target_forms(memory, ctx, text, operation):
    import wscan.url_scope as scope
    with patch.dict(scope._SECRET_VALUES, {"private-fixture-credential": "fixture"}):
        payload = {"kind": "knowledge", "provenance": "human_edited", "reviewed": True,
                   "share_requested": True, "generalized": text}
        if operation == "decision":
            assert not sharing_allowed(payload, {"share_generalized": True})
        else:
            with pytest.raises(ValueError):
                memory.put(ctx, payload)


@pytest.mark.parametrize("scheme", ["HTTPS", "HtTp", "WSS", "ws", "ftp"])
@pytest.mark.parametrize("query", ["session", "auth", "sig", "key"])
def test_sanitize_url_protocols_and_query(scheme, query):
    text = f"see {scheme}://fixture-user:fixture-pass@fixture.test/path?{query}=private-fixture"
    clean = sanitize(text)
    assert "fixture-user" not in clean and "fixture-pass" not in clean and "private-fixture" not in clean


@pytest.mark.parametrize("header", ["Cookie", "Set-Cookie", "X-API-Key", "Authorization"])
def test_sanitize_inline_headers(header):
    assert "opaque-fixture" not in sanitize(f"response details {header}: opaque-fixture; other=value")


@pytest.mark.parametrize("field", ["scan_id", "conversation_id"])
def test_context_refs_cannot_move(memory, ctx, field):
    item = memory.put(ctx, {"kind": "note", field: "original"})
    for value in ("other", ""):
        with pytest.raises(StorageValidationError):
            memory.put(ctx, {field: value}, item_id=item["id"])
    assert memory.get(ctx, item["id"])[field] == "original"


@pytest.mark.parametrize("provenance, expected", [("unconfirmed", False), ("ai_generated", False),
                                                  ("human_edited", True), ("rejected", True), ("false_positive", True)])
def test_feedback_requires_explicit_human_judgment(memory, ctx, provenance, expected):
    item = memory.put(ctx, {"kind": "review", "provenance": provenance})
    assert (feedback_experience(item) is not None) is expected


def test_assessment_state_is_gitignored():
    assert "config/assessment_memory/" in Path(".gitignore").read_text().splitlines()


@pytest.mark.parametrize("operation", ["get", "list"])
def test_read_only_memory_never_cleans_up(memory, ctx, operation):
    item = memory.put(ctx, {"kind": "note", "retention_seconds": 1})
    readonly = AssessmentMemory(FileKnowledgeStore(memory.store.base_dir, read_only=True))
    with patch("time.time", return_value=item["expires_at"] + 1):
        if operation == "get":
            assert readonly.get(ctx, item["id"]) is None
        else:
            assert readonly.list(ctx) == []
    assert memory.store.get_record(memory._key(ctx, item["id"])) is not None


def test_none_payload_is_not_in_scope(ctx):
    assert not belongs_to({"scope_key": ctx.scope_key, "payload": None}, ctx)


def test_none_payload_is_ignored_by_readers(memory, ctx):
    row = {"scope_key": ctx.scope_key, "payload": None}
    with patch.object(memory.store, "get_record", return_value=row):
        assert memory.get(ctx, "item") is None
    with patch.object(memory.store, "query_records", side_effect=[[row], []]):
        assert memory.list(ctx) == []


def test_sharing_rechecks_new_scan_secret_registration(memory, ctx):
    import wscan.url_scope as scope
    memory.config = {"share_generalized": True}
    item = memory.put(ctx, {"kind": "knowledge", "provenance": "human_edited", "reviewed": True,
                            "share_requested": True, "generalized": "generic-fixture-guidance"})
    assert memory.shared(ctx) == [item["generalized"]]
    with patch.dict(scope._SECRET_VALUES, {"generic-fixture-guidance": "fixture"}):
        assert memory.shared(ctx) == []


def test_api_auth_before_json_and_scope_mutations(tmp_path, monkeypatch):
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path))
    url = "/api/v1/projects/project/assessments/assessment/memory"
    with TestClient(MonitorServer().app) as client:
        assert client.post(url, content="broken", headers=_JSON).status_code == 403
        assert client.patch(url + "/item", content="broken", headers=_JSON).status_code == 403


def test_api_scope_mutations_and_path_traversal(tmp_path, monkeypatch):
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path))
    url = "/api/v1/projects/project/assessments/assessment/memory"
    with TestClient(MonitorServer(auth_token="fixture").app, headers={"Authorization": "Bearer fixture"}) as client:
        item = client.post(url, json={"kind": "note"}).json()
        for foreign in (url.replace("/project/", "/other/"), url.replace("/assessment/", "/other/")):
            assert client.patch(foreign + "/" + item["id"], json={"content": "changed"}).status_code == 404
            assert client.delete(foreign + "/" + item["id"]).json() == {"deleted": False}
        for query in ("scan_id", "conversation_id"):
            for value in ("../escape", "bad/id", "bad\\id", "bad..id"):
                assert client.get(url, params={query: value}).status_code == 400
        assert client.patch(url + "/bad..id", json={"content": "changed"}).status_code == 400
        assert client.delete(url + "/bad..id").status_code == 400
        assert len(client.get(url).json()) == 1
    with TestClient(MonitorServer(auth_token="another-fixture").app,
                    headers={"Authorization": "Bearer another-fixture"}) as client:
        assert client.patch(url + "/" + item["id"], json={"content": "changed"}).status_code == 404
        assert client.delete(url + "/" + item["id"]).json() == {"deleted": False}


def test_api_lazy_initialization_is_singleton(tmp_path, monkeypatch):
    import wscan.assessment_memory_api as api
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path))
    calls = []
    second_entered = threading.Event()
    real = api.AssessmentMemory

    def factory(*args, **kwargs):
        calls.append(1)
        if len(calls) == 2:
            second_entered.set()
        second_entered.wait(0.15)
        return real(*args, **kwargs)

    monkeypatch.setattr(api, "AssessmentMemory", factory)
    start = threading.Barrier(2)
    with TestClient(MonitorServer(auth_token="fixture").app, headers={"Authorization": "Bearer fixture"}) as client:
        def get():
            start.wait(timeout=3)
            return client.get("/api/v1/projects/project/assessments/assessment/memory").status_code
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert list(pool.map(lambda _: get(), range(2))) == [200, 200]
    assert len(calls) == 1


# すべて架空の値。プロバイダ形式・表現変換・ローカル識別子を境界の両側で確認する。
_PRIVATE_VARIANTS = [
    "ghp_" + "abcdefghijklmnopqrstuvwx",
    "AKIA" + "ABCDEFGHIJKLMNOP",
    "-----BEGIN PRIVATE KEY-----\nsynthetic-key-body\n-----END PRIVATE KEY-----",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlIn0.c3ludGhldGljc2lnbmF0dXJl",
    "xoxb-" + "1234567890-abcdefghijklmnop",
    "sk_live_" + "abcdefghijklmnopqrstuvwx",
    "mongodb://fixture-user:fixture-pass@fixture.test/db",
    "postgres://fixture-user:fixture-pass@fixture.test/db",
    "custom+db://fixture-user:fixture-pass@fixture.test/db",
    "//fixture-user:fixture-pass@fixture.test/db",
    quote("https://fixture-user:fixture-pass@fixture.test/", safe=""),
    quote("password=fixture-private", safe=""),
    quote(quote("password=fixture-private", safe=""), safe=""),
    "ｈｔｔｐｓ://fixture-user:fixture-pass@fixture.test/",
    "/home/fixture/.ssh/id_rsa",
    "C:\\Users\\fixture\\private.txt",
    "Basic Zml4dHVyZTpwcml2YXRl",
    "https://fixture.test/?X-Amz-Signature=fixture-private",
    "api key: fixture-private",
    "api key: x",
    "secret = x",
    "token: x",
    "password : x",
    "abcdefghijklmnopqrstuvwx0123456789",
    "vendor_" + "ABCDEFGHIJKLMNOP0123456789",
    quote(quote("mongodb://fixture-user:fixture-pass@fixture.test/db", safe=""), safe=""),
    "ｐａｓｓｗｏｒｄ＝fixture-private",
    quote("ｐａｓｓｗｏｒｄ＝fixture-private", safe=""),
]


@pytest.mark.parametrize("text", _PRIVATE_VARIANTS, ids=lambda _: None)
def test_common_privacy_variants_cannot_be_shared(memory, ctx, text):
    payload = {"kind": "knowledge", "provenance": "human_edited", "reviewed": True,
               "share_requested": True, "generalized": text}
    assert not sharing_allowed(payload, {"share_generalized": True})
    with pytest.raises(ValueError):
        memory.put(ctx, payload)


@pytest.mark.parametrize("text", _PRIVATE_VARIANTS, ids=lambda _: None)
def test_common_privacy_variants_are_not_persisted(memory, ctx, text):
    item = memory.put(ctx, {"kind": "note", "content": text, "references": [text]})
    assert item["content"] != text
    assert item["references"] != [text]
    disk = memory.get(ctx, item["id"])
    assert disk["content"] != text and disk["references"] != [text]


@pytest.mark.parametrize("ttl", [5 * 365 * 86400 + 1, 1e308])
def test_retention_has_five_year_limit(memory, ctx, ttl):
    with pytest.raises(StorageValidationError):
        memory.put(ctx, {"kind": "note", "retention_seconds": ttl})


def test_api_does_not_expose_account_digest(tmp_path, monkeypatch):
    from wscan.assessment_memory import digest
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path))
    url = "/api/v1/projects/project/assessments/assessment/memory"
    with TestClient(MonitorServer(auth_token="fixture").app, headers={"Authorization": "Bearer fixture"}) as client:
        item = client.post(url, json={"kind": "review", "provenance": "human_edited"}).json()
        updated = client.patch(url + "/" + item["id"], json={"content": "updated"}).json()
        for body in [item, updated, client.get(url).json(), client.get(url + "/feedback").json()]:
            assert digest("fixture") not in json.dumps(body)
            assert "account_id" not in json.dumps(body)


def test_encoded_inspection_limit_is_fail_closed(memory, ctx):
    text = "password=fixture-private"
    for _ in range(10):
        text = quote(text, safe="")
    assert sanitize(text) == "[REDACTED]"
    assert not sharing_allowed({"generalized": text, "provenance": "human_edited", "reviewed": True,
                                "share_requested": True}, {"share_generalized": True})
    with pytest.raises(ValueError):
        memory.put(ctx, {"kind": "knowledge", "generalized": text})


def test_benign_normalized_text_and_five_year_retention(memory, ctx):
    text = "Review generic missing controls"
    assert sanitize(text) == text
    encoded = quote(text)
    item = memory.put(ctx, {"kind": "knowledge", "generalized": encoded, "reviewed": True,
                            "share_requested": True, "provenance": "human_edited",
                            "retention_seconds": 5 * 365 * 86400})
    assert sharing_allowed(item, {"share_generalized": True})


@pytest.mark.parametrize("text", ["fixture (at) example.test", "Review ｅｘａｍｐｌｅ.test"])
def test_generalization_rejects_obfuscated_target_domains(memory, ctx, text):
    with pytest.raises(ValueError):
        memory.put(ctx, {"kind": "knowledge", "generalized": text})


def test_registered_encoded_secret_is_redacted_and_not_shared(memory, ctx):
    import wscan.url_scope as scope
    text = quote("fixture-private-credential", safe="").replace("-", "%2D")
    with patch.dict(scope._SECRET_VALUES, {"fixture-private-credential": "fixture"}):
        assert sanitize(text) == "[REDACTED]"
        with pytest.raises(ValueError):
            memory.put(ctx, {"kind": "knowledge", "generalized": text})


@pytest.mark.parametrize("text", ["a7c93e1f8b2460d5e9a3127cb48f06d2a1e935bc", "&#x73;k-abcdefghijklmnopqrstuvwx", "&lt;&#x73;k-abcdefghijklmnopqrstuvwx&gt;", "https://example.test/reset/a7c93e1f8b2460d5e9a3127cb48f06d2a1e935bc"])
def test_privacy_hardening_secret(text):
    assert sanitize(text) != text


@pytest.mark.parametrize("text", ["Review the response manually", "commit a7c93e1f8b2460d5e9a3127cb48f06d2a1e935bc", "https://example.test/docs/getting-started"])
def test_privacy_hardening_safe_twin(text):
    assert sanitize(text) == text


def test_commit_url_path_preserves_public_revision():
    text = "https://example.test/commit/a7c93e1f8b2460d5e9a3127cb48f06d2a1e935bc"
    assert sanitize(text) == text


@pytest.mark.parametrize("length", [32, 40, 64])
def test_revision_context_only_preserves_standard_hash_lengths(length):
    token = ("a7c93e1f8b2460d5e9a3127cb48f06d2a1e935bc" * 2)[:length]
    url = "https://example.test/api/commit/" + token
    assert (sanitize(url) == url) is (length in {40, 64})
    text = "commit " + token
    assert (sanitize(text) == text) is (length in {40, 64})


@pytest.mark.parametrize("encode", ["plain", "url", "json"])
def test_run_secret_is_masked_on_save_return_and_history(tmp_path, encode):
    """url_scope に無い実行範囲の値を、保存・返却・references・履歴・共有候補に残さない。"""
    from urllib.parse import quote
    from wscan import output_masks

    secret = 'dummy k/"v+=5566'
    form = {"plain": secret, "url": quote(secret, safe=""), "json": json.dumps(secret)[1:-1]}[encode]
    memory = AssessmentMemory(FileKnowledgeStore(tmp_path))
    ctx = AssessmentContext("account", "project", "assessment")
    note = {"kind": "note", "content": f"seen {form}", "references": [f"ref {form}"],
            "provenance": "ai_generated"}
    old = memory.put(ctx, note)  # 登録より前に保存した記録
    with output_masks.scope():
        output_masks.add_values([secret])
        shown = [memory.get(ctx, old["id"]), memory.list(ctx)]
        new = memory.put(ctx, note)
        shown += [new, memory.put(ctx, {"content": "next"}, item_id=old["id"])]
        with pytest.raises(ValueError):
            memory.put(ctx, {"kind": "note", "generalized": form, "provenance": "human_edited"})
        stored = [memory.store.get_record(memory._key(ctx, item["id"])) for item in (old, new)]
    for value in [*shown, *stored]:
        assert form not in str(value) and form not in json.dumps(value)
    assert all(form.encode() not in path.read_bytes() for path in tmp_path.rglob("*") if path.is_file())
    # 範囲の外は今までと同じ
    assert memory.put(ctx, {**note, "content": "plain words"})["content"] == "plain words"
