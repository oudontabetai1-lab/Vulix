"""検査メモリの lifecycle・隔離。通信、ブラウザ、スキャンは使わない。"""
import json
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from wscan.assessment_memory import (
    AssessmentContext, AssessmentMemory, belongs_to, expired, feedback_experience,
    sharing_allowed, validate_provenance,
)
from wscan.monitor import MonitorServer
from wscan.storage_ports import FileKnowledgeStore, StorageValidationError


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
        assert client.post(url, content="broken").status_code == 400
        assert client.post(url, json={"kind": []}).status_code == 400


@pytest.mark.parametrize("section, expected", [("", {}), ("assessment_memory: null", {}),
                                                ("assessment_memory:\n  share_generalized: true", {"share_generalized": True})])
def test_config_backward_compatibility(tmp_path, section, expected):
    from main import _load_config
    path = tmp_path / "config.yaml"
    path.write_text(section)
    assert _load_config(path).get("assessment_memory", {}) == expected
