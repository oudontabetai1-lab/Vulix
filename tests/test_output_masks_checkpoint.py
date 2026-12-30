"""Synthetic checkpoint serialization only; no scanner, browser or network execution."""
from copy import deepcopy
import json

import pytest

from wscan import checkpoint as cp, output_masks


@pytest.mark.parametrize("secret", ["payload", "version", "fallback", "type.email", "rules"])
@pytest.mark.parametrize("location", ["headers", "evidence_details", "body"])
def test_checkpoint_free_form_keys_are_masked_at_their_data_path(tmp_path, secret, location):
    data = {secret: {"nested": {secret: "ordinary"}}}
    finding = {"source": "agent", "check_type": "custom", "payload": "ordinary"}
    if location == "evidence_details":
        finding[location] = data
    else:
        finding["response"] = {"status": 200, location: data}
    state = cp.CheckpointState(findings=[finding])
    original = deepcopy(state.to_dict())
    with output_masks.values_scope([secret]):
        output_masks.add_output_dir(tmp_path)
        path = cp.save_checkpoint(tmp_path, state)
        saved = json.loads(path.read_text(encoding="utf-8"))
    assert json.loads(path.read_text(encoding="utf-8")) == saved
    out = saved["findings"][0]
    branch = out[location] if location == "evidence_details" else out["response"][location]
    assert branch == {output_masks.MARK: {"nested": {output_masks.MARK: "ordinary"}}}
    assert "payload" in out and "version" in saved  # real schema fields survive
    assert state.to_dict() == original


@pytest.mark.parametrize("data", [
    {"findings": [None, True, 12, "ordinary", []]},
    {"findings": None},
    {"findings": 12},
    {"findings": {"ordinary": None}},
    {"user_skipped": [[[]], [{}], [None], [12], []]},
    {"findings": [{"source": "agent", "check_type": ["DummyMaskSecret"]}]},
    {"findings": [{"source": "agent", "check_type": {"DummyMaskSecret": "DummyMaskSecret"}}]},
    {"findings": [{"source": "agent", "check_type": ("DummyMaskSecret", {"x": ("DummyMaskSecret",)})}]},
    {"truncation_counts": {12: "ordinary"}},
])
def test_masked_json_handles_serializable_unexpected_shapes(data):
    original = deepcopy(data)
    expected = json.loads(json.dumps(data).replace("DummyMaskSecret", output_masks.MARK))
    with output_masks.values_scope(["DummyMaskSecret"]):
        saved = json.loads(output_masks.masked_json(data))
    assert saved == expected
    assert data == original


@pytest.mark.parametrize("data", [
    {"findings": [None, "ordinary", 12]},
    {"user_skipped": [[[]], [{}], [None], [12], []]},
    {"findings": [{"source": "agent", "check_type": ["custom"]}]},
    {"findings": [{"source": "agent", "check_type": None}]},
])
def test_legacy_malformed_checkpoint_can_still_be_saved_and_swept(tmp_path, data):
    state = cp.CheckpointState.from_dict(data)
    expected = json.loads(json.dumps(state.to_dict(), ensure_ascii=False))
    with output_masks.values_scope(["DummyMaskSecret"]):
        output_masks.add_output_dir(tmp_path)
        path = cp.save_checkpoint(tmp_path, state)
        assert json.loads(path.read_text(encoding="utf-8")) == expected
    assert json.loads(path.read_text(encoding="utf-8")) == expected
    assert cp.load_checkpoint(tmp_path) is not None


@pytest.mark.parametrize("check", ["sqli", "unknown DummyMaskSecret", None,
                                  ["DummyMaskSecret"], {"DummyMaskSecret": "ordinary"}])
def test_agent_check_type_shapes_are_masked_without_changing_known_identifiers(tmp_path, check):
    state = cp.CheckpointState(findings=[{"source": "agent", "check_type": check}])
    expected = json.loads(json.dumps(check).replace("DummyMaskSecret", output_masks.MARK))
    with output_masks.values_scope(["DummyMaskSecret", "sqli"]):
        output_masks.add_output_dir(tmp_path)
        path = cp.save_checkpoint(tmp_path, state)
        assert json.loads(path.read_text())["findings"][0]["check_type"] == expected
    assert cp.load_checkpoint(tmp_path).findings[0]["check_type"] == expected


@pytest.mark.parametrize("kind", ["page", "url_param", "api", "form", "allow", "unknown"])
def test_skip_rows_keep_coded_positions_and_mask_data_through_save_load_sweep(tmp_path, kind):
    coded = {"page": {0: "page"}, "url_param": {0: "url_param"}, "api": {0: "api"},
             "form": {0: "form", 2: "POST", 4: "cafe1234cafe1234"},
             "allow": {0: "allow", 1: "POST", 3: "query", 5: "form", 8: "cafe1234cafe1234"},
             "unknown": {}}
    row = ["DummyMaskSecret"] * 9
    row[0] = kind
    for index, value in coded[kind].items():
        row[index] = value
    expected = [value if index in coded[kind] else value.replace("DummyMaskSecret", output_masks.MARK)
                for index, value in enumerate(row)]
    with output_masks.values_scope(["DummyMaskSecret", "POST", "cafe", "form", "page", "allow"]):
        output_masks.add_output_dir(tmp_path)
        path = cp.save_checkpoint(tmp_path, cp.CheckpointState(user_skipped=[row]))
        assert json.loads(path.read_text())["user_skipped"] == [expected]
    assert cp.load_checkpoint(tmp_path).user_skipped == [expected]


def test_free_form_keys_and_encoded_values_have_no_schema_exemption(tmp_path):
    secret = 'Dummy "masked" value'
    from urllib.parse import quote

    finding = {"evidence_details": {secret: quote(secret), quote(secret): secret}}
    with output_masks.values_scope([secret]):
        output_masks.add_output_dir(tmp_path)
        path = cp.save_checkpoint(tmp_path, cp.CheckpointState(findings=[finding]))
        saved = json.loads(path.read_text())
    assert json.loads(path.read_text()) == saved
    assert saved["findings"][0]["evidence_details"] == {output_masks.MARK: output_masks.MARK}


@pytest.mark.parametrize("secret", ["version", "fallback", "fixed", "partial", "baseline", "form"])
def test_schema_and_config_names_are_preserved_only_at_declared_paths(secret):
    config = {"revision": 1, "defaults": {"fallback": "ordinary"}, "rules": [{
        "purpose": "baseline", "match": {"field": {"mode": "partial", "value": "ordinary"},
                                         "carrier": "form"},
        "value": {"generator": "fixed", "value": {secret: "ordinary"}},
    }], "profiles": [{"id": "p", "defaults": {"fallback": "ordinary"}, "rules": []}]}
    data = {"version": 12, "test_values": {"version": 1, "config": config,
                                         "originals": {secret: "ordinary"}}}
    with output_masks.values_scope([secret]):
        saved = json.loads(output_masks.masked_json(data))
    rule = saved["test_values"]["config"]["rules"][0]
    assert rule["value"]["value"] == {output_masks.MARK: "ordinary"}
    assert saved["test_values"]["originals"] == {output_masks.MARK: "ordinary"}
    assert rule["value"]["generator"] == "fixed"
    assert rule["match"]["field"]["mode"] == "partial"
    assert rule["match"]["carrier"] == "form" and rule["purpose"] == "baseline"
    for layer in (saved["test_values"]["config"], saved["test_values"]["config"]["profiles"][0]):
        assert layer["defaults"] == {"fallback": "ordinary"}


@pytest.mark.parametrize("secret", ["1234", "true", "null", "cafe", "baseline", "findings"])
def test_json_literals_and_generated_identifiers_remain_intact(secret):
    unit = cp.unit_key("https://example.test/p", "q", 0, "sqli")
    data = {"version": 12, "checks": ["sqli"], "completed_units": [unit],
            "findings": [{"check_type": "sqli", "source": "scanner", "verified": True,
                          "cvss_score": 1234, "evidence": "x " + secret, "extra": None}],
            "payload_fingerprints": {unit: {"version": 2, "routes": {"baseline": {
                "fingerprints": ["cafe1234" * 8], "complete": True, "truncated": False}}}}}
    with output_masks.values_scope([secret]):
        saved = json.loads(output_masks.masked_json(data))
    assert saved["completed_units"] == [unit]
    assert saved["payload_fingerprints"] == data["payload_fingerprints"]
    finding = saved["findings"][0]
    assert type(finding["cvss_score"]) is int and finding["cvss_score"] == 1234
    assert finding["verified"] is True and finding["extra"] is None
    assert finding["evidence"] == "x " + output_masks.MARK


def test_authority_branch_and_no_secret_bytes_are_unchanged():
    plain = {"version": 12, "findings": [{"evidence": "日本語", "verified": True}], "extra": None}
    assert output_masks.masked_json(plain) == json.dumps(plain, ensure_ascii=False)
    authority = {"version": 12, "findings": [{"evidence": "x 1234", "cvss_score": 1234}],
                 "execution": {"recording_only": False, "digest": "cafe1234" * 8,
                               "revision": 1234, "status": "completed"}}
    expected = deepcopy(authority)
    expected["findings"][0]["evidence"] = "x " + output_masks.MARK
    with output_masks.values_scope(["1234"]):
        assert output_masks.masked_json(authority) == json.dumps(expected, ensure_ascii=False)
