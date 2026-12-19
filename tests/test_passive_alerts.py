"""Alert 評価は取得済み Envelope のみを使い、Finding を生成しない。"""
import pytest

from wscan.passive_alerts import custom_rules_from_data, evaluate_envelopes, transition_alert


def envelope(*, secure=False, body="", capture_id="capture-1"):
    headers = {"Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff",
               "Strict-Transport-Security": "max-age=31536000"} if secure else {}
    return {
        "schema_version": "1.0", "capture_id": capture_id, "protocol_supported": True,
        "scope": {"allowed": True}, "capture_status": {"state": "captured"},
        "http": {"url": "https://example.test/path?token=SECRET_QUERY_VALUE", "status": 200,
                 "method": "GET", "response_headers": headers, "response_body_preview": body},
    }


def test_standard_alert_has_catalog_reference_and_secure_twin_is_clean():
    result = evaluate_envelopes([envelope(), envelope(secure=True, capture_id="safe")])
    alerts = result["alerts"]
    assert alerts
    assert all(a["references"] for a in alerts)
    assert any(r["id"] == "WSTG-CONF-07" for a in alerts for r in a["references"])
    assert all(a["uncertainty"] == "candidate_requires_human_review" and a["finding"] is None for a in alerts)
    assert all(a["evidence"]["capture_ids"] == ["capture-1"] for a in alerts)
    assert all("SECRET_QUERY_VALUE" not in str(a) and "?token" not in a["url"] for a in alerts)


def test_custom_rule_matches_without_exposing_secret_and_groups_duplicates():
    rules = [{"rule_id": "custom.secret-marker", "version": "2", "selector": "http.response_body_preview",
              "operator": "contains", "value": "SENTINEL_PRIVATE_VALUE", "severity": "medium",
              "reason": "Sensitive marker appeared", "check_id": "info_disclosure"}]
    result = evaluate_envelopes([envelope(body="SENTINEL_PRIVATE_VALUE"), envelope(body="SENTINEL_PRIVATE_VALUE", capture_id="capture-2")], rules)
    found = [a for a in result["alerts"] if a["rule_id"] == "custom.secret-marker"]
    assert len(found) == 1
    assert found[0]["evidence"]["capture_ids"] == ["capture-1", "capture-2"]
    assert "SENTINEL_PRIVATE_VALUE" not in str(found[0])


def test_custom_rule_language_rejects_code_regex_and_caps_count():
    rows = [{"rule_id": "bad", "version": "1", "selector": "__import__", "operator": "contains", "value": "x"},
            {"rule_id": "regex", "version": "1", "selector": "http.status", "operator": "regex", "value": ".*"}]
    accepted, diag = custom_rules_from_data(rows)
    assert accepted == []
    assert diag["invalid"] == 2
    assert custom_rules_from_data([{"rule_id": str(i), "version": "1", "selector": "http.status", "operator": "present", "value": ""} for i in range(101)])[1]["truncated"]


def test_state_transitions_append_history_and_expose_false_positive_to_advisor():
    alert = evaluate_envelopes([envelope()])["alerts"][0]
    marked = transition_alert(alert, "false_positive", actor="reviewer", reason="Expected policy", timestamp="2026-12-20T00:00:00Z")
    reopened = transition_alert(marked, "recheck", actor="reviewer2", reason="Policy changed", timestamp="2026-12-21T00:00:00Z")
    assert marked["advisor_flags"] == ["false_positive"]
    assert reopened["advisor_flags"] == []
    assert len(reopened["history"]) == 2
    assert alert["history"] == []
    assert reopened["finding"] is None
    with pytest.raises(ValueError):
        transition_alert(alert, "confirmed", actor="reviewer", reason="", timestamp="")


def test_evaluation_limit_is_visible():
    result = evaluate_envelopes([envelope(), envelope(capture_id="second")], max_evaluations=1)
    assert result["limits"]["evaluation_truncated"] is True
    assert result["limits"]["evaluations"] == 1

