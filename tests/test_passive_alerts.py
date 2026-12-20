"""Alert は既存受動ルールを再利用し、レビュー状態を追記して保持する。"""
import pytest
from wscan.passive_alerts import (
    MAX_HISTORY, custom_rules_from_data, evaluate_envelopes, transition_alert,
)


def envelope(*, headers=None, body="", content_type="text/html", capture_id="capture-1", url="https://example.test/path"):
    return {
        "schema_version": "1.0", "capture_id": capture_id, "captured_at_iso": "2026-12-20T00:00:00Z",
        "protocol_supported": True, "scope": {"allowed": True},
        "capture_status": {"state": "captured"},
        "http": {"url": url, "status": 200, "method": "GET",
                 "response_headers": {"content-type": content_type, **(headers or {})},
                 "response_content_type": content_type, "response_body_preview": body},
    }


def test_non_html_guard_and_existing_info_disclosure_rule():
    non_html = envelope(headers={"server": "example"}, content_type="application/json", body="Traceback (most recent call last)")
    non_html_alerts = evaluate_envelopes([non_html])["alerts"]
    assert not any(a["check_id"] == "security_headers" for a in non_html_alerts)
    assert not any(a["rule_id"] == "info_error_pattern" for a in non_html_alerts)
    html = envelope(body="Traceback (most recent call last): database failure")
    alerts = evaluate_envelopes([html])["alerts"]
    assert any(a["check_id"] == "info_disclosure" and any(r["id"] == "WSTG-INFO-05" for r in a["references"]) for a in alerts)


def test_safe_url_and_capture_metadata_do_not_expose_secrets():
    item = envelope(headers={"content-security-policy": "unsafe-inline"},
                    url="//user:URL_PASSWORD@example.test/a;token=PATH_SECRET?token=QUERY_SECRET",
                    capture_id="CAPTURE_SECRET", body="")
    item["captured_at_iso"] = "token=TIMESTAMP_SECRET"
    result = str(evaluate_envelopes([item])["alerts"])
    for secret in ("URL_PASSWORD", "PATH_SECRET", "QUERY_SECRET", "CAPTURE_SECRET", "TIMESTAMP_SECRET"):
        assert secret not in result


def test_capture_ids_are_idempotent_across_re_evaluation():
    first = evaluate_envelopes([envelope()])["alerts"]
    second = evaluate_envelopes([envelope()], existing_alerts=first)["alerts"]
    third = evaluate_envelopes([envelope()], existing_alerts=second)["alerts"]
    alert_id = first[0]["alert_id"]
    captures = [next(a for a in rows if a["alert_id"] == alert_id)["evidence"]["capture_ids"] for rows in (first, second, third)]
    assert captures[0] == captures[1] == captures[2]
    assert not next(a for a in third if a["alert_id"] == alert_id)["evidence"]["capture_ids_truncated"]


def test_custom_rule_caps_selector_language_defaults_and_namespace():
    rows = [{"rule_id": f"custom-{i}", "version": "1", "selector": "http.response_headers",
             "operator": "present", "value": ""} for i in range(101)]
    accepted, diag = custom_rules_from_data(rows)
    assert len(accepted) == 100
    assert accepted[0].severity == "info"
    assert diag["truncated"] is True
    attacks = [
        {"rule_id": "passive.attack", "version": "1", "selector": "http.status", "operator": "present"},
        {"rule_id": "custom-regex", "version": "1", "selector": "http.status", "operator": "regex", "value": ".*"},
        {"rule_id": "custom-eval", "version": "1", "selector": "__import__", "operator": "contains", "value": "os"},
    ]
    assert custom_rules_from_data(attacks)[0] == []
    for selector in ("http.response_headers.set-cookie", "http.response_headers.cookie"):
        rejected = {"rule_id": "custom-secret", "version": "1", "selector": selector, "operator": "contains", "value": "secret"}
        assert custom_rules_from_data([rejected])[0] == []
    aggregate_oracle = {"rule_id": "custom-oracle", "version": "1", "selector": "http.response_headers", "operator": "contains", "value": "secret"}
    assert custom_rules_from_data([aggregate_oracle])[0] == []
    for field in ("rule_id", "version"):
        assert custom_rules_from_data([{"rule_id": "custom", "version": "1", "selector": "http.status", "operator": "present", "value": "", field: "   "}])[0] == []


def test_limits_are_validated_outer_loop_stops_and_truncation_is_exact():
    rule = {"rule_id": "custom-hit", "version": "1", "selector": "http.status", "operator": "equals", "value": "200"}
    with pytest.raises(ValueError):
        evaluate_envelopes([envelope()], [rule], max_evaluations=0)
    capped = evaluate_envelopes([envelope(), envelope(capture_id="two")], [rule], max_evaluations=1)
    assert capped["limits"]["evaluations"] == 1
    assert capped["limits"]["evaluation_truncated"] is True
    exact = evaluate_envelopes([envelope(headers={"strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'self'", "x-content-type-options": "nosniff", "referrer-policy": "strict-origin", "permissions-policy": "camera=()", "cross-origin-opener-policy": "same-origin"})], [], max_evaluations=1)
    assert exact["limits"]["evaluation_truncated"] is False
    assert evaluate_envelopes([envelope(body="x" * 9000)], [dict(rule, selector="http.response_body_preview")])["limits"]["body_too_long"] == 1


def test_aggregation_is_namespaced_and_keeps_capture_ids_bounded(monkeypatch):
    from wscan import passive_alerts
    monkeypatch.setattr(passive_alerts, "MAX_CAPTURE_IDS", 2)
    custom = {"rule_id": "custom-header", "version": "1", "selector": "http.response_headers.content-security-policy", "operator": "missing", "value": ""}
    result = evaluate_envelopes([envelope(), envelope(capture_id="two"), envelope(capture_id="three")], [custom])
    alerts = result["alerts"]
    std = next(a for a in alerts if a["rule_source"] == "passive")
    usr = next(a for a in alerts if a["rule_source"] == "custom")
    assert std["alert_id"] != usr["alert_id"]
    assert len(std["evidence"]["capture_ids"]) <= 2


def test_alert_limit_is_visible(monkeypatch):
    from wscan import passive_alerts
    monkeypatch.setattr(passive_alerts, "MAX_ALERTS", 1)
    rule = {"rule_id": "custom-hit", "version": "1", "selector": "http.status", "operator": "equals", "value": "200"}
    result = evaluate_envelopes([envelope(url="https://one.test"), envelope(url="https://two.test")], [rule])
    assert len(result["alerts"]) == 1
    assert result["limits"]["alert_truncated"] is True


def test_transitions_deep_copy_history_and_false_positive_flag():
    alert = evaluate_envelopes([envelope()])["alerts"][0]
    suppressed = transition_alert(alert, "suppressed", actor="reviewer", reason="Accepted exception", timestamp="now")
    held = transition_alert(suppressed, "on_hold", actor="reviewer", reason="Need owner", timestamp="later")
    assert len(alert["history"]) == 0
    assert len(held["history"]) == 2
    fp = transition_alert(alert, "false_positive", actor="reviewer", reason="Safe twin confirms", timestamp="now")
    assert fp["advisor_flags"] == ["false_positive"]
    assert fp["finding"] is None
    for args in ({"actor": 3}, {"reason": None}, {"timestamp": ""}):
        values = {"actor": "reviewer", "reason": "because", "timestamp": "now"}
        values.update(args)
        with pytest.raises(ValueError):
            transition_alert(alert, "recheck", **values)
    full = dict(alert, history=[{}] * MAX_HISTORY)
    with pytest.raises(ValueError):
        transition_alert(full, "recheck", actor="r", reason="r", timestamp="t")


def test_re_evaluation_preserves_review_state_and_history():
    original = evaluate_envelopes([envelope()])["alerts"]
    reviewed = [transition_alert(original[0], "on_hold", actor="reviewer", reason="awaiting review", timestamp="now")]
    updated = evaluate_envelopes([envelope(capture_id="new")], existing_alerts=reviewed)["alerts"]
    matching = next(a for a in updated if a["alert_id"] == reviewed[0]["alert_id"])
    assert matching["status"] == "on_hold"
    assert matching["history"] == reviewed[0]["history"]


def test_existing_alerts_and_transitions_never_create_findings():
    existing = dict(evaluate_envelopes([envelope()])["alerts"][0], finding={"check_type": "xss"})
    loaded = evaluate_envelopes([], existing_alerts=[existing])["alerts"][0]
    assert loaded["finding"] is None
    updated = transition_alert(existing, "suppressed", actor="reviewer", reason="known safe", timestamp="now")
    assert updated["finding"] is None
