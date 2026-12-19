"""受動観測から Alert を作る純粋な評価・状態遷移関数。

Alert はレビュー用の仮説であり、Finding へ変換しない。カスタム条件は
限定された selector/operator だけを扱い、コードや正規表現を受け付けない。
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit, urlunsplit

from wscan.check_catalog import catalog_version, get_check_references
from wscan.request_logger import redact_text, redact_url

ALERT_SCHEMA_VERSION = "1.0"
MAX_CUSTOM_RULES = 100
MAX_RULE_TEXT = 256
MAX_EVALUATIONS = 1000
MAX_ALERTS = 5000
MAX_HISTORY = 100
STATES = frozenset({"open", "suppressed", "false_positive", "on_hold", "recheck"})
OPERATORS = frozenset({"equals", "contains", "starts_with", "ends_with", "present", "missing"})
SELECTORS = frozenset({"http.status", "http.method", "http.response_headers", "http.response_body_preview"})
ALLOWED_HEADERS = frozenset({"content-security-policy", "x-content-type-options", "strict-transport-security", "x-frame-options", "referrer-policy", "server"})


@dataclass(frozen=True)
class Rule:
    rule_id: str
    version: str
    source: str
    selector: str
    operator: str
    value: str
    severity: str = "info"
    reason: str = ""
    check_id: str = "info_disclosure"


def custom_rules_from_data(rows: Any) -> tuple[list[Rule], dict[str, Any]]:
    """安全な JSON 風データだけ受理し、不正値や上限到達を可視化する。"""
    if not isinstance(rows, (list, tuple)):
        return [], {"invalid": 1, "truncated": False}
    accepted: list[Rule] = []
    invalid = 0
    for row in rows[:MAX_CUSTOM_RULES]:
        if not isinstance(row, Mapping):
            invalid += 1
            continue
        raw = {key: row.get(key, "") for key in ("rule_id", "version", "selector", "operator", "value", "severity", "reason", "check_id")}
        if any(not isinstance(raw[k], str) for k in raw):
            invalid += 1
            continue
        selector_ok = raw["selector"] in SELECTORS or (
            raw["selector"].startswith("http.response_headers.")
            and raw["selector"].removeprefix("http.response_headers.").lower() in ALLOWED_HEADERS
        )
        if (not raw["rule_id"] or len(raw["rule_id"]) > 80 or not raw["version"] or len(raw["version"]) > 40
                or not selector_ok or raw["operator"] not in OPERATORS
                or len(raw["value"]) > MAX_RULE_TEXT or raw["severity"] not in {"critical", "high", "medium", "low", "info"}
                or len(raw["reason"]) > MAX_RULE_TEXT or len(raw["check_id"]) > 80):
            invalid += 1
            continue
        accepted.append(Rule(raw["rule_id"], raw["version"], "custom", raw["selector"], raw["operator"], raw["value"], raw["severity"] or "info", raw["reason"], raw["check_id"] or "info_disclosure"))
    return accepted, {"invalid": invalid, "truncated": len(rows) > MAX_CUSTOM_RULES}


def _safe_url(value: Any) -> str:
    text = redact_url(str(value or ""))
    try:
        parts = urlsplit(text)
        return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    except ValueError:
        return "[redacted-url]"


def _matches(actual: Any, rule: Rule) -> bool:
    if rule.operator == "present":
        return actual is not None and actual != ""
    if rule.operator == "missing":
        return actual is None or actual == ""
    if actual is None:
        return False
    left, right = str(actual).lower(), rule.value.lower()
    return {
        "equals": lambda: left == right,
        "contains": lambda: right in left,
        "starts_with": lambda: left.startswith(right),
        "ends_with": lambda: left.endswith(right),
    }.get(rule.operator, lambda: False)()


def _header_value(headers: Mapping[str, Any], key: str) -> Any:
    return next((v for k, v in headers.items() if str(k).lower() == key.lower()), None)


def _rule_value(envelope: Mapping[str, Any], selector: str) -> Any:
    http = envelope.get("http") if isinstance(envelope.get("http"), Mapping) else {}
    if selector == "http.status":
        return http.get("status")
    if selector == "http.method":
        return http.get("method")
    if selector == "http.response_body_preview":
        return http.get("response_body_preview")
    if selector.startswith("http.response_headers."):
        headers = http.get("response_headers") if isinstance(http.get("response_headers"), Mapping) else {}
        return _header_value(headers, selector.removeprefix("http.response_headers."))
    return None


def _standard_rules(envelope: Mapping[str, Any]) -> list[Rule]:
    http = envelope.get("http") if isinstance(envelope.get("http"), Mapping) else {}
    headers = http.get("response_headers") if isinstance(http.get("response_headers"), Mapping) else {}
    result: list[Rule] = []
    # Header omission is a review candidate only; CSP depends on application policy.
    for header in ("content-security-policy", "x-content-type-options", "strict-transport-security"):
        if not _header_value(headers, header):
            result.append(Rule(f"passive.header_missing.{header}", "1", "passive", f"http.response_headers.{header}", "missing", "", "low", f"Observed response omitted {header}.", "security_headers"))
    body = http.get("response_body_preview")
    if isinstance(body, str):
        for token in ("stack trace", "traceback", "exception at "):
            if token in body.lower():
                result.append(Rule("passive.error_detail", "1", "passive", "http.response_body_preview", "contains", token, "low", "Response preview resembles diagnostic error output.", "info_disclosure"))
    return result


def evaluate_envelopes(envelopes: Sequence[Mapping[str, Any]], custom_rules: Any = None, *, max_evaluations: int = MAX_EVALUATIONS) -> dict[str, Any]:
    """取得済み Envelope を評価し、安定 ID で重複をまとめた Alert を返す。"""
    rules, config = custom_rules_from_data(custom_rules or [])
    alerts: dict[str, dict[str, Any]] = {}
    evaluations = 0
    for env in envelopes[:MAX_ALERTS]:
        if not isinstance(env, Mapping) or env.get("schema_version") != "1.0":
            continue
        scope = env.get("scope") if isinstance(env.get("scope"), Mapping) else {}
        http = env.get("http") if isinstance(env.get("http"), Mapping) else {}
        capture = env.get("capture_status") if isinstance(env.get("capture_status"), Mapping) else {}
        if scope.get("allowed") is not True or env.get("protocol_supported") is not True or capture.get("state") not in {"captured", "partial"}:
            continue
        applicable = _standard_rules(env) + rules
        for rule in applicable:
            if evaluations >= max_evaluations:
                break
            evaluations += 1
            actual = _rule_value(env, rule.selector)
            if not _matches(actual, rule):
                continue
            url = _safe_url(http.get("url"))
            group = hashlib.sha256(f"{rule.rule_id}|{url}|{rule.selector}".encode()).hexdigest()[:24]
            refs = [{"kind": ref.kind, "id": ref.id, "url": ref.url} for ref in get_check_references(rule.check_id)]
            if rule.rule_id.startswith("passive.header_missing."):
                refs.append({"kind": "OWASP", "id": "WSTG-CONF-07", "url": "https://owasp.org/www-project-web-security-testing-guide/latest/02-Configuration_and_Deployment_Management/02-Test_HTTP_Security_Headers/"})
            alert = alerts.setdefault(group, {
                "schema_version": ALERT_SCHEMA_VERSION, "alert_id": group, "rule_id": rule.rule_id,
                "rule_version": rule.version, "rule_source": rule.source, "check_id": rule.check_id,
                "references": refs, "catalog_version": catalog_version(), "url": url,
                "severity": rule.severity, "uncertainty": "candidate_requires_human_review",
                "status": "open", "evidence": {"reason": redact_text(rule.reason or f"Observed condition: {rule.selector} {rule.operator}."), "capture_ids": []},
                "advisor_flags": [], "history": [], "finding": None,
            })
            cid = str(env.get("capture_id") or "")
            if cid and cid not in alert["evidence"]["capture_ids"]:
                alert["evidence"]["capture_ids"].append(cid)
    return {"alerts": list(alerts.values()), "limits": {"evaluation_limit": max_evaluations, "evaluations": evaluations, "evaluation_truncated": evaluations >= max_evaluations, "alert_limit": MAX_ALERTS, "input_truncated": len(envelopes) > MAX_ALERTS, "custom_rule_limit": MAX_CUSTOM_RULES, **config}}


def transition_alert(alert: Mapping[str, Any], state: str, *, actor: str, reason: str, timestamp: str) -> dict[str, Any]:
    """追記型状態更新。履歴を保持し、Finding は生成しない。"""
    if state not in STATES or not actor or not reason:
        raise ValueError("valid state, actor, and reason are required")
    updated = dict(alert)
    history = list(alert.get("history") or [])
    history.append({"state": state, "actor": redact_text(actor)[:80], "reason": redact_text(reason)[:MAX_RULE_TEXT], "timestamp": str(timestamp)[:64]})
    updated["history"] = history[-MAX_HISTORY:]
    updated["status"] = state
    updated["advisor_flags"] = ["false_positive"] if state == "false_positive" else []
    return updated

