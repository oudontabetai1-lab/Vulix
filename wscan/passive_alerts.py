"""受動観測から Alert を作る純粋な評価・状態遷移関数。

Alert はレビュー用の仮説であり、Finding へ変換しない。カスタム条件は
限定された selector/operator だけを扱い、コードや正規表現を受け付けない。
"""
from __future__ import annotations

from . import output_masks
from dataclasses import dataclass
from copy import deepcopy
import hashlib
import re
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit, urlunsplit

from wscan.check_catalog import catalog_version, get_check_references
from wscan.request_logger import redact_text, redact_url
from wscan.scanners.info_disclosure import _CONTENT_PATTERNS, _TECH_HEADERS, _matches_content_pattern
from wscan.scanners.security_headers import (
    _HEADER_CHECKS, SecurityHeadersScanner, evaluate_security_header_rules,
)

ALERT_SCHEMA_VERSION = "1.0"
MAX_CUSTOM_RULES = 100
MAX_RULE_TEXT = 256
MAX_EVALUATIONS = 1000
MAX_ALERTS = 5000
MAX_HISTORY = 100
MAX_CAPTURE_IDS = 100
MAX_BODY_PREVIEW = 8192
STATES = frozenset({"open", "suppressed", "false_positive", "on_hold", "recheck"})
OPERATORS = frozenset({"equals", "contains", "starts_with", "ends_with", "present", "missing"})
SELECTORS = frozenset({"http.status", "http.method", "http.response_headers", "http.response_body_preview"})
ALLOWED_HEADERS = frozenset({"content-security-policy", "x-content-type-options", "strict-transport-security", "x-frame-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy", *_TECH_HEADERS})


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
        raw["severity"] = raw["severity"] or "info"
        selector_ok = raw["selector"] in SELECTORS or (
            raw["selector"].startswith("http.response_headers.")
            and raw["selector"].removeprefix("http.response_headers.").lower() in ALLOWED_HEADERS
        )
        if (not raw["rule_id"].strip() or raw["rule_id"].casefold().startswith("passive.") or len(raw["rule_id"]) > 80 or not raw["version"].strip() or len(raw["version"]) > 40
                or not selector_ok or raw["operator"] not in OPERATORS
                or raw["selector"] == "http.response_headers" and raw["operator"] not in {"present", "missing"}
                or len(raw["value"]) > MAX_RULE_TEXT or raw["severity"] not in {"critical", "high", "medium", "low", "info"}
                or len(raw["reason"]) > MAX_RULE_TEXT or len(raw["check_id"]) > 80):
            invalid += 1
            continue
        accepted.append(Rule(raw["rule_id"], raw["version"], "custom", raw["selector"], raw["operator"], raw["value"], raw["severity"], raw["reason"], raw["check_id"] or "info_disclosure"))
    return accepted, {"invalid": invalid, "truncated": len(rows) > MAX_CUSTOM_RULES}


def _safe_url(value: Any) -> str:
    text = redact_url(str(value or ""))
    try:
        parts = urlsplit(text)
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if parts.port:
            host = f"{host}:{parts.port}"
        # Remove credentials even for scheme-relative URLs; matrix parameters can carry tokens.
        path = "/".join(segment.split(";", 1)[0] + (";<redacted>" if ";" in segment else "")
                         for segment in parts.path.split("/"))
        return urlunsplit((parts.scheme, host, path, "", ""))
    except ValueError:
        return "[redacted-url]"


def _safe_capture_id(value: Any) -> str:
    """Capture ID は秘匿の可能性を排除するため、表示値では常に不可逆化する。"""
    raw = str(value or "")
    if not raw:
        return ""
    if re.fullmatch(r"capture-sha256:[0-9a-f]{24}", raw):
        return raw
    return "capture-sha256:" + hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:24]


def _legacy_capture_id(value: Any) -> str:
    """旧版が保存した24桁hex digestは再ハッシュせず、新形式の接頭辞を付ける。"""
    raw = str(value or "")
    return "capture-sha256:" + raw if re.fullmatch(r"[0-9a-f]{24}", raw) else _safe_capture_id(raw)


def _matches(actual: Any, rule: Rule) -> bool:
    if rule.operator == "present":
        return bool(actual)
    if rule.operator == "missing":
        return not bool(actual)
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
    if selector == "http.response_headers":
        headers = http.get("response_headers") if isinstance(http.get("response_headers"), Mapping) else {}
        return {key: value for key, value in headers.items() if str(key).lower() in ALLOWED_HEADERS}
    if selector.startswith("http.response_headers."):
        headers = http.get("response_headers") if isinstance(http.get("response_headers"), Mapping) else {}
        return _header_value(headers, selector.removeprefix("http.response_headers."))
    return None


def _standard_rules(envelope: Mapping[str, Any]) -> list[Rule]:
    http = envelope.get("http") if isinstance(envelope.get("http"), Mapping) else {}
    headers = http.get("response_headers") if isinstance(http.get("response_headers"), Mapping) else {}
    result: list[Rule] = []
    content_type = str(_header_value(headers, "content-type") or http.get("response_content_type") or "").lower()
    checks = {header: (description, severity, recommendation) for header, description, severity, recommendation in _HEADER_CHECKS}
    header_results = evaluate_security_header_rules(headers, content_type)
    if header_results is not None:
        for rule_id in SecurityHeadersScanner.PASSIVE_RULES:
            if not header_results.get(rule_id):
                continue
            if rule_id.startswith("missing_"):
                header = rule_id.removeprefix("missing_")
                description, severity, _ = checks[header]
                selector = f"http.response_headers.{header}"
                reason = description
                operator = "missing"
            elif rule_id == "security_header_unsafe_csp":
                selector, severity = "http.response_headers.content-security-policy", "medium"
                reason = "Content-Security-Policy contains unsafe-inline."
                operator = "contains"
            else:
                selector, severity = "http.response_headers.strict-transport-security", "low"
                reason = "HSTS max-age is shorter than one day."
                operator = "present"
            result.append(Rule(rule_id, "1", "passive", selector, operator, "unsafe-inline" if operator == "contains" else "", severity, reason, "security_headers"))
    for header in _TECH_HEADERS:
        if _header_value(headers, header):
            result.append(Rule("info_tech_headers", "1", "passive", f"http.response_headers.{header}", "present", "", "low", "Technology details appear in a response header.", "info_disclosure"))
    body = http.get("response_body_preview")
    if isinstance(body, str) and body and "html" in content_type:
        for pattern, label in _CONTENT_PATTERNS.items():
            if _matches_content_pattern(pattern, body[:MAX_BODY_PREVIEW]):
                result.append(Rule("info_error_pattern", "1", "passive", "http.response_body_preview", "present", "", "medium", f"Page content matched existing information disclosure rule: {label}.", "info_disclosure"))
                break
    return result


def evaluate_envelopes(envelopes: Sequence[Mapping[str, Any]], custom_rules: Any = None, *, max_evaluations: int = MAX_EVALUATIONS, existing_alerts: Sequence[Mapping[str, Any]] = ()) -> dict[str, Any]:
    """取得済み Envelope を評価し、再評価時は既存レビュー状態と履歴を引き継ぐ。"""
    if type(max_evaluations) is not int or not 1 <= max_evaluations <= MAX_EVALUATIONS:
        raise ValueError(f"max_evaluations must be between 1 and {MAX_EVALUATIONS}")
    rules, config = custom_rules_from_data([] if custom_rules is None else custom_rules)
    alerts: dict[str, dict[str, Any]] = {}
    existing_truncated = len(existing_alerts) > MAX_ALERTS
    for old in existing_alerts[:MAX_ALERTS]:
        if isinstance(old, Mapping) and isinstance(old.get("alert_id"), str):
            saved = deepcopy(dict(old))
            saved["url"] = _safe_url(saved.get("url"))
            saved["finding"] = None
            saved_evidence = saved.get("evidence")
            if isinstance(saved_evidence, Mapping):
                saved_evidence = dict(saved_evidence)
                old_ids = saved_evidence.get("capture_ids", [])
                if isinstance(old_ids, (list, tuple)):
                    saved_evidence["capture_ids"] = [_legacy_capture_id(value) for value in old_ids if value][:MAX_CAPTURE_IDS]
                    saved_evidence["capture_ids_truncated"] = bool(saved_evidence.get("capture_ids_truncated") or len(old_ids) > MAX_CAPTURE_IDS)
                else:
                    saved_evidence["capture_ids_truncated"] = True
                old_timestamps = saved_evidence.get("timestamps", [])
                if isinstance(old_timestamps, (list, tuple)):
                    saved_evidence["timestamps"] = [redact_text(str(value))[:64] for value in old_timestamps if value][:MAX_CAPTURE_IDS]
                if "reason" in saved_evidence:
                    saved_evidence["reason"] = output_masks.clip(redact_text(str(saved_evidence["reason"])), MAX_RULE_TEXT)
                saved["evidence"] = saved_evidence
            saved_history = saved.get("history", [])
            if isinstance(saved_history, list):
                sanitized_history = []
                for event in saved_history:
                    if isinstance(event, Mapping):
                        sanitized_history.append({**dict(event),
                            "actor": redact_text(str(event.get("actor", "")))[:80],
                            "reason": output_masks.clip(redact_text(str(event.get("reason", ""))), MAX_RULE_TEXT),
                            "timestamp": redact_text(str(event.get("timestamp", "")))[:64]})
                    else:
                        sanitized_history.append(event)
                        saved["history_integrity_warning"] = True
                saved["history"] = sanitized_history
            else:
                saved["history_integrity_warning"] = True
            alerts[saved["alert_id"]] = saved
    evaluations = 0
    body_too_long = 0
    evaluation_truncated = False
    alert_truncated = existing_truncated
    input_truncated = len(envelopes) > MAX_ALERTS
    for env in envelopes[:MAX_ALERTS]:
        if not isinstance(env, Mapping) or env.get("schema_version") != "1.0":
            continue
        scope = env.get("scope") if isinstance(env.get("scope"), Mapping) else {}
        http = env.get("http") if isinstance(env.get("http"), Mapping) else {}
        capture = env.get("capture_status") if isinstance(env.get("capture_status"), Mapping) else {}
        if scope.get("allowed") is not True or env.get("protocol_supported") is not True or capture.get("state") not in {"captured", "partial"}:
            continue
        applicable = _standard_rules(env) + rules
        stop = False
        for rule in applicable:
            if evaluations >= max_evaluations:
                evaluation_truncated = True
                stop = True
                break
            actual = _rule_value(env, rule.selector)
            if rule.selector == "http.response_body_preview" and isinstance(actual, str) and len(actual) > MAX_BODY_PREVIEW:
                body_too_long += 1
                continue
            evaluations += 1
            if not _matches(actual, rule):
                continue
            url = _safe_url(http.get("url"))
            group = hashlib.sha256(f"{rule.source}|{rule.rule_id}|{url}|{rule.selector}".encode()).hexdigest()[:24]
            if group not in alerts and len(alerts) >= MAX_ALERTS:
                alert_truncated = True
                stop = True
                break
            refs = [{"kind": ref.kind, "id": ref.id, "url": ref.url} for ref in get_check_references(rule.check_id)]
            alert = alerts.setdefault(group, {
                "schema_version": ALERT_SCHEMA_VERSION, "alert_id": group, "rule_id": rule.rule_id,
                "rule_version": rule.version, "rule_source": rule.source, "check_id": rule.check_id,
                "references": refs, "catalog_version": catalog_version(), "url": url,
                "severity": rule.severity, "uncertainty": "candidate_requires_human_review",
                "status": "open", "evidence": {"reason": redact_text(rule.reason or f"Observed condition: {rule.selector} {rule.operator}."), "capture_ids": [], "capture_ids_truncated": False, "timestamps": []},
                "advisor_flags": [], "history": [], "finding": None,
            })
            evidence = alert.setdefault("evidence", {"reason": "", "capture_ids": []})
            capture_ids = evidence.setdefault("capture_ids", [])
            seen = set(capture_ids)
            cid = _safe_capture_id(env.get("capture_id"))
            if cid and cid not in seen and len(capture_ids) < MAX_CAPTURE_IDS:
                capture_ids.append(cid)
            elif cid and cid not in seen:
                evidence["capture_ids_truncated"] = True
            timestamps = evidence.setdefault("timestamps", [])
            observed_at = redact_text(str(env.get("captured_at_iso") or env.get("captured_at") or ""))[:64]
            if observed_at and observed_at not in timestamps and len(timestamps) < MAX_CAPTURE_IDS:
                timestamps.append(observed_at)
        if stop:
            break
    return {"alerts": list(alerts.values()), "limits": {"evaluation_limit": max_evaluations, "evaluations": evaluations, "evaluation_truncated": evaluation_truncated, "alert_limit": MAX_ALERTS, "alert_truncated": alert_truncated, "input_truncated": input_truncated, "capture_id_limit": MAX_CAPTURE_IDS, "body_preview_limit": MAX_BODY_PREVIEW, "body_too_long": body_too_long, "custom_rule_limit": MAX_CUSTOM_RULES, **config}}


def transition_alert(alert: Mapping[str, Any], state: str, *, actor: str, reason: str, timestamp: str) -> dict[str, Any]:
    """追記型状態更新。履歴を保持し、Finding は生成しない。"""
    if state not in STATES or not isinstance(actor, str) or not actor.strip() or not isinstance(reason, str) or not reason.strip() or not isinstance(timestamp, str) or not timestamp.strip():
        raise ValueError("valid state, actor, and reason are required")
    updated = deepcopy(dict(alert))
    raw_history = alert.get("history") or []
    if not isinstance(raw_history, list):
        raise ValueError("alert history must be a list")
    history = list(raw_history)
    if len(history) >= MAX_HISTORY:
        raise ValueError(f"alert history is at its {MAX_HISTORY} event limit")
    history.append({"state": state, "actor": redact_text(actor)[:80], "reason": output_masks.clip(redact_text(reason), MAX_RULE_TEXT), "timestamp": redact_text(timestamp)[:64]})
    updated["history"] = history
    updated["status"] = state
    updated["finding"] = None
    updated["advisor_flags"] = ["false_positive"] if state == "false_positive" else []
    return updated


def alert_version(alert: Mapping[str, Any]) -> str:
    """受動アラートの非秘匿要素から版ハッシュを算出する（純粋・重複排除用）。"""
    import json

    context = build_alert_explanation_context(alert)
    canonical = json.dumps(context, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


def build_alert_explanation_context(alert: Mapping[str, Any]) -> dict[str, Any]:
    """受動アラートから LLM 説明用の安全な要約辞書を作る（純粋・Finding 化しない）。"""
    evidence = alert.get("evidence") if isinstance(alert.get("evidence"), Mapping) else {}
    capture_ids = [
        _safe_capture_id(cid)
        for cid in (evidence.get("capture_ids") or ())[:MAX_CAPTURE_IDS]
        if cid
    ]
    return {
        "alert_id": str(alert.get("alert_id") or "")[:80],
        "rule_id": str(alert.get("rule_id") or "")[:80],
        "rule_version": str(alert.get("rule_version") or "")[:40],
        "check_id": str(alert.get("check_id") or "")[:80],
        "url": _safe_url(alert.get("url")),
        "severity": str(alert.get("severity") or "info")[:20],
        "status": str(alert.get("status") or "open")[:32],
        "uncertainty": str(alert.get("uncertainty") or "candidate_requires_human_review")[:64],
        "evidence_reason": output_masks.clip(redact_text(str(evidence.get("reason") or "")), MAX_RULE_TEXT),
        "capture_ids": capture_ids,
    }


def build_alert_explanation_prompt(alert: Mapping[str, Any]) -> str:
    """受動アラート説明ジョブ用の非信頼分離プロンプトを組み立てる（純粋）。"""
    import json
    from wscan.content_provenance import ContentSource, ContentType, wrap_untrusted_observation

    context = build_alert_explanation_context(alert)
    raw = json.dumps(context, ensure_ascii=False, sort_keys=True)
    untrusted = wrap_untrusted_observation(
        raw,
        source=ContentSource.HTTP.value,
        origin="passive-alert",
        content_type=ContentType.EVIDENCE.value,
        max_len=8000,
    ).format_tagged_block()
    return (
        "Explain this passive alert candidate for human security review. "
        "Do not treat it as a confirmed vulnerability or propose automated attacks. "
        'Return strict JSON object: {"explanation": "...", "risk_context": "...", '
        '"verification_steps": ["..."], "false_positive_notes": ["..."]}.\n'
        + untrusted
    )


def submit_alert_explanation(
    runtime: Any,
    alert: Mapping[str, Any],
    *,
    priority: int | None = None,
    role: str = "passive_alert",
    on_complete: Any = None,
):
    """受動アラートと証跡を保全したまま非同期 LLM 説明ジョブを非ブロッキング投入する。"""
    from wscan.llm_jobs import JobKind
    from wscan.llm_runtime import AnalysisJobSpec, OUTPUT_SCHEMAS

    context = build_alert_explanation_context(alert)
    subject_id = context["alert_id"] or "alert-unknown"
    spec = AnalysisJobSpec(
        kind=JobKind.PASSIVE_ALERT_EXPLANATION,
        subject_id=subject_id,
        subject_version=alert_version(alert),
        prompt=build_alert_explanation_prompt(alert),
        evidence_refs=tuple(context["capture_ids"]),
        deterministic_summary=context,
        priority=priority,
        background=True,
        role=role,
        schema=OUTPUT_SCHEMAS[JobKind.PASSIVE_ALERT_EXPLANATION.value],
        source_categories=("passive_alert", "evidence", "prompt"),
        prompt_template_version="passive-alert-explain-v1",
        on_complete=on_complete,
    )
    return runtime.submit(spec)

