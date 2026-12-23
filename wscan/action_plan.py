"""Remediation action plan exporter.

Turns findings into ticket-friendly remediation artifacts.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import output_masks
from .remediation import _get_static
from .scanners.base import Finding


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


_EVIDENCE_KEYS = ("evidence", "reproduction_steps")


def _redact_plan(value, key=""):
    """出力用に、設定済み資格情報の値を証跡フィールドと URL から伏せた複製を返す（識別子・title は不変）。"""
    from . import url_scope
    if key in _EVIDENCE_KEYS:
        return url_scope.redact_leaves(value, key)
    if isinstance(value, dict):
        return {k: _redact_plan(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_plan(v, key) for v in value]
    if isinstance(value, str) and key.lower().endswith("url"):
        return url_scope.redact_url_values(value)
    return value


def write_action_plan(findings: list[Finding], output_dir: Path) -> dict:
    plan = _redact_plan(build_action_plan(findings))
    tasks = plan["tasks"]
    review_items = plan["review_items"]

    json_path = output_dir / "remediation_tasks.json"
    md_path = output_dir / "remediation_plan.md"

    json_path.write_text(
        output_masks.mask(json.dumps(plan, ensure_ascii=False, indent=2)),
        encoding="utf-8",
    )
    md_path.write_text(output_masks.mask(_build_markdown(tasks, review_items)), encoding="utf-8")

    return {
        "json": str(json_path),
        "markdown": str(md_path),
        "count": len(tasks),
        "review_count": len(review_items),
    }


def build_action_plan(findings: list[Finding]) -> dict:
    sorted_findings = _sort_findings(findings)
    actionable = [f for f in sorted_findings if _is_actionable(f)]
    review_only = [f for f in sorted_findings if not _is_actionable(f)]
    task_groups = _group_actionable_findings(actionable)
    tasks = [
        _task_from_finding(group[0], i + 1, related=group[1:])
        for i, group in enumerate(task_groups)
    ]
    review_groups = _group_actionable_findings(review_only)
    review_items = [
        _review_item_from_finding(group[0], i + 1, related=group[1:])
        for i, group in enumerate(review_groups)
    ]
    return {"tasks": tasks, "review_items": review_items}


def _is_actionable(f: Finding) -> bool:
    if f.verified is False:
        return False
    if f.confidence == "tentative":
        return False
    return True


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            _SEVERITY_RANK.get(f.severity, 99),
            0 if f.confidence == "confirmed" else 1 if f.confidence == "likely" else 2,
            f.url,
            f.field_name,
        ),
    )


def _group_actionable_findings(findings: list[Finding]) -> list[list[Finding]]:
    groups: dict[tuple, list[Finding]] = {}
    for finding in findings:
        groups.setdefault(_group_key(finding), []).append(finding)
    return list(groups.values())


def _group_key(f: Finding) -> tuple:
    details = f.evidence_details or {}
    if f.evidence_type == "sqli_auth_bypass":
        return (
            f.check_type,
            f.evidence_type,
            details.get("original_url", f.url),
            details.get("post_login_url", ""),
        )
    return (
        f.check_type,
        f.field_name,
        f.evidence_type,
        details.get("context", ""),
        details.get("sink", ""),
    )


def _task_from_finding(f: Finding, idx: int, related: list[Finding] | None = None) -> dict:
    related = related or []
    title = _task_title(f, related)
    url = _task_url(f)
    field_name = _task_field_name(f, related)
    priority = _priority_for(f)
    return {
        "id": f"WS-{idx:03d}",
        "title": title,
        "priority": priority,
        "severity": f.severity,
        "confidence": f.confidence,
        "verified": f.verified,
        # boolean だけでは未再検証(assumed)と再現失敗を区別できないため state も出力する。
        # assumed は修正前に手動確証が必要な旨を needs_confirmation で明示する。
        "verification_state": getattr(f, "verification_state", ""),
        # group 内のどれか 1 経路でも assumed（未再検証）なら確認要。代表 f だけでなく
        # related も見る（reproduced が代表に来て assumed の同 group 経路を見落とさない）。
        "needs_confirmation": any(
            getattr(x, "verification_state", "") == "assumed" for x in [f, *related]
        ),
        "check_type": f.check_type,
        "url": url,
        "field_name": field_name,
        "evidence_type": f.evidence_type,
        "evidence": f.evidence,
        "payload": f.payload,
        "reproduction_steps": f.reproduction_steps,
        "related_findings": [_related_finding_dict(r) for r in related],
        "recommended_fix": _get_static(f.check_type),
        "acceptance_criteria": _acceptance_criteria(f),
    }


def _task_title(f: Finding, related: list[Finding]) -> str:
    if f.evidence_type == "sqli_auth_bypass":
        return f"[{f.severity.upper()}] Fix SQLi authentication bypass on login form"
    return f"[{f.severity.upper()}] Fix {f.check_type} on {f.field_name}"


def _task_url(f: Finding) -> str:
    if f.evidence_type == "sqli_auth_bypass":
        return (f.evidence_details or {}).get("original_url", f.url)
    return f.url


def _task_field_name(f: Finding, related: list[Finding]) -> str:
    if f.evidence_type == "sqli_auth_bypass":
        names = sorted({f.field_name, *(r.field_name for r in related)})
        return ", ".join(names)
    return f.field_name


def _related_finding_dict(f: Finding) -> dict:
    return {
        "severity": f.severity,
        "confidence": f.confidence,
        "verified": f.verified,
        "verification_state": getattr(f, "verification_state", ""),
        "url": f.url,
        "field_name": f.field_name,
        "evidence_type": f.evidence_type,
        "evidence": f.evidence,
    }


def _review_item_from_finding(f: Finding, idx: int, related: list[Finding] | None = None) -> dict:
    related = related or []
    return {
        "id": f"WR-{idx:03d}",
        "title": f"Review {f.check_type} signal on {f.field_name}",
        "severity": f.severity,
        "confidence": f.confidence,
        "verified": f.verified,
        "verification_state": getattr(f, "verification_state", ""),
        # group（代表 f + related）に含まれる全 state。unreproduced と skipped が同 group に
        # まとまると代表の 1 つだけでは「片方の経路が検証未実行」と分からないため集約する。
        "verification_states": sorted({
            getattr(x, "verification_state", "") or "unknown" for x in [f, *related]
        }),
        "check_type": f.check_type,
        "url": f.url,
        "field_name": f.field_name,
        "evidence_type": f.evidence_type,
        "evidence": f.evidence,
        "related_signals": [_related_finding_dict(r) for r in related],
        "reason": "Not promoted to a remediation task because the finding is unverified or tentative.",
        "next_steps": [
            "Manually replay the captured payload and request context.",
            "Promote to a remediation task only if execution or exploitability is confirmed.",
        ],
    }


def _priority_for(f: Finding) -> str:
    if f.severity == "critical":
        return "P0" if f.confidence == "confirmed" else "P1"
    if f.severity == "high":
        return "P1"
    if f.severity == "medium":
        return "P2"
    return "P3"


def _acceptance_criteria(f: Finding) -> list[str]:
    criteria = [
        "The captured reproduction steps no longer trigger the finding.",
        "The affected endpoint has regression coverage for this input path.",
        "The remediation does not break expected valid input behavior.",
    ]
    if f.check_type in {"xss", "dom_xss", "stored_xss"}:
        criteria.append("User-controlled output is contextually encoded or safely sanitized.")
    elif f.check_type.startswith("sqli") or f.check_type == "nosql":
        criteria.append("Database access uses parameter binding or a safe ORM query API.")
    elif f.check_type in {
        "privesc",
        "privesc_unauth",
        "privesc_vertical",
        "privesc_horizontal",
        "privesc_param_idor",
        "privesc_cross_acct",
        "privesc_action",
        "privesc_bypass",
    }:
        criteria.append("Authorization checks are enforced server-side for the affected resource.")
    return criteria


def _build_markdown(tasks: list[dict], review_items: list[dict]) -> str:
    lines = [
        "# WScan Remediation Plan",
        "",
        f"Total tasks: {len(tasks)}",
        f"Review-only signals: {len(review_items)}",
        "",
    ]
    for task in tasks:
        lines.extend([
            f"## {task['id']} {task['title']}",
            "",
            f"- Priority: {task['priority']}",
            f"- Severity: {task['severity']}",
            f"- Confidence: {task['confidence']}",
            f"- Verification: {task['verification_state'] or 'reproduced/assumed'}"
            + ("（要手動確認：修正前に再現を確認）" if task["needs_confirmation"] else ""),
            f"- URL: `{task['url']}`",
            f"- Field: `{task['field_name']}`",
            f"- Evidence type: `{task['evidence_type']}`",
            f"- Related findings: {len(task['related_findings'])}",
            "",
            "Evidence:",
            "",
            f"> {task['evidence']}",
            "",
            "Reproduction:",
        ])
        for step in task["reproduction_steps"]:
            lines.append(f"- {step}")
        lines.extend(["", "Acceptance criteria:"])
        for criterion in task["acceptance_criteria"]:
            lines.append(f"- [ ] {criterion}")
        if task["related_findings"]:
            lines.extend(["", "Related findings:"])
            for related in task["related_findings"]:
                lines.append(
                    f"- `{related['url']}` field `{related['field_name']}` "
                    f"({related['evidence_type']}, {related['confidence']})"
                )
        lines.extend(["", "Recommended fix:", "", task["recommended_fix"], ""])
    if review_items:
        lines.extend(["", "# Review-only Signals", ""])
        for item in review_items:
            lines.extend([
                f"## {item['id']} {item['title']}",
                "",
                f"- Severity: {item['severity']}",
                f"- Confidence: {item['confidence']}",
                f"- Verified: {item['verified']}",
                # unreproduced（再現失敗）と skipped（検証未実行）は verified=False で潰れるため
                # operator の判断が変わる state を明示する。group 内に複数 state があれば全て出す
                # （代表 1 つだと片方の経路の検証状況を見落とす）。
                f"- Verification: {', '.join(item.get('verification_states') or [item['verification_state'] or 'unknown'])}",
                f"- URL: `{item['url']}`",
                f"- Field: `{item['field_name']}`",
                f"- Evidence type: `{item['evidence_type']}`",
                f"- Related signals: {len(item['related_signals'])}",
                "",
                "Evidence:",
                "",
                f"> {item['evidence']}",
                "",
                "Next steps:",
            ])
            for step in item["next_steps"]:
                lines.append(f"- {step}")
            lines.append("")
    return "\n".join(lines)
