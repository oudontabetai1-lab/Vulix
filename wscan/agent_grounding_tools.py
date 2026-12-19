"""Deterministic, side-effect-free grounding tools for the Agent layer.

The functions in this module only inspect caller-provided data.  They never
make network requests or execute supplied source code.  They are registered
only on the Agent controller (``features.agent_grounding_tools``); normal scan
paths never use them.
"""
from __future__ import annotations

import asyncio
import dataclasses
import inspect
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Mapping, Optional

from .cms_detect import detect_cms
from .component_intel import evaluate_eol, match_cycle, parse_components_from_headers
from .context_mutator import mutate as mutate_context
from .equivalence_probe import (
    ProbeSet,
    evaluate as evaluate_probe,
    html_attr_probe_set,
    js_string_probe_set,
    sql_probe_set,
)
from .js_analysis import JsRisk, analyze_js
from .payload_mutator import mutation_payloads
from .runtime_scope_guard import ScopePolicy, evaluate_scope
from .runtime_scope_sentinel import RuntimeScopeSentinel
from .waf_bypass import crlf_bypass_variants, upload_bypass_probes
from .request_logger import redact_text, redact_url
from .content_provenance import (
    ContentSource,
    ContentType,
    ProvenanceEnvelope,
    wrap_untrusted_observation,
)

ToolStatus = Literal[
    "matched",
    "confirmed",
    "no_match",
    "unsupported",
    "denied",
    "timeout",
    "evidence_missing",
    "error",
]


@dataclass(frozen=True)
class Correlation:
    tool_call_id: str = ""
    work_item_id: str = ""
    probe_attempt_id: str = ""

    def as_dict(self) -> dict[str, str]:
        return {
            "tool_call_id": self.tool_call_id,
            "work_item_id": self.work_item_id,
            "probe_attempt_id": self.probe_attempt_id,
        }


@dataclass
class GroundingResult:
    status: ToolStatus
    value: Any = None
    evidence: list[dict[str, Any]] = field(default_factory=list)
    correlation: Correlation = field(default_factory=Correlation)
    error: str = ""
    hypothesis_preserved: bool = True
    provenance: ProvenanceEnvelope | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "value": _redact(self.value),
            "evidence": _redact(self.evidence),
            "correlation": self.correlation.as_dict(),
            "error": redact_text(self.error) if self.error else "",
            "hypothesis_preserved": self.hypothesis_preserved,
            "provenance": self.provenance.to_dict() if self.provenance else None,
        }


def _redact(value: Any) -> Any:
    if dataclasses.is_dataclass(value):
        return _redact(dataclasses.asdict(value))
    if isinstance(value, dict):
        return {str(k): _redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(v) for v in value]
    if isinstance(value, str):
        if "://" in value:
            return redact_url(redact_text(value))
        return redact_text(value)
    return value


def _correlation(value: Optional[Correlation | Mapping[str, Any]]) -> Correlation:
    if isinstance(value, Correlation):
        return value
    data = value or {}
    return Correlation(
        tool_call_id=str(data.get("tool_call_id", "") or ""),
        work_item_id=str(data.get("work_item_id", "") or ""),
        probe_attempt_id=str(data.get("probe_attempt_id", "") or ""),
    )


def _scope(
    url: str,
    policy: Optional[ScopePolicy | RuntimeScopeSentinel],
    correlation: Correlation,
) -> Optional[GroundingResult]:
    if not url:
        return None
    # A caller that supplies a destination must also supply an explicit policy.
    if policy is None:
        return GroundingResult(
            "denied",
            correlation=correlation,
            error="scope policy is required for URL-bearing tool calls",
        )
    if isinstance(policy, RuntimeScopeSentinel):
        decision = policy.check_request(
            url,
            source_action="agent_tool",
            correlation_id=correlation.tool_call_id,
        )
        allowed = decision.allowed
        reason = decision.reason
    else:
        if not policy.is_configured:
            return GroundingResult(
                "denied",
                correlation=correlation,
                error="scope policy is required for URL-bearing tool calls",
            )
        decision = evaluate_scope(url, policy)
        allowed = decision.allowed
        reason = decision.reason
    if not allowed:
        return GroundingResult(
            "denied",
            correlation=correlation,
            error=reason,
        )
    return None


def confirm_injection(
    probe_set: ProbeSet | None,
    responses: Mapping[str, str] | None,
    *,
    url: str = "",
    scope_policy: ScopePolicy | None = None,
    correlation: Correlation | Mapping[str, Any] | None = None,
) -> GroundingResult:
    """Evaluate an existing deterministic injection oracle without gating findings."""
    corr = _correlation(correlation)
    denied = _scope(url, scope_policy, corr)
    if denied:
        return denied
    if probe_set is None or not isinstance(responses, Mapping):
        return GroundingResult("evidence_missing", correlation=corr)
    verdict = evaluate_probe(probe_set, {str(k): str(v) for k, v in responses.items()})
    status: ToolStatus = "confirmed" if verdict.injectable else "no_match"
    return GroundingResult(
        status,
        value=verdict,
        evidence=[{"matched_probe": verdict.matched_probe, "rationale": verdict.rationale}],
        correlation=corr,
    )


def analyze_js_dataflow(
    source: str,
    *,
    origin: str = "",
    url: str = "",
    scope_policy: ScopePolicy | None = None,
    correlation: Correlation | Mapping[str, Any] | None = None,
    max_source_size: int = 256_000,
) -> GroundingResult:
    """Analyze caller-provided JavaScript source statically, never executing it."""
    corr = _correlation(correlation)
    denied = _scope(url, scope_policy, corr)
    if denied:
        return denied
    if not isinstance(source, str) or not source:
        return GroundingResult("evidence_missing", correlation=corr)
    if len(source) > max_source_size:
        return GroundingResult("unsupported", correlation=corr, error="source exceeds size limit")
    risks = analyze_js(source, origin=origin)
    return GroundingResult(
        "matched" if risks else "no_match",
        value=risks,
        evidence=[_risk_evidence(risk) for risk in risks],
        correlation=corr,
    )


def _risk_evidence(risk: JsRisk) -> dict[str, Any]:
    return {
        "sink": risk.sink,
        "source": risk.source,
        "line": risk.line,
        "tainted": risk.tainted,
        "severity": risk.severity,
        "snippet": risk.snippet,
    }


def get_bypass_variants(
    check_type: str,
    *,
    seeds: list[str] | None = None,
    context: Mapping[str, Any] | None = None,
    surviving: set[str] | None = None,
    marker: str = "wscan-grounding",
    max_count: int = 32,
    max_size: int = 4096,
    url: str = "",
    scope_policy: ScopePolicy | None = None,
    correlation: Correlation | Mapping[str, Any] | None = None,
) -> GroundingResult:
    """Return bounded deterministic mutation candidates."""
    corr = _correlation(correlation)
    denied = _scope(url, scope_policy, corr)
    if denied:
        return denied
    if not isinstance(check_type, str) or not check_type.strip():
        return GroundingResult("unsupported", correlation=corr, error="check_type is required")
    if max_count < 1 or max_size < 1:
        return GroundingResult("unsupported", correlation=corr, error="invalid output limits")
    variants: list[str] = []
    variants.extend(mutation_payloads(check_type, seeds))
    if context is not None:
        variants.extend(
            mutate_context(
                check_type,
                context=dict(context),
                surviving=set(surviving or ()),
                marker=marker,
            )
        )
    if check_type.lower() == "mail_header":
        variants.extend(payload for payload, _ in crlf_bypass_variants("test@example.test", "Bcc: probe@example.test"))
    elif check_type.lower() == "file_upload":
        variants.extend(probe.filename for probe in upload_bypass_probes())
    unique: list[str] = []
    seen: set[str] = set()
    for candidate in variants:
        candidate = str(candidate)
        if not candidate or len(candidate) > max_size or candidate in seen:
            continue
        seen.add(candidate)
        unique.append(candidate)
        if len(unique) >= max_count:
            break
    return GroundingResult(
        "matched" if unique else "no_match",
        value=unique,
        evidence=[{"count": len(unique), "max_count": max_count, "max_size": max_size}],
        correlation=corr,
    )


def fingerprint_tech(
    headers: Mapping[str, Any] | None = None,
    html: str = "",
    *,
    metadata: Mapping[str, Any] | None = None,
    url: str = "",
    scope_policy: ScopePolicy | None = None,
    cycles: Mapping[str, list[dict]] | None = None,
    today: Any = None,
    correlation: Correlation | Mapping[str, Any] | None = None,
) -> GroundingResult:
    """Fingerprint CMS and disclosed components from supplied metadata only."""
    corr = _correlation(correlation)
    denied = _scope(url, scope_policy, corr)
    if denied:
        return denied
    if headers is None and not html and not metadata:
        return GroundingResult("evidence_missing", correlation=corr)
    header_map = dict(headers or {})
    metadata_map = dict(metadata or {})
    cms = detect_cms(html, header_map, url)
    components = parse_components_from_headers(header_map)
    findings = []
    for component in components:
        cycle = match_cycle((cycles or {}).get(component.product, []), component.version)
        findings.append(
            {
                "product": component.product,
                "version": component.version,
                "source": component.source,
                "eol": evaluate_eol(cycle, today=today) if cycle else None,
                "cycle": cycle,
            }
        )
    value = {"cms": cms, "components": findings, "metadata": metadata_map}
    matched = cms.is_known or bool(findings)
    return GroundingResult(
        "matched" if matched else "no_match",
        value=value,
        evidence=[{"cms": cms.name, "component_count": len(findings)}],
        correlation=corr,
    )


ToolCallable = Callable[..., GroundingResult]


class GroundingDispatcher:
    """Typed, bounded dispatcher that converts operational failures to results."""

    def __init__(
        self,
        *,
        scope_policy: ScopePolicy | None = None,
        audit_hook: Optional[Callable[[dict[str, Any]], None]] = None,
        timeout_seconds: float = 3.0,
    ):
        self.scope_policy = scope_policy
        self.audit_hook = audit_hook
        self.timeout_seconds = max(float(timeout_seconds), 0.001)
        self.registry: dict[str, ToolCallable] = {
            "confirm_injection": confirm_injection,
            "analyze_js_dataflow": analyze_js_dataflow,
            "get_bypass_variants": get_bypass_variants,
            "fingerprint_tech": fingerprint_tech,
        }

    def _emit(self, result: GroundingResult, tool_name: str) -> GroundingResult:
        if result.provenance is None:
            result.provenance = wrap_untrusted_observation(
                json.dumps(
                    {"value": _redact(result.value), "evidence": _redact(result.evidence)},
                    ensure_ascii=False,
                    sort_keys=True,
                    default=str,
                ),
                source=ContentSource.TOOL_OUTPUT.value,
                origin=tool_name,
                content_type=ContentType.TOOL_OUTPUT.value,
                correlation_id=result.correlation.tool_call_id,
            )
        if self.audit_hook:
            try:
                self.audit_hook(_redact({**result.to_dict(), "tool_name": tool_name}))
            except Exception:
                pass
        return result

    async def dispatch(self, tool_name: str, *, correlation=None, **kwargs) -> GroundingResult:
        corr = _correlation(correlation)
        if tool_name not in self.registry:
            return self._emit(GroundingResult("unsupported", correlation=corr, error="unknown tool"), tool_name)
        fn = self.registry[tool_name]
        try:
            inspect.signature(fn).bind_partial(**kwargs)
        except (TypeError, ValueError) as exc:
            return self._emit(GroundingResult("unsupported", correlation=corr, error=str(exc)), tool_name)
        kwargs.setdefault("correlation", corr)
        kwargs.setdefault("scope_policy", self.scope_policy)
        try:
            result = await asyncio.wait_for(
                asyncio.to_thread(fn, **kwargs), timeout=self.timeout_seconds
            )
        except asyncio.TimeoutError:
            result = GroundingResult("timeout", correlation=corr)
        except asyncio.CancelledError:
            result = GroundingResult("timeout", correlation=corr, error="cancelled")
        except Exception as exc:
            result = GroundingResult("error", correlation=corr, error=f"{type(exc).__name__}: {exc}")
        return self._emit(result, tool_name)

    def dispatch_sync(self, tool_name: str, *, correlation=None, **kwargs) -> GroundingResult:
        return asyncio.run(self.dispatch(tool_name, correlation=correlation, **kwargs))


_PROBE_SET_BUILDERS = {
    "sql": sql_probe_set,
    "html_attr": html_attr_probe_set,
    "js_string": js_string_probe_set,
}
# probe 文脈から検査種別を決める（LLM の申告した種別は使わない）
_PROBE_CHECK_TYPES = {"sql": "sqli", "html_attr": "xss", "js_string": "xss"}


def _json_object(raw: str) -> dict[str, str] | None:
    """LLM が渡す JSON 文字列を str→str の dict に解釈する（壊れていれば None）。"""
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    return {str(k): str(v) for k, v in data.items()}


def register_grounding_controller_actions(
    controller: Any,
    dispatcher: GroundingDispatcher,
    *,
    on_result: Optional[Callable[[str, dict[str, Any], GroundingResult], None]] = None,
    allowed_tools: Optional[frozenset[str]] = None,
) -> None:
    """browser-use の Controller へ決定論確認ツールを登録する。

    browser-use 0.12 は **kwargs の action を拒否するため、引数は明示する。
    dict 引数は provider の strict schema で弾かれないよう JSON 文字列で受ける。
    ``context`` 等は browser-use の予約引数名なので使わない。
    ``on_result`` は呼び出し引数と結果を受け取る（Finding への注記用）。
    ``allowed_tools`` が指定されたときは、その集合に含まれるツールだけを登録する。
    """

    def _permitted(name: str) -> bool:
        return allowed_tools is None or name in allowed_tools

    async def _run(tool_name: str, args: dict[str, Any], **kwargs) -> str:
        result = await dispatcher.dispatch(tool_name, **kwargs)
        if on_result is not None:
            try:
                on_result(tool_name, args, result)
            except Exception:
                pass
        return json.dumps(result.to_dict(), ensure_ascii=False, default=str)

    def _bad_json(tool_name: str, field_name: str) -> str:
        result = GroundingResult("unsupported", error=f"{field_name} must be a JSON object")
        return json.dumps(dispatcher._emit(result, tool_name).to_dict(), ensure_ascii=False, default=str)

    async def confirm_injection(
        probe_context: str,
        marker_left: str,
        marker_right: str,
        responses_json: str = "",
        url: str = "",
        field_name: str = "",
    ) -> str:
        probe_context = str(probe_context).strip().lower()
        args = {
            "url": url,
            "check_type": _PROBE_CHECK_TYPES.get(probe_context, ""),
            "field_name": str(field_name).strip(),
        }
        builder = _PROBE_SET_BUILDERS.get(probe_context)
        left, right = str(marker_left).strip(), str(marker_right).strip()
        if builder is None or not (left.isalnum() and right.isalnum()):
            result = GroundingResult(
                "unsupported",
                error="probe_context must be sql|html_attr|js_string and markers alphanumeric",
            )
            return json.dumps(dispatcher._emit(result, "confirm_injection").to_dict(), ensure_ascii=False, default=str)
        probe_set = builder((left, right, left + right))
        responses = _json_object(responses_json)
        if responses is None:
            return _bad_json("confirm_injection", "responses_json")
        if not responses:
            # 送信する probe 値を返す（未判定。仮説は破棄しない）
            result = GroundingResult(
                "evidence_missing",
                value={"probes": {p.name: p.value for p in probe_set.probes}},
                error="submit each probe value and call again with responses_json",
            )
            return json.dumps(dispatcher._emit(result, "confirm_injection").to_dict(), ensure_ascii=False, default=str)
        return await _run(
            "confirm_injection", args, probe_set=probe_set, responses=responses, url=url,
        )

    async def analyze_js_dataflow(source: str, url: str = "") -> str:
        return await _run(
            "analyze_js_dataflow", {"url": url}, source=source, origin=url, url=url,
        )

    async def get_bypass_variants(
        check_type: str, seeds: list[str] | None = None, url: str = "",
    ) -> str:
        return await _run(
            "get_bypass_variants", {"url": url, "check_type": check_type},
            check_type=check_type, seeds=list(seeds or []) or None, url=url,
        )

    async def fingerprint_tech(headers_json: str = "", html: str = "", url: str = "") -> str:
        headers = _json_object(headers_json)
        if headers is None:
            return _bad_json("fingerprint_tech", "headers_json")
        return await _run(
            "fingerprint_tech", {"url": url},
            headers=headers or None, html=html, url=url,
        )

    if _permitted("confirm_injection"):
        controller.action(
            "Deterministically confirm a SQL/HTML-attribute/JS-string injection hypothesis. "
            "Call first with only probe_context, marker_left and marker_right (short alphanumeric strings) "
            "to receive probe values; submit each probe value to the field yourself, then call again "
            "with responses_json = JSON object {probe_name: response body}. "
            "probe_context: sql | html_attr | js_string. url and field_name identify the tested input."
        )(confirm_injection)

    if _permitted("analyze_js_dataflow"):
        controller.action(
            "Statically analyze JavaScript source text you already read for source-to-sink flows "
            "(the code is never executed). url is where the script was loaded from."
        )(analyze_js_dataflow)

    if _permitted("get_bypass_variants"):
        controller.action(
            "Generate bounded deterministic bypass variants for a check type "
            "(e.g. sqli, xss, os, path_traversal). seeds are payloads that were filtered."
        )(get_bypass_variants)

    if _permitted("fingerprint_tech"):
        controller.action(
            "Fingerprint CMS and disclosed component versions from response headers and HTML "
            "you already observed. headers_json is a JSON object {header: value}."
        )(fingerprint_tech)
