"""
NoSQL Injection Scanner (V-7)
Targets MongoDB and similar NoSQL databases by injecting operator-based
payloads into form fields and URL parameters.

Payloads use MongoDB query operators: $gt, $ne, $regex, $where, $or, etc.
Both JSON body and parameter pollution variants are tested.

Detection:
  - Authentication bypass: response length / content differs significantly
    between the normal request and the NoSQL-injected request.
  - Error pattern matching: MongoDB/Mongoose error strings in the response.
  - Boolean-based: response with $ne:null differs from response with a real value.
"""
from .. import output_masks
import asyncio
import re
import json
from typing import TYPE_CHECKING

import httpx

from wscan.injection_point import InjectionPoint
from wscan.json_body_detect import boolean_expansion, nosql_json_verdict, response_of
from wscan.runtime_scope_guard import OutOfScopeUrlError

from wscan.scanner_contract import (
    CapabilityState, Carrier, CarrierCapability, CostClass, ExecutionKind,
    PayloadShape, Prerequisite, ScannerContract, StateChangeClass, TransportKind,
    ValueKind,
)

from .base import BaseScanner, Finding

if TYPE_CHECKING:
    from wscan.engine import ScanEngine

# MongoDB error patterns
_NOSQL_ERROR_PATTERNS = [
    r"MongoError",
    r"MongoServerError",
    r"CastError",
    r"mongoose",
    r"\$where",
    r"BSON",
    r"ObjectId failed",
    r"Mongo.*exception",
    r"mongo.*error",
    r"SyntaxError.*JSON",
    r"Unexpected token.*JSON",
]

# NoSQL operator payloads for form fields (parameter pollution)
_PARAM_PAYLOADS = [
    # Authentication bypass — the field is set to an object with $ne
    '{"$ne": ""}',
    '{"$gt": ""}',
    '{"$regex": ".*"}',
    '{"$ne": null}',
    '{"$in": [""]}',
    # Nested operator arrays
    '{"$or": [{"a": "a"}, {"b": "b"}]}',
]

# JSON-body operator payloads (for APIs that accept JSON)
_JSON_BODY_PAYLOADS = [
    {"$ne": "invalid_value_wscan"},
    {"$gt": ""},
    {"$regex": ".*"},
    {"$ne": None},
]


class NoSQLInjectionScanner(BaseScanner):
    """NoSQL injection scanner targeting MongoDB operator injection."""

    CHECK_TYPE = "nosql"
    CONTRACT = ScannerContract(
        execution_kinds=frozenset({ExecutionKind.FIELD_INJECTION}),
        capabilities=(
            CarrierCapability(
                carrier=Carrier.QUERY, state=CapabilityState.SUPPORTED,
                value_kinds=frozenset({ValueKind.STRING}),
                transports=frozenset({TransportKind.PLAYWRIGHT}),
                browser_required=True,
                payload_shapes=frozenset({PayloadShape.SCALAR}),
            ),
            CarrierCapability(
                carrier=Carrier.FORM, state=CapabilityState.SUPPORTED,
                value_kinds=frozenset({ValueKind.STRING}),
                transports=frozenset({TransportKind.PLAYWRIGHT}),
                browser_required=True,
                payload_shapes=frozenset({PayloadShape.SCALAR}),
            ),
            CarrierCapability(
                # scan_injection_point()→_test_json_body() が MongoDB 演算子 object を
                # JSON body として HTTPX 送信し nosql_json_error を検出する（whole-body 経路）。加えて
                # pointer 注入点は共有 transport で演算子 object へ置換して送る（SUPPORTS_JSON_BODY）。
                carrier=Carrier.JSON, state=CapabilityState.SUPPORTED,
                value_kinds=frozenset({ValueKind.OBJECT}),
                transports=frozenset({TransportKind.HTTPX}),
                payload_shapes=frozenset({PayloadShape.STRUCTURED}),
                structured_payload=True,
            ),
            CarrierCapability(
                carrier=Carrier.XML, state=CapabilityState.PLANNED,
                reason="carrier 別 dispatcher は未接続",
                task="0035-D",
            ),
            CarrierCapability(
                carrier=Carrier.MULTIPART, state=CapabilityState.PLANNED,
                reason="carrier 別 dispatcher は未接続",
                task="0035-D",
            ),
            CarrierCapability(
                carrier=Carrier.HEADER, state=CapabilityState.PLANNED,
                reason="carrier 別 dispatcher は未接続",
                task="0035-D",
            ),
            CarrierCapability(
                carrier=Carrier.COOKIE, state=CapabilityState.PLANNED,
                reason="carrier 別 dispatcher は未接続",
                task="0035-D",
            ),
            CarrierCapability(
                carrier=Carrier.PATH, state=CapabilityState.PLANNED,
                reason="carrier 別 dispatcher は未接続",
                task="0035-D",
            ),
            CarrierCapability(
                carrier=Carrier.GRAPHQL, state=CapabilityState.PLANNED,
                reason="carrier 別 dispatcher は未接続",
                task="0035-D",
            ),
            CarrierCapability(
                carrier=Carrier.WEBSOCKET, state=CapabilityState.PLANNED,
                reason="carrier 別 dispatcher は未接続",
                task="0035-D",
            ),
        ),
        state_change=StateChangeClass.ALWAYS,
        cost=CostClass.HIGH,
    )

    ALWAYS_STATE_CHANGING = True
    SEVERITY = "high"
    # json_body は pointer の値を**構造化オペレータ**(dict `{"$ne": ...}`)へ置換して送る
    # （文字列 payload のままだと `"field": "{...}"` になり検出できない）。
    # 判定は純粋関数 json_body_detect.nosql_json_verdict、送信は共有 transport(_apply_ip)。
    SUPPORTS_JSON_BODY = True

    def _boolean_expansion(
        self,
        baseline_src: str,
        probe_src: str,
        baseline_src2: str = "",
    ) -> tuple[bool, dict]:
        return boolean_expansion(baseline_src, probe_src, baseline_src2)

    async def _apply_payload(
        self,
        url: str,
        form_index: int,
        field_name: str,
        payload: str,
        is_url_param: bool,
    ) -> tuple[str, dict]:
        if is_url_param:
            if payload in _PARAM_PAYLOADS:
                return await self.browser.test_url_param(
                    url,
                    field_name + "[$ne]",
                    "wscan_invalid",
                )
            return await self.browser.test_url_param(url, field_name, payload)
        await self.browser.navigate(url)
        return await self.browser.fill_and_submit_form(form_index, field_name, payload)

    async def scan_injection_point(
        self,
        ip: InjectionPoint,
        field: dict,
    ) -> list[Finding]:
        field_name = ip.display_name or ip.parameter_id
        field_type = field.get("type", "text").lower()

        # json_body は構造化オペレータ戦略（url_param 用 `[$ne]` 変換や `_test_json_body` の
        # 別 POST 経路には流さない）。
        if ip.location == "json_body":
            return await self._scan_json_operators(ip, field_name)

        # Skip non-text fields
        if field_type in ("file", "checkbox", "radio", "submit", "button", "image", "reset"):
            return []

        if self.monitor:
            await self.monitor.emit_status(
                f"NoSQL injection test: {field_name} on {ip.url}"
            )

        findings = []

        # ── Baseline request ──────────────────────────────────────────
        # baseline もフィールド投入なので監査ログに残す（log_payload_test 一元化の不変条件）。
        fp_b1 = self._payload_fingerprint(ip, "baseline_value_wscan")
        await self.log_payload_test(
            field_name, "baseline_value_wscan", "nosql_baseline", ip.url, payload_fingerprint=fp_b1
        )
        try:
            baseline_src, baseline_pair = await self._apply_ip(
                ip, "baseline_value_wscan", probe_role="baseline"
            )
        except Exception:
            return []

        bound = baseline_pair.get("_probe_evidence")
        baseline_ids = (bound[1],) if bound and len(bound) > 1 and bound[1] else ()

        baseline_len = len(baseline_src)
        baseline_src2 = ""
        fp_b2 = self._payload_fingerprint(ip, "baseline_value_wscan_2")
        await self.log_payload_test(
            field_name, "baseline_value_wscan_2", "nosql_baseline_2", ip.url, payload_fingerprint=fp_b2
        )
        try:
            baseline_src2, _ = await self._apply_ip(
                ip, "baseline_value_wscan_2", probe_role="baseline"
            )
        except Exception:
            baseline_src2 = ""

        planned_standard_count = len(_PARAM_PAYLOADS)
        executed_standard_count = 0
        unexecutable_standard_count = 0
        auth_lost = [False]

        async def _test_param_payload(payload: str, check_label: str = "nosql") -> bool:
            wave = "standard" if check_label == "nosql" else ("evolution" if check_label == "nosql_evolved" else "auxiliary")
            fp = self._payload_fingerprint(ip, payload)
            await self.log_payload_test(field_name, payload, check_label, ip.url, payload_fingerprint=fp)
            try:
                # url_param の ``field[$ne]`` 変換は既存 _apply_payload に委譲する。
                src, pair = await self._apply_ip(
                    ip, payload, probe_role="attack", probe_wave=wave, baseline_attempt_ids=baseline_ids
                )
                if pair.get("_authentication_lost"):
                    auth_lost[0] = True

                # Check for error patterns
                err = self.check_response_for_patterns(src, _NOSQL_ERROR_PATTERNS)
                if err:
                    self._probe_decision(
                        pair, True, "nosql_payload_oracle",
                        baseline_attempt_ids=baseline_ids,
                        rationale=f"NoSQL injection error response: '{output_masks.clip(err, 150)}'",
                    )
                    finding = await self.record_finding(
                        url=ip.url,
                        field_name=field_name,
                        payload=payload,
                        evidence=(
                            f"NoSQL injection error response: '{output_masks.clip(err, 150)}'. "
                            f"The server may be using MongoDB/Mongoose."
                        ),
                        pair=pair,
                        severity="high",
                        evidence_type="nosql_error",
                        evidence_details={"matched_error": output_masks.clip(err, 150)},
                        injection_point=ip,
                    )
                    findings.append(finding)
                    return True

                # Boolean-based: significant response length difference.
                # Threshold scales with baseline and natural baseline variance.
                expanded, details = self._boolean_expansion(
                    baseline_src,
                    src,
                    baseline_src2,
                )
                if expanded:
                    self._probe_decision(
                        pair, True, "nosql_payload_oracle",
                        baseline_attempt_ids=baseline_ids,
                        rationale=f"NoSQL boolean-based injection: response size increased by {details['delta']} bytes",
                    )
                    finding = await self.record_finding(
                        url=ip.url,
                        field_name=field_name,
                        payload=payload,
                        evidence=(
                            f"NoSQL injection (boolean-based): response size increased by "
                            f"{details['delta']} bytes with operator payload vs baseline. "
                            f"Possible authentication bypass or data exfiltration."
                        ),
                        pair=pair,
                        severity="high",
                        confidence="likely",
                        evidence_type="nosql_boolean",
                        evidence_details={
                            **details,
                            "injected_param": (
                                field_name + "[$ne]"
                                if ip.location == "url_param"
                                else field_name
                            ),
                        },
                        injection_point=ip,
                    )
                    findings.append(finding)
                    return True

                self._probe_decision(
                    pair, False, "nosql_payload_oracle",
                    baseline_attempt_ids=baseline_ids,
                    rationale="no NoSQL error or boolean expansion observed",
                )

            except Exception as exc:
                self._record_scan_note(
                    f"probe_error:{self.CHECK_TYPE}:{type(exc).__name__}"
                )
                if self.monitor:
                    await self.monitor.emit_status(
                        f"[warn] nosql: probe failed on {field_name} @ {ip.url}: {exc}"
                    )
                return False
            await asyncio.sleep(0.2 * self.sleep_factor)
            return False

        # ── Parameter pollution payloads ──────────────────────────────
        for payload in _PARAM_PAYLOADS:
            if auth_lost[0]:
                break
            self._reset_standard_probe_execution()
            matched = await _test_param_payload(payload)
            ex_delta, unex_delta = self._consume_standard_probe_execution()
            executed_standard_count += ex_delta
            unexecutable_standard_count += unex_delta
            if matched:
                break

        # ── probe ledger 整合性検証（nosql standard sweep） ──
        self._reconcile_probe_ledger_wave(
            ip,
            "standard",
            planned_count=planned_standard_count,
            executed_count=executed_standard_count,
            unexecutable_count=unexecutable_standard_count,
            findings_count=len(findings),
            stopped_early=bool(auth_lost[0]),
        )

        # evolution wave は legacy browser transport 専用なので JSON では実行しない。
        if not findings and ip.location != "json_body":
            extra_payloads = await self.evolved_payloads(
                ip.url,
                ip.form_index,
                ip.parameter_id,
                ip.legacy_is_url_param(),
                dom_index=ip.submit_index,
            )
            for payload in extra_payloads:
                if await _test_param_payload(payload, "nosql_evolved"):
                    break

        # ── JSON body injection (for JSON-accepting endpoints) ─────────
        # whole-body fallback は pointer 注入ではないため JSON IP ごとに重複実行しない。
        if not findings and ip.location != "json_body":
            findings += await self._test_json_body(ip.url, field_name, baseline_len)

        return findings

    async def _scan_json_operators(
        self, ip: InjectionPoint, field_name: str
    ) -> list[Finding]:
        """JSON 値を `{"$ne": ...}` 等の演算子 object に置換して送り、決定論判定する。"""
        planned_standard_count = len(_JSON_BODY_PAYLOADS)
        executed_standard_count = 0
        unexecutable_standard_count = 0
        auth_lost = [False]
        findings = []

        try:
            fp_b1 = self._payload_fingerprint(ip, "baseline_value_wscan")
            await self.log_payload_test(
                field_name, "baseline_value_wscan", "nosql_baseline", ip.url, payload_fingerprint=fp_b1
            )
            b_src, b_pair = await self._apply_ip(ip, "baseline_value_wscan", probe_role="baseline")
            baseline = response_of(b_src, b_pair)
            bound = b_pair.get("_probe_evidence")
            baseline_ids = (bound[1],) if bound and len(bound) > 1 and bound[1] else ()

            fp_b2 = self._payload_fingerprint(ip, "baseline_value_wscan_2")
            await self.log_payload_test(
                field_name, "baseline_value_wscan_2", "nosql_baseline_2", ip.url, payload_fingerprint=fp_b2
            )
            b_src2, b_pair2 = await self._apply_ip(ip, "baseline_value_wscan_2", probe_role="baseline")
            baseline2 = response_of(b_src2, b_pair2)
        except Exception as exc:
            self._record_scan_note(f"probe_error:{self.CHECK_TYPE}:{type(exc).__name__}")
            return []

        for operator in _JSON_BODY_PAYLOADS:
            if auth_lost[0]:
                break
            self._reset_standard_probe_execution()
            payload = json.dumps(operator)
            fp = self._payload_fingerprint(ip, operator)
            await self.log_payload_test(field_name, payload, "nosql", ip.url, payload_fingerprint=fp)
            try:
                source, pair = await self._apply_ip(
                    ip, operator, probe_role="attack", probe_wave="standard", baseline_attempt_ids=baseline_ids
                )
            except Exception as exc:
                ex_delta, unex_delta = self._consume_standard_probe_execution()
                executed_standard_count += ex_delta
                unexecutable_standard_count += unex_delta
                self._record_scan_note(
                    f"probe_error:{self.CHECK_TYPE}:{type(exc).__name__}"
                )
                continue
            ex_delta, unex_delta = self._consume_standard_probe_execution()
            executed_standard_count += ex_delta
            unexecutable_standard_count += unex_delta
            if pair.get("_authentication_lost"):
                auth_lost[0] = True
            verdict = nosql_json_verdict(
                baseline, baseline2, response_of(source, pair), _NOSQL_ERROR_PATTERNS
            )
            if verdict:
                self._probe_decision(
                    pair, True, "nosql_json_oracle",
                    baseline_attempt_ids=baseline_ids,
                    rationale=verdict.evidence,
                )
                finding = await self.record_finding(
                    url=ip.url,
                    field_name=field_name,
                    payload=payload,
                    evidence=verdict.evidence,
                    pair=pair,
                    severity="high",
                    confidence="likely" if verdict.evidence_type == "nosql_boolean" else None,
                    evidence_type=verdict.evidence_type,
                    evidence_details={**verdict.details, "injected_param": field_name},
                    injection_point=ip,
                )
                if finding:
                    findings.append(finding)
                break
            else:
                self._probe_decision(
                    pair, False, "nosql_json_oracle",
                    baseline_attempt_ids=baseline_ids,
                    rationale="no NoSQL error or boolean differential in JSON response",
                )
            await asyncio.sleep(0.2 * self.sleep_factor)

        self._reconcile_probe_ledger_wave(
            ip,
            "standard",
            planned_count=planned_standard_count,
            executed_count=executed_standard_count,
            unexecutable_count=unexecutable_standard_count,
            findings_count=len(findings),
            stopped_early=bool(auth_lost[0]),
        )
        return findings

    async def scan_field(
        self,
        url: str,
        form_index: int,
        field: dict,
        is_url_param: bool = False,
    ) -> list[Finding]:
        """従来 API を InjectionPoint 駆動へ接続する互換 wrapper。"""
        name = field.get("name", "unknown")
        ip = (
            InjectionPoint.for_url_param(url, name)
            if is_url_param
            else InjectionPoint.for_form(url, name, form_index)
        )
        return await self.scan_injection_point(ip, field)

    async def scan_page(self, url: str) -> list[Finding]:
        return []

    async def _test_json_body(
        self, url: str, field_name: str, baseline_len: int
    ) -> list[Finding]:
        """Send JSON body with operator payloads to the same URL."""
        findings = []
        proxy = getattr(self.engine, "proxy", "") or None
        timeout = getattr(self.engine, "timeout", 15)
        hdrs: dict = {"Content-Type": "application/json"}
        if hasattr(self.engine, "auth_headers"):
            base = self.auth_headers_for_url(url)
            base.update(hdrs)
            hdrs = base
        kwargs: dict = {
            "timeout": timeout,
            "follow_redirects": True,
            "headers": hdrs,
        }
        if hasattr(self.engine, "httpx_client_kwargs"):
            kwargs = self.engine.httpx_client_kwargs(**kwargs)
        elif proxy:
            kwargs["proxy"] = proxy

        for op_payload in _JSON_BODY_PAYLOADS:
            body = json.dumps({field_name: op_payload})
            try:
                async with httpx.AsyncClient(**kwargs) as client:
                    r = await client.post(url, content=body)
                self._record_probe_status(r)
                resp_text = r.text

                err = self.check_response_for_patterns(resp_text, _NOSQL_ERROR_PATTERNS)
                if err:
                    pair = {
                        "request": {"url": url, "body": body},
                        "response": {"status": r.status_code, "body": output_masks.clip(resp_text, 1000)},
                    }
                    finding = await self.record_finding(
                        url=url,
                        field_name=field_name,
                        payload=body,
                        evidence=(
                            f"NoSQL injection via JSON body: MongoDB error '{output_masks.clip(err, 150)}' "
                            f"returned when injecting operator in '{field_name}'."
                        ),
                        pair=pair,
                        severity="high",
                        evidence_type="nosql_json_error",
                        evidence_details={"matched_error": output_masks.clip(err, 150)},
                    )
                    findings.append(finding)
                    break
            except OutOfScopeUrlError:
                raise
            except Exception as exc:
                self._record_scan_note(
                    f"probe_error:{self.CHECK_TYPE}:{type(exc).__name__}"
                )
                continue

        return findings

    async def verify_finding(self, finding: Finding) -> bool | None:
        from urllib.parse import parse_qs, urlparse

        evidence_type = getattr(finding, "evidence_type", "")
        if evidence_type == "nosql_json_error":
            return await self._verify_json_error(finding)

        is_url_param = finding.field_name in parse_qs(
            urlparse(finding.url).query, keep_blank_values=True
        )
        if hasattr(finding, "injection_location"):
            ip = self._verify_injection_point(finding, is_url_param)
            if ip is None:
                return None
        else:
            # provenance 属性を持たない旧 Finding 互換。
            ip = (
                InjectionPoint.for_url_param(finding.url, finding.field_name)
                if is_url_param
                else InjectionPoint.for_form(finding.url, finding.field_name, 0)
            )
        if ip.location == "json_body":
            return await self._verify_json_operators(finding, ip)
        try:
            # verify 時の再投入（baseline ×2 + payload）も監査ログに残す。
            await self.log_payload_test(
                finding.field_name, "baseline_value_wscan", "nosql_verify_baseline", finding.url
            )
            baseline_src, _ = await self._apply_ip(ip, "baseline_value_wscan")
            await self.log_payload_test(
                finding.field_name, "baseline_value_wscan_2", "nosql_verify_baseline_2", finding.url
            )
            baseline_src2, _ = await self._apply_ip(
                ip, "baseline_value_wscan_2"
            )
            await self.log_payload_test(
                finding.field_name, finding.payload, "nosql_verify", finding.url
            )
            probe_src, _ = await self._apply_ip(ip, finding.payload)
        except Exception:
            return None

        if evidence_type == "nosql_error":
            baseline_err = self.check_response_for_patterns(
                baseline_src or "",
                _NOSQL_ERROR_PATTERNS,
            )
            probe_err = self.check_response_for_patterns(
                probe_src or "",
                _NOSQL_ERROR_PATTERNS,
            )
            return bool(probe_err and not baseline_err)

        if evidence_type == "nosql_boolean":
            expanded, _details = self._boolean_expansion(
                baseline_src,
                probe_src,
                baseline_src2,
            )
            return expanded

        return None

    async def _verify_json_operators(
        self, finding: Finding, ip: InjectionPoint
    ) -> bool | None:
        """pointer 注入点の再現確認。baseline×2 + 演算子 probe を同じ判定関数で再評価する。

        送信不能（空 baseline・演算子 payload が復元できない）は None（engine が flag を見て
        assumed に倒す）。判定が陰性なら False。
        """
        try:
            operator = json.loads(finding.payload)
        except (TypeError, ValueError):
            return None
        name = finding.field_name
        try:
            await self.log_payload_test(name, "baseline_value_wscan", "nosql_verify_baseline", finding.url)
            baseline = response_of(*await self._apply_ip(ip, "baseline_value_wscan"))
            await self.log_payload_test(name, "baseline_value_wscan_2", "nosql_verify_baseline_2", finding.url)
            baseline2 = response_of(*await self._apply_ip(ip, "baseline_value_wscan_2"))
            await self.log_payload_test(name, finding.payload, "nosql_verify", finding.url)
            probe = response_of(*await self._apply_ip(ip, operator))
        except Exception:
            return None
        if any(status is None for status, _body in (baseline, baseline2, probe)):
            return None  # 送信不能を陰性（unreproduced）と誤認しない
        verdict = nosql_json_verdict(baseline, baseline2, probe, _NOSQL_ERROR_PATTERNS)
        return bool(verdict and verdict.evidence_type == finding.evidence_type)

    async def _verify_json_error(self, finding: Finding) -> bool | None:
        proxy = getattr(self.engine, "proxy", "") or None
        timeout = getattr(self.engine, "timeout", 15)
        hdrs: dict = {"Content-Type": "application/json"}
        if hasattr(self.engine, "auth_headers"):
            base = self.auth_headers_for_url(finding.url)
            base.update(hdrs)
            hdrs = base
        kwargs: dict = {
            "timeout": timeout,
            "follow_redirects": True,
            "headers": hdrs,
        }
        if hasattr(self.engine, "httpx_client_kwargs"):
            kwargs = self.engine.httpx_client_kwargs(**kwargs)
        elif proxy:
            kwargs["proxy"] = proxy

        try:
            safe_body = json.dumps({finding.field_name: "baseline_value_wscan"})
            async with httpx.AsyncClient(**kwargs) as client:
                baseline_resp = await client.post(finding.url, content=safe_body)
                self._record_probe_status(baseline_resp)
                probe_resp = await client.post(finding.url, content=finding.payload)
                self._record_probe_status(probe_resp)
        except Exception:
            return None

        baseline_err = self.check_response_for_patterns(
            baseline_resp.text,
            _NOSQL_ERROR_PATTERNS,
        )
        probe_err = self.check_response_for_patterns(
            probe_resp.text,
            _NOSQL_ERROR_PATTERNS,
        )
        return bool(probe_err and not baseline_err)
