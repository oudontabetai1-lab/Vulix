"""
Path Traversal / Directory Traversal Scanner
Detects parameter-based directory traversal (IPA: 1.3 パス名パラメータの未チェック).
"""
import asyncio
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlparse

from wscan.injection_point import InjectionPoint

from wscan.scanner_contract import (
    CapabilityState, Carrier, CarrierCapability, CostClass, ExecutionKind,
    PayloadShape, Prerequisite, ScannerContract, StateChangeClass, TransportKind,
    ValueKind,
)

from .base import BaseScanner, Finding

if TYPE_CHECKING:
    from wscan.engine import ScanEngine


# Patterns indicating successful file content retrieval
PATH_TRAVERSAL_PATTERNS = [
    r"root:x:\d+:\d+:",        # /etc/passwd
    r"nobody:x:\d+",
    r"daemon:x:\d+",
    r"www-data:x:\d+",
    r"mysql:x:\d+",
    r"\[extensions\]",          # Windows win.ini
    r"for 16-bit app support",  # Windows win.ini
    r"\[boot loader\]",         # Windows boot.ini
    r"WINDOWS\\system32",
    r"<\?php",                  # PHP source leak (literal <?php opening tag)
    r"#!/usr/bin/perl",         # CGI source leak
    r"#!/usr/bin/python",
    r"# /etc/hosts",
    r"127\.0\.0\.1\s+localhost",  # /etc/hosts
]


class PathTraversalScanner(BaseScanner):
    """Directory / path traversal vulnerability scanner (IPA 1.3)."""

    CHECK_TYPE = "path_traversal"
    GENERATES_BEFORE_SEND = True
    USES_PAYLOAD_QUEUE = True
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
                carrier=Carrier.JSON, state=CapabilityState.SUPPORTED,
                value_kinds=frozenset({ValueKind.STRING}),
                transports=frozenset({TransportKind.HTTPX}),
                payload_shapes=frozenset({PayloadShape.SCALAR}),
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
    )

    SEVERITY = "high"
    SUPPORTS_JSON_BODY = True

    async def scan_injection_point(
        self,
        ip: InjectionPoint,
        field: dict,
    ) -> list[Finding]:
        """Scan a form field or URL parameter for path traversal."""
        findings = []
        field_name = field.get("name", "unknown")
        payloads = await self.get_payloads(field_name, ip.url, ip=ip)

        if self.monitor:
            await self.monitor.emit_status(
                f"Path traversal testing: {field_name} on {ip.url}"
            )

        # Baseline: capture what patterns already appear in a neutral response
        # baseline もフィールド投入なので監査ログに残す（log_payload_test 一元化の不変条件）。
        fp = self._payload_fingerprint(ip, "baseline_test_value")
        await self.log_payload_test(
            field_name, "baseline_test_value", "path_traversal_baseline", ip.url, payload_fingerprint=fp
        )
        # typed dispatch() 経由。legacy (source, pair) は state を問わずそのまま
        # 取り出す（非 SENT でも source が非空のことがある＝pair 未捕捉のフォーム送信。
        # state で分岐して捨てると偽陰性になるため判定は従来どおり source/pair のみ）。
        baseline_result = await self.dispatch(ip, "baseline_test_value", probe_role="baseline")
        baseline_source, baseline_pair = baseline_result.source, baseline_result.pair
        bound = baseline_pair.get("_probe_evidence")
        baseline_ids = (bound[1],) if bound and len(bound) > 1 and bound[1] else ()

        planned_standard_count = len(payloads)
        executed_standard_count = 0
        unexecutable_standard_count = 0
        auth_lost = [False]

        async def _test_payload(payload: str, check_label: str = "path_traversal") -> bool:
            wave = "standard" if check_label == "path_traversal" else ("evolution" if check_label == "path_traversal_evolved" else "mutation")
            fp = self._payload_fingerprint(ip, payload)
            await self.log_payload_test(field_name, payload, check_label, ip.url, payload_fingerprint=fp)

            result = await self.dispatch(
                ip, payload, probe_role="attack", probe_wave=wave, baseline_attempt_ids=baseline_ids
            )
            source, pair = result.source, result.pair
            if pair.get("_authentication_lost"):
                auth_lost[0] = True
            await asyncio.sleep(0.2 * self.sleep_factor)

            match = self.check_response_for_patterns(source, PATH_TRAVERSAL_PATTERNS)
            if match:
                # baseline が *まったく取れなかった*（本文も pair も無い＝リクエスト
                # 失敗）ときだけ「既存 vs 新規」を判別できないので finding を出さない。
                # 本文 or 成功 pair のどちらかが有れば対照として使う（フォーム送信で
                # pair 未捕捉でも本文はある場合／空 200 でも本文比較できる場合を
                # 偽陰性にしない）。黙って見逃すと気づけないので scan note に記録する。
                if not baseline_source and not baseline_pair:
                    self._record_scan_note(
                        f"baseline_unavailable:{self.CHECK_TYPE}: "
                        f"suppressed match '{match}' at {ip.url}"
                    )
                    self._probe_decision(
                        pair, False, "path_traversal_oracle",
                        baseline_attempt_ids=baseline_ids,
                        rationale="baseline unavailable, suppressed match",
                    )
                    return False
                baseline_match = self.check_response_for_patterns(
                    baseline_source, PATH_TRAVERSAL_PATTERNS
                )
                if baseline_match:
                    self._probe_decision(
                        pair, False, "path_traversal_oracle",
                        baseline_attempt_ids=baseline_ids,
                        rationale="pattern pre-existed in baseline response",
                    )
                    return False  # Pattern pre-existed — not caused by our payload

                self._probe_decision(
                    pair, True, "path_traversal_oracle",
                    baseline_attempt_ids=baseline_ids,
                    rationale=f"Path traversal successful — file content in response: '{match}'",
                )
                finding = await self.record_finding(
                    url=ip.url,
                    field_name=field_name,
                    payload=payload,
                    evidence=(
                        f"Path traversal successful — file content in response: '{match}'"
                    ),
                    pair=pair,
                    severity="high",
                    confidence="likely",
                    injection_point=ip,
                )
                findings.append(finding)
                return True

            self._probe_decision(
                pair, False, "path_traversal_oracle",
                baseline_attempt_ids=baseline_ids,
                rationale="no path traversal file content observed",
            )
            return False

        for payload in payloads:
            if auth_lost[0]:
                break
            self._reset_standard_probe_execution()
            matched = await _test_payload(payload)
            ex_delta, unex_delta = self._consume_standard_probe_execution()
            executed_standard_count += ex_delta
            unexecutable_standard_count += unex_delta
            if matched and self._stops_wave(payload, findings):
                break

        # ── probe ledger 整合性検証（path_traversal standard sweep） ──
        self._reconcile_probe_ledger_wave(
            ip,
            "standard",
            planned_count=planned_standard_count,
            executed_count=executed_standard_count,
            unexecutable_count=unexecutable_standard_count,
            findings_count=len(findings),
            stopped_early=bool(auth_lost[0]),
        )

        # evolution wave は legacy browser transport(is_url_param 前提)。json_body では
        # ip.legacy_is_url_param() が例外になり、かつ適用不能なので skip する（json は標準 payload のみ）。
        if not self._builtin_findings(findings) and ip.location != "json_body":
            extra_payloads = await self.evolved_payloads(
                ip.url,
                ip.form_index,
                ip.parameter_id,
                ip.legacy_is_url_param(),
                dom_index=ip.submit_index,
            )
            for payload in extra_payloads:
                if await _test_payload(payload, "path_traversal_evolved") and self._stops_wave(payload, findings):
                    break

        # --- Mutation wave: 二重エンコード + NULL バイト + 拡張子で素朴な防御を回避 ---
        if not self._builtin_findings(findings):
            mutated = await self.mutated_payloads(field_name, ip.url, payloads, ip=ip)
            for payload in mutated:
                if await _test_payload(payload, "path_traversal_mutation") and self._stops_wave(payload, findings):
                    break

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

    async def verify_finding(self, finding: Finding) -> bool | None:
        is_url_param = finding.field_name in parse_qs(
            urlparse(finding.url).query, keep_blank_values=True
        )
        ip = self._verify_injection_point(finding, is_url_param)
        if ip is None:
            return None
        # verify 時の再投入（baseline + payload）も監査ログに残す。
        await self.log_payload_test(
            finding.field_name, "baseline_test_value",
            "path_traversal_verify_baseline", finding.url,
        )
        baseline_source, _ = await self._apply_ip(ip, "baseline_test_value")
        await self.log_payload_test(
            finding.field_name, finding.payload,
            "path_traversal_verify", finding.url,
        )
        source, _pair = await self._apply_ip(ip, finding.payload)
        match = self.check_response_for_patterns(source or "", PATH_TRAVERSAL_PATTERNS)
        if not match:
            return False
        if baseline_source:
            baseline_match = self.check_response_for_patterns(
                baseline_source,
                PATH_TRAVERSAL_PATTERNS,
            )
            if baseline_match:
                return False
        return True

    async def _apply_payload(
        self,
        url: str,
        form_index: int,
        field_name: str,
        payload: str,
        is_url_param: bool,
    ) -> tuple[str, dict]:
        try:
            if is_url_param:
                return await self.browser.test_url_param(url, field_name, payload)
            else:
                await self.browser.navigate(url)
                return await self.browser.fill_and_submit_form(
                    form_index, field_name, payload
                )
        except Exception as exc:
            self._probe_failure(self._probe_exception_outcome(exc))
            self._record_scan_note(
                f"transport_error:{self.CHECK_TYPE}:{type(exc).__name__}"
            )
            if self.monitor:
                await self.monitor.emit_status(
                    f"[warn] path_traversal: _apply_payload failed on {field_name} @ {url}: {exc}"
                )
            return "", {}
