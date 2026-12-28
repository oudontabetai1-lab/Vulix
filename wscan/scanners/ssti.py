"""
SSTI (Server-Side Template Injection) Scanner
Detects template injection using math-probe technique.
"""
import asyncio
from typing import TYPE_CHECKING

from wscan.injection_point import InjectionPoint

from wscan.scanner_contract import (
    CapabilityState, Carrier, CarrierCapability, CostClass, ExecutionKind,
    PayloadShape, Prerequisite, ScannerContract, StateChangeClass, TransportKind,
    ValueKind,
)

from .base import BaseScanner, Finding

if TYPE_CHECKING:
    from wscan.engine import ScanEngine


# Probe tuples: (payload, expected_substring, template_engine_name)
# Use product of two large primes — astronomically unlikely to appear naturally in page HTML.
# 2654435761 * 2654435761 = 7046029209275649121
SSTI_PROBES = [
    ("{{2654435761*2654435761}}", "7046029209275649121", "Jinja2/Twig"),
    ("${2654435761*2654435761}", "7046029209275649121", "Mako/Freemarker"),
    ("<%= 2654435761*2654435761 %>", "7046029209275649121", "ERB"),
    ("#{2654435761*2654435761}", "7046029209275649121", "Ruby/Pebble"),
    ("{{3*'wscan99991'}}", "wscan99991wscan99991wscan99991", "Jinja2-str"),
    ("*{2654435761*2654435761}", "7046029209275649121", "SpEL"),
    ("%{2654435761*2654435761}", "7046029209275649121", "OGNL"),
    ("[[${2654435761*2654435761}]]", "7046029209275649121", "Thymeleaf"),
]


def _retrieved_source(source: str, pair: dict) -> str | None:
    # A delivered empty body is a valid control; missing retrieval is not.
    if source:
        return source
    response = pair.get("response")
    if isinstance(response, dict) and isinstance(response.get("body"), str):
        return response["body"]
    return None


class SSTIScanner(BaseScanner):
    """SSTI vulnerability scanner."""

    CHECK_TYPE = "ssti"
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

    SEVERITY = "critical"
    SUPPORTS_JSON_BODY = True

    async def scan_injection_point(
        self,
        ip: InjectionPoint,
        field: dict,
    ) -> list[Finding]:
        """Scan a field for SSTI vulnerabilities."""
        findings = []
        field_name = field.get("name", "unknown")

        if self.monitor:
            await self.monitor.emit_status(
                f"SSTI testing: {field_name} on {ip.url}"
            )

        # Baseline: submit a neutral value to capture any pre-existing numbers in the response.
        # baseline もフィールド投入なので監査ログに残す（log_payload_test 一元化の不変条件）。
        fp = self._payload_fingerprint(ip, "wscan_ssti_baseline")
        await self.log_payload_test(
            field_name, "wscan_ssti_baseline", "ssti_baseline", ip.url, payload_fingerprint=fp
        )
        # typed dispatch() 経由。legacy (source, pair) は state を問わずそのまま使う（非 SENT でも
        # source が非空のことがある。state で分岐して捨てず判定は従来どおり source/pair のみ）。
        baseline = await self.dispatch(ip, "wscan_ssti_baseline", probe_role="baseline")
        baseline_source = _retrieved_source(baseline.source, baseline.pair)
        if baseline_source is None:
            self._record_scan_note("baseline_unavailable:ssti")
            return findings

        bound = baseline.pair.get("_probe_evidence")
        baseline_ids = (bound[1],) if bound and len(bound) > 1 and bound[1] else ()

        planned_standard_count = len(SSTI_PROBES)
        executed_standard_count = 0
        unexecutable_standard_count = 0
        auth_lost = [False]

        async def _test_payload(
            payload: str,
            expected: str,
            engine_name: str,
            check_label: str = "ssti",
            confidence: str = "confirmed",
        ) -> bool:
            wave = "standard" if check_label == "ssti" else ("evolution" if check_label == "ssti_evolved" else "auxiliary")
            fp = self._payload_fingerprint(ip, payload)
            await self.log_payload_test(field_name, payload, check_label, ip.url, payload_fingerprint=fp)

            result = await self.dispatch(
                ip, payload, probe_role="attack", probe_wave=wave, baseline_attempt_ids=baseline_ids
            )
            source, pair = _retrieved_source(result.source, result.pair), result.pair
            if pair.get("_authentication_lost"):
                auth_lost[0] = True

            await asyncio.sleep(0.2 * self.sleep_factor)

            if not source:
                self._probe_decision(
                    pair, False, "ssti_payload_oracle",
                    baseline_attempt_ids=baseline_ids,
                    rationale="empty response source",
                )
                return False
            count = source.count(expected)
            if not count:
                self._probe_decision(
                    pair, False, "ssti_payload_oracle",
                    baseline_attempt_ids=baseline_ids,
                    rationale=f"expected template output '{expected}' not in response",
                )
                return False

            # Reduce false positives: only skip if baseline already contained the
            # expected value at least as many times. When baseline has 0 occurrences,
            # any appearance after injection is evidence of SSTI.
            base_count = baseline_source.count(expected)
            if count <= base_count:
                self._probe_decision(
                    pair, False, "ssti_payload_oracle",
                    baseline_attempt_ids=baseline_ids,
                    rationale=f"expected template output count ({count}) does not exceed baseline ({base_count})",
                )
                return False

            self._probe_decision(
                pair, True, "ssti_payload_oracle",
                baseline_attempt_ids=baseline_ids,
                rationale=f"SSTI detected ({engine_name}): evaluated to '{expected}'",
            )
            finding = await self.record_finding(
                url=ip.url,
                field_name=field_name,
                payload=payload,
                evidence=(
                    f"SSTI detected ({engine_name}): "
                    f"payload '{payload}' evaluated to '{expected}' in response"
                ),
                pair=pair,
                severity="critical",
                # 算術評価（例: {{2654435761*2654435761}} → 巨大素数積が本文に出現）は
                # サーバ側でテンプレートが評価された確証シグナルなので "confirmed"。
                # ただし進化wave の {{7*7}}→"49" は自然出現しうる弱い値のため呼び出し側で
                # "likely" に落とす（baseline 増分ガード付き）。
                confidence=confidence,
                # 進化wave など SSTI_PROBES 外の payload でも verify が再現確認できる
                # よう、期待出力を finding に持たせる。
                evidence_details={"expected": expected, "engine": engine_name},
                injection_point=ip,
            )
            findings.append(finding)
            return True

        for payload, expected, engine_name in SSTI_PROBES:
            if auth_lost[0]:
                break
            self._reset_standard_probe_execution()
            matched = await _test_payload(payload, expected, engine_name)
            ex_delta, unex_delta = self._consume_standard_probe_execution()
            executed_standard_count += ex_delta
            unexecutable_standard_count += unex_delta
            if matched:
                break  # Confirmed - no need to test more probes

        # ── probe ledger 整合性検証（ssti standard sweep） ──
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
        if not findings and ip.location != "json_body":
            extra_payloads = await self.evolved_payloads(
                ip.url,
                ip.form_index,
                ip.parameter_id,
                ip.legacy_is_url_param(),
                dom_index=ip.submit_index,
            )
            # Evolution submits character probes which can persist in stored forms.
            # Refresh the control after that state change, including markers containing 49.
            if extra_payloads:
                await self.log_payload_test(
                    field_name, "wscan_ssti_baseline", "ssti_evolved_baseline", ip.url
                )
                baseline = await self.dispatch(ip, "wscan_ssti_baseline")
                baseline_source = _retrieved_source(baseline.source, baseline.pair)
                if baseline_source is None:
                    self._record_scan_note("baseline_unavailable:ssti:evolved")
                    return findings
            for payload in extra_payloads:
                if await _test_payload(
                    payload, "49", "evolved", "ssti_evolved", confidence="likely"
                ):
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
                    f"[warn] ssti: _apply_payload failed on {field_name} @ {url}: {exc}"
                )
            return "", {}

    async def verify_finding(self, finding: Finding) -> bool | None:
        """Reproduce the exact SSTI probe that created the finding."""
        field_name = finding.field_name
        payload = finding.payload
        # 検知時に保存した期待出力を優先（進化wave 等 SSTI_PROBES 外の payload に対応）。
        expected = (getattr(finding, "evidence_details", None) or {}).get("expected")
        if not expected:
            expected = next(
                (exp for probe, exp, _engine in SSTI_PROBES if probe == payload),
                None,
            )
        if not expected:
            return None

        from urllib.parse import parse_qs, urlparse

        is_url_param = field_name in parse_qs(
            urlparse(finding.url).query,
            keep_blank_values=True,
        )
        ip = self._verify_injection_point(finding, is_url_param)
        if ip is None:
            return None
        # verify 時の再投入（baseline + payload）も監査ログに残す。
        await self.log_payload_test(field_name, "wscan_ssti_baseline", "ssti_verify_baseline", finding.url)
        baseline_source, baseline_pair = await self._apply_ip(ip, "wscan_ssti_baseline")
        baseline_source = _retrieved_source(baseline_source, baseline_pair)
        if baseline_source is None:
            self._record_scan_note("baseline_unavailable:ssti:verify")
            return None
        await self.log_payload_test(field_name, payload, "ssti_verify", finding.url)
        source, pair = await self._apply_ip(ip, payload)
        source = _retrieved_source(source, pair)
        if source is None:
            self._record_scan_note("transport_error:ssti:verify_no_response")
            return None
        count = source.count(expected)
        if not count:
            return False

        return count > baseline_source.count(expected)
