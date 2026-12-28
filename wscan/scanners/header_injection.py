"""
HTTP Header Injection Scanner
Detects CRLF injection that allows arbitrary HTTP response header insertion (IPA: 1.7).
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


# Unique marker embedded in injected header so we can confirm it was reflected
_MARKER = "WscanHdrInject"

# Payloads — each injects a custom header using various CRLF encodings
CRLF_PAYLOADS = [
    f"\r\nX-{_MARKER}: 1",
    f"\n X-{_MARKER}: 1",          # bare LF (some servers accept it)
    f"%0d%0aX-{_MARKER}:%201",
    f"%0aX-{_MARKER}:%201",
    f"%0d%0a X-{_MARKER}:%201",    # with space (some WAF bypasses)
    f"\r\nSet-Cookie: wscan_session=injected; Path=/",  # also test cookie injection
]


def _response_headers(pair: dict) -> dict:
    return {
        k.lower(): v
        for k, v in pair.get("response", {}).get("headers", {}).items()
    }


def _injected_header_detected(pair: dict) -> tuple[bool, str]:
    resp_headers = _response_headers(pair)
    marker_lower = f"x-{_MARKER.lower()}"
    if marker_lower in resp_headers:
        return True, "marker_header"
    set_cookie = resp_headers.get("set-cookie", "").lower()
    if "wscan_session=injected" in set_cookie:
        return True, "set_cookie"
    return False, ""


class HeaderInjectionScanner(BaseScanner):
    """HTTP Header Injection / CRLF injection scanner (IPA 1.7)."""

    CHECK_TYPE = "header_injection"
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
        findings = []
        field_name = field.get("name", "unknown")

        if self.monitor:
            await self.monitor.emit_status(
                f"Header injection testing: {field_name} on {ip.url}"
            )

        planned_standard_count = len(CRLF_PAYLOADS)
        executed_standard_count = 0
        unexecutable_standard_count = 0
        auth_lost = [False]

        for payload in CRLF_PAYLOADS:
            if auth_lost[0]:
                break
            self._reset_standard_probe_execution()
            fp = self._payload_fingerprint(ip, payload)
            await self.log_payload_test(
                field_name, payload, "header_injection", ip.url, payload_fingerprint=fp
            )

            source, pair = await self._apply_ip(
                ip, payload, probe_role="attack", probe_wave="standard"
            )
            ex_delta, unex_delta = self._consume_standard_probe_execution()
            executed_standard_count += ex_delta
            unexecutable_standard_count += unex_delta
            if isinstance(pair, dict) and pair.get("_authentication_lost"):
                auth_lost[0] = True
            await asyncio.sleep(0.2 * self.sleep_factor)

            # Confirmed: injected header name appears in the response headers
            detected, signal = _injected_header_detected(pair)
            if detected and signal == "marker_header":
                self._probe_decision(
                    pair, True, "header_injection_oracle",
                    rationale=f"HTTP header injection confirmed: 'X-{_MARKER}' in response headers",
                )
                finding = await self.record_finding(
                    url=ip.url,
                    field_name=field_name,
                    payload=payload,
                    evidence=(
                        f"HTTP header injection confirmed: "
                        f"'X-{_MARKER}' appeared in response headers"
                    ),
                    pair=pair,
                    severity="high",
                    injection_point=ip,
                )
                findings.append(finding)
                break

            # Secondary: injected Set-Cookie appeared in cookies (case-insensitive value check)
            if detected and signal == "set_cookie":
                self._probe_decision(
                    pair, True, "header_injection_oracle",
                    rationale="HTTP header injection: attacker-controlled Set-Cookie in response",
                )
                finding = await self.record_finding(
                    url=ip.url,
                    field_name=field_name,
                    payload=payload,
                    evidence=(
                        "HTTP header injection: attacker-controlled Set-Cookie header "
                        "injected into the HTTP response"
                    ),
                    pair=pair,
                    severity="high",
                    injection_point=ip,
                )
                findings.append(finding)
                break

            self._probe_decision(
                pair, False, "header_injection_oracle",
                rationale="no injected header or cookie observed in response headers",
            )

        # ── probe ledger 整合性検証（header_injection standard sweep） ──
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

    async def verify_finding(self, finding: Finding) -> bool | None:
        is_url_param = finding.field_name in parse_qs(
            urlparse(finding.url).query, keep_blank_values=True
        )
        ip = self._verify_injection_point(finding, is_url_param)
        if ip is None:
            return None
        await self.log_payload_test(
            finding.field_name, finding.payload, "header_injection_verify", finding.url
        )
        _source, pair = await self._apply_ip(ip, finding.payload)
        detected, _signal = _injected_header_detected(pair)
        return detected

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
                    f"[warn] header_injection: _apply_payload failed on {field_name} @ {url}: {exc}"
                )
            return "", {}
