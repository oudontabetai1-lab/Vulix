"""
OS Command Injection Scanner
Detects OS command injection vulnerabilities.
"""
import asyncio
import re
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


# Patterns indicating command execution in response.
OS_OUTPUT_PATTERNS = [
    # Linux/Mac — output from 'id' command (flexible: gid optional)
    r"uid=\d+",
    r"gid=\d+",
    # /etc/passwd entries (partial match is sufficient)
    r"root:x:\d+",
    r"nobody:x:\d+",
    r"daemon:x:\d+",
    r"www-data:x:\d+",
    # Shell paths
    r"/bin/(?:bash|sh|zsh|dash)",
    # ls -la output (relaxed)
    r"(?:total \d+|drwx|drwxr|drwxrwx)",
    # uname output
    r"Linux \S+ \d+\.\d+",
    r"Darwin Kernel Version",
    # Windows
    r"Windows IP Configuration",
    r"Microsoft Windows \[Version",
    r"(?:Volume in drive|Directory of [A-Z]:\\)",
    r"for 16-bit app support",
    r"WINDOWS\\system32\\cmd\.exe",
]

# Blind/time-based payloads
TIME_BASED_PAYLOADS = [
    "; sleep 3",
    "| sleep 3",
    "& sleep 3",
    "&& sleep 3",
    "; ping -c 3 127.0.0.1",
    "| ping -c 3 127.0.0.1",
    "& ping -n 3 127.0.0.1",
]

# community/任意方言の遅延プローブ（`|| sleep 10`、`& ping -n 5 127.0.0.1` 等）でも
# 時間ベース判定を走らせるため、固定リストに加えてディレクティブ有無でも判定する。
_TIME_BASED_OS_RE = re.compile(
    r"\bsleep\s+\d|\bping\s+-[cn]\s*\d|\btimeout\s+/?t?\s*\d", re.IGNORECASE
)


def _is_time_based_os(payload: str) -> bool:
    """ペイロードに時間遅延ディレクティブ（sleep/ping/timeout）が含まれるか（純粋関数）。"""
    return bool(payload and _TIME_BASED_OS_RE.search(payload))


def _count_executed_markers(source: str, marker: str) -> int:
    """``echo`` を伴わない（=実行出力とみなせる）marker 出現数を数える純粋関数。

    反射ページでは ``echo {marker}`` の並びで現れる（生でも HTML エスケープ後でも
    ``echo wscanEVO…``）。一方コマンドが実行された場合は ``echo`` が消費され marker
    単体が出力される。よって「marker 直前の小窓に ``echo`` が無い出現」を実行出力として数える。
    """
    if not source or not marker:
        return 0
    low = source.lower()
    needle = marker.lower()
    count = 0
    start = 0
    while True:
        idx = low.find(needle, start)
        if idx == -1:
            return count
        window = low[max(0, idx - 24):idx]
        if "echo" not in window:
            count += 1
        start = idx + len(needle)


def _echo_marker_executed(source: str, marker: str) -> bool:
    """``echo {marker}`` がシェル実行された（=単なる反射ではない）かを判定する純粋関数。"""
    return _count_executed_markers(source, marker) > 0


class OSInjectionScanner(BaseScanner):
    """OS Command Injection vulnerability scanner."""

    CHECK_TYPE = "os"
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

    SEVERITY = "critical"
    SUPPORTS_JSON_BODY = True

    async def scan_injection_point(
        self,
        ip: InjectionPoint,
        field: dict,
    ) -> list[Finding]:
        """Scan a form field or URL parameter for OS command injection."""
        findings = []
        field_name = field.get("name", "unknown")
        payloads = await self.get_payloads(field_name, ip.url, ip=ip)

        if self.monitor:
            await self.monitor.emit_status(
                f"OS injection testing: {field_name} on {ip.url}"
            )

        # Baseline: capture pre-existing patterns and response time
        # baseline もフィールドへの投入なので監査ログに残す（log_payload_test 一元化の不変条件）。
        fp = self._payload_fingerprint(ip, "baseline_os_test")
        await self.log_payload_test(
            field_name, "baseline_os_test", "os_baseline", ip.url, payload_fingerprint=fp
        )
        # typed dispatch() 経由。legacy (source, pair) は state を問わずそのまま使う（非 SENT でも
        # source が非空のことがある。state で分岐して捨てず判定は従来どおり source/pair のみ）。
        baseline_result = await self.dispatch(ip, "baseline_os_test", probe_role="baseline")
        baseline_source, baseline_pair = baseline_result.source, baseline_result.pair
        bound = baseline_pair.get("_probe_evidence")
        baseline_ids = (bound[1],) if bound and len(bound) > 1 and bound[1] else ()
        _b_req = baseline_pair.get("request", {})
        _b_resp = baseline_pair.get("response", {})
        _b_ts_req = _b_req.get("timestamp", 0)
        _b_ts_resp = _b_resp.get("timestamp", 0)
        baseline_time = (
            float(_b_ts_resp - _b_ts_req)
            if _b_ts_req and _b_ts_resp
            else 0.0
        )
        # Threshold = baseline + 2.8 s (injected sleep) with 0.5 s margin
        time_threshold = max(2.8, baseline_time + 2.8)

        planned_standard_count = len(payloads)
        executed_standard_count = 0
        unexecutable_standard_count = 0
        auth_lost = [False]

        async def _test_payload(
            payload: str, check_label: str = "os", echo_baseline: str = ""
        ) -> bool:
            wave = "standard" if check_label == "os" else ("evolution" if check_label == "os_evolved" else "mutation")
            fp = self._payload_fingerprint(ip, payload)
            await self.log_payload_test(field_name, payload, check_label, ip.url, payload_fingerprint=fp)

            # Apply payload
            result = await self.dispatch(
                ip, payload, probe_role="attack", probe_wave=wave, baseline_attempt_ids=baseline_ids
            )
            source, pair = result.source, result.pair
            if pair.get("_authentication_lost"):
                auth_lost[0] = True

            # --- Check 1: Command output in response (not pre-existing in baseline) ---
            match = self.check_response_for_patterns(source, OS_OUTPUT_PATTERNS)
            # 進化wave の echo マーカーは「シェル実行された出力」のときだけ採用する。
            # 入力を反射するだけのページでは marker が応答に現れるが、それは
            # `echo {marker}` の反射であって実行ではない（誤検知）。
            marker_match = re.search(r"\bwscanEVO\d+\b", payload)
            marker = marker_match.group(0) if marker_match else ""
            if (
                not match
                and check_label.endswith("_evolved")
                and marker
                # stored/反射エンドポイントでは evolution probe の素の marker が永続化され、
                # 後続ペイロードの応答（一覧）にもそのまま現れる。そこで「実行出力とみなせる
                # marker 出現数」が probe 後 baseline より**増えた**ときだけ実行と判定する。
                # 単に baseline に marker があるだけでは握り潰さないため、stored かつ実際に
                # 注入可能なケース（出力が baseline より1つ増える）も取りこぼさない。
                and _count_executed_markers(source or "", marker)
                > _count_executed_markers(echo_baseline or "", marker)
            ):
                match = marker
            if match:
                # baseline が *まったく取れなかった*（本文も pair も無い＝リクエスト
                # 失敗）ときだけ「既存 vs 新規」を判別できないので finding を出さない。
                # 次のいずれかが有れば有効な対照として使う:
                #   - baseline_source（本文）… フォーム送信で network pair は捕捉でき
                #     なくてもページ本文は得られる場合がある（pair 空・本文あり）。
                #   - baseline_pair（成功リクエスト）… 空 200/204 でも本文比較で
                #     「既存パターン無し」を示せる（本文空・pair あり）。
                # 黙って見逃すと検出力低下に気づけないので scan note に記録する。
                if not baseline_source and not baseline_pair:
                    self._record_scan_note(
                        f"baseline_unavailable:{self.CHECK_TYPE}: "
                        f"suppressed match '{match}' at {ip.url}"
                    )
                else:
                    baseline_match = self.check_response_for_patterns(
                        baseline_source, OS_OUTPUT_PATTERNS
                    )
                    if not baseline_match:
                        self._probe_decision(
                            pair, True, "os_payload_oracle",
                            baseline_attempt_ids=baseline_ids,
                            rationale=f"OS command output detected: {match}",
                        )
                        finding = await self.record_finding(
                            url=ip.url,
                            field_name=field_name,
                            payload=payload,
                            evidence=f"OS command output detected in response: '{match}'",
                            pair=pair,
                            severity="critical",
                            confidence="likely",
                            injection_point=ip,
                        )
                        findings.append(finding)
                        return True

            # --- Check 2: Time-based blind injection ---
            # 固定リストに加え、sleep/ping/timeout を含む任意のペイロード
            # （community・進化wave 由来）でも遅延判定を行う。
            if payload in TIME_BASED_PAYLOADS or _is_time_based_os(payload):
                if self.response_time_exceeded(pair, threshold=time_threshold):
                    self._probe_decision(
                        pair, True, "os_payload_oracle",
                        baseline_attempt_ids=baseline_ids,
                        rationale=f"time-based blind OS injection delay observed (>{time_threshold:.1f}s)",
                    )
                    finding = await self.record_finding(
                        url=ip.url,
                        field_name=field_name,
                        payload=payload,
                        evidence=f"Time-based blind OS injection: response delayed (>{time_threshold:.1f}s, baseline {baseline_time:.2f}s)",
                        pair=pair,
                        severity="high",
                        injection_point=ip,
                    )
                    findings.append(finding)
                    return True

            self._probe_decision(
                pair, False, "os_payload_oracle",
                baseline_attempt_ids=baseline_ids,
                rationale="no OS injection command output or timing delay observed",
            )
            await asyncio.sleep(0.2 * self.sleep_factor)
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

        # ── probe ledger 整合性検証（os standard sweep） ──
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
            # 再開で保存済みの候補を使うときは probe を打たないので、冒頭の基準値がそのまま使える
            no_new_probe = (self._resumed_adaptive_unit(ip)
                            and self._candidate_snapshot(ip, "evolution")[0])
            extra_payloads = await self.evolved_payloads(
                ip.url,
                ip.form_index,
                ip.parameter_id,
                ip.legacy_is_url_param(),
                dom_index=ip.submit_index,
            )
            # evolved_payloads は内部で marker 付き probe を投入する。stored 系では
            # この probe が一覧へ永続化されるため、probe 後の状態を baseline 化して
            # echo マーカー誤検知ガード（_test_payload 内）に渡す。
            echo_baseline = baseline_source if no_new_probe else ""
            if extra_payloads and not no_new_probe:
                await self.log_payload_test(
                    field_name, "baseline_os_test", "os_baseline", ip.url
                )
                echo_baseline = (await self.dispatch(ip, "baseline_os_test")).source
            for payload in extra_payloads:
                if await _test_payload(payload, "os_evolved", echo_baseline) and self._stops_wave(payload, findings):
                    break

        # --- Mutation wave: キャップで漏れた time-based(blind) 等を確実に投入 ---
        if not self._builtin_findings(findings):
            mutated = await self.mutated_payloads(field_name, ip.url, payloads, ip=ip)
            for payload in mutated:
                if await _test_payload(payload, "os_mutation") and self._stops_wave(payload, findings):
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
            finding.field_name, "baseline_os_test", "os_verify_baseline", finding.url
        )
        baseline_source, baseline_pair = await self._apply_ip(ip, "baseline_os_test")
        await self.log_payload_test(
            finding.field_name, finding.payload, "os_verify", finding.url
        )
        source, pair = await self._apply_ip(ip, finding.payload)

        body = pair.get("response", {}).get("body", "") or source or ""
        match = self.check_response_for_patterns(body, OS_OUTPUT_PATTERNS)
        if match:
            baseline_body = (
                baseline_pair.get("response", {}).get("body", "")
                or baseline_source
                or ""
            )
            if baseline_body:
                baseline_match = self.check_response_for_patterns(
                    baseline_body,
                    OS_OUTPUT_PATTERNS,
                )
                if baseline_match:
                    return False
            return True

        # 進化wave の echo マーカー型 finding は検知と同じ判定で再現確認する
        # （OS_OUTPUT_PATTERNS には該当しないため、ここを欠くと verify で未確証になる）。
        marker_match = re.search(r"\bwscanEVO\d+\b", finding.payload or "")
        if marker_match:
            marker = marker_match.group(0)
            baseline_body = (
                baseline_pair.get("response", {}).get("body", "")
                or baseline_source
                or ""
            )
            if _count_executed_markers(body, marker) > _count_executed_markers(
                baseline_body, marker
            ):
                return True

        if finding.payload in TIME_BASED_PAYLOADS or _is_time_based_os(finding.payload):
            # baseline_pair は no-sleep の対照リクエスト。これと payload 応答の
            # 経過時間を比較し、(1) 閾値超え かつ (2) 対照より十分(>=2.0s)遅い
            # ことを両方要求する。恒常的に遅いだけのエンドポイント（対照も遅い）を
            # time-based 陽性と誤検知しないため（sqli の verify と同じ判定）。
            sleep_elapsed = self.response_elapsed(pair)
            control_elapsed = self.response_elapsed(baseline_pair)
            baseline_time = control_elapsed or 0.0
            time_threshold = max(2.8, baseline_time + 2.8)
            if sleep_elapsed is None:
                return self.response_time_exceeded(pair, threshold=time_threshold)
            if sleep_elapsed < time_threshold:
                return False
            if control_elapsed is not None and (sleep_elapsed - control_elapsed) < 2.0:
                return False
            return True

        return False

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
                    f"[warn] os: _apply_payload failed on {field_name} @ {url}: {exc}"
                )
            return "", {}
