"""
DOM-based XSS Scanner (S-1)
Detects client-side XSS by hooking dangerous DOM sinks via Playwright's
page.add_init_script(). A unique marker is injected into each field; the
monitoring script captures any write to innerHTML, document.write, eval,
location.href etc. that contains the marker, confirming DOM-based XSS.
"""
from .. import output_masks
import asyncio
import re
import uuid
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

# JavaScript injected before page load — patches dangerous DOM sinks.
# Any call whose argument contains the unique marker is recorded in
# window.__wscan_domxss_log as {sink, data}.
_HOOK_SCRIPT = r"""
(function() {
    window.__wscan_domxss_log = [];
    var _marker = '__WSCAN_DOMXSS__';

    function _record(sink, data) {
        if (typeof data !== 'string' || data.indexOf(_marker) === -1) return;
        // 判定は Python 側の data[:200] だけ。同じ範囲にある marker と sink の組が
        // 同じ 2 件目以降は、判定にも出力にも使わないので残さない。
        var found = data.slice(0, 400).match(/^[\s\S]{0,200}/u)[0].match(/__WSCAN_DOMXSS__[0-9a-fA-F]*/g);
        if (!found) return;
        // 重ねて入れた hook も同じ記録先へ書くので、記録済みの組と上限は記録先に持つ。
        var log = window.__wscan_domxss_log;
        var seen = log.seen || (log.seen = Object.create(null));
        var key = sink + ' ' + found.join(' ');
        if (seen[key] || log.dropped) return;
        if (log.length >= 2000) {
            log.dropped = true;
            log.push({sink: sink, data: '', dropped: true});
            return;
        }
        seen[key] = true;
        // 伏せる前に切ると秘密の断片が残る。出力の切り詰めは Python 側で行う。
        log.push({sink: sink, data: data.slice(0, 4000)});
    }

    // innerHTML / outerHTML
    var _descInner = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
    if (_descInner && _descInner.set) {
        Object.defineProperty(Element.prototype, 'innerHTML', {
            set: function(v) { _record('innerHTML', v); _descInner.set.call(this, v); },
            get: _descInner.get,
            configurable: true,
        });
    }
    var _descOuter = Object.getOwnPropertyDescriptor(Element.prototype, 'outerHTML');
    if (_descOuter && _descOuter.set) {
        Object.defineProperty(Element.prototype, 'outerHTML', {
            set: function(v) { _record('outerHTML', v); _descOuter.set.call(this, v); },
            get: _descOuter.get,
            configurable: true,
        });
    }

    // document.write / writeln
    var _origWrite = document.write.bind(document);
    document.write = function() {
        for (var i = 0; i < arguments.length; i++) _record('document.write', String(arguments[i]));
        return _origWrite.apply(document, arguments);
    };
    var _origWriteln = document.writeln.bind(document);
    document.writeln = function() {
        for (var i = 0; i < arguments.length; i++) _record('document.writeln', String(arguments[i]));
        return _origWriteln.apply(document, arguments);
    };

    // eval
    var _origEval = window.eval;
    window.eval = function(code) {
        _record('eval', String(code));
        return _origEval.call(window, code);
    };

    // setTimeout / setInterval with string arg
    var _origSTO = window.setTimeout;
    window.setTimeout = function(fn) {
        if (typeof fn === 'string') _record('setTimeout', fn);
        return _origSTO.apply(window, arguments);
    };
    var _origSI = window.setInterval;
    window.setInterval = function(fn) {
        if (typeof fn === 'string') _record('setInterval', fn);
        return _origSI.apply(window, arguments);
    };

    // location.href / location.assign / location.replace
    var _descHref = Object.getOwnPropertyDescriptor(Location.prototype, 'href');
    if (_descHref && _descHref.set) {
        Object.defineProperty(Location.prototype, 'href', {
            set: function(v) { _record('location.href', v); _descHref.set.call(this, v); },
            get: _descHref.get,
            configurable: true,
        });
    }

    // insertAdjacentHTML
    var _origIAH = Element.prototype.insertAdjacentHTML;
    Element.prototype.insertAdjacentHTML = function(pos, html) {
        _record('insertAdjacentHTML', html);
        return _origIAH.call(this, pos, html);
    };
})();
"""

# Payload template — marker is embedded so the sink hook recognises it
_DOM_XSS_PAYLOAD = "__WSCAN_DOMXSS__{uid}<img src=x onerror=alert(1)>"


class DOMXSSScanner(BaseScanner):
    """DOM-based XSS scanner — hooks client-side sinks via Playwright."""

    CHECK_TYPE = "dom_xss"
    CONTRACT = ScannerContract(
        execution_kinds=frozenset({ExecutionKind.FIELD_INJECTION}),
        capabilities=(
            CarrierCapability(
                carrier=Carrier.QUERY, state=CapabilityState.SUPPORTED,
                value_kinds=frozenset({ValueKind.STRING}),
                transports=frozenset({TransportKind.DOM, TransportKind.PLAYWRIGHT}),
                payload_shapes=frozenset({PayloadShape.SCALAR}),
                browser_required=True,
            ),
            CarrierCapability(
                carrier=Carrier.FORM, state=CapabilityState.SUPPORTED,
                value_kinds=frozenset({ValueKind.STRING}),
                transports=frozenset({TransportKind.DOM, TransportKind.PLAYWRIGHT}),
                payload_shapes=frozenset({PayloadShape.SCALAR}),
                browser_required=True,
            ),
            CarrierCapability(
                carrier=Carrier.JSON, state=CapabilityState.PLANNED,
                reason="DOM 実行を伴う JSON body 経路は未接続",
                task="0035-D",
            ),
            CarrierCapability(
                carrier=Carrier.XML, state=CapabilityState.PLANNED,
                reason="DOM XSS の carrier 別 dispatcher は未接続",
                task="0035-D",
            ),
            CarrierCapability(
                carrier=Carrier.MULTIPART, state=CapabilityState.PLANNED,
                reason="DOM XSS の carrier 別 dispatcher は未接続",
                task="0035-D",
            ),
            CarrierCapability(
                carrier=Carrier.HEADER, state=CapabilityState.PLANNED,
                reason="DOM XSS の carrier 別 dispatcher は未接続",
                task="0035-D",
            ),
            CarrierCapability(
                carrier=Carrier.COOKIE, state=CapabilityState.PLANNED,
                reason="DOM XSS の carrier 別 dispatcher は未接続",
                task="0035-D",
            ),
            CarrierCapability(
                carrier=Carrier.PATH, state=CapabilityState.PLANNED,
                reason="DOM XSS の carrier 別 dispatcher は未接続",
                task="0035-D",
            ),
            CarrierCapability(
                carrier=Carrier.GRAPHQL, state=CapabilityState.PLANNED,
                reason="DOM XSS の carrier 別 dispatcher は未接続",
                task="0035-D",
            ),
            CarrierCapability(
                carrier=Carrier.WEBSOCKET, state=CapabilityState.PLANNED,
                reason="DOM XSS の carrier 別 dispatcher は未接続",
                task="0035-D",
            ),
        ),
        cost=CostClass.HIGH,
    )

    SEVERITY = "critical"
    SUPPORTS_JSON_BODY = False

    async def _ensure_hook(self) -> None:
        """シンクフックを「各ページに対して一度だけ」登録する。

        ``page.add_init_script`` は呼ぶたびに別個のスクリプトとして蓄積され、
        以降の全ナビゲーションで多重実行される。フィールドごとに呼ぶと
        innerHTML 等の setter が何重にもラップされ、ログ重複・性能劣化・
        他スキャナのページ遷移への波及を招く。

        並列ワーカーは ContextVar で ``browser.page`` を差し替えるため、単一属性
        では「ページ単位 1 回」を保証できない。登録済みページを ``WeakSet`` で
        管理し、ページごとに 1 回だけ登録する（GC されたページは自動で外れる）。
        """
        from weakref import WeakSet

        page = self.browser.page
        hooked = getattr(self, "_hooked_pages", None)
        if hooked is None:
            hooked = self._hooked_pages = WeakSet()
        if page in hooked:
            return
        await page.add_init_script(_HOOK_SCRIPT)
        hooked.add(page)

    async def scan_injection_point(
        self,
        ip: InjectionPoint,
        field: dict,
    ) -> list[Finding]:
        # DOM sink/dialog 実行に依存するため、ブラウザ遷移しない JSON 注入は扱わない。
        if ip.location == "json_body":
            return []

        findings = []
        field_name = ip.parameter_id

        if self.monitor:
            await self.monitor.emit_status(
                f"DOM-XSS testing: {field_name} on {ip.url}"
            )

        # DOM-XSS は独自シグネチャの _apply_payload を直送し base._apply_ip の
        # 時間ボックス gate を通らない。フィールド期限超過後は初期 probe も送らず短絡する
        # （truncated 記録は _field_budget_gate 内。equivalence/evolution/stored_xss と同扱い）。
        if self._field_budget_gate():
            return findings

        uid = uuid.uuid4().hex[:8]
        payload = _DOM_XSS_PAYLOAD.replace("{uid}", uid)
        marker = f"__WSCAN_DOMXSS__{uid}"

        await self.log_payload_test(field_name, payload, "dom_xss", ip.url)

        try:
            source, pair, log, decision_id = await self._observe_payload(ip, payload, marker, trigger=True)
        except Exception:
            return []

        for entry in log:
            sink = entry.get("sink", "unknown")
            data = entry.get("data", "")
            if marker in data[:200]:
                finding = await self.record_finding(
                    url=ip.url,
                    field_name=field_name,
                    payload=payload,
                    evidence=(
                        f"DOM-based XSS: payload marker reached sink '{sink}'. "
                        f"Data excerpt: {output_masks.clip(data, 120)}"
                    ),
                    pair=pair,
                    severity="critical",
                    confidence="confirmed",
                    evidence_type="dom_xss_sink",
                    evidence_details={
                        "sink": sink,
                        "marker": marker,
                        "browser_decision_id": decision_id or "",
                        "data_excerpt": output_masks.clip(data, 200),
                    },
                    reproduction_steps=[
                        f"Open {ip.url}",
                        f"Inject the payload into field '{field_name}'.",
                        f"Observe that the marker reaches DOM sink '{sink}'.",
                    ],
                    injection_point=ip,
                )
                findings.append(finding)
                break  # One sink is enough evidence

        # Also check if alert fired (extra confirmation)
        if not findings and self.browser.dialog_fired and marker in self.browser.dialog_message:
            finding = await self.record_finding(
                url=ip.url,
                field_name=field_name,
                payload=payload,
                evidence=f"DOM-based XSS confirmed: alert() fired with marker in dialog",
                pair=pair,
                severity="critical",
                dialog_confirmed=True,
                dialog_message=self.browser.dialog_message,
                confidence="confirmed",
                evidence_type="dom_xss_dialog",
                evidence_details={
                    "marker": marker,
                        "browser_decision_id": decision_id or "",
                    "dialog_message": self.browser.dialog_message,
                },
                reproduction_steps=[
                    f"Open {ip.url}",
                    f"Inject the payload into field '{field_name}'.",
                    "Observe the browser JavaScript dialog.",
                ],
                injection_point=ip,
            )
            findings.append(finding)

        if not findings:
            extra_payloads = await self.evolved_payloads(
                ip.url,
                ip.form_index,
                ip.parameter_id,
                ip.legacy_is_url_param(),
                dom_index=ip.submit_index,
            )
            for raw_payload in extra_payloads:
                # evolved payload も直送のため各送信前に gate を再チェックし、
                # 期限超過後は残りを送らず打ち切る（送信済み分の findings は返す）。
                if self._field_budget_gate():
                    break
                payload = marker + raw_payload
                await self.log_payload_test(
                    field_name, payload, "dom_xss_evolved", ip.url
                )
                try:
                    self.browser.reset_dialog()
                    source, pair, log, decision_id = await self._observe_payload(ip, payload, marker, evolved=True)
                except Exception:
                    continue

                for entry in log or []:
                    sink = entry.get("sink", "unknown")
                    data = entry.get("data", "")
                    if marker in data[:200]:
                        finding = await self.record_finding(
                            url=ip.url,
                            field_name=field_name,
                            payload=payload,
                            evidence=(
                                f"DOM-based XSS: payload marker reached sink '{sink}'. "
                                f"Data excerpt: {output_masks.clip(data, 120)}"
                            ),
                            pair=pair,
                            severity="critical",
                            confidence="confirmed",
                            evidence_type="dom_xss_sink",
                            evidence_details={
                                "sink": sink,
                                "marker": marker,
                        "browser_decision_id": decision_id or "",
                                "data_excerpt": output_masks.clip(data, 200),
                            },
                            reproduction_steps=[
                                f"Open {ip.url}",
                                f"Inject the payload into field '{field_name}'.",
                                f"Observe that the marker reaches DOM sink '{sink}'.",
                            ],
                            injection_point=ip,
                        )
                        findings.append(finding)
                        break
                if findings:
                    break

        return findings

    async def _observe_payload(self, ip, payload, marker, *, trigger=False, evolved=False,
                               verify=False, parent=None):
        from wscan.browser_evidence import operation, decision
        from wscan.request_logger import current_probe
        from wscan.probe_ledger import Transport
        br = self.browser
        logger = getattr(self.engine, "request_logger", None)
        with operation(br, "dom_xss", role="verify" if verify else "attack", ip=ip, parent=parent) as context:
            if evolved:
                await br.page.add_init_script(_HOOK_SCRIPT)
            else:
                await self._ensure_hook()
            source, pair = await self._apply_payload(ip.url, ip.parameter_id, payload,
                                                      ip.submit_index, ip.legacy_is_url_param())
            if not verify:
                self._record_attempt(ip, payload, source, pair)
            await asyncio.sleep((0.5 if verify else 2.0) * self.sleep_factor)
            trigger_ok = True
            if trigger and not br.dialog_fired:
                try:
                    if await br.trigger_injected_handlers(payload):
                        await asyncio.sleep(0.3 * self.sleep_factor)
                except Exception:
                    trigger_ok = False
            log = await br.page.evaluate("() => window.__wscan_domxss_log || []")
            if any(e.get("dropped") for e in log or []):
                self._record_scan_note(f"dom_xss_log_full:{ip.parameter_id}")
            hook_observed = True
            if context is not None:
                try:
                    hook_observed = await br.page.evaluate("() => Array.isArray(window.__wscan_domxss_log)") is True
                except Exception:
                    hook_observed = False
            matched = any(marker in (e.get("data", "") or "")[:200] for e in log or [])
            # The legacy oracle below is unchanged; evidence accepts only an explicitly bound dialog.
            dialog_match = context and any(marker in message for message in context["dialogs"].values())
            req = (pair or {}).get("request") or {}
            probe = current_probe(logger)
            correlated = bool(probe and req.get("_probe_context") is probe
                              and req.get("_probe_attempt_id") in probe["requests"]
                              and (pair.get("response") or {}).get("status") is not None)
            if correlated:
                logger.observe_request(probe, req["_probe_attempt_id"],
                                       {"request": req, "response": pair["response"]}, Transport.PLAYWRIGHT)
            status = (pair.get("response") or {}).get("status")
            failure = ("blocked" if status in {403, 429} else "transport_error" if isinstance(status, int) and status >= 500
                       else "unexecutable" if isinstance(status, int) and status >= 400 else None)
            did = decision(br, context, matched=matched or bool(dialog_match), outcome=failure,
                           complete=bool(source) and isinstance(log, list) and trigger_ok and correlated and hook_observed and not failure,
                           rule="dom_xss_verify" if verify else "dom_xss_payload_oracle",
                           material=str(log), request_attempt_id=req.get("_probe_attempt_id") or "")
            return source, pair, log, did

    async def _evolution_probe(
        self,
        url: str,
        form_index: int,
        field_name: str,
        is_url_param: bool,
        *,
        dom_index: int | None = None,
    ) -> tuple[str, set[str], dict]:
        """文脈 probe の判定を保ち、非標準 3 引数 transport で送信する。"""
        # この override も browser を直叩きして base._apply_ip の gate を通らない。
        # フィールド期限超過後は送らず空観測を返す（base._evolution_probe / 従来の失敗時と同扱い）。
        if self._field_budget_gate():
            return "", set(), {}
        try:
            from wscan import context_mutator

            marker = context_mutator.make_marker()
            probe = context_mutator.make_char_probe(marker)
            await self.log_payload_test(
                field_name,
                probe,
                f"{self.CHECK_TYPE}_evolution_probe",
                url,
            )
            source, pair = await self._apply_payload(
                url,
                field_name,
                probe,
                form_index if dom_index is None else dom_index,
                is_url_param,
            )
            response_source = (
                (pair.get("response", {}) or {}).get("body") or source or ""
            )
            surviving = context_mutator.surviving_chars(response_source, marker)
            detected_context = context_mutator.detect_context(response_source, marker)
            detected_context["marker"] = marker
            return response_source, surviving, detected_context
        except Exception as exc:
            self._note_wave_degradation("evolution_probe", exc)
            return "", set(), {}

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

    def _verify_unavailable(self):
        from wscan.browser_evidence import emit
        emit(self.browser, "decision", check="dom_xss", role="verify",
             outcome="unexecutable", rule="dom_xss_verify")

    async def verify_finding(self, finding: Finding) -> bool | None:
        if finding.evidence_type not in {"dom_xss_sink", "dom_xss_dialog"}:
            self._verify_unavailable()
            return None

        marker = self._marker_for_finding(finding)
        if not marker:
            self._verify_unavailable()
            return None

        # 注入点種別は provenance(injection_location) を優先し、無い旧 Finding のみ
        # URL クエリ推測へ fallback（旧 verify と同じ推測）。scan と同じ明示種別で再送する。
        from urllib.parse import parse_qs, urlparse

        if finding.injection_location:
            is_url_param = finding.injection_location == "url_param"
        else:
            is_url_param = finding.field_name in parse_qs(
                urlparse(finding.url).query, keep_blank_values=True
            )
        try:
            self.browser.reset_dialog()
            await self.log_payload_test(
                finding.field_name, finding.payload, "dom_xss_verify", finding.url
            )
            _dom = getattr(finding, "injection_dom_index", -1)
            _submit_index = _dom if _dom >= 0 else finding.injection_form_index
            ip = (InjectionPoint.for_url_param(finding.url, finding.field_name) if is_url_param
                  else InjectionPoint.for_form(finding.url, finding.field_name, _submit_index))
            parent = (finding.evidence_details or {}).get("browser_decision_id", "")
            _, _, log, _ = await self._observe_payload(ip, finding.payload, marker, verify=True, parent=parent)
        except Exception:
            return None

        for entry in log or []:
            if marker in (entry.get("data", "") or "")[:200]:
                return True

        if self.browser.dialog_fired and marker in self.browser.dialog_message:
            return True

        return False

    async def _dispatch_send(self, ip: "InjectionPoint", payload, **kwargs) -> tuple[str, dict]:
        """dispatch facade の送信 override。

        DOMXSS の _apply_payload は独自シグネチャ (url, field_name, payload, form_index,
        is_url_param) で base の _apply_ip 呼び出し順と異なるため、base の _dispatch_send
        （_apply_ip 経由）だと引数が取り違わる。ここで正しい順で自前 _apply_payload を呼び、
        試行台帳へも記録して標準経路と観測を揃える（送信のみ・DOM hook/検出は scan 本体側）。
        """
        source, pair = await self._apply_payload(
            ip.url, ip.parameter_id, payload,
            ip.submit_index, ip.legacy_is_url_param(),
        )
        self._record_attempt(ip, payload, source, pair)
        return source, pair

    async def _apply_payload(
        self,
        url: str,
        field_name: str,
        payload: str,
        form_index: int = 0,
        is_url_param: bool = False,
    ):
        # **明示の注入点種別**で dispatch する（URL クエリからの推測はしない）。旧 scan 本体は
        # engine の is_url_param を直接使っていたため、form フィールド名がたまたま URL クエリと
        # 同名（例 /search?q=old の form field q）でも form へ送っていた。ここで URL 推測に戻すと
        # test_url_param へ誤経路し form-only DOM XSS を取りこぼす/provenance が url_param になる。
        if is_url_param:
            return await self.browser.test_url_param(url, field_name, payload)

        # 選択された form_index を使う（複数フォームのページで別フォームを潰さない）。
        await self.browser.navigate(url)
        return await self.browser.fill_and_submit_form(form_index, field_name, payload)

    def _marker_for_finding(self, finding: Finding) -> str:
        details = getattr(finding, "evidence_details", {}) or {}
        marker = details.get("marker")
        if marker:
            return str(marker)

        match = re.search(r"__WSCAN_DOMXSS__[0-9a-fA-F]+", finding.payload or "")
        return match.group(0) if match else ""
