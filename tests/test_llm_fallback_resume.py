"""LLM 枯渇の停止・一時停止と ``--resume``（実 engine と checkpoint、ブラウザと通信なし）。

差し替えるのはブラウザへの送信と LLM の生成だけで、単位の実行・送信記録・完了記録は本物を通す。
"""
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from wscan import engine as engine_module
from wscan.checkpoint import load_checkpoint
from wscan.engine import CrawledPage, ScanEngine
from wscan.injection_point import InjectionPoint
from wscan.intervention import AbortScan
from wscan.scanners.base import BaseScanner

URL = "http://fixture.test/"
PAYLOADS = ["p1", "p2", "p3"]
FIELD = {"name": "q", "type": "text"}


class Scanner(BaseScanner):
    CHECK_TYPE = "xss"
    GENERATES_BEFORE_SEND = True

    def __init__(self, engine, check="xss"):
        super().__init__(engine)
        self.CHECK_TYPE = check
        self.sent = []
        self.on_send = None

    async def scan_field(self, *args, **kwargs):
        return []

    async def scan_injection_point(self, ip, field):
        for payload in await self.get_payloads(ip.parameter_id, ip.url, ip=ip):
            await self.log_payload_test(ip.parameter_id, payload, self.CHECK_TYPE, ip.url)
            await self._apply_ip(ip, payload)
        return []

    async def _apply_ip_unrecorded(self, ip, payload):
        self.sent.append(payload)
        if self.on_send:
            await self.on_send(payload)
        return "", {}


class Monitor:
    def has_operator(self):
        return True

    async def emit_intervention_state(self, **state):
        pass

    async def emit_status(self, message, level):
        pass

    async def emit_progress(self, **progress):
        pass

    async def emit_payload_test(self, *args):
        pass


def make_engine(out, *, resume=False, monitor=None, checks=("xss",), generate=None, adaptive=False):
    engine = ScanEngine(
        URL, checks=list(checks), llm_provider="none", output_dir=out, open_report=False,
        enable_waf_detection=False, enable_ai_analysis=False, enable_payload_learning=False,
        enable_adaptive_payloads=adaptive, monitor=monitor,
        resume_dir=str(out) if resume else "",
    )
    engine._browser = SimpleNamespace(
        dialog_total=0, get_page_source=AsyncMock(return_value="<html></html>"),
        network=SimpleNamespace(status_counts={}),
    )
    engine.scanners = {check: Scanner(engine, check) for check in checks}
    engine.payload_gen.generate = generate or AsyncMock(return_value=list(PAYLOADS))
    engine._init_checkpoint()
    engine.controller._active = True
    engine._llm_gate_open = True
    engine.adaptive_enabled = adaptive
    return engine


def scan(engine):
    return engine._scan_field(URL, 0, dict(FIELD))


def ip_of(engine):
    return engine._injection_point_for(URL, "q", 0, False)


def done(engine, check="xss"):
    return engine._checkpoint_is_done_ip(ip_of(engine), check)


def has_send_record(out, check="xss"):
    ip = InjectionPoint.for_form(URL, "q", 0)
    return load_checkpoint(out).has_payload_fingerprint_record_ip(ip, check)


def exhausted_generation(engine_ref, action, role="payload", then=None):
    """生成中に候補が尽きる。``then`` は判断待ちが解けた後の戻り値。"""
    async def generate(**kwargs):
        await engine_ref[0]._on_llm_exhausted(action, role, "permanent")
        return list(then or PAYLOADS)

    return generate


def resumed_sends(out):
    engine = make_engine(out, resume=True)
    asyncio.run(scan(engine))
    return engine.scanners["xss"].sent, done(engine)


# ── 指摘 1: 1 件も送っていない中断は、resume で最初から検査する ─────────

def test_stop_during_generation_leaves_no_send_record(tmp_path):
    ref = []
    ref.append(make_engine(tmp_path, generate=exhausted_generation(ref, "stop")))

    with pytest.raises(AbortScan):
        asyncio.run(scan(ref[0]))
    ref[0]._save_checkpoint()

    assert not has_send_record(tmp_path)
    assert resumed_sends(tmp_path) == (PAYLOADS, True)


def test_operator_abort_while_generating_leaves_no_send_record(tmp_path):
    async def generate(**kwargs):
        await ref[0].controller._handle_command("abort")
        return list(PAYLOADS)

    ref = [make_engine(tmp_path, generate=generate)]
    with pytest.raises(AbortScan):
        asyncio.run(scan(ref[0]))
    ref[0]._save_checkpoint()

    assert ref[0].scanners["xss"].sent == []
    assert resumed_sends(tmp_path) == (PAYLOADS, True)


def test_send_record_is_saved_before_the_first_send(tmp_path):
    seen = []

    async def on_send(payload):
        seen.append(has_send_record(tmp_path))
        raise KeyboardInterrupt  # 最初の送信の直後にプロセスが落ちた

    engine = make_engine(tmp_path)
    engine.scanners["xss"].on_send = on_send
    with pytest.raises(KeyboardInterrupt):
        asyncio.run(scan(engine))

    assert seen == [True]
    assert resumed_sends(tmp_path) == ([], False)  # 送ったか分からない単位は再送しない


def test_send_record_is_saved_before_a_send_outside_apply_ip(tmp_path):
    engine = make_engine(tmp_path)
    scanner = engine.scanners["xss"]
    seen = []

    async def direct_send(ip, field):
        await scanner.get_payloads(ip.parameter_id, ip.url, ip=ip)
        seen.append(has_send_record(tmp_path))  # SQLi の baseline のような直接送信の直前
        return []

    scanner.scan_injection_point = direct_send
    asyncio.run(scan(engine))
    assert seen == [True]


# ── 指摘 2: 計画の段階の中断は、中断として伝わる ──────────────────

def test_abort_during_planning_propagates_as_abort(tmp_path):
    engine = make_engine(tmp_path)
    engine.use_planner = True
    finished = []

    async def analyze_page(**kwargs):
        if kwargs["url"].endswith("a"):
            raise AbortScan("stop")
        await asyncio.sleep(0.05)
        finished.append(kwargs["url"])
        return SimpleNamespace(page_purpose="p", fields=[])

    engine.attack_planner.analyze_page = analyze_page
    pages = [
        CrawledPage(url=URL + name, html="", forms=[{"inputs": [dict(FIELD)]}], url_params=[], depth=0)
        for name in ("a", "b")
    ]

    with pytest.raises(AbortScan):
        asyncio.run(engine._phase_plan(pages))
    assert finished == [URL + "b"]  # 他の計画タスクは終わらせてから送出する


# ── 指摘 4: 送り終えた決定論の単位は完了にする ────────────────────

def test_llm_stop_lets_the_unit_being_sent_finish_then_stops(tmp_path):
    engine = make_engine(tmp_path, checks=("xss", "sqli"))
    engine.scanners["sqli"].GENERATES_BEFORE_SEND = False  # 生成を待たない次の検査

    async def stop_after_first(payload):
        if len(engine.scanners["xss"].sent) == 1:
            with pytest.raises(AbortScan):  # 別の単位の LLM 呼び出しが尽きた
                await asyncio.create_task(engine._on_llm_exhausted("stop", "payload", "permanent"))

    engine.scanners["xss"].on_send = stop_after_first
    with pytest.raises(AbortScan):
        asyncio.run(scan(engine))

    assert engine.scanners["xss"].sent == PAYLOADS and done(engine)
    assert engine.scanners["sqli"].sent == [] and not done(engine, "sqli")
    assert engine.scan_aborted


def test_operator_abort_still_cuts_the_unit_being_sent(tmp_path):
    engine = make_engine(tmp_path)

    async def abort(payload):
        engine_module._stop_for_llm(engine)
        await engine.controller._handle_command("abort")

    engine.scanners["xss"].on_send = abort
    with pytest.raises(AbortScan):
        asyncio.run(scan(engine))

    assert engine.scanners["xss"].sent == PAYLOADS[:1] and not done(engine)


def test_unit_finished_during_the_llm_pause_is_recorded(tmp_path):
    engine = make_engine(tmp_path, monitor=Monitor())

    async def run():
        engine.controller.request_pause()
        await scan(engine)

    asyncio.run(run())
    assert engine.scanners["xss"].sent == PAYLOADS and done(engine)


def test_verification_resend_does_not_reopen_the_send_record(tmp_path):
    engine = make_engine(tmp_path)
    asyncio.run(scan(engine))
    ip = ip_of(engine)
    engine._verifying = True

    asyncio.run(engine.scanners["xss"]._apply_ip(ip, "p1"))

    complete, _, reason = engine.checkpoint.get_payload_fingerprints_ip(ip, "xss")
    assert (complete, reason) == (True, "")


# ── 指摘 3: 適応検査は判断を待ち、待った単位は完了にしない ──────────

@pytest.mark.parametrize("pause_by_user", [True, False])
@pytest.mark.parametrize("choice", ["resume", "abort"])
def test_adaptive_unit_waits_and_is_not_recorded(tmp_path, pause_by_user, choice):
    engine = make_engine(tmp_path, monitor=Monitor(), adaptive=True)
    engine._adaptive_llm_available = True

    async def adaptive_generate(**kwargs):
        if pause_by_user:
            await engine.controller._handle_command("pause")
        await engine._on_llm_exhausted("pause", "adaptive", "permanent")
        return [], "permanent"

    engine.adaptive_engine = SimpleNamespace(generate=adaptive_generate)

    async def run():
        call = asyncio.create_task(scan(engine))
        await asyncio.sleep(0.1)
        assert not call.done()
        await engine.controller._handle_command(choice)
        if choice == "abort":
            with pytest.raises(AbortScan):
                await call
        else:
            await call

    asyncio.run(run())
    assert done(engine)  # 送り終えた標準の単位
    assert not done(engine, "(adaptive:xss)")


# ── 指摘 5: 判断を待った時間は欄の時間予算に数えない ────────────────

def test_waiting_for_the_operator_does_not_consume_the_field_budget(tmp_path):
    ref = []
    ref.append(make_engine(
        tmp_path, monitor=Monitor(), checks=("xss", "sqli"),
        generate=exhausted_generation(ref, "pause"),
    ))
    engine = ref[0]
    engine._field_attack_budget_s = 1.0

    async def run():
        call = asyncio.create_task(scan(engine))
        await asyncio.sleep(1.2)
        await engine.controller._handle_command("resume")
        await call

    asyncio.run(run())
    assert engine.scanners["xss"].sent == PAYLOADS
    assert engine.scanners["sqli"].sent == PAYLOADS
    assert not any(e.startswith("field_budget") for e in engine.wave_errors)
