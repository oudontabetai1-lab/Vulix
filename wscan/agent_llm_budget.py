"""browser-use の送信を既存の予算台帳へ接続する。本文は保存しない。"""
from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass

from . import llm_budget

# 小型モデルの高い画像係数（基礎 2833 + 最大8 tile × 5667）にも余裕を持つ固定予約。
# base64 の転送 byte 数は画像 token 数ではない。
IMAGE_INPUT_TOKENS = 50000
CLAUDE_IMAGE_INPUT_TOKENS = 5000  # 公式の高解像度上限4784に余裕を持たせる。
DEFAULT_MAX_OUTPUT = 8192  # 長い Agent JSON を 4096 で途中切断しない。
_deadlines = ContextVar("agent_budget_deadlines", default=())
_budget_run = ContextVar("agent_budget_run", default=False)


@dataclass
class _Deadline:
    timeout: asyncio.Timeout
    excluded_until: float = 0.0


class AgentBudgetExhausted(BaseException):
    """browser-use の通常の Exception/retry を抜け、スキャナだけで回収する。"""


def input_parts(args, kwargs, *, strict=False):
    """画像だけ固定値に置き換え、メッセージ・tool/schema の本文を byte で数える。"""
    images = 0

    def clean(value):
        nonlocal images
        if isinstance(value, type) and hasattr(value, "model_json_schema"):
            return value.model_json_schema()
        if hasattr(value, "model_dump"):
            value = value.model_dump(mode="json")
        if isinstance(value, dict):
            if value.get("type") in ("image", "image_url", "input_image"):
                images += 1
                return {"type": "image"}
            return {key: clean(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [clean(item) for item in value]
        if strict and value is not None and not isinstance(value, (str, int, float, bool)):
            raise TypeError("unknown_input")
        return value

    text = json.dumps(clean([args, kwargs]), ensure_ascii=False, default=str)
    return text, images


def estimate_input(args, kwargs, provider="") -> int:
    text, images = input_parts(args, kwargs)
    return llm_budget.estimate_input_tokens(text) + images * (CLAUDE_IMAGE_INPUT_TOKENS if provider == "claude" else IMAGE_INPUT_TOKENS)


@asynccontextmanager
async def active_timeout(seconds):
    """子タスクの予約待ちでも延長できる、実行時間だけの deadline。"""
    async with asyncio.timeout(seconds) as deadline:
        token = _deadlines.set((*_deadlines.get(), _Deadline(deadline)))
        try:
            yield
        finally:
            _deadlines.reset(token)


def exclude_wait(seconds):
    now = asyncio.get_running_loop().time()
    for state in _deadlines.get():
        deadline = state.timeout
        if not deadline.expired() and deadline.when() is not None:
            end = now + seconds
            extra = max(0.0, end - max(now, state.excluded_until))
            state.excluded_until = max(state.excluded_until, end)
            deadline.reschedule(deadline.when() + extra)


def budget_agent_class(base):
    """本体・要素抽出・judge の固定期限を、予算実行中だけ可変期限にする。"""
    import browser_use.agent.service as agent_service
    import browser_use.tools.service as tools_service

    class BudgetAsyncio:
        # asyncio 本体は変更しない。browser-use の2モジュールだけが見る facade。
        def __getattr__(self, name):
            return getattr(asyncio, name)

        async def wait_for(self, awaitable, timeout):
            if not _budget_run.get() or (timeout is not None and timeout <= 0):
                return await asyncio.wait_for(awaitable, timeout)
            async with active_timeout(timeout):
                return await awaitable

    for module in (agent_service, tools_service):
        if module.asyncio is asyncio:
            module.asyncio = BudgetAsyncio()

    class BudgetAgent(base):
        async def run(self, *args, **kwargs):
            token = _budget_run.set(True)
            try:
                return await super().run(*args, **kwargs)
            finally:
                _budget_run.reset(token)

    return BudgetAgent


class AgentBudget:
    def __init__(self, scanner):
        self.scanner = scanner
        self.reason = ""

    def connection(self):
        scanner = self.scanner
        snapshot = scanner.config_snapshot
        if snapshot is not None:
            connection_id = getattr(scanner, "_fallback_connection_id", "")
            if not connection_id:
                role = "recon" if scanner.recon_mode else "agent"
                connection_id = snapshot.resolve_role(role).connection_id
            conn = snapshot.get_connection(connection_id)
            if conn is not None:
                return conn
        return scanner.saved_connection

    @property
    def limited(self):
        return self.scanner.scan_budget_state is not None or llm_budget.has_limits(self.connection())

    @property
    def budgeted(self):
        conn = self.connection()
        return self.scanner.scan_budget_state is not None or any(
            getattr(conn, name, None) is not None for name in ("budget_tokens", "budget_cost_usd"))

    def preflight(self):
        scanner = self.scanner
        candidates = [(self.connection(), scanner.llm_provider, scanner.ollama_url)]
        for eff, _key in scanner.llm_fallbacks or ():
            conn = scanner.config_snapshot.get_connection(eff.connection_id) if scanner.config_snapshot else None
            candidates.append((conn, eff.provider, eff.base_url))
        for conn, provider, base in candidates:
            scan = scanner.scan_budget_state
            if ((scan is not None and scan.budget.cost_usd is not None)
                    or getattr(conn, "budget_cost_usd", None) is not None):
                if llm_budget.price_for(conn, provider, base) is None:
                    raise llm_budget.BudgetConfigError("費用上限がありますが Agent 接続の単価が不明です。")

    def persist(self):
        scan = self.scanner.scan_budget_state
        harness = self.scanner._harness
        if harness is None:
            return True
        harness.state.llm_usage = scan.snapshot()
        return harness.checkpoint()

    def attach_checkpoint(self):
        scan = self.scanner.scan_budget_state
        if scan is None:
            return
        if self.scanner.resume and self.scanner._harness is not None and not getattr(scan, "agent_restored", False) and not getattr(scan, "resume_source_restored", False):
            scan.restore(self.scanner._harness.state.llm_usage)
            scan.agent_restored = True
        if not getattr(scan, "resume_source_restored", False):
            scan.on_change = self.persist

    def check_llm_abort(self):
        event = getattr(self.scanner.monitor, "scan_abort_event", None)
        if event is not None and event.is_set():
            raise asyncio.CancelledError()

    def note_usage(self, response):
        # browser-use の prompt_tokens は cache read を含むが Anthropic の creation は別欄。
        llm_budget.note_usage("openai", response)
        ticket = llm_budget.current_ticket()
        usage = getattr(response, "usage", None)
        created = getattr(usage, "prompt_cache_creation_tokens", None)
        if (self.scanner.llm_provider == "claude" and ticket is not None
                and ticket.input_tokens is not None and isinstance(created, int) and created > 0):
            ticket.input_tokens += created

    @asynccontextmanager
    async def attempt(self, args, kwargs, max_output):
        if self.reason:
            raise AgentBudgetExhausted(self.reason)
        scanner = self.scanner
        try:
            with llm_budget.on_wait(exclude_wait):
                async with llm_budget.reserve(
                    self.connection(), scanner.scan_budget_state,
                    provider=scanner.llm_provider, base_url=scanner.ollama_url,
                    model=scanner.llm_model, input_tokens=estimate_input(args, kwargs, scanner.llm_provider),
                    output_tokens=max_output, owner=self,
                ):
                    yield
        except llm_budget.BudgetBlocked as exc:
            self.reason = f"llm_budget_exhausted:{exc.reason}"
            raise AgentBudgetExhausted(self.reason) from None

    async def finish(self, result):
        scanner = self.scanner
        result.success = False
        result.error = self.reason
        scanner.llm_input_block_gaps.append(self.reason)
        scanner._observability_notes.append(self.reason)
        if scanner._harness is not None:
            from .llm_agent_browser import _finding_from_checkpoint
            result.findings = [_finding_from_checkpoint(item) for item in scanner._harness.state.hypotheses]
            result.memory = scanner._memory
            scanner._harness.state.coverage_gaps.append(self.reason)
            result.coverage_gaps = list(dict.fromkeys([
                *result.coverage_gaps, *scanner._harness.state.coverage_gaps]))
            result.steps_taken = scanner._harness.state.consumed_steps
            result.harness_status = scanner._harness.finalize(
                success=False, coverage_complete=False, error=self.reason).value
        action = getattr(scanner.config_snapshot, "on_llm_exhausted", "continue")
        monitor = scanner.monitor
        if action == "pause" and monitor is not None and monitor.has_operator():
            monitor.agent_budget_resume = asyncio.Event()
            try:
                await monitor.emit_intervention_state(paused=True)
                await monitor.emit_status("LLM の予算上限です。再開か中止を選んでください", "paused")
                while not monitor.agent_budget_resume.is_set():
                    self.check_llm_abort()
                    if not monitor.has_operator():
                        break
                    try:
                        await asyncio.wait_for(monitor.agent_budget_resume.wait(), 0.2)
                    except TimeoutError:
                        pass
            finally:
                monitor.agent_budget_resume = None
                await monitor.emit_intervention_state(paused=False)
        # 同じ上限で再開しても再予約せず終了する。新しい実行の resume で上限を変更できる。
