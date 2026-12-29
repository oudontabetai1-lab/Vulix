"""LLM の接続と検査の予算・レート・使用量（1 プロセス内）。

送信 1 回につき予約 1 つ。呼び出し側は送る前に :func:`reserve` で券 (:class:`Ticket`) を取り、
送信境界 (``llm_gate``) が送る直前にその券を 1 回だけ消費する。券を抜けるときに、応答の usage
（無ければ見積り）で確定する。送っていなければ解放する。

予約の型と集計は ``llm_runtime`` のものを使う。何も上限が無いときは何もしない。
"""
from __future__ import annotations

import asyncio
import ipaddress
import itertools
import os
import threading
import time
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from typing import Any, Mapping
from urllib.parse import urlsplit

import httpx

from . import llm_gate
from .llm_runtime import BudgetReservation, UsageTotals, aggregate_reservations, prune_rate_window

# token / 費用の上限があるのに出力上限を決める設定が無い要求へ付けて、その値を予約する。
DEFAULT_MAX_OUTPUT_TOKENS = 4096
# ほかに使える接続があるとき、レートの枠が空くのを待つ上限。無ければ空くまで待つ。
FALLBACK_PATIENCE_SECONDS = 5.0
WINDOW_SECONDS = 60.0
ENV_BUDGET = {"tokens": "WSCAN_LLM_BUDGET_TOKENS", "cost_usd": "WSCAN_LLM_BUDGET_COST_USD"}

_clock = time.monotonic
_sleep = asyncio.sleep
_ids = itertools.count(1)
_ticket: ContextVar["Ticket | None"] = ContextVar("wscan_llm_ticket", default=None)
_patience: ContextVar[float | None] = ContextVar("wscan_llm_patience", default=None)
_wait_hook: ContextVar[Any] = ContextVar("wscan_llm_wait_hook", default=None)


class BudgetConfigError(ValueError):
    """予算の指定が不正、または費用上限があるのに単価が分からない。"""


class BudgetBlocked(Exception):
    """送らない。``reason`` は scan_budget / checkpoint_save / connection_budget / connection_tpm / rate_wait / price_unknown。"""

    def __init__(self, reason: str, wait: float = 0.0, detail: str = "") -> None:
        super().__init__(reason)
        self.reason, self.wait, self.detail = reason, wait, detail


# ── 上限の指定（純粋） ──────────────────────────────────────────────────


@dataclass(frozen=True)
class ScanBudget:
    tokens: int | None = None
    cost_usd: float | None = None

    def __bool__(self) -> bool:
        return self.tokens is not None or self.cost_usd is not None


def env_budget(environ: Mapping[str, str] | None = None) -> dict:
    env = os.environ if environ is None else environ
    return {key: env[name].strip() for key, name in ENV_BUDGET.items() if (env.get(name) or "").strip()}


def resolve_scan_budget(*layers: Any) -> ScanBudget:
    """強い順の層（要求/CLI, env, YAML, 保存）から、項目ごとに最初の指定を採る。"""
    picked: dict[str, Any] = {}
    for layer in layers:
        if layer is None:
            continue
        if not isinstance(layer, Mapping) or set(layer) - set(ENV_BUDGET):
            raise BudgetConfigError("LLM の予算は tokens と cost_usd で指定してください。")
        for key, value in layer.items():
            if value is not None and value != "":
                picked.setdefault(key, value)
    try:
        tokens = None if "tokens" not in picked else int(str(picked["tokens"]))
        cost = None if "cost_usd" not in picked else float(str(picked["cost_usd"]))
    except ValueError as exc:
        raise BudgetConfigError("LLM の予算は数値で指定してください。") from exc
    if (tokens is not None and tokens <= 0) or (cost is not None and not 0 < cost < float("inf")):
        raise BudgetConfigError("LLM の予算は 0 より大きい値で指定してください。")
    return ScanBudget(tokens, cost)


def has_limits(conn: Any) -> bool:
    """接続にレートか恒久上限があるか（単価だけでは上限にしない）。"""
    return any(getattr(conn, name, None) is not None
               for name in ("rpm", "tpm", "budget_tokens", "budget_cost_usd"))


def price_for(conn: Any, provider: str, base_url: str) -> tuple[float, float] | None:
    """1k token あたりの (入力, 出力) 単価。分からなければ None（0 とは区別する）。"""
    given = (getattr(conn, "price_input", None), getattr(conn, "price_output", None))
    if given[0] is not None and given[1] is not None:
        return given
    if provider != "ollama":
        return None
    host = urlsplit(base_url or "http://localhost").hostname or ""
    try:
        local = ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = host == "localhost"
    return (0.0, 0.0) if local else None


def estimate_input_tokens(prompt: Any) -> int:
    """予約用の入力見積り。1 token は 1 byte 以上なので、UTF-8 の byte 数は下回らない。"""
    return len(str(prompt or "").encode("utf-8", "replace"))


def extract_usage(provider: str, data: Any) -> tuple[int | None, int | None]:
    """応答（dict か SDK のオブジェクト）から実測の (入力, 出力) token。無い側は None。"""
    def get(obj, key):
        return obj.get(key) if isinstance(obj, Mapping) else getattr(obj, key, None)

    def num(value):
        return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None

    if provider == "ollama":
        return num(get(data, "prompt_eval_count")), num(get(data, "eval_count"))
    if provider == "gemini":
        usage = get(data, "usageMetadata")
        output = num(get(usage, "candidatesTokenCount"))
        if output is not None:
            output += num(get(usage, "thoughtsTokenCount")) or 0
        return num(get(usage, "promptTokenCount")), output
    usage = get(data, "usage")
    if provider == "claude":
        sent = num(get(usage, "input_tokens"))
        if sent is not None:
            sent += sum(num(get(usage, key)) or 0
                        for key in ("cache_creation_input_tokens", "cache_read_input_tokens"))
        return sent, num(get(usage, "output_tokens"))
    return num(get(usage, "prompt_tokens")), num(get(usage, "completion_tokens"))


# ── 台帳 ────────────────────────────────────────────────────────────────


@dataclass
class Ledger:
    """1 つの範囲（接続か検査）の確定分・予約中・直近 60 秒。イベントループのスレッドだけが書く。"""

    usage: UsageTotals = field(default_factory=UsageTotals)
    active: dict[str, BudgetReservation] = field(default_factory=dict)
    window: list[BudgetReservation] = field(default_factory=list)

    def committed(self) -> UsageTotals:
        return self.usage.add(aggregate_reservations(self.active.values()))

    def over(self, tokens: int, cost: float, max_tokens: int | None, max_cost: float | None) -> bool:
        total = self.committed()
        return bool((max_tokens is not None and total.total_tokens + tokens > max_tokens)
                    or (max_cost is not None and total.cost_usd + cost > max_cost + 1e-12))

    def rate_wait(self, tokens: int, rpm: int | None, tpm: int | None) -> float:
        """この要求が入る枠が空くまでの秒数（今入るなら 0）。"""
        now = _clock()
        kept = set(prune_rate_window([r.reserved_at for r in self.window], now, WINDOW_SECONDS))
        self.window = [r for r in self.window if r.reserved_at in kept]
        live = sorted([*self.window, *self.active.values()], key=lambda r: r.reserved_at)
        total = aggregate_reservations(live)
        count, used, wait = total.requests, total.total_tokens, 0.0
        for entry in [None, *live]:
            if entry is not None:
                count, used = count - 1, used - entry.total_tokens
                wait = max(0.05, entry.reserved_at + WINDOW_SECONDS - now)
            if (rpm is None or count < rpm) and (tpm is None or used + tokens <= tpm):
                break
        return wait


# 接続の使用量は id で数える。設定を編集しても（revision が変わっても）戻さない。
_CONNECTIONS: dict[str, Ledger] = {}


def connection_ledger(connection_id: str) -> Ledger:
    return _CONNECTIONS.setdefault(connection_id, Ledger())


class ScanBudgetState:
    """1 回の検査の上限と使用量。``on_change`` は予約・確定のたびに呼ぶ（checkpoint 保存）。"""

    def __init__(self, budget: ScanBudget) -> None:
        self.budget = budget
        self.ledger = Ledger()
        self.on_change = None
        self.on_blocked = None
        self.unknown_tokens = False
        self.unknown_cost = False

    def snapshot(self) -> dict:
        """保存する形。未精算の予約は見積りのまま ``pending`` に残す。不明は 0 にしない。"""
        def row(total: UsageTotals) -> dict:
            return {key: value for key, value in total.to_dict().items()
                    if key in ("requests", "input_tokens", "output_tokens", "cost_usd")}

        snap = {**row(self.ledger.usage), "pending": row(aggregate_reservations(self.ledger.active.values()))}
        if self.unknown_tokens:
            snap["input_tokens"] = None
            snap["output_tokens"] = None
        if self.unknown_cost:
            snap["cost_usd"] = None
        return snap

    def restore(self, data: Any) -> None:
        """前回の使用量を足す。未精算分は見積りで確定し、不明（None）は 0 に丸めない。"""
        if not isinstance(data, Mapping):
            return
        for row in (data, data.get("pending")):
            if not isinstance(row, Mapping) or not row:
                continue
            if ("input_tokens" in row and row["input_tokens"] is None) or (
                    "output_tokens" in row and row["output_tokens"] is None):
                self.unknown_tokens = True
            if "cost_usd" in row and row["cost_usd"] is None:
                self.unknown_cost = True
            self.ledger.usage = self.ledger.usage.with_delta(**{
                key: row.get(key) or 0
                for key in ("requests", "input_tokens", "output_tokens", "cost_usd")})


# ── 予約と精算 ──────────────────────────────────────────────────────────


class Ticket:
    """送信 1 回分の予約。"""

    def __init__(self, reservation, connection_id, provider, price, ledgers, scan) -> None:
        self.reservation, self.connection_id, self.provider = reservation, connection_id, provider
        self.price, self.ledgers, self.scan = price, ledgers, scan
        self.sent = self.closed = self.undelivered = False
        self.input_tokens: int | None = None
        self.output_tokens: int | None = None
        self._lock = threading.Lock()  # SDK は別スレッドから送る

    def consume(self, connection_id: str) -> bool:
        """送信境界が送る直前に 1 回だけ呼ぶ。閉じた券・使った券・別の接続の券では送れない。"""
        with self._lock:
            if self.closed or self.sent or connection_id != self.connection_id:
                return False
            self.sent = True
            return True

    def close(self) -> None:
        with self._lock:
            if self.closed:
                return
            self.closed = True
        confirmed = None
        if self.sent and not self.undelivered:
            entry = self.reservation
            sent = entry.input_tokens if self.input_tokens is None else self.input_tokens
            received = entry.output_tokens if self.output_tokens is None else self.output_tokens
            cost = (sent * self.price[0] + received * self.price[1]) / 1000.0
            confirmed = replace(entry, input_tokens=sent, output_tokens=received, cost_usd=cost)
        for ledger in self.ledgers:
            if ledger.active.pop(self.reservation.reservation_id, None) is None or confirmed is None:
                continue
            ledger.usage = ledger.usage.add(aggregate_reservations([confirmed]))
            ledger.window.append(confirmed)
        if self.scan is not None and self.scan.on_change is not None:
            self.scan.on_change()


def current_ticket() -> Ticket | None:
    return _ticket.get()


def note_usage(provider: str, data: Any) -> None:
    """応答の実測を今の券へ記録する（逐次の途中経過は後の値で上書きする）。"""
    ticket = _ticket.get()
    if ticket is None:
        return
    sent, received = extract_usage(provider, data)
    if sent is not None:
        ticket.input_tokens = sent
    if received is not None:
        ticket.output_tokens = received


_CONNECT_ERRORS = tuple(
    getattr(lib, name) for lib in (httpx, llm_gate.httpx2) if lib
    for name in ("ConnectError", "ConnectTimeout"))


def note_failure(exc: BaseException) -> None:
    """接続できずに失敗した送信は、送っていないので解放する。"""
    ticket = _ticket.get()
    if ticket is not None and isinstance(exc.__cause__ or exc, _CONNECT_ERRORS):
        ticket.undelivered = True


@contextmanager
def patience(seconds: float | None):
    """この中の予約は、レート待ちが ``seconds`` を超えるなら待たずに ``rate_wait`` にする。"""
    token = _patience.set(seconds)
    try:
        yield
    finally:
        _patience.reset(token)


@contextmanager
def on_wait(hook):
    """この中でレートを待つ直前に ``hook(秒)`` を呼ぶ（呼び出し側の時間制限を延ばす）。"""
    token = _wait_hook.set(hook)
    try:
        yield
    finally:
        _wait_hook.reset(token)


@asynccontextmanager
async def reserve(conn: Any, scan: ScanBudgetState | None, *, provider: str, base_url: str, model: str,
                  input_tokens: int, output_tokens: int, owner: Any = None):
    """枠が空くまで待って予約し、券を返す。上限が無ければ None。送れないときは :class:`BudgetBlocked`。"""
    limited = conn if has_limits(conn) else None
    if limited is None and scan is None:
        yield None
        return
    price = price_for(conn, provider, base_url)
    costed = bool((scan is not None and scan.budget.cost_usd is not None)
                  or getattr(limited, "budget_cost_usd", None) is not None)
    if price is None:
        if costed:
            raise BudgetBlocked("price_unknown")
        price = (0.0, 0.0)
    tokens = input_tokens + output_tokens
    cost = (input_tokens * price[0] + output_tokens * price[1]) / 1000.0
    connection_id = str(getattr(conn, "id", "") or "default")
    shared = connection_ledger(connection_id) if limited is not None else None
    waited = 0.0
    while True:  # 検査と追加の間に await を置かない（並行で上限を超えない）
        if scan is not None and (
                (scan.budget.tokens is not None and scan.unknown_tokens)
                or (scan.budget.cost_usd is not None and scan.unknown_cost)):
            if scan.on_blocked is not None:
                dims = tuple(
                    d for d, flag in (("llm_tokens", scan.budget.tokens is not None and scan.unknown_tokens),
                                      ("llm_cost_usd", scan.budget.cost_usd is not None and scan.unknown_cost))
                    if flag
                )
                scan.on_blocked("budget_unknown", dims)
            raise BudgetBlocked("budget_unknown")
        if scan is not None and scan.ledger.over(tokens, cost, scan.budget.tokens, scan.budget.cost_usd):
            if scan.on_blocked is not None:
                dims = tuple(
                    d for d, over in (
                        ("llm_tokens", scan.budget.tokens is not None and scan.ledger.over(tokens, 0.0, scan.budget.tokens, None)),
                        ("llm_cost_usd", scan.budget.cost_usd is not None and scan.ledger.over(0, cost, None, scan.budget.cost_usd)),
                    ) if over
                )
                scan.on_blocked("scan_budget", dims)
            raise BudgetBlocked("scan_budget")
        if limited is None:
            break
        if shared.over(tokens, cost, getattr(limited, "budget_tokens", None),
                       getattr(limited, "budget_cost_usd", None)):
            raise BudgetBlocked("connection_budget")
        tpm = getattr(limited, "tpm", None)
        if tpm is not None and tokens > tpm:  # 待っても入らない
            raise BudgetBlocked("connection_tpm", detail=_announce_tpm(owner, connection_id, tpm, tokens))
        wait = shared.rate_wait(tokens, getattr(limited, "rpm", None), tpm)
        if not wait:
            break
        limit = _patience.get()
        if limit is not None and waited + wait > limit:
            raise BudgetBlocked("rate_wait", wait)
        await _wait_for_rate(owner, wait)
        waited += wait
    entry = BudgetReservation(
        reservation_id=f"llm-{next(_ids)}", job_id="", provider=provider, model=model,
        input_tokens=input_tokens, output_tokens=output_tokens, cost_usd=cost,
        elapsed_seconds=0.0, reserved_at=_clock(),
    )
    ledgers = [ledger for ledger in (shared, scan.ledger if scan is not None else None) if ledger is not None]
    for ledger in ledgers:
        ledger.active[entry.reservation_id] = entry
    ticket = Ticket(entry, connection_id, provider, price, ledgers, scan)
    token = _ticket.set(ticket)
    try:
        # 送る前に保存する（直後に落ちても使用量が残る）。保存できない予約では送らない。
        if scan is not None and scan.on_change is not None and scan.on_change() is False:
            raise BudgetBlocked("checkpoint_save")
        yield ticket
    except BaseException as exc:
        note_failure(exc)  # 接続できなかった送信は解放する
        raise
    finally:
        _ticket.reset(token)
        ticket.close()


def _announce_tpm(owner: Any, connection_id: str, tpm: int, tokens: int) -> str:
    """待っても解けない TPM 超過は、理由と次の操作を接続ごとに 1 回だけ伝える。"""
    message = (f"LLM 接続 {connection_id} の tpm（{tpm}）は 1 回の要求の見積り（{tokens} token）より"
               "小さいため、待っても送れません。tpm を上げてください。上げずに --resume しても進みません。")
    told = getattr(owner, "_tpm_announced", None)
    if owner is not None and connection_id not in (told or ()):
        owner._tpm_announced = {*(told or ()), connection_id}
        from rich.console import Console
        from rich.markup import escape

        Console().print(f"[yellow]{escape(message)}[/yellow]")
        hook = getattr(owner, "on_budget_notice", None)
        if hook is not None:
            hook(message)
    return message


async def _wait_for_rate(owner: Any, seconds: float) -> None:
    for hook in (_wait_hook.get(), getattr(owner, "on_rate_wait", None)):
        if hook is not None:
            hook(seconds)
    if owner is not None and not getattr(owner, "_rate_wait_announced", False):
        owner._rate_wait_announced = True
        from rich.console import Console

        Console().print("[yellow]LLM のレート待ち（接続の RPM / TPM の枠が空くのを待ちます）[/yellow]")
    abort = getattr(owner, "check_llm_abort", None)
    while seconds > 0:
        if abort is not None:
            abort()  # 利用者の中止はここで例外になる
        await _sleep(min(1.0, seconds))
        seconds -= 1.0


# ── PayloadGenerator 互換オブジェクトから ───────────────────────────────


def _context(pg: Any) -> tuple[Any, ScanBudgetState | None]:
    active = getattr(pg, "active_connection", None)
    return (active() if callable(active) else None), getattr(pg, "scan_budget_state", None)


def limited(pg: Any) -> bool:
    """今の接続か検査に上限があるか。"""
    conn, scan = _context(pg)
    return scan is not None or has_limits(conn)


def budgeted(pg: Any) -> bool:
    """今の接続か検査に token / 費用の上限があるか（出力上限の無い送信はできない）。"""
    conn, scan = _context(pg)
    scan_capped = scan is not None and (scan.budget.tokens is not None or scan.budget.cost_usd is not None)
    return scan_capped or any(
        getattr(conn, name, None) is not None for name in ("budget_tokens", "budget_cost_usd"))


def reserve_for(pg: Any, call: Any, prompt: Any, *, max_output: int | None = None):
    """``pg`` の現在の接続で 1 送信分を予約する。"""
    conn, scan = _context(pg)
    provider = getattr(pg, "provider", "none")
    base_url = str(getattr(pg, f"{provider}_url" if provider == "ollama" else "openai_base_url", "") or "")
    return reserve(
        conn, scan, provider=provider, base_url=base_url,
        model=str(getattr(pg, f"{provider}_model", "") or ""),
        input_tokens=estimate_input_tokens(prompt),
        output_tokens=int(max_output or call.max_output), owner=pg,
    )


def unknown_price_connections(pg: Any, budget: ScanBudget, roles: tuple[str, ...]) -> list[str]:
    """費用上限があるのに単価が分からない接続（切り替え先を含む）の id。"""
    unknown: list[str] = []

    def check() -> None:
        conn, _scan = _context(pg)
        provider = pg.provider
        if provider == "none":
            return
        if budget.cost_usd is None and getattr(conn, "budget_cost_usd", None) is None:
            return
        base_url = pg.ollama_url if provider == "ollama" else ""
        if price_for(conn, provider, base_url) is None and pg.active_connection_id() not in unknown:
            unknown.append(pg.active_connection_id())

    for role in roles:
        if pg.config_snapshot.is_role_disabled(role):
            continue
        with pg.use_role(role):
            check()
            for target in pg.fallback_targets(role):
                with pg.use_connection(target):
                    check()
    return unknown
