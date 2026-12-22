"""Crawler Provider 抽象と完全性・利用可否の共通契約。

既存の Playwright BFS（``ScanEngine._phase_crawl``）、
``HttpCrawlerAdapter`` / ``BrowserCrawlerAdapter``（``wscan/exploration_adapters.py``）、
``ExplorationWorkers``（``wscan/exploration_workers.py``）の契約を再定義せず、
外側のライフサイクル状態・利用可否・完全性判定だけを薄く束ねる。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from .crawl_graph import determine_completeness


class CrawlerProviderState(str, Enum):
    """Crawler Provider の実行ライフサイクル状態（ADR §3 準拠）。"""

    UNAVAILABLE = "unavailable"
    STARTING = "starting"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    UNKNOWN = "unknown"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class ProviderAvailability:
    """Provider の利用可否と理由コード。ローカルパス等の機微値は公開しない。"""

    provider: str
    available: bool
    reason: str = ""
    detail: str = ""

    @property
    def status(self) -> str:
        return "available" if self.available else "unavailable"

    def to_public_dict(self) -> dict[str, Any]:
        """ダッシュボード・API 向けの安全な表現（ローカルパスを含めない）。"""
        return {
            "provider": self.provider,
            "status": self.status,
            "available": self.available,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class CrawlerRunResult:
    """Crawler Provider 実行結果の共通戻り値。偽の complete を許さない。"""

    provider: str
    state: CrawlerProviderState
    completeness: str
    completeness_reasons: tuple[str, ...] = ()
    reason: str = ""
    fallback_provider: str = ""
    scan_id: str = ""
    node_count: int = 0
    elapsed_seconds: float = 0.0
    notes: tuple[str, ...] = ()
    payload: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "state": self.state.value,
            "completeness": self.completeness,
            "completeness_reasons": list(self.completeness_reasons),
            "reason": self.reason,
            "fallback_provider": self.fallback_provider,
            "scan_id": self.scan_id,
            "node_count": self.node_count,
            "elapsed_seconds": round(float(self.elapsed_seconds), 3),
            "notes": list(self.notes),
        }


def evaluate_provider_completeness(
    state: CrawlerProviderState,
    *,
    node_count: int = 0,
    scan_gaps: Sequence[str] = (),
    duration_exhausted: bool = False,
    record_crawl_graph: bool = True,
) -> tuple[str, list[str]]:
    """ADR §3 の障害境界表に従い完全性（complete / partial / unknown）を決定する。

    既存の ``crawl_graph.determine_completeness`` を正本として利用し、
    失敗・中断・時間満了・グラフ未記録・0 件終了で偽の ``complete`` を返さない。
    """
    gaps = [str(g) for g in scan_gaps if str(g)]

    if state == CrawlerProviderState.FAILED:
        return determine_completeness(
            status="error",
            phase="crawl",
            aborted=False,
            scan_gaps=gaps,
            unscannable_urls=(),
            truncation_counts={},
            exhausted_truncations=(),
            node_count=max(0, int(node_count)),
        )

    if state == CrawlerProviderState.CANCELLED:
        return determine_completeness(
            status="aborted",
            phase="crawl",
            aborted=True,
            scan_gaps=gaps,
            unscannable_urls=(),
            truncation_counts={},
            exhausted_truncations=(),
            node_count=max(0, int(node_count)),
        )

    if state in (CrawlerProviderState.STARTING, CrawlerProviderState.RUNNING):
        return determine_completeness(
            status="running",
            phase="crawl",
            aborted=False,
            scan_gaps=gaps,
            unscannable_urls=(),
            truncation_counts={},
            exhausted_truncations=(),
            node_count=max(0, int(node_count)),
        )

    if state in (CrawlerProviderState.UNAVAILABLE, CrawlerProviderState.UNKNOWN):
        if gaps:
            return "partial", sorted(set(["scan_gaps_present", *gaps]))
        reason = "provider_unavailable" if state == CrawlerProviderState.UNAVAILABLE else "empty_scan"
        return "unknown", [reason]

    if duration_exhausted:
        gaps.append("sasori_duration_exhausted")

    if state == CrawlerProviderState.PARTIAL:
        if not gaps:
            gaps.append("crawl_partial")
        return determine_completeness(
            status="done",
            phase="done",
            aborted=False,
            scan_gaps=gaps,
            unscannable_urls=(),
            truncation_counts={},
            exhausted_truncations=(),
            node_count=max(0, int(node_count)),
        )

    # COMPLETED
    if not record_crawl_graph:
        if gaps:
            return "partial", sorted(set(["scan_gaps_present", "crawl_graph_not_recorded"]))
        return "unknown", ["crawl_graph_not_recorded"]

    return determine_completeness(
        status="completed",
        phase="done",
        aborted=False,
        scan_gaps=gaps,
        unscannable_urls=(),
        truncation_counts={},
        exhausted_truncations=(),
        node_count=max(0, int(node_count)),
    )


def record_provider_notes(engine_or_target: Any, notes: Sequence[str]) -> None:
    """Provider の障害・打ち切り・フォールバック理由を ``wave_errors`` へ記録する。

    ``BaseScanner._record_scan_note`` / ``ScanEngine._record_scan_note`` と同等に
    ``monitor=None`` でも動作する。
    """
    if engine_or_target is None or not notes:
        return
    recorder = getattr(engine_or_target, "_record_scan_note", None)
    if callable(recorder):
        for note in notes:
            if note:
                recorder(str(note))
        return
    errors = getattr(engine_or_target, "wave_errors", None)
    if errors is None:
        errors = []
        setattr(engine_or_target, "wave_errors", errors)
    for note in notes:
        if note:
            errors.append(str(note))


@runtime_checkable
class CrawlerProvider(Protocol):
    """決定論的クローラ Provider の薄い共通契約。"""

    name: str
    method_id: str

    def check_availability(self) -> ProviderAvailability:
        ...

    async def stop(self) -> None:
        ...


class BuiltinCrawlerProvider:
    """既存 Playwright BFS / HttpCrawlerAdapter / BrowserCrawlerAdapter を表す薄いラッパー。"""

    def __init__(self, *, name: str = "playwright_bfs", method_id: str = "browser_crawler") -> None:
        self.name = name
        self.method_id = method_id

    def check_availability(self) -> ProviderAvailability:
        return ProviderAvailability(provider=self.name, available=True)

    async def stop(self) -> None:
        return None
