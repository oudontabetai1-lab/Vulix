"""共通ワークスペースの Advisor 通知モデル（受動アラート・分析結果の重複抑制・既読・フィルタ・頻度・Assessment 隔離）。

不変条件:
- 読取専用の集約モデル。対象サイトへの通信や検査の開始を一切行わない。
- 常に現在の (principal, assessment_id) に厳密限定し、別 Assessment の通知・内容を混入させない。
- 秘密値・Cookie・認証ヘッダ・トークンは llm_privacy / redact 境界で必ず除去する。
- 重複通知は決定論キーで 1 件へ集約し、occurrence_count と最新時刻だけを保持する。
"""
from __future__ import annotations

from . import output_masks
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import threading
import time
from typing import Any, Mapping, Sequence

from wscan.llm_privacy import sanitize_for_llm
from wscan.request_logger import redact_text, redact_url
from wscan.workspace_model import (
    MAX_ASSESSMENTS_PER_PRINCIPAL,
    MAX_TOTAL_SCOPES,
    redact_workspace_state,
    safe_assessment_id,
)

NOTIFICATION_FREQUENCIES: tuple[str, ...] = ("immediate", "digest", "muted")
NOTIFICATION_SOURCES: tuple[str, ...] = ("all", "passive_alert", "advisor_analysis")
SEVERITY_ORDER: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK: dict[str, int] = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}

MAX_NOTIFICATIONS_PER_ASSESSMENT = 1000
MAX_ADVISOR_LINES_PER_SCAN = 200
MAX_READ_IDS_PER_SCOPE = 500
MAX_JSON_BYTES = 4 * 1024 * 1024
# サニタイズ前に読む生アラート行の上限。Scan 数が多くても 1 回の計算量を一定に保つ。
MAX_SOURCE_ROWS_TOTAL = 2000
MAX_SOURCE_ROWS_PER_SCAN = 500
MAX_NOTIFICATION_ID_LENGTH = 80
MAX_CACHE_ENTRIES = 8

DEFAULT_NOTIFICATION_PREFERENCES: dict[str, Any] = {
    "frequency": "immediate",
    "min_severity": "all",
    "source_filter": "all",
    "unread_only": False,
}


def _safe_text(value: Any, *, max_len: int = 320) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    masked = redact_text(redact_url(raw))
    sanitized = sanitize_for_llm(masked, allow_unclassifiable=True)
    return output_masks.clip(redact_workspace_state(sanitized.sanitized_text).strip(), max_len)


def _normalize_severity(value: Any) -> str:
    raw = str(value or "info").strip().lower()
    return raw if raw in SEVERITY_RANK else "info"


def normalize_preferences(raw: Mapping[str, Any] | None) -> dict[str, Any]:
    """通知設定を厳密検証・正規化する（純粋関数）。不正値は ValueError。"""
    if raw is None:
        return deepcopy(DEFAULT_NOTIFICATION_PREFERENCES)
    if not isinstance(raw, Mapping):
        raise ValueError("preferences must be an object")
    out = deepcopy(DEFAULT_NOTIFICATION_PREFERENCES)
    if "frequency" in raw and raw["frequency"] is not None:
        freq = str(raw["frequency"]).strip().lower()
        if freq not in NOTIFICATION_FREQUENCIES:
            raise ValueError(f"unsupported notification frequency: {freq!r}")
        out["frequency"] = freq
    if "min_severity" in raw and raw["min_severity"] is not None:
        sev = str(raw["min_severity"]).strip().lower()
        if sev != "all" and sev not in SEVERITY_RANK:
            raise ValueError(f"unsupported min_severity: {sev!r}")
        out["min_severity"] = sev
    if "source_filter" in raw and raw["source_filter"] is not None:
        src = str(raw["source_filter"]).strip().lower()
        if src not in NOTIFICATION_SOURCES:
            raise ValueError(f"unsupported source_filter: {src!r}")
        out["source_filter"] = src
    if "unread_only" in raw and raw["unread_only"] is not None:
        if not isinstance(raw["unread_only"], bool):
            raise ValueError("unread_only must be boolean")
        out["unread_only"] = raw["unread_only"]
    return out


def notification_dedup_key(
    *,
    assessment_id: str,
    source: str,
    source_id: str,
    rule_or_kind: str,
    target_url: str,
) -> str:
    """重複通知を集約するための安定ハッシュキー（純粋関数）。"""
    payload = "|".join((
        safe_assessment_id(assessment_id),
        str(source or ""),
        str(source_id or ""),
        str(rule_or_kind or ""),
        _safe_text(target_url, max_len=512),
    ))
    return "ntf-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]


def aggregate_notifications(
    *,
    assessment_id: str,
    passive_alerts: Sequence[Mapping[str, Any]] = (),
    advisor_events: Sequence[Mapping[str, Any]] = (),
    limit: int = MAX_NOTIFICATIONS_PER_ASSESSMENT,
) -> list[dict[str, Any]]:
    """``aggregate_notifications_counted`` の件数上限適用後の一覧だけを返す。"""
    return aggregate_notifications_counted(
        assessment_id=assessment_id, passive_alerts=passive_alerts,
        advisor_events=advisor_events, limit=limit)[0]


def aggregate_notifications_counted(
    *,
    assessment_id: str,
    passive_alerts: Sequence[Mapping[str, Any]] = (),
    advisor_events: Sequence[Mapping[str, Any]] = (),
    limit: int = MAX_NOTIFICATIONS_PER_ASSESSMENT,
) -> tuple[list[dict[str, Any]], int]:
    """単一 Assessment の受動アラートと Advisor 分析結果を重複抑制・秘匿化して集約する（純粋関数）。

    件数上限は重要度順に並べた後で適用する（読み取り順で打ち切ると、後から読んだ重要な通知が落ちる）。
    入力行数は呼び出し側（collect_*）が上限を掛けている。戻り値は (上限適用後の一覧, 上限前の件数)。
    """
    safe_aid = safe_assessment_id(assessment_id)
    merged: dict[str, dict[str, Any]] = {}

    for row in passive_alerts:
        if not isinstance(row, Mapping):
            continue
        row_aid = str(row.get("assessment_id") or safe_aid).strip() or safe_aid
        if row_aid != safe_aid:
            continue
        scan_id = str(row.get("scan_id") or "").strip()
        alert_id = str(row.get("alert_id") or row.get("id") or "").strip()
        rule_id = str(row.get("rule_id") or "passive_alert").strip()
        url = _safe_text(row.get("url") or "", max_len=512)
        sev = _normalize_severity(row.get("severity"))
        evidence = row.get("evidence") if isinstance(row.get("evidence"), Mapping) else {}
        reason = _safe_text(evidence.get("reason") or row.get("reason") or f"受動アラート: {rule_id}")
        timestamps = evidence.get("timestamps") if isinstance(evidence.get("timestamps"), list) else []
        latest_at = _safe_text(timestamps[-1] if timestamps else (row.get("timestamp") or ""), max_len=64)

        dedup_id = notification_dedup_key(
            assessment_id=safe_aid,
            source="passive_alert",
            source_id=alert_id or rule_id,
            rule_or_kind=rule_id,
            target_url=url,
        )
        existing = merged.get(dedup_id)
        if existing is not None:
            existing["occurrence_count"] += 1
            if latest_at and latest_at > existing["latest_at"]:
                existing["latest_at"] = latest_at
            continue

        ui_link = f"#/traffic?scan={scan_id}" if scan_id else "#/traffic"
        merged[dedup_id] = {
            "id": dedup_id,
            "assessment_id": safe_aid,
            "scan_id": scan_id,
            "source": "passive_alert",
            "source_label": "受動アラート",
            "source_id": alert_id or rule_id,
            "rule_id": _safe_text(rule_id, max_len=80),
            "severity": sev,
            "title": _safe_text(f"受動アラート: {rule_id}", max_len=140),
            "summary": reason,
            "url": url,
            "latest_at": latest_at,
            "occurrence_count": 1,
            "attach_ref": {"kind": "alert", "item_id": alert_id or rule_id, "scan_id": scan_id, "assessment_id": safe_aid},
            "ui_link": ui_link,
            "manual_setup_link": f"#/setup?scan={scan_id}" if scan_id else "#/setup",
            "read_only": True,
            "triggers_network": False,
        }

    for row in advisor_events:
        if not isinstance(row, Mapping):
            continue
        row_aid = str(row.get("assessment_id") or safe_aid).strip() or safe_aid
        if row_aid != safe_aid:
            continue
        scan_id = str(row.get("scan_id") or "").strip()
        card_id = str(row.get("card_id") or row.get("id") or "").strip()
        event = row.get("event") if isinstance(row.get("event"), Mapping) else row
        action = str(event.get("action") or "analysis").strip()
        if action not in {"analysis", "analysis_requested", "adopt", "hold", "reject", "reanalyze"}:
            continue
        llm_status = str(event.get("llm_status") or event.get("state") or "open").strip()
        notes = event.get("notes") if isinstance(event.get("notes"), list) else []
        summary_src = " / ".join(str(n) for n in notes[:2] if n) or str(event.get("reason") or event.get("llm_reason") or f"Advisor 状態: {llm_status}")
        latest_at = _safe_text(event.get("timestamp") or "", max_len=64)
        sev = "medium" if llm_status in {"succeeded", "accepted"} else ("low" if llm_status == "deferred" else "info")

        dedup_id = notification_dedup_key(
            assessment_id=safe_aid,
            source="advisor_analysis",
            source_id=card_id or "advisor",
            rule_or_kind=f"{action}:{llm_status}",
            target_url=scan_id,
        )
        existing = merged.get(dedup_id)
        if existing is not None:
            existing["occurrence_count"] += 1
            if latest_at and latest_at > existing["latest_at"]:
                existing["latest_at"] = latest_at
            continue

        ui_link = f"#/crawl?mode=tasks&scan={scan_id}" if scan_id else "#/crawl?mode=tasks"
        merged[dedup_id] = {
            "id": dedup_id,
            "assessment_id": safe_aid,
            "scan_id": scan_id,
            "source": "advisor_analysis",
            "source_label": "Advisor 分析結果",
            "source_id": card_id or "advisor",
            "rule_id": _safe_text(action, max_len=80),
            "severity": sev,
            "title": _safe_text(f"Advisor 分析 ({llm_status}): {card_id[:16] or 'card'}", max_len=140),
            "summary": _safe_text(summary_src),
            "url": "",
            "latest_at": latest_at,
            "occurrence_count": 1,
            "attach_ref": {"kind": "report", "item_id": "scan_summary", "scan_id": scan_id, "assessment_id": safe_aid},
            "ui_link": ui_link,
            "manual_setup_link": f"#/setup?scan={scan_id}" if scan_id else "#/setup",
            "read_only": True,
            "triggers_network": False,
        }

    items = list(merged.values())
    items.sort(key=lambda item: (-SEVERITY_RANK.get(item["severity"], 0), item["latest_at"]), reverse=False)
    items.sort(key=lambda item: (SEVERITY_RANK.get(item["severity"], 0), item["latest_at"]), reverse=True)
    # 上限で切る前の重複排除後の件数も返し、呼び出し側が「何件隠れたか」を報告できるようにする。
    return items[:limit], len(items)


def filter_notifications(
    items: Sequence[Mapping[str, Any]],
    *,
    read_ids: set[str] | frozenset[str] = frozenset(),
    source: str = "all",
    min_severity: str = "all",
    unread_only: bool = False,
) -> list[dict[str, Any]]:
    """通知一覧を既読・種別・重要度で絞り込む（純粋関数）。"""
    src_filter = str(source or "all").strip().lower()
    sev_filter = str(min_severity or "all").strip().lower()
    min_rank = SEVERITY_RANK.get(sev_filter, -1) if sev_filter != "all" else -1
    out: list[dict[str, Any]] = []
    for raw in items:
        item = deepcopy(dict(raw))
        nid = str(item.get("id") or "")
        is_read = nid in read_ids
        item["read"] = is_read
        if unread_only and is_read:
            continue
        if src_filter != "all" and item.get("source") != src_filter:
            continue
        if min_rank >= 0 and SEVERITY_RANK.get(str(item.get("severity") or "info"), 0) < min_rank:
            continue
        out.append(item)
    return out


class AssessmentNotificationStore:
    """(principal, assessment_id) 単位で隔離された通知の既読・頻度設定ストア。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._scopes: dict[tuple[str, str], dict[str, Any]] = {}

    def _evict_locked(self, principal: str) -> None:
        p_keys = [k for k in self._scopes if k[0] == principal]
        while len(p_keys) >= MAX_ASSESSMENTS_PER_PRINCIPAL:
            oldest = min(p_keys, key=lambda k: self._scopes[k]["updated_at"])
            self._scopes.pop(oldest, None)
            p_keys.remove(oldest)
        while len(self._scopes) >= MAX_TOTAL_SCOPES:
            oldest = min(self._scopes.keys(), key=lambda k: self._scopes[k]["updated_at"])
            self._scopes.pop(oldest, None)

    def _bucket_locked(self, principal: str, assessment_id: str) -> dict[str, Any]:
        safe_aid = safe_assessment_id(assessment_id)
        key = (str(principal or "local-unauthenticated"), safe_aid)
        bucket = self._scopes.get(key)
        if bucket is None:
            self._evict_locked(key[0])
            bucket = {
                "read_ids": [],
                "delivered_ids": [],
                "last_delivery": 0.0,
                "preferences": deepcopy(DEFAULT_NOTIFICATION_PREFERENCES),
                "updated_at": time.time(),
            }
            self._scopes[key] = bucket
        return bucket

    def get_state(self, principal: str, assessment_id: str) -> tuple[set[str], dict[str, Any]]:
        with self._lock:
            b = self._bucket_locked(principal, assessment_id)
            return set(b["read_ids"]), deepcopy(b["preferences"])

    def mark_read(self, principal: str, assessment_id: str, notification_ids: Sequence[str]) -> list[str]:
        with self._lock:
            b = self._bucket_locked(principal, assessment_id)
            seen = set(b["read_ids"])
            for nid in notification_ids:
                val = str(nid or "").strip()
                if len(val) > MAX_NOTIFICATION_ID_LENGTH:
                    continue
                if val and val not in seen:
                    b["read_ids"].append(val)
                    seen.add(val)
            if len(b["read_ids"]) > MAX_READ_IDS_PER_SCOPE:
                b["read_ids"] = b["read_ids"][-MAX_READ_IDS_PER_SCOPE:]
            b["updated_at"] = time.time()
            return list(b["read_ids"])

    def delivery(self, principal: str, assessment_id: str, items: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        with self._lock:
            b = self._bucket_locked(principal, assessment_id)
            frequency = b["preferences"]["frequency"]
            now = time.monotonic()
            pending = [item for item in items if not item.get("read") and item["id"] not in b["delivered_ids"]]
            due = frequency == "immediate" or (frequency == "digest" and now - b["last_delivery"] >= 60)
            delivered = pending if due else []
            if delivered:
                b["last_delivery"] = now
                b["delivered_ids"] = (b["delivered_ids"] + [item["id"] for item in delivered])[-MAX_READ_IDS_PER_SCOPE:]
            return {"frequency": frequency, "count": len(delivered),
                    "summary": (f"新しい通知 {len(delivered)} 件" if frequency == "digest"
                                else (delivered[0]["title"] if delivered else ""))}

    def update_preferences(
        self,
        principal: str,
        assessment_id: str,
        raw_prefs: Mapping[str, Any],
    ) -> dict[str, Any]:
        with self._lock:
            b = self._bucket_locked(principal, assessment_id)
            merged = {**b["preferences"], **dict(raw_prefs)}
            clean = normalize_preferences(merged)
            b["preferences"] = clean
            b["updated_at"] = time.time()
            return deepcopy(clean)


def _file_signature(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size)


def _tail_rows(rows: Sequence[Any], limit: int) -> tuple[list[Any], int]:
    """最新側 ``limit`` 行を残し、読まなかった行数を返す。"""
    kept = [r for r in rows if isinstance(r, Mapping)]
    return kept[-limit:], max(0, len(kept) - limit)


def collect_assessment_notifications_with_meta(
    server: Any,
    assessment_id: str,
    *,
    scan_id: str = "",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """指定 Assessment に属するスキャン成果物のみから通知を安全に読み取る（対象通信ゼロ）。

    同期のファイル読取とサニタイズを行うので、イベントループ上で直接呼ばず ``asyncio.to_thread`` 経由で使う。
    ファイルの mtime/サイズが変わらない間は前回の集約結果を再利用し、読む行数は Scan 数に関わらず
    ``MAX_SOURCE_ROWS_TOTAL`` で打ち切る（各 Scan は最新の行を公平に配分して読む）。
    """
    safe_aid = safe_assessment_id(assessment_id)
    scopes = server._list_context_chat_scopes() if hasattr(server, "_list_context_chat_scopes") else []
    scan_dirs: list[tuple[str, Path]] = []
    for item in scopes:
        if not isinstance(item, Mapping):
            continue
        if str(item.get("assessment_id") or "default") != safe_aid:
            continue
        sid = str(item.get("scan_id") or "").strip()
        if not sid or (scan_id and sid != scan_id) or not hasattr(server, "_scan_dir"):
            continue
        scan_dir = server._scan_dir(sid)
        if scan_dir is not None and scan_dir.is_dir():
            scan_dirs.append((sid, scan_dir))

    fingerprint = tuple(
        (sid, _file_signature(d / "passive_alerts.json"), _file_signature(d / "advisor_reviews.jsonl"))
        for sid, d in scan_dirs
    )
    cache = getattr(server, "_workspace_notification_cache", None)
    if cache is None:
        cache = server._workspace_notification_cache = {"lock": threading.Lock(), "entries": {}}
    key = (safe_aid, scan_id)
    with cache["lock"]:
        hit = cache["entries"].get(key)
        if hit is not None and hit[0] == fingerprint:
            return deepcopy(hit[1]), dict(hit[2])

    per_scan = max(10, min(MAX_SOURCE_ROWS_PER_SCAN, MAX_SOURCE_ROWS_TOTAL // max(1, len(scan_dirs))))
    passive_rows: list[dict[str, Any]] = []
    advisor_rows: list[dict[str, Any]] = []
    rows_not_read = 0

    for sid, scan_dir in scan_dirs:
        alerts_file = scan_dir / "passive_alerts.json"
        signature = _file_signature(alerts_file)
        if signature is not None and signature[1] <= MAX_JSON_BYTES:
            try:
                loaded = json.loads(alerts_file.read_text(encoding="utf-8"))
                rows = loaded.get("alerts") if isinstance(loaded, dict) else (loaded if isinstance(loaded, list) else [])
                kept, skipped = _tail_rows(rows or [], per_scan)
                rows_not_read += skipped
                passive_rows.extend({**dict(r), "assessment_id": safe_aid, "scan_id": sid} for r in kept)
            except Exception:
                pass

        reviews_file = scan_dir / "advisor_reviews.jsonl"
        signature = _file_signature(reviews_file)
        if signature is not None and signature[1] <= MAX_JSON_BYTES:
            try:
                lines = reviews_file.read_text(encoding="utf-8").splitlines()
                # 追記型の履歴なので最新側を読み、読まなかった行数は数えて報告する。
                rows_not_read += max(0, len(lines) - MAX_ADVISOR_LINES_PER_SCAN)
                for line in lines[-MAX_ADVISOR_LINES_PER_SCAN:]:
                    if not line.strip():
                        continue
                    rec = json.loads(line)
                    if isinstance(rec, Mapping):
                        advisor_rows.append({**dict(rec), "assessment_id": safe_aid, "scan_id": sid})
            except Exception:
                pass

    items, total = aggregate_notifications_counted(
        assessment_id=safe_aid,
        passive_alerts=passive_rows,
        advisor_events=advisor_rows,
    )
    omitted = max(0, total - len(items))
    meta = {
        "total": total,
        "omitted_by_cap": omitted,
        "source_rows_not_read": rows_not_read,
        "truncated": bool(rows_not_read or omitted),
        "rows_read_limit_per_scan": per_scan,
    }
    with cache["lock"]:
        entries = cache["entries"]
        if len(entries) >= MAX_CACHE_ENTRIES:
            entries.pop(next(iter(entries)))
        entries[key] = (fingerprint, deepcopy(items), dict(meta))
    return items, meta


def collect_assessment_notifications_from_server(
    server: Any,
    assessment_id: str,
    *,
    scan_id: str = "",
) -> list[dict[str, Any]]:
    """``collect_assessment_notifications_with_meta`` の通知一覧だけを返す。"""
    return collect_assessment_notifications_with_meta(server, assessment_id, scan_id=scan_id)[0]


__all__ = [
    "AssessmentNotificationStore",
    "DEFAULT_NOTIFICATION_PREFERENCES",
    "NOTIFICATION_FREQUENCIES",
    "NOTIFICATION_SOURCES",
    "SEVERITY_ORDER",
    "aggregate_notifications",
    "aggregate_notifications_counted",
    "collect_assessment_notifications_from_server",
    "collect_assessment_notifications_with_meta",
    "filter_notifications",
    "normalize_preferences",
    "notification_dedup_key",
]
