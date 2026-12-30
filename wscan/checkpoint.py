"""
再開可能スキャン（チェックポイント）
====================================
長時間スキャンの中断（時間帯ゲートでの停止・ネットワーク断・手動 Abort・
クラッシュ）から、攻撃済みの作業単位を飛ばして再開するための状態管理。

設計方針:
  - 作業単位 = ``(url, field_name, form_index, check_type)``。``_scan_field`` が
    フィールド×チェックの二重ループで進むので、この粒度で「済み」を記録すれば
    再開時に重複攻撃を避けられる。
  - 既出 Finding も保存し、再開後のレポートに引き継ぐ（dedup キーも復元）。
  - クロールは冪等で比較的安価なため再実行する（ページ構造の永続化はしない）。
    再クロール後、本モジュールが「済み」単位を弾くことで攻撃フェーズを短縮する。

純粋ロジック（キー生成・済み判定・dict 変換・マージ）はブラウザ/IO 非依存で
テストできるよう副作用を持たない。``save`` / ``load`` のみ薄い IO を行う。
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, TYPE_CHECKING

from . import output_masks
from .url_normalize import key_url, normalize_url_for_key
from .attempt_ledger import payload_fingerprint

if TYPE_CHECKING:
    from wscan.injection_point import InjectionPoint

# v2: per-field の "(adaptive)" 完了単位を導入。
# v3: adaptive を "(adaptive:<check_type>)" 単位へ細分化。旧 "(adaptive)" は
# engine が「全 adaptive check 完了」として尊重するため、旧 checkpoint も読める。
# v4: JSON body 注入点用の6部品キーを加算。従来キーは5部品のまま保持する。
# v6: checkpoint キーの URL を揮発クエリ正規化。旧版キーは from_dict で移行。
# v7: budget 打切り単位の再試行回数と、上限到達後も未完である印を永続化。
# v8: 初回の打切り後に設定回数ぶん再試行できるよう exhausted 閾値を補正。
# v9: field/check ごとの phase 別 payload 候補スナップショットと legacy unknown を保存。
# v10: baseline LLM 一時失敗の未回収単位を保存。
# v11: 送信済み payload 指紋と完全性を保存。
# v12: 指紋の完全性を baseline/adaptive 等の route ごとに分離。
CHECKPOINT_VERSION = 12
CHECKPOINT_FILENAME = "checkpoint.json"
MAX_PAYLOAD_FINGERPRINTS_PER_UNIT = 4096
_PAYLOAD_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")


def unit_key(
    url: str,
    field_name: str,
    form_index: int,
    check_type: str,
    is_url_param: bool = False,
    *,
    location_token: str | None = None,
    pointer: str = "",
) -> str:
    """攻撃の作業単位を一意な文字列キーにする（純粋関数）。

    URL はパス末尾スラッシュと揮発 query を正規化し、意味 query と SPA route
    fragment は保持する。
    区切りは衝突しにくい ``\\x1f``。

    同名の URL パラメータとフォームフィールド（例: どちらも ``id`` で
    ``form_index=0``）が同じキーに潰れて一方が未検査のまま resume にスキップ
    されるのを防ぐため、入力種別（URL param / form）もキーに含める。
    """
    norm_url = key_url(url)
    if location_token is None:
        location_token = "u" if is_url_param else "f"
    parts = [
        norm_url,
        field_name or "",
        str(form_index),
        location_token,
        check_type or "",
    ]
    if pointer:
        parts.append(pointer)
    return "\x1f".join(parts)


def is_secret_value(value: str) -> bool:
    """checkpoint に平文で残せない値か（候補列と検査値の写しで共通）。"""
    from wscan import url_scope
    return bool(
        url_scope.has_secret_marker(value) or url_scope.contains_secret_value(value)
        or output_masks.mask(value) != value or output_masks.is_unresolved(value)
    )


@dataclass
class CheckpointState:
    """スキャン進捗のスナップショット。"""
    target_url: str = ""
    checks: list[str] = field(default_factory=list)
    completed_units: set[str] = field(default_factory=set)
    findings: list[dict] = field(default_factory=list)
    scan_matrix: list = field(default_factory=list)
    reached_urls: list = field(default_factory=list)
    http_status_counts: dict = field(default_factory=dict)
    # 試行台帳のシリアライズ（resume 時に adaptive の実履歴を失わないため）。
    attempt_ledger: dict = field(default_factory=dict)
    # field budget で途中打切りとなった unit の回数。completed_units と別管理にして、
    # 「送達したから完了」ではない unit を完了扱いにしない。
    truncation_counts: dict[str, int] = field(default_factory=dict)
    # 再試行上限に達した未完 unit。resume 時には明示的に到達不能として飛ばし、後続 check を
    # 前進させる。completed_units には絶対に入れない。
    exhausted_truncations: set[str] = field(default_factory=set)
    # 実際に生成した候補列。phase を分け、同じ field/check の baseline/adaptive/evolution/mutation
    # の queue が互いを上書きしないようにする。
    candidate_snapshots: object = field(default_factory=dict)
    # 旧 checkpoint には過去の候補列が無い。復元不能な truncated unit は tested にしない。
    legacy_candidate_unknown: set[str] = field(default_factory=set)
    unrecovered_baseline: set[str] = field(default_factory=set)
    # Baseline recovery の at-most-once 用。payload 本文は保存せず、unit/check 単位の
    # SHA-256 指紋と集合の完全性だけを永続化する。
    payload_fingerprints: object = field(default_factory=dict)
    # 利用者が飛ばすと決めた欄・ページ（再開でも攻撃しない。完了単位には含めない）
    user_skipped: list = field(default_factory=list)
    llm_usage: dict = field(default_factory=dict)
    test_values: Optional[dict] = None
    # 開始時に固定した検査値カタログの写し。壊れた形もそのまま持ち、再開時の検証で断る。
    payload_catalog: Optional[dict] = None
    execution: Optional[dict] = None
    adapter_state: Optional[dict] = None
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    # 読み込んだデータのスキーマ版（新規作成は現行版）。情報用。v1→v2 の差分
    # （per-field "(adaptive)" 単位）は from_dict の load 時マイグレーションで吸収
    # するため、engine の判定はこの版に依存しない（marker のみで per-field 判定する）。
    source_version: int = CHECKPOINT_VERSION

    # ── 進捗操作（純粋） ────────────────────────────────────────────
    def is_done(
        self, url: str, field_name: str, form_index: int, check_type: str,
        is_url_param: bool = False,
    ) -> bool:
        key = unit_key(url, field_name, form_index, check_type, is_url_param)
        return key in self.completed_units

    def mark_done(
        self, url: str, field_name: str, form_index: int, check_type: str,
        is_url_param: bool = False,
    ) -> None:
        self.completed_units.add(unit_key(url, field_name, form_index, check_type, is_url_param))
        self.updated_at = time.time()

    def is_done_ip(self, ip: "InjectionPoint", check_type: str) -> bool:
        """InjectionPoint が表す作業単位の完了状態を返す。"""
        url, field_name, form_index, location_token, pointer = ip.stable_key_parts()
        key = unit_key(
            url,
            field_name,
            int(form_index),
            check_type,
            location_token=location_token,
            pointer=pointer,
        )
        return key in self.completed_units

    def mark_done_ip(self, ip: "InjectionPoint", check_type: str) -> None:
        """InjectionPoint が表す作業単位を完了済みにする。"""
        url, field_name, form_index, location_token, pointer = ip.stable_key_parts()
        self.completed_units.add(unit_key(
            url,
            field_name,
            int(form_index),
            check_type,
            location_token=location_token,
            pointer=pointer,
        ))
        self.updated_at = time.time()

    def mark_baseline_unrecovered_ip(self, ip: "InjectionPoint", check_type: str) -> None:
        self.unrecovered_baseline.add(self._candidate_unit_key(ip, check_type))
        self.updated_at = time.time()

    def is_baseline_unrecovered_ip(self, ip: "InjectionPoint", check_type: str) -> bool:
        return self._candidate_unit_key(ip, check_type) in self.unrecovered_baseline

    def clear_baseline_unrecovered_ip(self, ip: "InjectionPoint", check_type: str) -> None:
        self.unrecovered_baseline.discard(self._candidate_unit_key(ip, check_type))
        self.updated_at = time.time()

    def has_payload_fingerprint_record_ip(
        self, ip: "InjectionPoint", check_type: str,
    ) -> bool:
        if not isinstance(self.payload_fingerprints, dict):
            return True  # 壊れた outer value も「履歴不明」として扱う
        return self._candidate_unit_key(ip, check_type) in self.payload_fingerprints

    def get_payload_fingerprints_ip(
        self, ip: "InjectionPoint", check_type: str, route: str = "baseline",
    ) -> tuple[bool, set[str], str]:
        """対象 route の完全性を返し、全 route の指紋を dedup 用に合併する。"""
        if not isinstance(self.payload_fingerprints, dict):
            return False, set(), "fingerprints_invalid"
        key = self._candidate_unit_key(ip, check_type)
        entry = self.payload_fingerprints.get(key)
        if entry is None:
            return False, set(), "fingerprints_missing"
        if not isinstance(entry, dict):
            return False, set(), "fingerprints_legacy_or_invalid"
        # v1 was a single shared set. Continue reading it as the baseline history;
        # this also lets a subsequent write migrate it without losing old hashes.
        if entry.get("version") == 1:
            routes = {"baseline": entry}
        elif entry.get("version") == 2 and isinstance(entry.get("routes"), dict):
            routes = entry["routes"]
        else:
            return False, set(), "fingerprints_invalid"
        fingerprints: set[str] = set()
        selected_complete = False
        selected_reason = "fingerprints_missing"
        for route_name, route_entry in routes.items():
            if not isinstance(route_name, str) or not isinstance(route_entry, dict):
                return False, set(), "fingerprints_invalid"
            values = route_entry.get("fingerprints")
            if (
                not isinstance(values, list)
                or any(not isinstance(value, str) or not _PAYLOAD_FINGERPRINT_RE.fullmatch(value) for value in values)
            ):
                return False, set(), "fingerprints_invalid"
            fingerprints.update(values)
            if route_entry.get("truncated") is True or len(values) > MAX_PAYLOAD_FINGERPRINTS_PER_UNIT:
                if route_name == route:
                    selected_reason = "fingerprints_truncated"
                continue
            if route_name == route:
                selected_complete = route_entry.get("complete") is True
                selected_reason = "" if selected_complete else "fingerprints_incomplete"
        return selected_complete, fingerprints, selected_reason

    def _fingerprint_routes(self, key: str, *, migrate: bool = False) -> dict | None:
        """Return route entries and optionally migrate the prior shared-set format."""
        if not isinstance(self.payload_fingerprints, dict):
            return None
        entry = self.payload_fingerprints.get(key)
        if entry is None:
            entry = {"version": 2, "routes": {}}
            self.payload_fingerprints[key] = entry
        elif isinstance(entry, dict) and entry.get("version") == 1:
            if not migrate:
                return {"baseline": entry}
            entry = {"version": 2, "routes": {"baseline": entry}}
            self.payload_fingerprints[key] = entry
        if not isinstance(entry, dict) or entry.get("version") != 2:
            return None
        routes = entry.get("routes")
        if not isinstance(routes, dict):
            return None
        return routes

    def begin_payload_fingerprints_ip(
        self, ip: "InjectionPoint", check_type: str, route: str = "baseline",
    ) -> bool:
        """指定 route の初回掃射前に未完の指紋記録を作る。"""
        if not isinstance(self.payload_fingerprints, dict):
            return False
        key = self._candidate_unit_key(ip, check_type)
        routes = self._fingerprint_routes(key, migrate=True)
        if routes is None:
            return False
        if route not in routes:
            routes[route] = {"fingerprints": [], "complete": False, "truncated": False}
            self.updated_at = time.time()
        return True

    def mark_payload_fingerprints_incomplete_ip(
        self, ip: "InjectionPoint", check_type: str, route: str = "baseline",
    ) -> bool:
        """指定 route の送信直前に未完状態を永続化する。"""
        key = self._candidate_unit_key(ip, check_type)
        routes = self._fingerprint_routes(key, migrate=True)
        if routes is None or not isinstance(routes.get(route), dict):
            return False
        routes[route]["complete"] = False
        self.updated_at = time.time()
        return True

    def record_payload_fingerprint_ip(
        self, ip: "InjectionPoint", check_type: str, payload, route: str = "baseline",
    ) -> bool:
        """送信本文を保持せず route 別に指紋を追記する。"""
        if not self.begin_payload_fingerprints_ip(ip, check_type, route):
            return False
        key = self._candidate_unit_key(ip, check_type)
        routes = self._fingerprint_routes(key, migrate=True)
        if routes is None:
            return False
        entry = routes.get(route)
        if not isinstance(entry, dict):
            return False
        values = entry.get("fingerprints")
        if not isinstance(values, list) or any(
            not isinstance(value, str) or not _PAYLOAD_FINGERPRINT_RE.fullmatch(value)
            for value in values
        ):
            return False
        fingerprint = payload_fingerprint(payload, key, check_type)
        if fingerprint in values:
            return True
        if len(values) >= MAX_PAYLOAD_FINGERPRINTS_PER_UNIT:
            entry["truncated"] = True
            entry["complete"] = False
            self.updated_at = time.time()
            return False
        values.append(fingerprint)
        self.updated_at = time.time()
        return True

    def mark_payload_fingerprints_complete_ip(
        self, ip: "InjectionPoint", check_type: str, route: str = "baseline",
    ) -> bool:
        """正常に終了した route だけ complete にする（truncated は復旧不能）。"""
        if not self.has_payload_fingerprint_record_ip(ip, check_type):
            return False  # 1 件も送っていない単位に空の記録を作らない
        key = self._candidate_unit_key(ip, check_type)
        routes = self._fingerprint_routes(key, migrate=True)
        if routes is None:
            return False
        entry = routes.get(route)
        if not isinstance(entry, dict):
            return False
        values = entry.get("fingerprints")
        if (
            not isinstance(values, list)
            or entry.get("truncated") is True
            or len(values) > MAX_PAYLOAD_FINGERPRINTS_PER_UNIT
            or any(not isinstance(value, str) or not _PAYLOAD_FINGERPRINT_RE.fullmatch(value) for value in values)
        ):
            entry["complete"] = False
            self.updated_at = time.time()
            return False
        entry["complete"] = True
        self.updated_at = time.time()
        return True

    def record_truncation_ip(
        self, ip: "InjectionPoint", check_type: str, retry_limit: int,
    ) -> tuple[int, bool]:
        """budget 打切りを記録し、上限到達なら未完のまま前進対象にする。"""
        url, field_name, form_index, location_token, pointer = ip.stable_key_parts()
        key = unit_key(
            url, field_name, int(form_index), check_type,
            location_token=location_token, pointer=pointer,
        )
        count = self.truncation_counts.get(key, 0) + 1
        self.truncation_counts[key] = count
        exhausted = count > max(0, int(retry_limit))
        if exhausted:
            self.exhausted_truncations.add(key)
        self.updated_at = time.time()
        return count, exhausted

    def is_truncation_exhausted_ip(
        self, ip: "InjectionPoint", check_type: str,
    ) -> bool:
        """再試行上限に達した未完 unit かを返す。"""
        url, field_name, form_index, location_token, pointer = ip.stable_key_parts()
        key = unit_key(
            url, field_name, int(form_index), check_type,
            location_token=location_token, pointer=pointer,
        )
        return key in self.exhausted_truncations

    @staticmethod
    def _candidate_unit_key(ip: "InjectionPoint", check_type: str) -> str:
        url, field_name, form_index, location_token, pointer = ip.stable_key_parts()
        return unit_key(
            url, field_name, int(form_index), check_type,
            location_token=location_token, pointer=pointer,
        )

    def get_candidate_snapshot_ip(
        self, ip: "InjectionPoint", check_type: str, phase: str,
    ) -> tuple[bool, list[str] | None]:
        """phase queue を返す。未保存と有効な空 queue を区別し、不正保存は明示失敗。"""
        if not isinstance(self.candidate_snapshots, dict):
            raise ValueError("checkpoint_candidate_snapshots_invalid")
        unit = self.candidate_snapshots.get(self._candidate_unit_key(ip, check_type))
        if unit is None:
            return False, None
        if not isinstance(unit, dict):
            raise ValueError("checkpoint_candidate_unit_invalid")
        if phase not in unit:
            return False, None
        entry = unit[phase]
        if (
            not isinstance(entry, dict)
            or type(entry.get("version")) is not int
            or entry.get("version") != 1
            or not isinstance(entry.get("source"), str)
            or not isinstance(entry.get("candidates"), list)
            or any(not isinstance(item, str) for item in entry["candidates"])
        ):
            raise ValueError(f"checkpoint_candidate_snapshot_invalid:{phase}")
        from wscan import url_scope
        if entry.get("secret_redacted") or any(
            url_scope.has_secret_marker(item) or url_scope.contains_secret_value(item)
            or output_masks.is_unresolved(item)
            for item in entry["candidates"]
        ):
            return False, None
        return True, list(entry["candidates"])

    def is_candidate_regeneration_required_ip(
        self, ip: "InjectionPoint", check_type: str, phase: str = "adaptive",
    ) -> bool:
        """候補列が機密値を含んでいたため再開時に再生成が必要かを返す。"""
        if not isinstance(self.candidate_snapshots, dict):
            return False
        unit = self.candidate_snapshots.get(self._candidate_unit_key(ip, check_type))
        if not isinstance(unit, dict) or phase not in unit:
            return False
        entry = unit[phase]
        if not isinstance(entry, dict):
            return False
        if entry.get("secret_redacted"):
            return True
        candidates = entry.get("candidates")
        if isinstance(candidates, list):
            from wscan import url_scope
            return any(
                url_scope.has_secret_marker(c) or url_scope.contains_secret_value(c)
                or output_masks.is_unresolved(c)
                for c in candidates if isinstance(c, str)
            )
        return False

    def candidate_phases_ip(self, ip: "InjectionPoint", check_type: str) -> set[str]:
        """保存済み phase を返す。壊れた unit も unresolved として残す。"""
        if not isinstance(self.candidate_snapshots, dict):
            return {"__invalid__"}
        unit = self.candidate_snapshots.get(self._candidate_unit_key(ip, check_type))
        if unit is None:
            return set()
        if not isinstance(unit, dict):
            return {"__invalid__"}
        if any(not isinstance(phase, str) for phase in unit):
            return {"__invalid__"}
        return set(unit)

    def save_candidate_snapshot_ip(
        self, ip: "InjectionPoint", check_type: str, phase: str,
        candidates: list[str], source: str,
    ) -> list[str]:
        """最初に保存した候補列を正とし、同時生成でも後発候補で置き換えない。"""
        if not isinstance(self.candidate_snapshots, dict):
            raise ValueError("checkpoint_candidate_snapshots_invalid")
        key = self._candidate_unit_key(ip, check_type)
        unit = self.candidate_snapshots.setdefault(key, {})
        if not isinstance(unit, dict):
            raise ValueError("checkpoint_candidate_unit_invalid")
        exists, saved = self.get_candidate_snapshot_ip(ip, check_type, phase)
        if exists:
            return saved or []
        if not isinstance(candidates, list) or any(not isinstance(item, str) for item in candidates):
            raise ValueError("candidate_payloads_invalid")
        has_secret = any(is_secret_value(item) for item in candidates)
        entry = {"version": 1, "source": source, "candidates": list(candidates)}
        if has_secret:
            entry["secret_redacted"] = True
        unit[phase] = entry
        self.updated_at = time.time()
        return list(candidates)

    def clear_candidate_snapshots_ip(
        self, ip: "InjectionPoint", check_type: str, phases: set[str],
    ) -> None:
        if not isinstance(self.candidate_snapshots, dict):
            return
        key = self._candidate_unit_key(ip, check_type)
        unit = self.candidate_snapshots.get(key)
        if not isinstance(unit, dict):
            return
        for phase in phases:
            unit.pop(phase, None)
        if not unit:
            self.candidate_snapshots.pop(key, None)
        self.updated_at = time.time()

    def has_legacy_truncation_without_candidates(
        self, ip: "InjectionPoint", check_type: str, phase: str | None = None,
    ) -> bool:
        key = self._candidate_unit_key(ip, check_type)
        if phase is None:
            has_candidates = bool(self.candidate_phases_ip(ip, check_type))
        else:
            has_candidates, _ = self.get_candidate_snapshot_ip(ip, check_type, phase)
        return (
            self.source_version < 9
            and self.truncation_counts.get(key, 0) > 0
            and not has_candidates
        )

    def mark_legacy_candidate_unknown_ip(
        self, ip: "InjectionPoint", check_type: str, phase: str = "baseline",
    ) -> None:
        self.legacy_candidate_unknown.add(
            f"{self._candidate_unit_key(ip, check_type)}\x1e{phase}"
        )
        self.updated_at = time.time()

    def is_legacy_candidate_unknown_ip(
        self, ip: "InjectionPoint", check_type: str, phase: str = "baseline",
    ) -> bool:
        return f"{self._candidate_unit_key(ip, check_type)}\x1e{phase}" in self.legacy_candidate_unknown

    def add_finding(self, finding_dict: dict) -> None:
        self.findings.append(finding_dict)

    # ── シリアライズ（純粋） ────────────────────────────────────────
    def to_dict(self) -> dict:
        # 現行版で書き出す。v1 由来は旧 "(adaptive)" 単位を補完済みで、engine が
        # 全 adaptive check 完了として尊重する。v2 由来の旧 marker もそのまま保持する。
        return {
            "version": CHECKPOINT_VERSION,
            "target_url": self.target_url,
            "checks": list(self.checks),
            "completed_units": sorted(self.completed_units),
            # v5 legacy fallback 用エイリアス。保存を跨いでも fallback を維持するため
            # 永続する。読み込んだ v5 単位のスナップショットで、
            # 新規 mark で増えない。
            "findings": self.findings,
            "scan_matrix": self.scan_matrix,
            "reached_urls": self.reached_urls,
            "http_status_counts": self.http_status_counts,
            "attempt_ledger": self.attempt_ledger,
            "truncation_counts": self.truncation_counts,
            "exhausted_truncations": sorted(self.exhausted_truncations),
            "candidate_snapshots": self.candidate_snapshots,
            "legacy_candidate_unknown": sorted(self.legacy_candidate_unknown),
            "unrecovered_baseline": sorted(self.unrecovered_baseline),
            "payload_fingerprints": self.payload_fingerprints,
            "user_skipped": self.user_skipped,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            # 検査の LLM 予算を設定した実行だけが持つ。
            **({"llm_usage": self.llm_usage} if self.llm_usage else {}),
            **({"test_values": self.test_values} if self.test_values is not None else {}),
            **({"payload_catalog": self.payload_catalog} if self.payload_catalog is not None else {}),
            **({"execution": self.execution} if self.execution is not None else {}),
            **({"adapter_state": self.adapter_state} if self.adapter_state is not None else {}),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "CheckpointState":
        # 版キー欠落/破損の古い checkpoint は v1（legacy）とみなす（情報用）。
        # 非数値の version でも resume を落とさないよう安全にパースする。
        try:
            source_version = int(data.get("version", 1) or 1)
        except (TypeError, ValueError):
            source_version = 1
        raw_legacy_candidate_unknown = data.get("legacy_candidate_unknown", [])
        legacy_candidate_unknown = {
            key for key in raw_legacy_candidate_unknown if isinstance(key, str)
        } if isinstance(raw_legacy_candidate_unknown, list) else set()
        raw_unrecovered_baseline = data.get("unrecovered_baseline", [])
        unrecovered_baseline = {
            key for key in raw_unrecovered_baseline if isinstance(key, str)
        } if isinstance(raw_unrecovered_baseline, list) else set()
        payload_fingerprints = data.get("payload_fingerprints", {})
        state = cls(
            target_url=data.get("target_url", ""),
            checks=list(data.get("checks", []) or []),
            completed_units=set(data.get("completed_units", []) or []),
            findings=list(data.get("findings", []) or []),
            scan_matrix=list(data.get("scan_matrix", []) or []),
            reached_urls=list(data.get("reached_urls", []) or []),
            http_status_counts=data.get("http_status_counts", {}) or {},
            attempt_ledger=data.get("attempt_ledger", {}) or {},
            # 不正な retry metadata で再開を落とさず、未完 unit は再試行可能な既定へ戻す。
            truncation_counts={
                key: count for key, count in (
                    data.get("truncation_counts", {}).items()
                    if isinstance(data.get("truncation_counts"), dict) else []
                )
                if isinstance(key, str) and type(count) is int and count >= 0
            },
            exhausted_truncations=set(),
            # Keep malformed candidate data verbatim so the consuming check can fail closed
            # instead of silently treating it as absent and regenerating a different queue.
            candidate_snapshots=data.get("candidate_snapshots", {}),
            legacy_candidate_unknown=legacy_candidate_unknown,
            unrecovered_baseline=unrecovered_baseline,
            payload_fingerprints=payload_fingerprints,
            user_skipped=[row for row in (data.get("user_skipped") or []) if isinstance(row, list)],
            llm_usage=data["llm_usage"] if isinstance(data.get("llm_usage"), dict) else {},
            test_values=data.get("test_values"),
            payload_catalog=data.get("payload_catalog"),
            execution=data.get("execution") if isinstance(data.get("execution"), dict) else None,
            adapter_state=data.get("adapter_state") if isinstance(data.get("adapter_state"), dict) else None,
            created_at=data.get("created_at", time.time()),
            updated_at=data.get("updated_at", time.time()),
            source_version=source_version,
        )
        # exhausted は record_truncation_ip() が同じ保存単位で記録する派生状態。
        # 壊れた/手編集された checkpoint の孤立 key を尊重すると、未送信 check を
        # retry 上限到達として永久 skip してしまうため、正の試行回数があるものだけ戻す。
        raw_exhausted = data.get("exhausted_truncations", [])
        if isinstance(raw_exhausted, list):
            state.exhausted_truncations = {
                key for key in raw_exhausted
                if isinstance(key, str) and state.truncation_counts.get(key, 0) > 0
            }
        if state.source_version < 8:
            state.exhausted_truncations = {
                key for key in state.exhausted_truncations
                if state.truncation_counts.get(key, 0) > 2
            }
        if state.source_version < 2:
            state._migrate_v1_adaptive_units()
        if state.source_version < 6:
            state._migrate_v5_normalize_urls()
        # 機密値を含む候補列を持つ unit は読み込み時にも完了扱いを解除する（再試行・再生成を保証）
        from wscan import url_scope
        if isinstance(state.candidate_snapshots, dict):
            for u_key, unit in list(state.candidate_snapshots.items()):
                if not isinstance(unit, dict):
                    continue
                unit_has_sec = False
                for phase, entry in unit.items():
                    if isinstance(entry, dict) and (
                        entry.get("secret_redacted")
                        or any(
                            url_scope.has_secret_marker(c) or url_scope.contains_secret_value(c)
                            or output_masks.is_unresolved(c)
                            for c in entry.get("candidates", []) if isinstance(c, str)
                        )
                    ):
                        unit_has_sec = True
                        break
                if unit_has_sec:
                    state.completed_units.discard(u_key)
                    parts = u_key.split("\x1f")
                    if len(parts) >= 5:
                        ct = parts[4]
                        ap = list(parts)
                        ap[4] = f"(adaptive:{ct})"
                        state.completed_units.discard("\x1f".join(ap))
                        lap = list(parts)
                        lap[4] = "(adaptive)"
                        state.completed_units.discard("\x1f".join(lap))
        return state

    def _migrate_v1_adaptive_units(self) -> None:
        """v1→v2 マイグレーション: 完了フィールドに "(adaptive)" 単位を補完する（純粋）。

        v1 は per-field の "(adaptive)" 単位を持たない。first-pass の全 configured
        check が done のフィールドは v1 の attack で adaptive 実行済み（v1 は first-pass
        後に adaptive を走らせてから完了記録する）なので、"(adaptive)" を補完して
        次回 resume で完了済みフィールドへ adaptive を再送（重複攻撃・状態変更系の
        再実行）しないようにする。部分完了フィールドは補完せず、resume で残り check と
        ともに adaptive が走る（v1 挙動と一致）。

        version フラグでの一括判定と違い per-field 粒度なので、v1 由来 checkpoint を
        resume 中に新規完了したフィールド（正しく marker を持つ/持たない）と、v1 era の
        完了フィールドを取り違えない。
        """
        checks = [c for c in (self.checks or []) if c]
        if not checks:
            return
        # completed_units を (url, field, form, location) ごとの check 集合へ束ねる。
        done_by_field: dict[tuple, set] = {}
        for key in self.completed_units:
            parts = key.split("\x1f")
            if len(parts) != 5:
                continue
            url, field_name, form_s, location, check = parts
            done_by_field.setdefault((url, field_name, form_s, location), set()).add(check)
        # configured check を全て満たすフィールドだけ adaptive 完了とみなす。
        for (url, field_name, form_s, location), got in done_by_field.items():
            if all(c in got for c in checks):
                adaptive_key = "\x1f".join([url, field_name, form_s, location, "(adaptive)"])
                self.completed_units.add(adaptive_key)

    def _migrate_v5_normalize_urls(self) -> None:
        """v5以前の完了単位と ledger URL を現行の正規化へ移行する（純粋）。"""
        self.target_url = normalize_url_for_key(self.target_url or "")
        migrated: set[str] = set()
        for key in self.completed_units:
            parts = key.split("\x1f")
            parts[0] = normalize_url_for_key(parts[0])
            migrated.add("\x1f".join(parts))
        self.completed_units = migrated
        # 既知の制約: v5 は whole-url rstrip で URL 末尾の / を落とすため、
        # query 値末尾スラッシュ URL（例 https://h/p?z=/admin/）は ?z=/admin として保存され、
        # 正規化しても失われた / を復元できない。かつて whole-rstrip alias で救おうとしたが、
        # genuine な ?z=/admin と truncated された ?z=/admin/ を stored key から区別する証拠が
        # 原理的に無く、別 operation を誤って skip する検出偽陰性（通常層で最悪）を生むため撤去した。
        # 結果、この稀な v5 ケースの当該ユニットは v6 初回 resume で1度だけ再攻撃されうる（未検知
        # ではなく完了済みの再送・v6 キーは以後一貫し自己回復）。migration は削除/並べ替え/揮発
        # クエリの正規化を担い v5 compat の主要部を維持する。

        # attempt_ledger の key は stable_key_parts の serialized list。
        # 壊れた旧 record は他の resume データを巻き込まず best-effort で飛ばす。
        try:
            records = self.attempt_ledger.get("records", [])
        except Exception:
            records = []
        # 既知の制約: v5 の ledger record が query 値末尾スラッシュ URL
        # （例 https://h/p?z=/admin/）を持つ場合、旧 stable_key_parts は URL 全体を rstrip して
        # `...?z=/admin` で serialize しており、正規化では失われたスラッシュを復元できない。
        # 現行キーはスラッシュを保持するため、そのごく稀な未完了ユニットの adaptive 履歴は
        # resume 後に引けず再探索になる（安全性は completed-unit の legacy fallback が担保し
        # 状態変更 POST は再送しない。効果は adaptive の効率低下のみで1 run で自己回復）。
        for record in records if isinstance(records, list) else []:
            try:
                key = record.get("key")
                if isinstance(key, list) and key:
                    key[0] = normalize_url_for_key(key[0])
            except Exception:
                continue

    def is_compatible_with(self, target_url: str, checks: list[str]) -> bool:
        """再開先のターゲット/チェック集合が、保存時と整合するか（純粋）。

        ターゲット URL が一致し、要求チェックが保存時チェックの部分集合なら互換。
        新しいチェックを足した再開では「済み」が信用できないので非互換扱いにする。
        """
        # 保存した対象は伏せた形（``mask``）。伏せていない形（以前の版の保存）はキーで比べる。
        if self.target_url != output_masks.mask(target_url) and key_url(self.target_url) != key_url(target_url):
            return False
        return set(checks or []).issubset(set(self.checks or []))


def checkpoint_path(output_dir: str | Path) -> Path:
    return Path(output_dir) / CHECKPOINT_FILENAME


def save_checkpoint(output_dir: str | Path, state: CheckpointState, *, durable: bool = False) -> Path:
    """チェックポイントを ``output_dir/checkpoint.json`` に原子的に書き出す。

    ``durable`` は file と directory を fsync し、できなければ例外にする（保存できるまで送らない用途）。
    """
    path = checkpoint_path(output_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    # 永続化の単一出口。finding の証跡だけ構造的に伏せる（unit key 等の識別子と JSON 構造は不変）
    from wscan.url_scope import (
        redact_finding_dict,
        redact_url_fields,
        redact_secret_values,
        has_secret_marker,
        contains_secret_value,
    )
    raw = state.to_dict()
    data = redact_url_fields({**raw, "findings": []})  # reached_urls・scan_matrix[].url 等（鍵は生成時に key_url 済み）
    data["findings"] = [redact_finding_dict(f) for f in raw["findings"]]

    # attempt_ledger は adaptive 用の観測履歴であり、secret-bearing payload を
    # checkpoint に平文保存しない。resume 時の再送判定は本文でなく下記 fingerprint が担う。
    def redact_ledger_payloads(value):
        if isinstance(value, dict):
            return {
                key: (
                    redact_secret_values(item) if key == "payload" and isinstance(item, str)
                    else redact_ledger_payloads(item)
                )
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [redact_ledger_payloads(item) for item in value]
        return value

    if "attempt_ledger" in data:
        data["attempt_ledger"] = redact_ledger_payloads(data["attempt_ledger"])

    # adapter_state には平文の機密値を残さない。execution は作る時点で伏せてあり、掛け直すと
    # pointer の digest とずれる。
    if isinstance(data.get("adapter_state"), dict):
        from wscan.phase_runtime import sanitize_execution_metadata
        data["adapter_state"] = sanitize_execution_metadata(data["adapter_state"])

    # 候補列に含まれる機密値の永続化防止と、再開時の再試行・再生成の保証
    sanitized_snapshots = {}
    secret_bearing_unit_keys: set[str] = set()
    raw_snapshots = data.get("candidate_snapshots", {})
    if isinstance(raw_snapshots, dict):
        for u_key, unit in raw_snapshots.items():
            if not isinstance(unit, dict):
                sanitized_snapshots[u_key] = unit
                continue
            clean_unit = {}
            unit_has_secret = False
            for phase, entry in unit.items():
                if isinstance(entry, dict) and isinstance(entry.get("candidates"), list):
                    cands = entry["candidates"]
                    has_sec = entry.get("secret_redacted", False) or any(
                        has_secret_marker(c) or contains_secret_value(c) or output_masks.mask(c) != c
                        for c in cands if isinstance(c, str)
                    )
                    if has_sec:
                        unit_has_secret = True
                        clean_unit[phase] = {
                            **entry,
                            "candidates": [redact_secret_values(c) if isinstance(c, str) else c for c in cands],
                            "secret_redacted": True,
                        }
                    else:
                        clean_unit[phase] = entry
                else:
                    clean_unit[phase] = entry
            sanitized_snapshots[u_key] = clean_unit
            if unit_has_secret:
                secret_bearing_unit_keys.add(u_key)
        data["candidate_snapshots"] = sanitized_snapshots

    # 機密値を含んでいた unit は完了扱いにしない（再開時に暗黙完了としてスキップさせず再試行させる）
    if secret_bearing_unit_keys and "completed_units" in data:
        completed = set(data["completed_units"])
        for u_key in secret_bearing_unit_keys:
            completed.discard(u_key)
            state.completed_units.discard(u_key)
            parts = u_key.split("\x1f")
            if len(parts) >= 5:
                ct = parts[4]
                adaptive_parts = list(parts)
                adaptive_parts[4] = f"(adaptive:{ct})"
                completed.discard("\x1f".join(adaptive_parts))
                state.completed_units.discard("\x1f".join(adaptive_parts))
                legacy_adaptive_parts = list(parts)
                legacy_adaptive_parts[4] = "(adaptive)"
                completed.discard("\x1f".join(legacy_adaptive_parts))
                state.completed_units.discard("\x1f".join(legacy_adaptive_parts))
        data["completed_units"] = sorted(completed)

    text = output_masks.masked_json(data)
    if not durable:
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(path)  # 同一ディレクトリ内 rename は原子的
        return path
    with tmp.open("w", encoding="utf-8") as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())
    tmp.replace(path)
    if os.name == "posix":
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    return path


def load_checkpoint(path: str | Path) -> Optional[CheckpointState]:
    """チェックポイントを読み込む。ファイルや JSON が壊れていれば None。

    ``path`` はファイルでもディレクトリでも受け付ける（ディレクトリなら
    ``checkpoint.json`` を探す）。
    """
    p = Path(path)
    if p.is_dir():
        p = checkpoint_path(p)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, RecursionError, OSError):
        return None
    if not isinstance(data, dict):
        return None
    try:
        return CheckpointState.from_dict(data)
    except Exception:
        # メタデータ破損（型不整合など）で from_dict が落ちても resume を
        # クラッシュさせず、「壊れた checkpoint = 使えない」として None を返す。
        return None
