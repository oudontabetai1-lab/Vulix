"""検査内の記録。保存と lifecycle は既存 KnowledgeStore に委譲する。"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
import re
import threading
import time
import uuid
from typing import Any, Mapping

from wscan.agent_experience_memory import ExperienceRecord, anonymize_strategy_data
from wscan.storage_ports import (
    KnowledgeStore, StorageValidationError, redact_secrets,
    validate_finite_number, validate_storage_id,
)
from wscan.url_scope import redact_event_data, redact_kv_values, redact_url

KINDS = frozenset({"knowledge", "observation", "note", "attachment", "conversation", "review"})
PROVENANCE = frozenset({"ai_generated", "human_edited", "rejected", "false_positive", "unconfirmed"})


def validate_provenance(kind: str, provenance: str) -> None:
    if not isinstance(kind, str) or not isinstance(provenance, str) or kind not in KINDS or provenance not in PROVENANCE:
        raise StorageValidationError("invalid kind or provenance")


def digest(*parts: str) -> str:
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


@dataclass(frozen=True)
class AssessmentContext:
    account_id: str
    project_id: str
    assessment_id: str

    def __post_init__(self):
        for name in ("account_id", "project_id", "assessment_id"):
            validate_storage_id(getattr(self, name), name)

    @property
    def scope_key(self) -> str:
        return "assessment-" + digest(self.account_id, self.project_id, self.assessment_id)


def belongs_to(record: Mapping[str, Any], context: AssessmentContext) -> bool:
    return record.get("scope_key") == context.scope_key and record.get("payload", {}).get("context") == context.__dict__


def expired(payload: Mapping[str, Any], now: float) -> bool:
    return float(payload["expires_at"]) <= now


def sanitize(value: Any) -> Any:
    """自由文・URL・構造化データの既存秘匿化を重ねる。"""
    if isinstance(value, str):
        text = redact_kv_values(redact_secrets(value))
        return re.sub(r"https?://[^\s<>]+", lambda m: redact_url(m[0], drop_userinfo=True), text)
    if isinstance(value, list):
        return [sanitize(item) for item in value]
    if isinstance(value, Mapping):
        return redact_event_data(redact_secrets({str(k): sanitize(v) for k, v in value.items()}))
    return value


def sharing_allowed(payload: Mapping[str, Any], config: Mapping[str, Any]) -> bool:
    eligible = (config.get("share_generalized", False) is True
            and payload.get("share_requested", False) is True
            and payload.get("reviewed", False) is True
            and payload.get("provenance") == "human_edited"
            and isinstance(payload.get("generalized"), str)
            and bool(payload["generalized"].strip()))
    if not eligible:
        return False
    try:
        anonymize_strategy_data(payload["generalized"])
    except ValueError:
        return False
    return True


def feedback_experience(payload: Mapping[str, Any]) -> ExperienceRecord | None:
    """原文を複製せず、既存 ExperienceRecord の advisory 参照だけを作る。"""
    if payload["kind"] != "review" or payload["provenance"] == "ai_generated":
        return None
    return ExperienceRecord(
        run_id=payload["scan_id"], work_id=payload["id"], state_identity="assessment",
        agent_version="", tool_version="", skill_version="", action="human_feedback",
        attempt_id=payload["id"], outcome_ref=payload["id"], verification_ref="",
        reproduction_conditions=(), timestamp=payload["updated_at"], confidence=0,
        target_scope_id=digest(*payload["context"].values()), human_correction=True,
        outcome=payload["provenance"], metadata={"advisory_only": True},
    )


class AssessmentMemory:
    def __init__(self, store: KnowledgeStore, *, config: Mapping[str, Any] | None = None):
        self.store = store
        self.config = dict(config or {})
        self._lock = threading.RLock()

    def _key(self, context, item_id):
        validate_storage_id(item_id)
        return "am-" + digest(context.scope_key, item_id)

    def get(self, context: AssessmentContext, item_id: str):
        record = self.store.get_record(self._key(context, item_id))
        if record is None or not belongs_to(record, context):
            return None
        if expired(record["payload"], time.time()):
            self.store.delete_record(record["record_id"])
            return None
        return deepcopy(record["payload"])

    def list(self, context: AssessmentContext, *, scan_id: str = "", conversation_id: str = ""):
        result = []
        offset = 0
        while True:
            rows = self.store.query_records(scope_key=context.scope_key, limit=100, offset=offset)
            if not rows:
                break
            offset += len(rows)
            for row in rows:
                if not belongs_to(row, context) or expired(row["payload"], time.time()):
                    continue
                payload = row["payload"]
                if scan_id and payload["scan_id"] != scan_id:
                    continue
                if conversation_id and payload["conversation_id"] != conversation_id:
                    continue
                result.append(deepcopy(payload))
        # 閲覧時も期限切れの物理削除を既存 lifecycle で行う。
        self.store.prune_expired()
        return result

    def put(self, context: AssessmentContext, data: Mapping[str, Any], *, item_id: str | None = None):
        with self._lock:
            now = time.time()
            old = self.get(context, item_id) if item_id else None
            if item_id and old is None:
                raise KeyError("record not found")
            allowed = {"kind", "content", "provenance", "scan_id", "conversation_id", "references",
                       "retention_seconds", "share_requested", "reviewed", "generalized"}
            if set(data) - allowed:
                raise StorageValidationError("unknown record fields")
            merged = {**(old or {}), **data}
            kind, provenance = merged.get("kind"), merged.get("provenance", "unconfirmed")
            validate_provenance(kind, provenance)
            if old and kind != old["kind"]:
                raise StorageValidationError("record kind is immutable")
            content = merged.get("content", "")
            if not isinstance(content, str) or len(content) > 32000:
                raise StorageValidationError("content must be text up to 32000 characters")
            refs = merged.get("references", [])
            if not isinstance(refs, list) or len(refs) > 30 or any(not isinstance(r, str) or len(r) > 2048 for r in refs):
                raise StorageValidationError("references must be bounded strings")
            for field in ("scan_id", "conversation_id"):
                value = merged.get(field, "")
                if value:
                    validate_storage_id(value, field)
                elif value != "":
                    raise StorageValidationError("invalid context identifier")
            if kind == "observation" and not merged.get("scan_id"):
                raise StorageValidationError("observations require scan_id")
            if kind == "conversation" and not merged.get("conversation_id"):
                raise StorageValidationError("conversation requires conversation_id")
            for field in ("reviewed", "share_requested"):
                if not isinstance(merged.get(field, False), bool):
                    raise StorageValidationError("review flags must be boolean")
            if not isinstance(merged.get("generalized", ""), str) or len(merged.get("generalized", "")) > 32000:
                raise StorageValidationError("generalized must be bounded text")
            ttl = validate_finite_number(merged.get("retention_seconds", 30 * 86400), "retention_seconds", min_value=0, strict_min=True)
            history = list((old or {}).get("history", []))
            if len(history) >= 100:
                raise StorageValidationError("history limit reached")
            # 過去の内容をクライアントから書換えさせない。
            if old:
                history.append({k: old[k] for k in (
                    "content", "provenance", "references", "updated_at", "actor", "scan_id", "conversation_id",
                )})
            payload = {
                "id": item_id or uuid.uuid4().hex, "context": context.__dict__, "kind": kind,
                "content": sanitize(content), "provenance": provenance,
                "scan_id": merged.get("scan_id", ""), "conversation_id": merged.get("conversation_id", ""),
                "references": sanitize(refs), "history": history,
                "created_at": (old or {}).get("created_at", now), "updated_at": now,
                "actor": context.account_id,
                "expires_at": now + ttl, "retention_seconds": ttl,
                # 更新した内容に過去のレビューを引き継がない。
                "reviewed": data.get("reviewed", False),
                "share_requested": data.get("share_requested", False),
                "generalized": data.get("generalized", ""),
            }
            if payload["generalized"]:
                payload["generalized"] = anonymize_strategy_data(payload["generalized"])
            self.store.put_record(self._key(context, payload["id"]), context.scope_key, payload, retention_seconds=ttl)
            return deepcopy(payload)

    def delete(self, context: AssessmentContext, item_id: str) -> bool:
        with self._lock:
            if self.get(context, item_id) is None:
                return False
            return self.store.delete_record(self._key(context, item_id))

    def export(self, context: AssessmentContext):
        # 自由文と添付本体は任意の秘密を含み得るため export に載せない。
        return [{k: item[k] for k in ("id", "kind", "provenance", "created_at", "updated_at", "expires_at")}
                for item in self.list(context)]

    def shared(self, context: AssessmentContext):
        return [anonymize_strategy_data(item["generalized"]) for item in self.list(context)
                if sharing_allowed(item, self.config)]

    def feedback(self, context: AssessmentContext):
        return [{**record.to_dict(), "hint_only": True} for item in self.list(context)
                if (record := feedback_experience(item)) is not None]
