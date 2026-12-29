"""Read-only Knowledge View and Task View projections over existing Vulix models.

Provides an ARTEX-style dual-graph projection without creating a duplicate database
or a new canonical observation store. All entities, edges, work items, and missing
observations are projected from existing scan artifacts, live monitor state,
checkpoints, agent harness state, probe ledgers, traffic logs, and storage ports.

INVARIANTS:
- Read-only: never mutates files, stores, or triggers any network traffic.
- Provenance separation: every entity explicitly distinguishes
  observed / discovered / inferred / unknown.
- Status separation: discovery provenance is never conflated with inspection or
  verification status (untested / in_progress / tested / verified / unverified /
  blocked / error / unknown).
- Context preservation: Project > Assessment > Scan separation, actor, session,
  timestamp, correlation ID, provenance, and source reference versions are kept.
- Redaction: credentials, cookies, tokens, and sensitive query parameters are
  always masked before entering IDs, labels, or payloads.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import quote, urlsplit

from wscan.crawl_graph import (
    determine_completeness,
    generate_node_id,
    project_crawl_graph,
)
from wscan.exploration_planner import exploration_item_id, sanitize_exploration_target
from wscan.request_logger import is_sensitive_header, redact_text, redact_url
from wscan.schema_versioning import DEFAULT_SCHEMA_REGISTRY, SchemaMigrator
from wscan.traffic_reader import (
    _redact_link_url_params,
    project_traffic_entry,
    read_traffic_log,
    traffic_match_url,
)
from wscan.url_normalize import normalize_url_for_key
from wscan.url_scope import is_sensitive_query_key


def _redact_link_url(url: str) -> str:
    """画面リンク・エンティティ表示用に URL の資格情報・機微クエリを画面と同一規則で伏せる。"""
    if not url:
        return ""
    return _redact_link_url_params(redact_url(url))

KNOWLEDGE_VIEW_SCHEMA_ID = "vulix.knowledge_view"
TASK_VIEW_SCHEMA_ID = "vulix.task_view"
PROJECTION_SCHEMA_VERSION = 1

KNOWN_ENTITY_KINDS: frozenset[str] = frozenset({
    "page",
    "operation",
    "endpoint",
    "test_surface_ref",
    "auth_state",
    "traffic",
    "evidence",
    "note",
    "alert",
    "finding",
})

PROVENANCE_VALUES: frozenset[str] = frozenset({
    "observed",
    "discovered",
    "inferred",
    "unknown",
})

INSPECTION_STATUS_VALUES: frozenset[str] = frozenset({
    "untested",
    "in_progress",
    "tested",
    "verified",
    "unverified",
    "blocked",
    "error",
    "unknown",
})

_PROVENANCE_RANK: dict[str, int] = {
    "unknown": 0,
    "inferred": 1,
    "discovered": 2,
    "observed": 3,
}

_INSPECTION_RANK: dict[str, int] = {
    "unknown": 0,
    "untested": 1,
    "in_progress": 2,
    "unverified": 3,
    "blocked": 4,
    "error": 5,
    "tested": 6,
    "verified": 7,
}

_MAX_JSONL_ROWS = 2000
_MAX_JSON_BYTES = 8 * 1024 * 1024  # MonitorServer._PARTIAL_MAX_BYTES 相当の上限
_MAX_KNOWLEDGE_REFS_PER_ITEM = 30
_MAX_ENTITIES = 2000
_MAX_EDGES = 5000
_MAX_WORK_ITEMS = 2000
_MAX_MISSING_OBSERVATIONS = 1000

_ENTITY_KIND_REF_PRIORITY: dict[str, int] = {
    "page": 0,
    "endpoint": 1,
    "operation": 2,
    "finding": 3,
    "test_surface_ref": 4,
    "auth_state": 5,
    "evidence": 6,
    "traffic": 7,
    "note": 8,
    "alert": 9,
}


def _as_list(val: Any, diagnostics: list[str], label: str) -> list[Any]:
    """型破損時も例外を投げずに list へ正規化する。"""
    if val is None:
        return []
    if isinstance(val, list):
        return val
    if isinstance(val, tuple):
        return list(val)
    diagnostics.append(f"{label}: expected list, got {type(val).__name__}")
    return []


def _as_dict(val: Any, diagnostics: list[str], label: str) -> dict[str, Any]:
    """型破損時も例外を投げずに dict へ正規化する。"""
    if val is None:
        return {}
    if isinstance(val, Mapping):
        return dict(val)
    diagnostics.append(f"{label}: expected mapping, got {type(val).__name__}")
    return {}


def _as_int(val: Any, diagnostics: list[str], label: str, default: int = 0) -> int:
    """型破損時も例外を投げずに int へ正規化する。"""
    if val is None or val == "":
        return default
    if isinstance(val, bool):
        diagnostics.append(f"{label}: expected int, got bool")
        return default
    if isinstance(val, int):
        return val
    try:
        return int(val)
    except (TypeError, ValueError):
        diagnostics.append(f"{label}: expected int, got {type(val).__name__}")
        return default


def _redact_diagnostics(items: Sequence[Any]) -> list[str]:
    """診断メッセージにも必ず秘匿化を適用する。"""
    return [redact_text(str(item)) for item in items if item is not None and str(item)]


def normalize_provenance(value: Any) -> str:
    """Normalize provenance into observed / discovered / inferred / unknown."""
    raw = str(value or "").strip().lower()
    if raw in PROVENANCE_VALUES:
        return raw
    if raw in {"http", "traffic", "probe", "scanner", "verified", "runtime", "browser", "dom"}:
        return "observed"
    if raw in {"crawl", "crawled", "recon", "sitemap", "api_spec", "seed", "form", "link"}:
        return "discovered"
    if raw in {"agent", "llm", "hypothesis", "heuristic", "predicted", "note", "memory"}:
        return "inferred"
    return "unknown"


def normalize_inspection_status(value: Any) -> str:
    """Normalize inspection/verification status without conflating with provenance."""
    raw = str(value or "").strip().lower()
    if raw in INSPECTION_STATUS_VALUES:
        return raw
    if raw in {"confirmed", "reproduced", "passed", "true"}:
        return "verified"
    if raw in {"done", "completed", "complete", "matched", "no_match", "attempted"}:
        return "tested"
    if raw in {"running", "scanning", "executing", "verifying", "verify_pending"}:
        return "in_progress"
    if raw in {"planned", "pending", "queued", "not_checked"}:
        return "untested"
    if raw in {"hypothesis", "candidate", "assumed", "unreproduced", "inconclusive", "false"}:
        return "unverified"
    if raw in {"scope_blocked", "denied", "skipped"}:
        return "blocked"
    if raw in {"failed", "timeout", "transport_error", "verification_error", "unreachable", "transient_failure"}:
        return "error"
    return "unknown"


def _redact_value(data: Any) -> Any:
    """Recursively redact sensitive keys, URLs, and strings using canonical helpers."""
    if isinstance(data, str):
        if data.lower().startswith(("http://", "https://", "ws://", "wss://")):
            return redact_text(redact_url(data))
        return redact_text(data)
    if isinstance(data, Mapping):
        out: dict[str, Any] = {}
        for k, v in data.items():
            key_str = str(k)
            low = key_str.lower()
            if (
                is_sensitive_header(key_str)
                or is_sensitive_query_key(key_str)
                or "credential" in low
                or "private_key" in low
            ):
                out[key_str] = "<redacted>"
            else:
                out[key_str] = _redact_value(v)
        return out
    if isinstance(data, (list, tuple)):
        return [_redact_value(item) for item in data]
    return data


def _stable_id(prefix: str, *parts: Any) -> str:
    """Build a deterministic, redacted stable ID."""
    cleaned: list[str] = []
    for part in parts:
        text = str(part or "").strip()
        if text.startswith(("http://", "https://", "ws://", "wss://")):
            text = normalize_url_for_key(redact_url(text))
        else:
            text = redact_text(text)
        cleaned.append(text)
    seed = "|".join(cleaned)
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}_{digest}"


def _endpoint_key(method: str, url: str) -> tuple[str, str, str]:
    """Return (stable_id, normalized_method, redacted_endpoint_url) for an HTTP endpoint."""
    norm_method = str(method or "GET").strip().upper() or "GET"
    safe_url = traffic_match_url(url) if url else ""
    try:
        parts = urlsplit(safe_url)
        base = f"{parts.scheme}://{parts.netloc}{parts.path or '/'}" if parts.scheme and parts.netloc else safe_url
    except Exception:
        base = safe_url
    ep_id = _stable_id("endpoint", norm_method, base)
    return ep_id, norm_method, base


def _build_ui_link(kind: str, scan_id: str, *, ref_id: str = "", url: str = "", method: str = "") -> str:
    """Build an in-app hash link to reach Findings, Traffic, Crawl, or Knowledge/Task views."""
    params: list[str] = []
    if scan_id:
        params.append(f"scan={quote(scan_id, safe='')}")
    if kind == "finding":
        if ref_id:
            params.append(f"finding={quote(ref_id, safe='')}")
        if url:
            params.append(f"url={quote(url, safe='')}")
        return f"#/findings?{'&'.join(params)}" if params else "#/findings"
    if kind == "traffic":
        if url:
            params.append(f"url={quote(url, safe='')}")
        if method:
            params.append(f"method={quote(method.upper(), safe='')}")
        return f"#/traffic?{'&'.join(params)}" if params else "#/traffic"
    if kind == "crawl":
        if ref_id:
            params.append(f"node={quote(ref_id, safe='')}")
        if url:
            params.append(f"url={quote(url, safe='')}")
        return f"#/crawl?{'&'.join(params)}" if params else "#/crawl"
    if kind == "knowledge":
        params.append("mode=knowledge")
        if ref_id:
            params.append(f"node={quote(ref_id, safe='')}")
        return f"#/crawl?{'&'.join(params)}"
    if kind == "task":
        params.append("mode=tasks")
        if ref_id:
            params.append(f"task={quote(ref_id, safe='')}")
        return f"#/crawl?{'&'.join(params)}"
    return "#/crawl"


def _build_api_path(kind: str, scan_id: str) -> str:
    """Build a read-only API path for reaching the backing evidence/view."""
    encoded = quote(scan_id, safe="") if scan_id else ""
    if kind == "finding":
        return f"/api/v1/scans/{encoded}/findings" if encoded else "/api/v1/scan/findings"
    if kind == "traffic":
        return f"/api/v1/scans/{encoded}/traffic" if encoded else "/api/v1/scan/traffic"
    if kind == "crawl":
        return f"/api/v1/scans/{encoded}/crawl-graph" if encoded else "/api/v1/scan/crawl-graph"
    if kind == "knowledge":
        return f"/api/v1/scans/{encoded}/knowledge-view" if encoded else "/api/v1/scan/knowledge-view"
    if kind == "task":
        return f"/api/v1/scans/{encoded}/task-view" if encoded else "/api/v1/scan/task-view"
    return f"/api/v1/scans/{encoded}/knowledge-view" if encoded else "/api/v1/scan/knowledge-view"


def _make_evidence_ref(
    kind: str,
    ref_id: str,
    scan_id: str,
    *,
    url: str = "",
    method: str = "",
    ref_version: str = "",
    label: str = "",
    link_id: str | None = None,
) -> dict[str, Any]:
    safe_url = _redact_link_url(url) if url else ""
    link_kind = kind if kind in {"finding", "traffic", "crawl", "knowledge", "task"} else "knowledge"
    return {
        "kind": kind,
        "ref_id": str(ref_id),
        "label": redact_text(label) if label else str(ref_id),
        "url": safe_url,
        "ref_version": str(ref_version or ""),
        "api_path": _build_api_path(link_kind, scan_id),
        "ui_link": _build_ui_link(link_kind, scan_id, ref_id=str(ref_id if link_id is None else link_id), url=safe_url, method=method),
    }


def _extract_context(scan_data: Mapping[str, Any]) -> dict[str, Any]:
    """Extract Project > Assessment > Scan separation and provenance metadata."""
    ctx_in = scan_data.get("context") if isinstance(scan_data.get("context"), Mapping) else {}
    run_meta = scan_data.get("run_metadata") if isinstance(scan_data.get("run_metadata"), Mapping) else {}
    agent_state = scan_data.get("agent_state") if isinstance(scan_data.get("agent_state"), Mapping) else {}

    scan_id = str(
        scan_data.get("scan_id")
        or ctx_in.get("scan_id")
        or run_meta.get("scan_id")
        or ""
    ).strip()
    run_id = str(
        scan_data.get("run_id")
        or ctx_in.get("run_id")
        or run_meta.get("run_id")
        or agent_state.get("run_id")
        or scan_id
    ).strip()
    project_id = str(
        scan_data.get("project_id")
        or ctx_in.get("project_id")
        or run_meta.get("project_id")
        or "default"
    ).strip()
    assessment_id = str(
        scan_data.get("assessment_id")
        or scan_data.get("inspection_id")
        or ctx_in.get("assessment_id")
        or ctx_in.get("inspection_id")
        or run_meta.get("inspection_id")
        or "default"
    ).strip()
    actor = str(
        scan_data.get("actor")
        or ctx_in.get("actor")
        or ("agent" if agent_state else "scanner")
    ).strip()
    session_id = str(
        scan_data.get("session_id")
        or ctx_in.get("session_id")
        or run_meta.get("manual_session_id")
        or ""
    ).strip()
    correlation_id = str(
        scan_data.get("correlation_id")
        or ctx_in.get("correlation_id")
        or (f"corr:{scan_id}" if scan_id else "")
    ).strip()
    cp_obj = scan_data.get("checkpoint") if isinstance(scan_data.get("checkpoint"), Mapping) else {}
    timestamp = (
        scan_data.get("timestamp")
        or ctx_in.get("timestamp")
        or run_meta.get("created_at")
        or cp_obj.get("updated_at")
        or None
    )

    source_versions: dict[str, Any] = {}
    if isinstance(scan_data.get("source_versions"), Mapping):
        source_versions.update({str(k): v for k, v in scan_data["source_versions"].items()})
    if isinstance(run_meta.get("schema_set"), Mapping):
        for k, v in run_meta["schema_set"].items():
            source_versions.setdefault(str(k), v)
    cp = scan_data.get("checkpoint")
    if isinstance(cp, Mapping):
        source_versions.setdefault(
            "vulix.checkpoint",
            cp.get("schema_version") or cp.get("source_version") or cp.get("version") or 1,
        )
    if agent_state:
        source_versions.setdefault("vulix.agent_state", agent_state.get("schema_version", 1))
        if agent_state.get("checkpoint_generation") is not None:
            source_versions["agent_checkpoint_generation"] = agent_state.get("checkpoint_generation")

    return {
        "project_id": project_id,
        "assessment_id": assessment_id,
        "inspection_id": assessment_id,
        "scan_id": scan_id,
        "run_id": run_id,
        "hierarchy": f"{project_id} > {assessment_id} > {scan_id or run_id or 'active'}",
        "actor": actor,
        "session_id": session_id,
        "correlation_id": correlation_id,
        "timestamp": timestamp,
        "source_versions": source_versions,
    }


def _merge_entity(
    entities: dict[str, dict[str, Any]],
    entity: dict[str, Any],
) -> dict[str, Any]:
    """Insert or deterministically merge an entity by stable ID without losing provenance."""
    eid = entity["id"]
    if eid not in entities:
        entities[eid] = entity
        return entity

    existing = entities[eid]
    metadata = entity.get("metadata") or {}
    if entity["kind"] == "page" and any(
        key in existing["metadata"] or key in metadata
        for key in ("state_key", "exploration_method", "exploration_methods")
    ):
        methods = set(existing["metadata"].get("exploration_methods") or [])
        methods.update(metadata.get("exploration_methods") or [])
        actors = set(existing["metadata"].get("actors") or [existing.get("actor", "")])
        actors.update(metadata.get("actors") or [entity.get("actor", "")])
        # 新しい画面観測の非空値だけ反映し、古い観測の証跡も保持する。
        old_ts, new_ts = existing.get("timestamp"), entity.get("timestamp")
        if isinstance(old_ts, (int, float)) and isinstance(new_ts, (int, float)) and new_ts > old_ts:
            existing["metadata"].update({k: v for k, v in metadata.items() if v not in (None, "", [], {})})
            existing["timestamp"] = new_ts
        if methods:
            existing["metadata"]["exploration_methods"] = sorted(methods)
        if actors - {""}:
            existing["metadata"]["actors"] = sorted(actors - {""})
    # Keep stronger provenance while recording all seen provenances in metadata
    seen_provs = set(existing.get("provenance_sources") or [existing["provenance"]])
    seen_provs.add(entity["provenance"])
    existing["provenance_sources"] = sorted(seen_provs)
    if _PROVENANCE_RANK.get(entity["provenance"], 0) > _PROVENANCE_RANK.get(existing["provenance"], 0):
        existing["provenance"] = entity["provenance"]

    if _INSPECTION_RANK.get(entity["inspection_status"], 0) > _INSPECTION_RANK.get(existing["inspection_status"], 0):
        existing["inspection_status"] = entity["inspection_status"]

    if not existing.get("url") and entity.get("url"):
        existing["url"] = entity["url"]
    if not existing.get("timestamp") and entity.get("timestamp"):
        existing["timestamp"] = entity["timestamp"]
    if not existing.get("correlation_id") and entity.get("correlation_id"):
        existing["correlation_id"] = entity["correlation_id"]
    if not existing.get("ref_version") and entity.get("ref_version"):
        existing["ref_version"] = entity["ref_version"]

    # Merge evidence_refs by (kind, ref_id)
    ref_map = {(r["kind"], r["ref_id"]): r for r in existing.get("evidence_refs", [])}
    for ref in entity.get("evidence_refs", []):
        key = (ref["kind"], ref["ref_id"])
        if key not in ref_map:
            ref_map[key] = ref
    existing["evidence_refs"] = sorted(ref_map.values(), key=lambda r: (r["kind"], r["ref_id"]))

    # Merge metadata conservatively (don't overwrite non-empty values with empty ones)
    for mk, mv in (entity.get("metadata") or {}).items():
        if mv not in (None, "", [], {}) and (mk not in existing["metadata"] or existing["metadata"][mk] in (None, "", [], {})):
            existing["metadata"][mk] = mv
    return existing


def _add_edge(
    edges_map: dict[tuple[str, str, str], dict[str, Any]],
    source: str,
    target: str,
    kind: str,
    *,
    provenance: str = "unknown",
    correlation_id: str = "",
    ref_version: str = "",
) -> None:
    if not source or not target:
        return
    key = (source, target, kind)
    prov = normalize_provenance(provenance)
    if key not in edges_map:
        edges_map[key] = {
            "source": source,
            "target": target,
            "kind": kind,
            "provenance": prov,
            "correlation_id": correlation_id,
            "ref_version": str(ref_version or ""),
        }
    else:
        cur = edges_map[key]
        if _PROVENANCE_RANK.get(prov, 0) > _PROVENANCE_RANK.get(cur["provenance"], 0):
            cur["provenance"] = prov


def _parse_checkpoint_unit(raw_unit: str) -> dict[str, str]:
    """Parse a checkpoint unit_key string (delimited by \\x1f) safely."""
    parts = str(raw_unit or "").split("\x1f")
    url = redact_url(parts[0]) if parts and parts[0] else ""
    field_name = redact_text(parts[1]) if len(parts) > 1 else ""
    form_index = parts[2] if len(parts) > 2 else ""
    location = parts[3] if len(parts) > 3 else ""
    check_type = parts[4] if len(parts) > 4 else ""
    pointer = redact_text(parts[5]) if len(parts) > 5 else ""
    return {
        "url": url,
        "field_name": field_name,
        "form_index": form_index,
        "location": location,
        "check_type": check_type,
        "pointer": pointer,
    }


def project_knowledge_view(scan_data: Mapping[str, Any]) -> dict[str, Any]:
    """Pure read-only projection building the Knowledge View from existing observations."""
    if not isinstance(scan_data, Mapping):
        scan_data = {}

    context = _extract_context(scan_data)
    scan_id = context["scan_id"]
    default_actor = context["actor"]
    default_session = context["session_id"]
    default_corr = context["correlation_id"]
    default_ts = context["timestamp"]
    source_versions = context["source_versions"]

    entities: dict[str, dict[str, Any]] = {}
    edges_map: dict[tuple[str, str, str], dict[str, Any]] = {}
    page_by_norm_url: dict[str, str] = {}
    proj_diagnostics: list[str] = list(_as_list(scan_data.get("diagnostics"), [], "diagnostics"))

    def _new_entity(
        *,
        eid: str,
        kind: str,
        label: str,
        url: str = "",
        provenance: str = "unknown",
        inspection_status: str = "untested",
        actor: str = "",
        session_id: str = "",
        timestamp: Any = None,
        correlation_id: str = "",
        ref_version: str = "",
        evidence_refs: list[dict[str, Any]] | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        safe_url = _redact_link_url(url) if url else ""
        safe_label = _redact_link_url(label) if str(label).startswith(("http://", "https://", "//", "/")) else redact_text(str(label))
        prov = normalize_provenance(provenance)
        insp = normalize_inspection_status(inspection_status)
        ent = {
            "id": eid,
            "kind": kind if kind in KNOWN_ENTITY_KINDS else "note",
            "label": safe_label or eid,
            "url": safe_url,
            "provenance": prov,
            "provenance_sources": [prov],
            "inspection_status": insp,
            "actor": str(actor or default_actor),
            "session_id": str(session_id or default_session),
            "timestamp": timestamp if timestamp is not None else default_ts,
            "correlation_id": str(correlation_id or default_corr),
            "ref_version": str(ref_version or ""),
            "evidence_refs": list(evidence_refs or []),
            "metadata": _redact_value(dict(metadata or {})),
        }
        return _merge_entity(entities, ent)

    # 1. Reuse crawl_graph projection for Pages, Forms (Operations), and Params (TestSurfaceRefs)
    try:
        crawl_snapshot = project_crawl_graph(scan_data)
    except Exception as exc:
        proj_diagnostics.append(f"crawl_graph: projection fallback ({type(exc).__name__})")
        crawl_snapshot = {"schema_version": "1.0.0", "nodes": [], "edges": []}
    crawl_ref_ver = f"crawl_graph:{crawl_snapshot.get('schema_version', '1.0.0')}"

    for node in crawl_snapshot.get("nodes", []):
        if not isinstance(node, Mapping):
            continue
        nkind = str(node.get("kind") or "unknown")
        nid = str(node.get("id") or "")
        nurl = str(node.get("url") or "")
        nlabel = str(node.get("label") or nurl or nid)
        nmeta = dict(node.get("metadata") or {})
        has_findings = bool(node.get("findings"))
        insp_status = "tested" if has_findings else ("tested" if nmeta.get("status") == "done" else "untested")

        if nkind == "page":
            _new_entity(
                eid=nid,
                kind="page",
                label=nlabel,
                url=nurl,
                provenance="discovered",
                inspection_status=insp_status,
                ref_version=crawl_ref_ver,
                evidence_refs=[_make_evidence_ref("crawl", nid, scan_id, url=nurl, ref_version=crawl_ref_ver, label=nlabel)],
                metadata=nmeta,
            )
            if nurl and nurl != "[redacted-url]":
                page_by_norm_url[normalize_url_for_key(nurl)] = nid
                if traffic_match_url(nurl) != "[redacted-url]":  # 壊れた URL 同士は対応付けない
                    page_by_norm_url[normalize_url_for_key(traffic_match_url(nurl))] = nid
            # Also project corresponding GET Endpoint for page URL
            if nurl:
                ep_id, ep_method, ep_base = _endpoint_key("GET", nurl)
                _new_entity(
                    eid=ep_id,
                    kind="endpoint",
                    label=f"{ep_method} {ep_base}",
                    url=ep_base,
                    provenance="discovered",
                    inspection_status=insp_status,
                    ref_version=crawl_ref_ver,
                    evidence_refs=[_make_evidence_ref("crawl", nid, scan_id, url=nurl, ref_version=crawl_ref_ver)],
                    metadata={"method": ep_method, "path_url": ep_base},
                )
                _add_edge(edges_map, nid, ep_id, "exposes_endpoint", provenance="discovered", correlation_id=default_corr, ref_version=crawl_ref_ver)

        elif nkind == "form":
            method = str(nmeta.get("method") or "GET").upper()
            _new_entity(
                eid=nid,
                kind="operation",
                label=nlabel,
                url=nurl,
                provenance="discovered",
                inspection_status=insp_status,
                ref_version=crawl_ref_ver,
                evidence_refs=[_make_evidence_ref("crawl", nid, scan_id, url=nurl, ref_version=crawl_ref_ver, label=nlabel)],
                metadata={**nmeta, "operation_kind": "form", "actions": node.get("actions", []), "inputs": node.get("inputs", [])},
            )
            parent_id = node.get("parent_id")
            if parent_id:
                _add_edge(edges_map, str(parent_id), nid, "has_operation", provenance="discovered", correlation_id=default_corr, ref_version=crawl_ref_ver)
            if nurl:
                ep_id, ep_method, ep_base = _endpoint_key(method, nurl)
                _new_entity(
                    eid=ep_id,
                    kind="endpoint",
                    label=f"{ep_method} {ep_base}",
                    url=ep_base,
                    provenance="discovered",
                    inspection_status=insp_status,
                    ref_version=crawl_ref_ver,
                    evidence_refs=[_make_evidence_ref("crawl", nid, scan_id, url=nurl, ref_version=crawl_ref_ver)],
                    metadata={"method": ep_method, "path_url": ep_base},
                )
                _add_edge(edges_map, nid, ep_id, "targets_endpoint", provenance="discovered", correlation_id=default_corr, ref_version=crawl_ref_ver)

        elif nkind == "param":
            _new_entity(
                eid=nid,
                kind="test_surface_ref",
                label=nlabel,
                url=nurl,
                provenance="discovered",
                inspection_status=insp_status,
                ref_version=crawl_ref_ver,
                evidence_refs=[_make_evidence_ref("crawl", nid, scan_id, url=nurl, ref_version=crawl_ref_ver, label=nlabel)],
                metadata={**nmeta, "inputs": node.get("inputs", [])},
            )
            parent_id = node.get("parent_id")
            if parent_id:
                _add_edge(edges_map, str(parent_id), nid, "has_test_surface", provenance="discovered", correlation_id=default_corr, ref_version=crawl_ref_ver)

        else:
            # Unknown node kind from crawl_graph -> preserve explicitly with provenance="unknown"
            _new_entity(
                eid=nid,
                kind="page" if nurl else "note",
                label=nlabel,
                url=nurl,
                provenance="unknown",
                inspection_status="unknown",
                ref_version=crawl_ref_ver,
                evidence_refs=[_make_evidence_ref("crawl", nid, scan_id, url=nurl, ref_version=crawl_ref_ver)],
                metadata={**nmeta, "crawl_node_kind": nkind},
            )

    for edge in crawl_snapshot.get("edges", []):
        if isinstance(edge, Mapping):
            _add_edge(
                edges_map,
                str(edge.get("source") or ""),
                str(edge.get("target") or ""),
                str(edge.get("kind") or "related_to"),
                provenance="discovered",
                correlation_id=default_corr,
                ref_version=crawl_ref_ver,
            )

    # 2. Traffic entries (observed HTTP requests/responses)
    traffic_entries = scan_data.get("traffic_entries") or []
    screen_visits: dict[tuple[str, str], list[tuple[float, str]]] = {}
    if isinstance(traffic_entries, Sequence):
        for idx, raw_t in enumerate(traffic_entries):
            if not isinstance(raw_t, Mapping):
                continue
            entry = raw_t if ("request" in raw_t and "response" in raw_t) else project_traffic_entry(dict(raw_t), index=idx)
            req = entry.get("request") if isinstance(entry.get("request"), Mapping) else {}
            resp = entry.get("response") if isinstance(entry.get("response"), Mapping) else {}
            t_url = str(req.get("url") or raw_t.get("url") or "")
            t_method = str(req.get("method") or raw_t.get("method") or "GET").upper()
            t_status = resp.get("status") if resp.get("status") is not None else raw_t.get("status")
            t_ts = entry.get("timestamp") or raw_t.get("timestamp")
            raw_tid = str(entry.get("id") or raw_t.get("entry_id") or "")
            tid = raw_tid if raw_tid.startswith("traffic_") else (f"traffic_{raw_tid}" if raw_tid else _stable_id("traffic", t_method, t_url, t_ts, idx))
            t_ref_ver = f"traffic:{entry.get('schema_version', '1.0.0')}"
            obs_meta = raw_t.get("observation") if isinstance(raw_t.get("observation"), Mapping) else {}
            t_session_id = str(raw_t.get("session_id") or entry.get("session_id") or obs_meta.get("session_id") or "")
            raw_t_action_id = str(raw_t.get("action_id") or entry.get("action_id") or obs_meta.get("action_id") or "").strip()
            t_action_id = raw_t_action_id if re.fullmatch(r"act_[0-9a-f]{32}", raw_t_action_id) else ""
            t_corr = str(
                raw_t.get("correlation_id")
                or entry.get("correlation_id")
                or obs_meta.get("correlation_id")
                or t_action_id
                or default_corr
            )
            t_ev_ref = _make_evidence_ref("traffic", tid, scan_id, url=t_url, method=t_method, ref_version=t_ref_ver, label=f"{t_method} {redact_url(t_url)}")
            if t_session_id:
                t_ev_ref["session_id"] = redact_text(t_session_id)
            if t_action_id:
                t_ev_ref["action_id"] = redact_text(t_action_id)
            t_metadata: dict[str, Any] = {
                "method": t_method,
                "status": t_status,
                "input_points": entry.get("input_points") or {},
                "request_size": req.get("size"),
                "response_size": resp.get("size"),
            }
            if t_action_id:
                t_metadata["action_id"] = redact_text(t_action_id)

            # 探索の画面状態は URL だけで統合しない。証跡は既存 Traffic を参照する。
            exploration = {key: obs_meta.get(key) or raw_t.get(key) or "" for key in (
                "state_key", "exploration_method", "exploration_status", "exploration_error",
                "evidence_provenance", "source", "auth_state",
            )}
            t_metadata.update(exploration)
            exploration["exploration_methods"] = [exploration["exploration_method"] or exploration["source"] or "unknown"]
            if exploration["state_key"] or exploration["exploration_method"] or exploration["source"] == "manual_browser":
                state_id = _stable_id("screen", t_url, exploration["state_key"], t_session_id, exploration["auth_state"])
                _new_entity(
                    eid=state_id, kind="page", label=f"[{redact_text(redact_url(exploration['state_key'])) or 'default'}] {redact_url(t_url)}",
                    url=t_url, provenance=normalize_provenance(exploration["evidence_provenance"] or ("observed" if t_status is not None else "unknown")),
                    inspection_status="untested", actor=str(raw_t.get("actor") or obs_meta.get("actor") or default_actor),
                    session_id=t_session_id, timestamp=t_ts, evidence_refs=[t_ev_ref], metadata=exploration,
                )
                _add_edge(edges_map, state_id, tid, "observed_in_traffic", provenance="observed")
                if t_session_id and isinstance(t_ts, (int, float)):
                    screen_visits.setdefault((t_session_id, str(exploration["auth_state"])), []).append((t_ts, state_id))

            _new_entity(
                eid=tid,
                kind="traffic",
                label=f"{t_method} {redact_url(t_url)} ({t_status if t_status is not None else 'n/a'})",
                url=t_url,
                provenance="observed",
                inspection_status="tested",
                actor=str(raw_t.get("actor") or obs_meta.get("actor") or default_actor),
                session_id=t_session_id,
                timestamp=t_ts,
                correlation_id=t_corr,
                ref_version=t_ref_ver,
                evidence_refs=[t_ev_ref],
                metadata=t_metadata,
            )
            if t_url:
                ep_id, ep_method, ep_base = _endpoint_key(t_method, t_url)
                _new_entity(
                    eid=ep_id,
                    kind="endpoint",
                    label=f"{ep_method} {ep_base}",
                    url=ep_base,
                    provenance="observed",
                    inspection_status="tested",
                    timestamp=t_ts,
                    ref_version=t_ref_ver,
                    evidence_refs=[_make_evidence_ref("traffic", tid, scan_id, url=t_url, method=t_method, ref_version=t_ref_ver)],
                    metadata={"method": ep_method, "path_url": ep_base},
                )
                _add_edge(edges_map, ep_id, tid, "observed_in_traffic", provenance="observed", correlation_id=default_corr, ref_version=t_ref_ver)
                norm_u = normalize_url_for_key(traffic_match_url(t_url))
                if norm_u in page_by_norm_url:
                    _add_edge(edges_map, page_by_norm_url[norm_u], tid, "has_traffic", provenance="observed", correlation_id=default_corr, ref_version=t_ref_ver)

    for visits in screen_visits.values():
        ordered = sorted(set(visits))
        for previous, current in zip(ordered, ordered[1:]):
            if previous[1] != current[1] and previous[0] < current[0]:
                _add_edge(edges_map, previous[1], current[1], "observed_sequence", provenance="observed")

    # 3. Probe attempts & verification results (observed Evidence + TestSurfaceRef updates)
    probe_attempts = scan_data.get("probe_attempts") or []
    if isinstance(probe_attempts, Sequence):
        for rec in probe_attempts:
            if not isinstance(rec, Mapping):
                continue
            aid = str(rec.get("attempt_id") or rec.get("probe_id") or "").strip()
            if not aid:
                aid = _stable_id("evidence", rec.get("scan_id"), rec.get("check"), rec.get("started_at"), rec.get("injection_key"))
            req = rec.get("request") if isinstance(rec.get("request"), Mapping) else {}
            resp = rec.get("response") if isinstance(rec.get("response"), Mapping) else {}
            p_url = str(req.get("url") or rec.get("url") or "")
            p_method = str(req.get("method") or "GET").upper()
            p_check = str(rec.get("check") or rec.get("check_type") or "")
            p_outcome = str(rec.get("outcome") or "")
            p_role = str(rec.get("role") or "")
            p_actor = str(rec.get("actor") or default_actor)
            p_corr = str(rec.get("correlation_id") or rec.get("parent_id") or default_corr)
            p_ver = f"probe_evidence:{source_versions.get('vulix.probe_evidence', 1)}"
            insp = normalize_inspection_status(p_outcome or ("in_progress" if req.get("sent") else "untested"))

            ev_refs = [
                _make_evidence_ref("evidence", aid, scan_id, url=p_url, method=p_method, ref_version=p_ver, label=f"{p_check or p_role}:{aid}")
            ]
            if p_url:
                ev_refs.append(_make_evidence_ref("traffic", aid, scan_id, url=p_url, method=p_method, ref_version=p_ver, label=f"Traffic {p_method} {redact_url(p_url)}"))

            _new_entity(
                eid=aid,
                kind="evidence",
                label=f"Probe {p_check or p_role} ({p_outcome or 'recorded'})",
                url=p_url,
                provenance="observed",
                inspection_status=insp,
                actor=p_actor,
                timestamp=rec.get("started_at") or rec.get("ended_at") or rec.get("timestamp"),
                correlation_id=p_corr,
                ref_version=p_ver,
                evidence_refs=ev_refs,
                metadata={
                    "role": p_role,
                    "check": p_check,
                    "outcome": p_outcome,
                    "status": resp.get("status"),
                    "body_hash": resp.get("body_hash") or "",
                    "decision_rule": rec.get("decision_rule") or "",
                    "decision_version": rec.get("decision_version") or "",
                    "injection_key": rec.get("injection_key") or "",
                },
            )
            if p_url:
                ep_id, ep_method, ep_base = _endpoint_key(p_method, p_url)
                _new_entity(
                    eid=ep_id,
                    kind="endpoint",
                    label=f"{ep_method} {ep_base}",
                    url=ep_base,
                    provenance="observed",
                    inspection_status=insp,
                    actor=p_actor,
                    correlation_id=p_corr,
                    ref_version=p_ver,
                    evidence_refs=[_make_evidence_ref("evidence", aid, scan_id, url=p_url, method=p_method, ref_version=p_ver)],
                    metadata={"method": ep_method, "path_url": ep_base},
                )
                _add_edge(edges_map, ep_id, aid, "has_evidence", provenance="observed", correlation_id=p_corr, ref_version=p_ver)
                norm_u = normalize_url_for_key(redact_url(p_url))
                if norm_u in page_by_norm_url:
                    _add_edge(edges_map, page_by_norm_url[norm_u], aid, "has_evidence", provenance="observed", correlation_id=p_corr, ref_version=p_ver)

            inj_key = str(rec.get("injection_key") or "").strip()
            if inj_key:
                surf_id = _stable_id("surface", p_url, inj_key)
                _new_entity(
                    eid=surf_id,
                    kind="test_surface_ref",
                    label=redact_text(inj_key),
                    url=p_url,
                    provenance="observed",
                    inspection_status=insp,
                    actor=p_actor,
                    correlation_id=p_corr,
                    ref_version=p_ver,
                    evidence_refs=[_make_evidence_ref("evidence", aid, scan_id, url=p_url, ref_version=p_ver)],
                    metadata={"injection_key": inj_key, "check": p_check},
                )
                _add_edge(edges_map, surf_id, aid, "probed_by", provenance="observed", correlation_id=p_corr, ref_version=p_ver)

    verification_results = scan_data.get("verification_results") or []
    if isinstance(verification_results, Sequence):
        for vrec in verification_results:
            if not isinstance(vrec, Mapping):
                continue
            vid = str(vrec.get("verification_id") or "").strip() or _stable_id(
                "verify", vrec.get("hypothesis_id"), vrec.get("status"), vrec.get("timestamp")
            )
            v_status = str(vrec.get("status") or "")
            v_corr = str(vrec.get("correlation_id") or default_corr)
            v_ver = f"agent_state:{source_versions.get('vulix.agent_state', 1)}"
            _new_entity(
                eid=vid,
                kind="evidence",
                label=f"Verification ({v_status or 'unknown'})",
                url=str(vrec.get("url") or ""),
                provenance="observed",
                inspection_status=normalize_inspection_status(v_status),
                actor=str(vrec.get("actor") or "verifier"),
                timestamp=vrec.get("timestamp"),
                correlation_id=v_corr,
                ref_version=v_ver,
                evidence_refs=[_make_evidence_ref("evidence", vid, scan_id, ref_version=v_ver)],
                metadata={
                    "verification_status": v_status,
                    "hypothesis_id": vrec.get("hypothesis_id") or "",
                    "reason": vrec.get("reason") or "",
                },
            )
            hyp_id = str(vrec.get("hypothesis_id") or "").strip()
            if hyp_id:
                _add_edge(edges_map, hyp_id, vid, "verified_by", provenance="observed", correlation_id=v_corr, ref_version=v_ver)

    # 4. Findings & Agent Hypotheses (explicitly distinguishing provenance & verification status)
    findings_list = scan_data.get("findings") or []
    if isinstance(findings_list, Sequence):
        from wscan.traffic_reader import assign_finding_refs
        # リンクには Findings 画面と同じ識別子を使う（グラフの節の id は変えない）。
        finding_refs = assign_finding_refs(findings_list)
        for idx, f in enumerate(findings_list):
            if not isinstance(f, Mapping):
                continue
            f_url = str(f.get("url") or "")
            f_check = str(f.get("check_type") or f.get("type") or "")
            f_field = str(f.get("field_name") or f.get("field") or "")
            f_sev = str(f.get("severity") or "info").lower()
            raw_fid = str(f.get("id") or f.get("finding_id") or f.get("hypothesis_id") or "").strip()
            fid = raw_fid or _stable_id("finding", f_check, f_url, f_field, idx)

            raw_source = str(f.get("source") or f.get("origin") or f.get("provenance") or "").lower()
            is_agent = raw_source in {"agent", "llm", "hypothesis"} or bool(f.get("agent_hypothesis"))
            verified = bool(f.get("verified", False))
            ver_state = str(f.get("verification_state") or "").lower()

            if verified or ver_state in {"confirmed", "reproduced"}:
                insp = "verified"
                prov = normalize_provenance(f.get("provenance")) if f.get("provenance") else ("observed" if not is_agent else "inferred")
            elif is_agent:
                insp = "unverified"
                prov = "inferred"
            else:
                insp = normalize_inspection_status(ver_state or "unverified")
                prov = normalize_provenance(f.get("provenance") or raw_source or "observed")

            f_ver = f"finding:{source_versions.get('vulix.finding', 1)}"
            f_corr = str(f.get("correlation_id") or default_corr)
            ev_refs = [
                _make_evidence_ref("finding", fid, scan_id, url=f_url, ref_version=f_ver, label=f"{f_check} ({f_sev})",
                                   # 開けない Finding は URL の絞り込みリンクにする。
                                   link_id=finding_refs[idx] if scan_data.get("findings_openable", True) else "")
            ]
            if f_url:
                ev_refs.append(_make_evidence_ref("traffic", fid, scan_id, url=f_url, ref_version=f_ver, label=f"Traffic {_redact_link_url(f_url)}"))
            for att_id in (f.get("attempt_ids") or f.get("evidence_refs") or []):
                if isinstance(att_id, str) and att_id.strip():
                    ev_refs.append(_make_evidence_ref("evidence", att_id.strip(), scan_id, url=f_url, ref_version=f_ver))
                    _add_edge(edges_map, fid, att_id.strip(), "supported_by", provenance=prov, correlation_id=f_corr, ref_version=f_ver)

            _new_entity(
                eid=fid,
                kind="finding",
                label=f"{f_check or 'finding'}: {redact_text(f_field) or _redact_link_url(f_url)}",
                url=f_url,
                provenance=prov,
                inspection_status=insp,
                actor=str(f.get("actor") or ("agent" if is_agent else "scanner")),
                timestamp=f.get("timestamp"),
                correlation_id=f_corr,
                ref_version=f_ver,
                evidence_refs=ev_refs,
                metadata={
                    "check_type": f_check,
                    "severity": f_sev,
                    "field_name": f_field,
                    "verified": verified,
                    "verification_state": ver_state or insp,
                    "evidence_type": str(f.get("evidence_type") or ""),
                    "source": raw_source or ("agent" if is_agent else "scanner"),
                },
            )
            if f_url:
                norm_u = normalize_url_for_key(redact_url(f_url))
                page_id = page_by_norm_url.get(norm_u)
                if not page_id:
                    cand_pid = generate_node_id("page", f_url)
                    if cand_pid in entities and entities[cand_pid].get("kind") == "page":
                        page_id = cand_pid
                if page_id:
                    _add_edge(edges_map, page_id, fid, "has_finding", provenance=prov, correlation_id=f_corr, ref_version=f_ver)
                else:
                    ep_id, _, _ = _endpoint_key(str(f.get("method") or "GET"), f_url)
                    if ep_id in entities:
                        _add_edge(edges_map, ep_id, fid, "has_finding", provenance=prov, correlation_id=f_corr, ref_version=f_ver)

    # Agent state hypotheses (inferred, unverified unless explicitly verified)
    agent_state = scan_data.get("agent_state") if isinstance(scan_data.get("agent_state"), Mapping) else {}
    agent_ver = f"agent_state:{agent_state.get('schema_version', 1)}" if agent_state else ""
    for idx, hyp in enumerate(agent_state.get("hypotheses") or []):
        if not isinstance(hyp, Mapping):
            continue
        hid = str(hyp.get("hypothesis_id") or hyp.get("id") or "").strip() or _stable_id(
            "hyp", hyp.get("check_type"), hyp.get("url"), idx
        )
        h_url = str(hyp.get("url") or hyp.get("target") or "")
        h_check = str(hyp.get("check_type") or hyp.get("kind") or "hypothesis")
        h_status = str(hyp.get("status") or "unverified")
        _new_entity(
            eid=hid,
            kind="finding",
            label=f"Hypothesis {h_check}: {_redact_link_url(h_url)}",
            url=h_url,
            provenance="inferred",
            inspection_status=normalize_inspection_status(h_status),
            actor="agent",
            timestamp=hyp.get("timestamp"),
            correlation_id=str(hyp.get("correlation_id") or default_corr),
            ref_version=agent_ver,
            evidence_refs=[_make_evidence_ref("finding", hid, scan_id, url=h_url, ref_version=agent_ver, label=f"Hypothesis {h_check}", link_id="")],
            metadata={"check_type": h_check, "hypothesis": True, "status": h_status, "severity": str(hyp.get("severity") or "info")},
        )
        if h_url:
            norm_u = normalize_url_for_key(redact_url(h_url))
            h_page_id = page_by_norm_url.get(norm_u)
            if not h_page_id:
                cand_pid = generate_node_id("page", h_url)
                if cand_pid in entities and entities[cand_pid].get("kind") == "page":
                    h_page_id = cand_pid
            if h_page_id:
                _add_edge(edges_map, h_page_id, hid, "has_hypothesis", provenance="inferred", correlation_id=default_corr, ref_version=agent_ver)

    # 5. Auth state (strictly redacted; never leaks password/cookie/token values)
    auth_info = scan_data.get("auth_state") if isinstance(scan_data.get("auth_state"), Mapping) else {}
    has_agent_auth = bool(agent_state.get("auth_fingerprint"))
    if auth_info or has_agent_auth or scan_data.get("auth_status"):
        auth_status = str(auth_info.get("status") or scan_data.get("auth_status") or ("authenticated" if has_agent_auth else "unknown"))
        auth_id = str(auth_info.get("id") or _stable_id("auth", scan_id or context["run_id"], auth_status))
        auth_prov = normalize_provenance(auth_info.get("provenance") or ("observed" if auth_status in {"authenticated", "success", "failed", "challenge"} else "unknown"))
        _new_entity(
            eid=auth_id,
            kind="auth_state",
            label=f"Auth State ({auth_status})",
            url=str(auth_info.get("login_url") or ""),
            provenance=auth_prov,
            inspection_status="verified" if auth_status in {"authenticated", "success"} else ("error" if auth_status == "failed" else "unknown"),
            actor=str(auth_info.get("actor") or "authenticator"),
            session_id=str(auth_info.get("session_id") or default_session),
            timestamp=auth_info.get("timestamp") or default_ts,
            correlation_id=str(auth_info.get("correlation_id") or default_corr),
            ref_version=agent_ver or crawl_ref_ver,
            evidence_refs=[_make_evidence_ref("knowledge", auth_id, scan_id, url=str(auth_info.get("login_url") or ""), ref_version=agent_ver)],
            metadata={
                "status": auth_status,
                "reason": str(auth_info.get("reason") or ""),
                "has_auth_fingerprint": has_agent_auth,
                "principal": redact_text(str(auth_info.get("principal") or auth_info.get("role") or "")),
            },
        )

    # 6. Notes (from agent_state.notes and KnowledgeStore records)
    raw_notes = agent_state.get("notes") if isinstance(agent_state.get("notes"), Mapping) else {}
    for note_group, note_items in raw_notes.items():
        items = note_items if isinstance(note_items, list) else ([note_items] if note_items else [])
        for idx, item in enumerate(items):
            if isinstance(item, Mapping):
                ntext = str(item.get("summary") or item.get("text") or item.get("note") or json.dumps(_redact_value(item), ensure_ascii=False))
                nurl = str(item.get("url") or "")
                nid = str(item.get("id") or _stable_id("note", note_group, nurl, ntext, idx))
                nprov = normalize_provenance(item.get("provenance") or "inferred")
            else:
                ntext = str(item)
                nurl = ""
                nid = _stable_id("note", note_group, ntext, idx)
                nprov = "inferred"
            _new_entity(
                eid=nid,
                kind="note",
                label=f"[{note_group}] {redact_text(ntext)[:120]}",
                url=nurl,
                provenance=nprov,
                inspection_status="unknown",
                actor="agent",
                ref_version=agent_ver,
                evidence_refs=[_make_evidence_ref("knowledge", nid, scan_id, url=nurl, ref_version=agent_ver)],
                metadata={"group": str(note_group), "text": redact_text(ntext)[:500]},
            )
            if nurl:
                norm_u = normalize_url_for_key(redact_url(nurl))
                if norm_u in page_by_norm_url:
                    _add_edge(edges_map, page_by_norm_url[norm_u], nid, "has_note", provenance=nprov, correlation_id=default_corr, ref_version=agent_ver)

    knowledge_records = scan_data.get("knowledge_records") or []
    if isinstance(knowledge_records, Sequence):
        for krec in knowledge_records:
            if not isinstance(krec, Mapping):
                continue
            rid = str(krec.get("record_id") or "").strip() or _stable_id("note", krec.get("scope_key"), krec.get("created_at"))
            payload = krec.get("payload") if isinstance(krec.get("payload"), Mapping) else {}
            k_url = str(payload.get("url") or "")
            k_kind = str(payload.get("entity_kind") or "note")
            if k_kind not in KNOWN_ENTITY_KINDS:
                k_kind = "note"
            k_prov = normalize_provenance(payload.get("provenance") or "inferred")
            k_insp = normalize_inspection_status(payload.get("inspection_status") or "unknown")
            k_label = str(payload.get("label") or payload.get("summary") or krec.get("scope_key") or rid)
            _new_entity(
                eid=rid,
                kind=k_kind,
                label=k_label,
                url=k_url,
                provenance=k_prov,
                inspection_status=k_insp,
                actor=str(payload.get("actor") or default_actor),
                timestamp=krec.get("created_at"),
                correlation_id=str(payload.get("correlation_id") or default_corr),
                ref_version="storage.knowledge:1",
                evidence_refs=[_make_evidence_ref("knowledge", rid, scan_id, url=k_url, ref_version="storage.knowledge:1")],
                metadata={"scope_key": krec.get("scope_key"), "payload": _redact_value(payload)},
            )

    # 7. Alerts (agent events, guard records, wave_errors, evidence_errors)
    raw_alerts: list[tuple[str, Mapping[str, Any] | str]] = []
    for ev in _as_list(scan_data.get("agent_events") or agent_state.get("events"), proj_diagnostics, "agent_events"):
        if isinstance(ev, Mapping):
            raw_alerts.append(("agent_event", ev))
    for gr in _as_list(agent_state.get("guard_records"), proj_diagnostics, "agent_state.guard_records"):
        if isinstance(gr, Mapping):
            raw_alerts.append(("guard", gr))
    for we in _as_list(scan_data.get("wave_errors"), proj_diagnostics, "wave_errors"):
        raw_alerts.append(("wave_error", we if isinstance(we, Mapping) else {"message": str(we)}))
    for ee in _as_list(agent_state.get("evidence_errors"), proj_diagnostics, "agent_state.evidence_errors"):
        raw_alerts.append(("evidence_error", ee if isinstance(ee, Mapping) else {"message": str(ee)}))

    for idx, (akind, item) in enumerate(raw_alerts):
        if not isinstance(item, Mapping):
            continue
        aid = str(item.get("event_id") or item.get("id") or "").strip() or _stable_id(
            "alert", akind, item.get("event_type"), item.get("message") or item.get("reason"), idx
        )
        a_url = str(item.get("url") or item.get("target") or "")
        a_msg = str(item.get("message") or item.get("reason") or item.get("event_type") or akind)
        a_details = item.get("details") if isinstance(item.get("details"), Mapping) else {}
        a_actor = str(item.get("actor") or a_details.get("actor") or default_actor)
        a_session_id = str(item.get("session_id") or a_details.get("session_id") or "")
        _new_entity(
            eid=aid,
            kind="alert",
            label=f"[{akind}] {redact_text(a_msg)[:120]}",
            url=a_url,
            provenance="observed",
            inspection_status="blocked" if akind == "guard" else "error",
            actor=a_actor,
            session_id=a_session_id,
            timestamp=item.get("timestamp"),
            correlation_id=str(item.get("correlation_id") or default_corr),
            ref_version=agent_ver or "runtime_event:1",
            evidence_refs=[_make_evidence_ref("knowledge", aid, scan_id, url=a_url, ref_version=agent_ver or "runtime_event:1")],
            metadata={"alert_source": akind, "detail": _redact_value(item)},
        )

    # 8. Checkpoint units -> ensure tested/untested TestSurfaceRef inspection_status reflects checkpoint
    cp = _as_dict(scan_data.get("checkpoint"), proj_diagnostics, "checkpoint")
    cp_ver = f"checkpoint:{cp.get('schema_version') or cp.get('source_version') or cp.get('version') or 1}" if cp else ""
    for raw_unit in _as_list(cp.get("completed_units"), proj_diagnostics, "checkpoint.completed_units"):
        parsed = _parse_checkpoint_unit(str(raw_unit))
        if not parsed["url"]:
            continue
        surf_id = _stable_id("surface", parsed["url"], parsed["field_name"], parsed["form_index"], parsed["location"])
        _new_entity(
            eid=surf_id,
            kind="test_surface_ref",
            label=f"{parsed['field_name'] or '(page)'} [{parsed['check_type']}]",
            url=parsed["url"],
            provenance="observed",
            inspection_status="tested",
            actor="scanner",
            timestamp=cp.get("updated_at"),
            ref_version=cp_ver,
            evidence_refs=[_make_evidence_ref("crawl", surf_id, scan_id, url=parsed["url"], ref_version=cp_ver)],
            metadata=parsed,
        )
        norm_u = normalize_url_for_key(parsed["url"])
        if norm_u in page_by_norm_url:
            _add_edge(edges_map, page_by_norm_url[norm_u], surf_id, "has_test_surface", provenance="observed", correlation_id=default_corr, ref_version=cp_ver)

    # Sort deterministically and enforce projection bounds
    sorted_entities = sorted(entities.values(), key=lambda e: (e["kind"], e["id"]))
    sorted_edges = sorted(edges_map.values(), key=lambda e: (e["source"], e["target"], e["kind"]))

    truncated = False
    if len(sorted_entities) > _MAX_ENTITIES:
        total_entities = len(sorted_entities)
        sorted_entities = sorted_entities[:_MAX_ENTITIES]
        kept_ids = {e["id"] for e in sorted_entities}
        sorted_edges = [ed for ed in sorted_edges if ed["source"] in kept_ids and ed["target"] in kept_ids]
        truncated = True
        proj_diagnostics.append(f"knowledge_view: entities truncated at {_MAX_ENTITIES} (total {total_entities})")
    if len(sorted_edges) > _MAX_EDGES:
        total_edges = len(sorted_edges)
        sorted_edges = sorted_edges[:_MAX_EDGES]
        truncated = True
        proj_diagnostics.append(f"knowledge_view: edges truncated at {_MAX_EDGES} (total {total_edges})")

    # Summary counts
    counts_by_kind = {k: 0 for k in sorted(KNOWN_ENTITY_KINDS)}
    counts_by_provenance = {p: 0 for p in sorted(PROVENANCE_VALUES)}
    counts_by_inspection = {s: 0 for s in sorted(INSPECTION_STATUS_VALUES)}
    for ent in sorted_entities:
        counts_by_kind[ent["kind"]] = counts_by_kind.get(ent["kind"], 0) + 1
        counts_by_provenance[ent["provenance"]] = counts_by_provenance.get(ent["provenance"], 0) + 1
        counts_by_inspection[ent["inspection_status"]] = counts_by_inspection.get(ent["inspection_status"], 0) + 1

    scan_gaps_list = _as_list(scan_data.get("scan_gaps"), proj_diagnostics, "scan_gaps")
    cov_gaps_list = _as_list(agent_state.get("coverage_gaps"), proj_diagnostics, "agent_state.coverage_gaps")
    unscannable_list = _as_list(scan_data.get("unscannable_urls"), proj_diagnostics, "unscannable_urls")
    trunc_counts = _as_dict(
        scan_data.get("truncation_counts") if scan_data.get("truncation_counts") is not None else cp.get("truncation_counts"),
        proj_diagnostics,
        "truncation_counts",
    )
    exhausted_list = _as_list(
        scan_data.get("exhausted_truncations") if scan_data.get("exhausted_truncations") is not None else cp.get("exhausted_truncations"),
        proj_diagnostics,
        "exhausted_truncations",
    )

    completeness, completeness_reasons = determine_completeness(
        status=str(scan_data.get("status") or ""),
        phase=str(scan_data.get("phase") or ""),
        aborted=bool(scan_data.get("aborted", False)),
        scan_gaps=scan_gaps_list + cov_gaps_list,
        unscannable_urls=unscannable_list,
        truncation_counts=trunc_counts,
        exhausted_truncations=exhausted_list,
        node_count=len(sorted_entities),
    )

    return {
        "schema_id": KNOWLEDGE_VIEW_SCHEMA_ID,
        "schema_version": PROJECTION_SCHEMA_VERSION,
        "read_only": True,
        "truncated": truncated,
        "context": context,
        "completeness": completeness,
        "completeness_reasons": completeness_reasons,
        "entities": sorted_entities,
        "edges": sorted_edges,
        "summary": {
            "entity_count": len(sorted_entities),
            "edge_count": len(sorted_edges),
            "truncated": truncated,
            "by_kind": counts_by_kind,
            "by_provenance": counts_by_provenance,
            "by_inspection_status": counts_by_inspection,
        },
        "diagnostics": _redact_diagnostics(proj_diagnostics),
    }


def project_task_view(
    scan_data: Mapping[str, Any],
    *,
    knowledge_view: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Pure read-only projection building the Exploration Task View with Knowledge references."""
    if not isinstance(scan_data, Mapping):
        scan_data = {}

    kv = knowledge_view if isinstance(knowledge_view, Mapping) else project_knowledge_view(scan_data)
    context = _extract_context(scan_data)
    scan_id = context["scan_id"]
    default_corr = context["correlation_id"]
    proj_diagnostics: list[str] = list(_as_list(scan_data.get("diagnostics"), [], "diagnostics"))

    # Build prioritized lookup index from Knowledge View so Task items reference
    # representative stable Knowledge IDs in O(1) without O(K^2) explosion.
    raw_by_url: dict[str, list[tuple[int, str]]] = {}
    knowledge_ids: set[str] = set()
    for ent in _as_list(kv.get("entities"), proj_diagnostics, "knowledge_view.entities"):
        if not isinstance(ent, Mapping):
            continue
        eid = str(ent.get("id") or "")
        if not eid:
            continue
        knowledge_ids.add(eid)
        eurl = str(ent.get("url") or "")
        if eurl:
            prio = _ENTITY_KIND_REF_PRIORITY.get(str(ent.get("kind") or ""), 99)
            raw_by_url.setdefault(normalize_url_for_key(eurl), []).append((prio, eid))

    knowledge_by_url: dict[str, list[str]] = {}
    for norm_u, pairs in raw_by_url.items():
        pairs.sort(key=lambda pair: (pair[0], pair[1]))
        knowledge_by_url[norm_u] = [eid for _prio, eid in pairs[:_MAX_KNOWLEDGE_REFS_PER_ITEM]]

    def _find_knowledge_refs(url: str = "", explicit_ids: Sequence[str] = ()) -> list[str]:
        refs: list[str] = []
        seen: set[str] = set()
        for eid in explicit_ids:
            s = str(eid or "").strip()
            if s and s in knowledge_ids and s not in seen:
                seen.add(s)
                refs.append(s)
                if len(refs) >= _MAX_KNOWLEDGE_REFS_PER_ITEM:
                    return refs
        if url:
            norm_u = normalize_url_for_key(redact_url(url))
            for eid in knowledge_by_url.get(norm_u, ()):
                if eid not in seen:
                    seen.add(eid)
                    refs.append(eid)
                    if len(refs) >= _MAX_KNOWLEDGE_REFS_PER_ITEM:
                        return refs
        return refs

    agent_state = _as_dict(scan_data.get("agent_state"), proj_diagnostics, "agent_state")
    cp = _as_dict(scan_data.get("checkpoint"), proj_diagnostics, "checkpoint")
    agent_ver = f"agent_state:{agent_state.get('schema_version', 1)}" if agent_state else ""
    cp_ver = f"checkpoint:{cp.get('schema_version') or cp.get('source_version') or cp.get('version') or 1}" if cp else ""

    # 1. Goals (exploration objectives)
    goals: list[dict[str, Any]] = []
    target_url = redact_url(str(scan_data.get("target_url") or cp.get("target_url") or ""))
    mode = str(scan_data.get("mode") or ("agent" if agent_state else "normal"))
    checks = _as_list(
        scan_data.get("checks") if scan_data.get("checks") is not None else cp.get("checks"),
        proj_diagnostics,
        "checks",
    )
    if target_url or checks or agent_state:
        goal_id = _stable_id("goal", scan_id or context["run_id"], mode, target_url)
        goals.append({
            "goal_id": goal_id,
            "title": f"{mode.upper()} exploration: {target_url or '(target unspecified)'}",
            "mode": mode,
            "target_url": target_url,
            "checks": [str(c) for c in checks],
            "status": str(agent_state.get("status") or scan_data.get("status") or "unknown"),
            "provenance": "observed" if (agent_state or cp) else "discovered",
            "ref_version": agent_ver or cp_ver or "scan:1",
            "knowledge_refs": _find_knowledge_refs(target_url),
        })

    # 2. WorkItems (from agent_state.work_queue, checkpoint units, and attack_plans)
    work_items_by_id: dict[str, dict[str, Any]] = {}
    dependencies: list[dict[str, Any]] = []
    dep_seen: set[tuple[str, str, str]] = set()

    def _add_dep(src: str, tgt: str, kind: str) -> None:
        if not src or not tgt or src == tgt:
            return
        key = (src, tgt, kind)
        if key not in dep_seen:
            dep_seen.add(key)
            dependencies.append({"source": src, "target": tgt, "kind": kind})

    # 2a. AgentWorkItem entries
    for idx, item in enumerate(_as_list(agent_state.get("work_queue"), proj_diagnostics, "agent_state.work_queue")):
        if not isinstance(item, Mapping):
            continue
        wid = str(item.get("work_id") or "").strip() or _stable_id("work", item.get("role"), item.get("target"), item.get("check_type"), idx)
        w_target = str(item.get("target") or "")
        safe_target = redact_url(w_target) if w_target.startswith(("http://", "https://")) else redact_text(w_target)
        w_role = str(item.get("role") or "explorer")
        w_status = str(item.get("status") or "planned")
        w_check = str(item.get("check_type") or "")
        w_corr = str(item.get("correlation_id") or default_corr)
        ev_ids = [str(x) for x in _as_list(item.get("evidence_ids"), proj_diagnostics, "work_item.evidence_ids") if str(x).strip()]
        parent_hyp = str(item.get("parent_hypothesis_id") or "").strip()
        explicit_deps = [str(d) for d in _as_list(item.get("depends_on"), proj_diagnostics, "work_item.depends_on") if str(d).strip()]
        if parent_hyp and parent_hyp not in explicit_deps:
            explicit_deps.append(parent_hyp)

        k_refs = _find_knowledge_refs(
            w_target if w_target.startswith(("http://", "https://")) else "",
            explicit_ids=[*ev_ids, *([parent_hyp] if parent_hyp else [])],
        )
        ev_refs = [
            _make_evidence_ref("evidence", eid, scan_id, url=w_target if w_target.startswith(("http://", "https://")) else "", ref_version=agent_ver)
            for eid in ev_ids
        ]
        if w_target.startswith(("http://", "https://")):
            ev_refs.append(_make_evidence_ref("traffic", wid, scan_id, url=w_target, ref_version=agent_ver, label=f"Traffic {safe_target}"))

        completion_reason = str(item.get("rejection_reason") or item.get("summary") or "")
        w_attempts = _as_int(item.get("attempts"), proj_diagnostics, "work_item.attempts", default=0)
        work_items_by_id[wid] = {
            "work_id": wid,
            "title": f"[{w_role}] {w_check or 'explore'} {safe_target}".strip(),
            "target": safe_target,
            "check_type": w_check,
            "status": w_status,
            "dependencies": explicit_deps,
            "worker": w_role,
            "completion_reason": redact_text(completion_reason),
            "attempts": w_attempts,
            "correlation_id": w_corr,
            "timestamp": item.get("timestamp") or context["timestamp"],
            "ref_version": agent_ver,
            "provenance": "observed" if w_attempts > 0 else "inferred",
            "knowledge_refs": k_refs,
            "evidence_refs": ev_refs,
            "source": "agent_work_queue",
        }
        for dep in explicit_deps:
            _add_dep(wid, dep, "depends_on")

    # Planner 専用項目は checkpoint から出自を保持して Task view に投影する。
    exploration_plan = agent_state.get("exploration_plan")
    if isinstance(exploration_plan, Mapping):
        for item in _as_list(exploration_plan.get("items"), proj_diagnostics, "exploration_plan.items"):
            if not isinstance(item, Mapping):
                continue
            target = str(item.get("target") or "")
            safe = sanitize_exploration_target(target)
            wid = exploration_item_id(safe, fallback_key=str(item.get("item_id") or ""))
            if wid in work_items_by_id:
                continue
            method = redact_text(redact_url(str(item.get("method") or "unknown")))
            actor = redact_text(redact_url(str(item.get("actor") or "planner")))
            status = redact_text(str(item.get("status") or "planned"))
            worker_observations = exploration_plan.get("worker_observations", {})
            worker_refs = worker_observations.get(wid, []) if isinstance(worker_observations, Mapping) else []
            worker_refs = [ref for ref in worker_refs if isinstance(ref, Mapping)] if isinstance(worker_refs, list) else []
            latest_action_id = next(
                (redact_text(str(ref.get("action_id") or "")) for ref in reversed(worker_refs) if ref.get("action_id")),
                "",
            )
            work_items_by_id[wid] = {
                "work_id": wid,
                "title": f"[exploration:{method}] {safe}",
                "target": safe,
                "check_type": "exploration",
                "status": status,
                "dependencies": [],
                "worker": actor,
                "method": method,
                "replan_reason": redact_text(str(item.get("replan_reason") or "")),
                "completion_reason": redact_text(redact_url(str(item.get("rationale") or ""))),
                "attempts": 0,
                "correlation_id": latest_action_id or default_corr,
                "timestamp": context["timestamp"],
                "ref_version": agent_ver,
                "provenance": "observed" if status == "complete" else "inferred",
                "knowledge_refs": _find_knowledge_refs(safe),
                "evidence_refs": [
                    {**_make_evidence_ref(
                        "traffic",
                        (
                            str(ref.get("capture_id") or "")
                            if str(ref.get("capture_id") or "").startswith("traffic_")
                            else (f"traffic_{ref.get('capture_id')}" if ref.get("capture_id") else "")
                        ),
                        context["scan_id"], url=safe, ref_version=agent_ver),
                     "actor": redact_text(str(ref.get("actor") or actor or "agent")),
                     "session_id": redact_text(str(ref.get("session_id") or "")),
                     "action_id": redact_text(str(ref.get("action_id") or "")),
                     "worker": redact_text(str(ref.get("worker") or ""))}
                    for ref in worker_refs
                ],
                "source": "exploration_planner",
            }

    # 2b. Checkpoint completed & incomplete units
    cp_completed = _as_list(cp.get("completed_units"), proj_diagnostics, "checkpoint.completed_units")
    cp_trunc_counts = _as_dict(cp.get("truncation_counts"), proj_diagnostics, "checkpoint.truncation_counts")
    cp_exhausted = _as_list(cp.get("exhausted_truncations"), proj_diagnostics, "checkpoint.exhausted_truncations")
    cp_unrecovered = _as_list(cp.get("unrecovered_baseline"), proj_diagnostics, "checkpoint.unrecovered_baseline")

    for raw_unit in sorted(str(u) for u in cp_completed):
        parsed = _parse_checkpoint_unit(raw_unit)
        wid = _stable_id("unit", raw_unit)
        if wid in work_items_by_id:
            continue
        k_refs = _find_knowledge_refs(parsed["url"])
        ev_refs = [_make_evidence_ref("crawl", wid, scan_id, url=parsed["url"], ref_version=cp_ver)] if parsed["url"] else []
        work_items_by_id[wid] = {
            "work_id": wid,
            "title": f"[scanner] {parsed['check_type'] or 'check'} {parsed['field_name'] or parsed['url']}",
            "target": parsed["url"],
            "check_type": parsed["check_type"],
            "status": "complete",
            "dependencies": [],
            "worker": "scanner",
            "completion_reason": "checkpoint_completed",
            "attempts": 1,
            "correlation_id": default_corr,
            "timestamp": cp.get("updated_at") or context["timestamp"],
            "ref_version": cp_ver,
            "provenance": "observed",
            "knowledge_refs": k_refs,
            "evidence_refs": ev_refs,
            "source": "checkpoint",
        }

    for raw_unit in sorted(str(u) for u in cp_exhausted):
        parsed = _parse_checkpoint_unit(raw_unit)
        wid = _stable_id("unit", raw_unit)
        work_items_by_id[wid] = {
            "work_id": wid,
            "title": f"[scanner] {parsed['check_type'] or 'check'} {parsed['field_name'] or parsed['url']}",
            "target": parsed["url"],
            "check_type": parsed["check_type"],
            "status": "inconclusive",
            "dependencies": [],
            "worker": "scanner",
            "completion_reason": "truncation_exhausted",
            "attempts": _as_int(cp_trunc_counts.get(raw_unit, 1), proj_diagnostics, "checkpoint.truncation_counts", default=1),
            "correlation_id": default_corr,
            "timestamp": cp.get("updated_at") or context["timestamp"],
            "ref_version": cp_ver,
            "provenance": "observed",
            "knowledge_refs": _find_knowledge_refs(parsed["url"]),
            "evidence_refs": [_make_evidence_ref("crawl", wid, scan_id, url=parsed["url"], ref_version=cp_ver)] if parsed["url"] else [],
            "source": "checkpoint",
        }

    for raw_unit in sorted(str(u) for u in cp_unrecovered):
        parsed = _parse_checkpoint_unit(raw_unit)
        wid = _stable_id("unit", raw_unit)
        if wid in work_items_by_id:
            continue
        work_items_by_id[wid] = {
            "work_id": wid,
            "title": f"[scanner] {parsed['check_type'] or 'baseline'} {parsed['field_name'] or parsed['url']}",
            "target": parsed["url"],
            "check_type": parsed["check_type"],
            "status": "transient_failure",
            "dependencies": [],
            "worker": "scanner",
            "completion_reason": "unrecovered_baseline_pending_resume",
            "attempts": 1,
            "correlation_id": default_corr,
            "timestamp": cp.get("updated_at") or context["timestamp"],
            "ref_version": cp_ver,
            "provenance": "observed",
            "knowledge_refs": _find_knowledge_refs(parsed["url"]),
            "evidence_refs": [],
            "source": "checkpoint",
        }

    # 2c. Attack plans (planned items if not already represented)
    for idx, plan in enumerate(_as_list(scan_data.get("attack_plans"), proj_diagnostics, "attack_plans")):
        if not isinstance(plan, Mapping):
            continue
        p_url = str(plan.get("url") or "")
        p_field = str(plan.get("field_name") or plan.get("field") or "")
        raw_p_checks = plan.get("checks")
        if raw_p_checks is not None:
            p_checks = _as_list(raw_p_checks, proj_diagnostics, "attack_plan.checks")
        else:
            p_checks = [plan.get("check_type")] if plan.get("check_type") else []
        wid = str(plan.get("plan_id") or _stable_id("plan", p_url, p_field, idx))
        if wid in work_items_by_id:
            continue
        work_items_by_id[wid] = {
            "work_id": wid,
            "title": f"[planner] {redact_text(p_field) or redact_url(p_url)}",
            "target": redact_url(p_url),
            "check_type": ",".join(str(c) for c in p_checks if c),
            "status": str(plan.get("status") or "planned"),
            "dependencies": [],
            "worker": "planner",
            "completion_reason": redact_text(str(plan.get("rationale") or "")),
            "attempts": 0,
            "correlation_id": default_corr,
            "timestamp": context["timestamp"],
            "ref_version": "attack_plan:1",
            "provenance": "inferred",
            "knowledge_refs": _find_knowledge_refs(p_url),
            "evidence_refs": [_make_evidence_ref("crawl", wid, scan_id, url=p_url, ref_version="attack_plan:1")] if p_url else [],
            "source": "attack_plans",
        }

    # 3. Missing observations (gaps, reviewer gaps, evidence errors, unscannable URLs, truncations)
    missing_obs: list[dict[str, Any]] = []
    missing_seen: set[str] = set()

    def _add_missing(kind: str, target: Any, reason: str, source: str, ref_ver: str = "") -> None:
        raw_t = str(target or "")
        safe_t = redact_url(raw_t) if raw_t.startswith(("http://", "https://")) else redact_text(raw_t)
        mid = _stable_id("missing", kind, safe_t, reason, source)
        if mid in missing_seen:
            return
        missing_seen.add(mid)
        missing_obs.append({
            "id": mid,
            "kind": kind,
            "target": safe_t,
            "reason": redact_text(reason),
            "source": source,
            "ref_version": ref_ver,
            "knowledge_refs": _find_knowledge_refs(raw_t if raw_t.startswith(("http://", "https://")) else ""),
        })

    for g in _as_list(scan_data.get("scan_gaps"), proj_diagnostics, "scan_gaps"):
        if isinstance(g, Mapping):
            _add_missing("scan_gap", g.get("url") or g.get("target") or "", str(g.get("reason") or "scan_gap"), "scan_gaps")
        else:
            _add_missing("scan_gap", str(g), "scan_gap", "scan_gaps")
    for g in _as_list(agent_state.get("coverage_gaps"), proj_diagnostics, "agent_state.coverage_gaps"):
        _add_missing("coverage_gap", str(g), "agent_coverage_gap", "agent_state", agent_ver)
    for g in _as_list(agent_state.get("reviewer_gaps"), proj_diagnostics, "agent_state.reviewer_gaps"):
        _add_missing("reviewer_gap", str(g), "adversarial_reviewer_gap", "agent_state", agent_ver)
    for e in _as_list(agent_state.get("evidence_errors"), proj_diagnostics, "agent_state.evidence_errors"):
        _add_missing("evidence_error", str(e), "evidence_integrity_gap", "agent_state", agent_ver)
    for u in _as_list(scan_data.get("unscannable_urls"), proj_diagnostics, "unscannable_urls"):
        _add_missing("unscannable_url", str(u), "unscannable_url", "crawl")
    effective_trunc_counts = _as_dict(
        scan_data.get("truncation_counts") if scan_data.get("truncation_counts") is not None else cp_trunc_counts,
        proj_diagnostics,
        "truncation_counts",
    )
    for raw_unit, count in effective_trunc_counts.items():
        parsed = _parse_checkpoint_unit(str(raw_unit))
        _add_missing("truncation", parsed["url"] or str(raw_unit), f"truncated_{count}_times", "checkpoint", cp_ver)
    for raw_unit in cp_unrecovered:
        parsed = _parse_checkpoint_unit(str(raw_unit))
        _add_missing("unrecovered_baseline", parsed["url"] or str(raw_unit), "baseline_recovery_pending", "checkpoint", cp_ver)

    sorted_work_items = sorted(work_items_by_id.values(), key=lambda w: (w["status"], w["work_id"]))
    sorted_deps = sorted(dependencies, key=lambda d: (d["source"], d["target"], d["kind"]))
    sorted_missing = sorted(missing_obs, key=lambda m: (m["kind"], m["id"]))

    truncated = bool(kv.get("truncated", False))
    if len(sorted_work_items) > _MAX_WORK_ITEMS:
        total_wi = len(sorted_work_items)
        sorted_work_items = sorted_work_items[:_MAX_WORK_ITEMS]
        truncated = True
        proj_diagnostics.append(f"task_view: work_items truncated at {_MAX_WORK_ITEMS} (total {total_wi})")
    if len(sorted_deps) > _MAX_EDGES:
        total_deps = len(sorted_deps)
        sorted_deps = sorted_deps[:_MAX_EDGES]
        truncated = True
        proj_diagnostics.append(f"task_view: dependencies truncated at {_MAX_EDGES} (total {total_deps})")
    if len(sorted_missing) > _MAX_MISSING_OBSERVATIONS:
        total_miss = len(sorted_missing)
        sorted_missing = sorted_missing[:_MAX_MISSING_OBSERVATIONS]
        truncated = True
        proj_diagnostics.append(f"task_view: missing_observations truncated at {_MAX_MISSING_OBSERVATIONS} (total {total_miss})")

    by_status: dict[str, int] = {}
    by_worker: dict[str, int] = {}
    for wi in sorted_work_items:
        by_status[wi["status"]] = by_status.get(wi["status"], 0) + 1
        by_worker[wi["worker"]] = by_worker.get(wi["worker"], 0) + 1

    episodes = [
        _redact_value(ep) for ep in _as_list(agent_state.get("episode_outcomes"), proj_diagnostics, "agent_state.episode_outcomes")
        if isinstance(ep, Mapping)
    ]
    cp_gen = _as_int(agent_state.get("checkpoint_generation"), proj_diagnostics, "agent_state.checkpoint_generation", default=0)
    resumed = bool(scan_data.get("resumed", False) or cp_gen > 1 or bool(cp_completed))

    return {
        "schema_id": TASK_VIEW_SCHEMA_ID,
        "schema_version": PROJECTION_SCHEMA_VERSION,
        "read_only": True,
        "truncated": truncated,
        "context": context,
        "completeness": kv.get("completeness", "unknown"),
        "completeness_reasons": list(_as_list(kv.get("completeness_reasons"), proj_diagnostics, "completeness_reasons")),
        "goals": goals,
        "work_items": sorted_work_items,
        "dependencies": sorted_deps,
        "missing_observations": sorted_missing,
        "completion_summary": {
            "status": str(agent_state.get("status") or scan_data.get("status") or "unknown"),
            "terminal_outcome": scan_data.get("terminal_outcome"),
            "stop_reason": redact_text(str(agent_state.get("stop_reason") or scan_data.get("stop_reason") or "")),
            "checkpoint_generation": cp_gen,
            "resumed": resumed,
            "episode_count": len(episodes),
            "episode_outcomes": episodes,
        },
        "summary": {
            "goal_count": len(goals),
            "work_item_count": len(sorted_work_items),
            "dependency_count": len(sorted_deps),
            "missing_observation_count": len(sorted_missing),
            "truncated": truncated,
            "by_status": by_status,
            "by_worker": by_worker,
        },
        "diagnostics": _redact_diagnostics(proj_diagnostics),
    }


def project_dual_graph(scan_data: Mapping[str, Any]) -> dict[str, Any]:
    """Project both Knowledge View and Task View together from one consistent observation snapshot."""
    knowledge = project_knowledge_view(scan_data)
    tasks = project_task_view(scan_data, knowledge_view=knowledge)
    from wscan.exploration_graph import project_exploration_summary
    return {
        "read_only": True,
        "context": knowledge["context"],
        "knowledge_view": knowledge,
        "task_view": tasks,
        "exploration": project_exploration_summary(scan_data, knowledge, tasks),
    }


# ---------------------------------------------------------------------------
# Read-only loaders (Scan directory + StorageBundle + SchemaMigrator)
# ---------------------------------------------------------------------------


def _read_json_safe(
    path: Path,
    diagnostics: list[str],
    label: str,
    *,
    max_bytes: int = _MAX_JSON_BYTES,
) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        size = path.stat().st_size
        if size > max_bytes:
            diagnostics.append(f"{label}: skipped (size {size} exceeds {max_bytes} bytes)")
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
        diagnostics.append(f"{label}: expected JSON object")
    except Exception as exc:
        diagnostics.append(f"{label}: unreadable ({type(exc).__name__})")
    return None


def _read_jsonl_safe(path: Path, diagnostics: list[str], label: str, max_rows: int = _MAX_JSONL_ROWS) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    bad_lines = 0
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if len(rows) >= max_rows:
                    diagnostics.append(f"{label}: truncated at {max_rows} rows")
                    break
                text = line.strip()
                if not text:
                    continue
                try:
                    parsed = json.loads(text)
                    if isinstance(parsed, dict):
                        rows.append(parsed)
                    else:
                        bad_lines += 1
                except json.JSONDecodeError:
                    bad_lines += 1
    except Exception as exc:
        diagnostics.append(f"{label}: unreadable ({type(exc).__name__})")
    if bad_lines:
        diagnostics.append(f"{label}: skipped {bad_lines} malformed lines")
    return rows


def load_scan_observation_data(
    scan_dir: Path | str | None = None,
    *,
    scan_id: str = "",
    storage_bundle: Any | None = None,
    project_id: str = "",
    assessment_id: str = "",
    migrator: SchemaMigrator | None = None,
) -> dict[str, Any]:
    """Read-only loader combining existing scan directory artifacts and optional StorageBundle.

    Never writes files, never mutates stores, and never triggers network I/O.
    Uses SchemaMigrator with allow_readonly_fallback=True so legacy and future
    schema versions remain readable without mutation.
    """
    active_migrator = migrator or SchemaMigrator(DEFAULT_SCHEMA_REGISTRY)
    diagnostics: list[str] = []
    source_versions: dict[str, Any] = {}

    data: dict[str, Any] = {
        "scan_id": scan_id or (Path(scan_dir).name if scan_dir else ""),
        "status": "unknown",
        "findings": [],
        # Findings API（evidence.json を読む）で 1 件ずつ開けるか。checkpoint だけの分は開けない。
        "findings_openable": False,
        "visited_urls": [],
        "page_graph": {},
        "pages": [],
        "attack_plans": [],
        "scan_gaps": [],
        "unscannable_urls": [],
        "traffic_entries": [],
        "probe_attempts": [],
        "verification_results": [],
        "agent_events": [],
        "knowledge_records": [],
        "source_versions": source_versions,
        "diagnostics": diagnostics,
    }
    if project_id:
        data["project_id"] = project_id
    if assessment_id:
        data["assessment_id"] = assessment_id

    # 1. Read from scan output directory (if present)
    d = Path(scan_dir) if scan_dir is not None else None
    if d is not None and d.is_dir():
        ev = _read_json_safe(d / "evidence.json", diagnostics, "evidence.json")
        if ev is not None:
            data["status"] = ev.get("status") or ("aborted" if ev.get("aborted") else "done")
            data["aborted"] = bool(ev.get("aborted", False))
            data["target_url"] = ev.get("target") or ev.get("target_url") or ""
            data["mode"] = ev.get("mode") or data.get("mode") or "normal"
            data["findings"] = list(_as_list(ev.get("findings"), diagnostics, "evidence.json:findings"))
            data["findings_openable"] = bool(data["findings"])
            data["coverage"] = _as_dict(ev.get("coverage"), diagnostics, "evidence.json:coverage")
            data["observability"] = _as_dict(ev.get("observability"), diagnostics, "evidence.json:observability")
            data["timestamp"] = ev.get("timestamp") or ev.get("created_at") or ev.get("scan_date")
            if "findings_available" in ev:
                data["findings_available"] = ev["findings_available"]
            data["visited_urls"] = list(_as_list(ev.get("visited_urls"), diagnostics, "evidence.json:visited_urls"))
            data["attack_plans"] = list(_as_list(ev.get("attack_plans"), diagnostics, "evidence.json:attack_plans"))
            raw_pages = ev.get("pages") if ev.get("pages") is not None else ev.get("crawled_pages")
            data["pages"] = list(_as_list(raw_pages, diagnostics, "evidence.json:pages"))
            data["nodes"] = list(_as_list(ev.get("nodes"), diagnostics, "evidence.json:nodes"))
            data["edges"] = list(_as_list(ev.get("edges"), diagnostics, "evidence.json:edges"))
            if ev.get("page_graph") is not None:
                data["page_graph"] = _as_dict(ev.get("page_graph"), diagnostics, "evidence.json:page_graph")
            if ev.get("scan_gaps") is not None:
                data["scan_gaps"] = list(_as_list(ev.get("scan_gaps"), diagnostics, "evidence.json:scan_gaps"))
            if ev.get("unscannable_urls") is not None:
                data["unscannable_urls"] = list(_as_list(ev.get("unscannable_urls"), diagnostics, "evidence.json:unscannable_urls"))
            if ev.get("wave_errors") is not None:
                data["wave_errors"] = list(_as_list(ev.get("wave_errors"), diagnostics, "evidence.json:wave_errors"))
            if ev.get("auth_state") is not None:
                data["auth_state"] = _as_dict(ev.get("auth_state"), diagnostics, "evidence.json:auth_state")

        cp_raw = _read_json_safe(d / "checkpoint.json", diagnostics, "checkpoint.json")
        if cp_raw is not None:
            try:
                cp_report = active_migrator.migrate(
                    cp_raw, "vulix.checkpoint", allow_readonly_fallback=True
                )
                cp_data = cp_report.payload
                source_versions["vulix.checkpoint"] = cp_report.to_version
                if cp_report.diagnostics:
                    diagnostics.extend(cp_report.diagnostics)
            except Exception as exc:
                cp_data = cp_raw
                diagnostics.append(f"checkpoint.json: migration fallback ({type(exc).__name__})")
            data["checkpoint"] = cp_data
            if not data.get("target_url"):
                data["target_url"] = cp_data.get("target_url") or ""
            if not data.get("checks") and cp_data.get("checks") is not None:
                data["checks"] = list(_as_list(cp_data.get("checks"), diagnostics, "checkpoint.json:checks"))
            if not data["findings"] and cp_data.get("findings") is not None:
                data["findings"] = list(_as_list(cp_data.get("findings"), diagnostics, "checkpoint.json:findings"))
            if cp_data.get("reached_urls") is not None:
                data["visited_urls"].extend(_as_list(cp_data.get("reached_urls"), diagnostics, "checkpoint.json:reached_urls"))
            if cp_data.get("truncation_counts") is not None:
                data["truncation_counts"] = _as_dict(cp_data.get("truncation_counts"), diagnostics, "checkpoint.json:truncation_counts")
            if cp_data.get("exhausted_truncations") is not None:
                data["exhausted_truncations"] = list(_as_list(cp_data.get("exhausted_truncations"), diagnostics, "checkpoint.json:exhausted_truncations"))
            if data["status"] == "unknown":
                data["status"] = "partial"

        ag_raw = _read_json_safe(d / "agent_state.json", diagnostics, "agent_state.json")
        if ag_raw is not None:
            try:
                ag_report = active_migrator.migrate(
                    ag_raw, "vulix.agent_state", allow_readonly_fallback=True
                )
                ag_data = ag_report.payload
                source_versions["vulix.agent_state"] = ag_report.to_version
                if ag_report.diagnostics:
                    diagnostics.extend(ag_report.diagnostics)
            except Exception as exc:
                ag_data = ag_raw
                diagnostics.append(f"agent_state.json: migration fallback ({type(exc).__name__})")
            data["agent_state"] = ag_data
            data["mode"] = "agent" if data.get("mode") in (None, "", "normal") else data["mode"]
            if data["status"] == "unknown" and ag_data.get("status"):
                data["status"] = str(ag_data["status"])
            if ag_data.get("visited_urls") is not None:
                data["visited_urls"].extend(_as_list(ag_data.get("visited_urls"), diagnostics, "agent_state.json:visited_urls"))

        data["probe_attempts"] = _read_jsonl_safe(d / "probe_attempts.jsonl", diagnostics, "probe_attempts.jsonl")
        data["verification_results"] = _read_jsonl_safe(d / "verification_results.jsonl", diagnostics, "verification_results.jsonl")
        data["agent_events"] = _read_jsonl_safe(d / "agent_events.jsonl", diagnostics, "agent_events.jsonl")

        traffic_res = read_traffic_log(d, scan_id=data["scan_id"], offset=0, limit=500)
        if traffic_res.get("available"):
            data["traffic_entries"].extend(traffic_res.get("entries") or [])
            data["observation_truncated"] = bool(traffic_res.get("truncated"))

    # 2. Read from optional StorageBundle (strictly read-only queries)
    if storage_bundle is not None:
        target_scan_id = data["scan_id"]
        run_store = getattr(storage_bundle, "runs", None)
        if run_store is not None and target_scan_id:
            try:
                run_rec = run_store.get_run(target_scan_id)
                if run_rec is None and hasattr(run_store, "list_runs"):
                    matches = run_store.list_runs(scan_id=target_scan_id, limit=1)
                    if matches:
                        matched_run_id = matches[0].get("run_id")
                        run_rec = run_store.get_run(str(matched_run_id)) if matched_run_id else matches[0]
                if isinstance(run_rec, Mapping):
                    data["run_metadata"] = dict(run_rec)
                    if run_rec.get("project_id") and not data.get("project_id"):
                        data["project_id"] = run_rec["project_id"]
                    if run_rec.get("inspection_id") and not data.get("assessment_id"):
                        data["assessment_id"] = run_rec["inspection_id"]
                    if data["status"] == "unknown" and run_rec.get("status"):
                        data["status"] = str(run_rec["status"])
                cp_key = str((run_rec or {}).get("run_id") or target_scan_id)
                cp_loaded = run_store.load_checkpoint(cp_key, allow_readonly_fallback=True)
                if isinstance(cp_loaded, Mapping) and "checkpoint" not in data:
                    data["checkpoint"] = dict(cp_loaded)
            except Exception as exc:
                diagnostics.append(f"run_store: read error ({type(exc).__name__})")

        knowledge_store = getattr(storage_bundle, "knowledge", None)
        if knowledge_store is not None:
            try:
                scope_filter = target_scan_id or None
                records = knowledge_store.query_records(scope_key=scope_filter, limit=500, offset=0)
                if not records and scope_filter:
                    # Also check project/assessment scoped records if scan-specific is empty
                    records = knowledge_store.query_records(limit=500, offset=0)
                    records = [
                        r for r in records
                        if isinstance(r, Mapping)
                        and (
                            r.get("scope_key") == target_scan_id
                            or (isinstance(r.get("payload"), Mapping) and r["payload"].get("scan_id") == target_scan_id)
                        )
                    ]
                data["knowledge_records"].extend(records)
            except Exception as exc:
                diagnostics.append(f"knowledge_store: read error ({type(exc).__name__})")

        traffic_store = getattr(storage_bundle, "traffic", None)
        if traffic_store is not None and target_scan_id:
            try:
                stored_traffic = traffic_store.query_entries(scan_id=target_scan_id, limit=500, offset=0)
                data["traffic_entries"].extend(stored_traffic)
            except Exception as exc:
                diagnostics.append(f"traffic_store: read error ({type(exc).__name__})")

    return data


__all__ = [
    "KNOWLEDGE_VIEW_SCHEMA_ID",
    "TASK_VIEW_SCHEMA_ID",
    "PROJECTION_SCHEMA_VERSION",
    "KNOWN_ENTITY_KINDS",
    "PROVENANCE_VALUES",
    "INSPECTION_STATUS_VALUES",
    "normalize_provenance",
    "normalize_inspection_status",
    "project_knowledge_view",
    "project_task_view",
    "project_dual_graph",
    "load_scan_observation_data",
]
