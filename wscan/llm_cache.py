"""LLM 接続のモデル一覧・状態・7 能力キャッシュ（``output/wscan_llm_cache.json``）。

秘密値（API キー・認証ヘッダ・プロンプト・生エラー本文）は一切保存しない。
未作成・破損時は空構造を返し、読み取りだけでファイルを生成しない。書き込みは 0600・原子的置換。
"""
from __future__ import annotations

import copy
import datetime
import hashlib
import json
import logging
import math
import os
import re
import threading
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from . import output_masks

_LOG = logging.getLogger(__name__)
CACHE_VERSION = 1
CACHE_FILENAME = "wscan_llm_cache.json"
CAPABILITIES: tuple[str, ...] = (
    "vision", "tool_calling", "streaming", "structured_output",
    "reasoning_effort", "context_window", "max_output_tokens",
)
NUMERIC_CAPABILITIES = frozenset({"context_window", "max_output_tokens"})
CAPABILITY_STATES = frozenset({"supported", "unsupported", "unknown"})
CAPABILITY_SOURCES = frozenset({"user", "infer_test", "provider_response", ""})
CONNECTION_STATUSES = frozenset({"ok", "empty", "auth_error", "forbidden", "unknown", "timeout", "stale"})
MAX_CACHED_MODELS, MAX_MODEL_LEN, MAX_ERROR_KIND_LEN = 500, 200, 64
_CACHE_LOCK = threading.RLock()
_CACHE_MEMO: dict[Path, tuple[int, int, dict[str, Any]]] = {}
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def connection_fingerprint(provider: str, base_url: str) -> str:
    """非保存接続の (provider, base_url) を秘密なしで識別する短い指紋（純粋）。"""
    clean_base = ""
    raw = str(base_url or "").strip()
    if raw:
        try:
            sp = urlsplit(raw)
            host = sp.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            port = f":{sp.port}" if sp.port else ""
            clean_base = f"{sp.scheme.lower()}://{host.lower()}{port}{sp.path.rstrip('/')}" if sp.scheme and host else ""
        except ValueError:
            clean_base = ""
    key = f"{str(provider or '').strip().lower()}|{clean_base}"
    return hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:16]


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cache_path(base_dir: Path | None = None) -> Path:
    if base_dir is not None:
        return Path(base_dir) / CACHE_FILENAME
    from . import monitor
    return monitor.OUTPUT_BASE / CACHE_FILENAME


def default_capabilities() -> dict[str, dict[str, Any]]:
    return {name: {"state": "unknown", "source": "", "updated_at": "", "value": None} for name in CAPABILITIES}


def _safe_str(value: Any, max_len: int) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = _ANSI_CSI_RE.sub("", value)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ")
    cleaned = _CTRL_CHARS_RE.sub("", cleaned).strip()
    return output_masks.mask(cleaned)[:max_len]


def normalize_capability_entry(name: str, raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        return {"state": "unknown", "source": "", "updated_at": "", "value": None}
    state = str(raw.get("state") or "unknown").strip()
    state = state if state in CAPABILITY_STATES else "unknown"
    source = str(raw.get("source") or "").strip()
    source = source if source in CAPABILITY_SOURCES else ""
    val = raw.get("value") if (name in NUMERIC_CAPABILITIES and state == "supported") else None
    val = int(val) if (not isinstance(val, bool) and isinstance(val, int) and 1 <= val <= 10_000_000) else None
    return {"state": state, "source": source, "updated_at": _safe_str(raw.get("updated_at"), 40), "value": val}


def normalize_model_capabilities(raw: Any) -> dict[str, dict[str, Any]]:
    src = raw if isinstance(raw, Mapping) else {}
    return {name: normalize_capability_entry(name, src.get(name)) for name in CAPABILITIES}


def status_from_http(status_code: int | None, *, timed_out: bool = False, model_count: int | None = None) -> tuple[str, str]:
    if timed_out:
        return "timeout", "timeout"
    if status_code == 200:
        return ("empty", "") if model_count == 0 else ("ok", "")
    if status_code == 401:
        return "auth_error", "http_401"
    if status_code == 403:
        return "forbidden", "http_403"
    if status_code == 404:
        return "unknown", "http_404"
    if isinstance(status_code, int) and status_code >= 500:
        return "unknown", "http_5xx"
    if isinstance(status_code, int) and status_code >= 400:
        return "unknown", f"http_{status_code}"
    return "unknown", "connection_error"


def _normalize_models(raw: Any) -> list[str]:
    if not isinstance(raw, (list, tuple)):
        return []
    out: list[str] = []
    for item in raw:
        m = _safe_str(item, MAX_MODEL_LEN)
        if m and m not in out:
            out.append(m)
            if len(out) >= MAX_CACHED_MODELS:
                break
    return out


def _normalize_entry(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, Mapping):
        return None
    rev = raw.get("revision")
    if isinstance(rev, bool) or not isinstance(rev, int) or rev < 0:
        return None
    st = str(raw.get("status") or "unknown").strip()
    lat = raw.get("latency_ms")
    lat_val = (
        int(lat)
        if (not isinstance(lat, bool) and isinstance(lat, (int, float)) and math.isfinite(lat) and lat >= 0)
        else None
    )
    models = _normalize_models(raw.get("models"))
    mc = raw.get("model_count")
    caps_raw = raw.get("capabilities")
    caps = {
        sm: normalize_model_capabilities(mcaps)
        for m, mcaps in (caps_raw.items() if isinstance(caps_raw, Mapping) else ())
        if (sm := _safe_str(m, MAX_MODEL_LEN)) and isinstance(mcaps, Mapping)
    }
    fp = _safe_str(raw.get("fingerprint"), 32)
    return {
        "revision": rev,
        "fingerprint": fp,
        "status": st if st in CONNECTION_STATUSES else "unknown",
        "checked_at": _safe_str(raw.get("checked_at"), 40),
        "latency_ms": lat_val,
        "model_count": int(mc) if (not isinstance(mc, bool) and isinstance(mc, int) and mc >= 0) else len(models),
        "auth_configured": bool(raw.get("auth_configured", False)),
        "error_kind": _safe_str(raw.get("error_kind"), MAX_ERROR_KIND_LEN),
        "models": models,
        "capabilities": caps,
    }


def load_cache(path: Path | None = None) -> dict[str, Any]:
    target = path if path is not None else cache_path()
    with _CACHE_LOCK:
        try:
            st = target.stat()
        except OSError:
            _CACHE_MEMO.pop(target, None)
            return {"version": CACHE_VERSION, "connections": {}}
        memo = _CACHE_MEMO.get(target)
        if memo is not None and memo[0] == st.st_mtime_ns and memo[1] == st.st_size:
            return copy.deepcopy(memo[2])
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
            if not isinstance(raw, Mapping) or not isinstance(raw.get("connections"), Mapping):
                return {"version": CACHE_VERSION, "connections": {}}
            conns = {
                cid.strip(): norm
                for cid, entry in raw["connections"].items()
                if isinstance(cid, str) and cid.strip() and (norm := _normalize_entry(entry)) is not None
            }
            parsed = {"version": CACHE_VERSION, "connections": conns}
            _CACHE_MEMO[target] = (st.st_mtime_ns, st.st_size, parsed)
            return copy.deepcopy(parsed)
        except Exception:
            _CACHE_MEMO.pop(target, None)
            return {"version": CACHE_VERSION, "connections": {}}


def save_cache(data: Mapping[str, Any], path: Path | None = None, *, raise_on_error: bool = False) -> bool:
    target = path if path is not None else cache_path()
    payload = json.dumps(data, ensure_ascii=False, indent=2)  # 文字列は項目ごとに _safe_str で伏せ済み
    with _CACHE_LOCK:
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_suffix(".json.tmp")
            if os.name == "posix":
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with open(fd, "w", encoding="utf-8") as f:
                    f.write(payload); f.flush(); os.fsync(f.fileno())
                os.chmod(tmp, 0o600)
            else:
                with open(tmp, "w", encoding="utf-8") as f:
                    f.write(payload); f.flush(); os.fsync(f.fileno())
            os.replace(tmp, target)
            if os.name == "posix":
                os.chmod(target, 0o600)
            try:
                st = target.stat()
                _CACHE_MEMO[target] = (st.st_mtime_ns, st.st_size, copy.deepcopy(dict(data)))
            except OSError:
                _CACHE_MEMO.pop(target, None)
            return True
        except OSError:
            _CACHE_MEMO.pop(target, None)
            if raise_on_error:
                raise
            _LOG.warning("LLM cache write skipped due to I/O error.")
            return False


def _entry_is_stale(entry: Mapping[str, Any], revision: int, fingerprint: str = "") -> bool:
    if int(entry["revision"]) != int(revision):
        return True
    if fingerprint and entry.get("fingerprint") and entry.get("fingerprint") != fingerprint:
        return True
    return False


def get_connection_state(
    conn_id: str, revision: int, *, fingerprint: str = "", path: Path | None = None,
) -> dict[str, Any] | None:
    target = path if path is not None else cache_path()
    if not target.is_file():
        return None
    entry = load_cache(target)["connections"].get(str(conn_id or "").strip())
    if entry is None:
        return None
    if _entry_is_stale(entry, revision, fingerprint):
        return {**entry, "status": "stale", "stale": True, "models": [], "model_count": 0, "capabilities": {}}
    return {**entry, "stale": False}


def get_model_capabilities(
    conn_id: str, revision: int, model: str, *, fingerprint: str = "", path: Path | None = None,
) -> dict[str, dict[str, Any]]:
    entry = get_connection_state(conn_id, revision, fingerprint=fingerprint, path=path)
    if entry is None or entry.get("stale"):
        return default_capabilities()
    caps = entry.get("capabilities", {}).get(str(model or "").strip())
    return normalize_model_capabilities(caps) if caps else default_capabilities()


def update_connection_status(
    conn_id: str, revision: int, *, status: str, latency_ms: int | None = None,
    models: Sequence[str] | None = None, model_count: int | None = None,
    auth_configured: bool | None = None, error_kind: str = "",
    fingerprint: str = "", path: Path | None = None, raise_on_error: bool = False,
) -> dict[str, Any]:
    cid, rev = str(conn_id or "").strip(), max(0, int(revision))
    fp = _safe_str(fingerprint, 32)
    target = path if path is not None else cache_path()
    with _CACHE_LOCK:
        data = load_cache(target)
        prev = data["connections"].get(cid)
        if prev is not None and rev and int(prev["revision"]) > rev:
            return {**prev, "stale": False}
        same_rev = prev is not None and not _entry_is_stale(prev, rev, fp)
        next_models = _normalize_models(models) if models is not None else (prev["models"] if same_rev else [])
        entry = {
            "revision": rev,
            "fingerprint": fp or (prev.get("fingerprint", "") if same_rev else ""),
            "status": status if status in CONNECTION_STATUSES else "unknown",
            "checked_at": utc_now_iso(),
            "latency_ms": int(latency_ms) if (latency_ms is not None and math.isfinite(latency_ms) and latency_ms >= 0) else None,
            "model_count": max(0, int(model_count)) if model_count is not None else (
                len(next_models) if models is not None else (prev["model_count"] if same_rev else 0)),
            "auth_configured": bool(auth_configured) if auth_configured is not None else (bool(prev.get("auth_configured")) if same_rev else False),
            "error_kind": _safe_str(error_kind, MAX_ERROR_KIND_LEN),
            "models": next_models,
            "capabilities": dict(prev["capabilities"]) if same_rev else {},
        }
        data["connections"][cid] = entry
        save_cache(data, target, raise_on_error=raise_on_error)
        return {**entry, "stale": False}


def update_model_capabilities(
    conn_id: str, revision: int, model: str, updates: Mapping[str, Mapping[str, Any]], **kwargs: Any,
) -> dict[str, dict[str, Any]]:
    return update_capabilities(conn_id, revision, {model: updates}, **kwargs)[model]


def update_capabilities(
    conn_id: str, revision: int, models: Mapping[str, Mapping[str, Mapping[str, Any]]], *,
    fingerprint: str = "", path: Path | None = None, raise_on_error: bool = False,
) -> dict[str, dict[str, dict[str, Any]]]:
    """複数モデルの能力をまとめて記録する（読み書きは 1 回）。"""
    cid, rev = str(conn_id or "").strip(), max(0, int(revision))
    fp = _safe_str(fingerprint, 32)
    target, now = (path if path is not None else cache_path()), utc_now_iso()
    with _CACHE_LOCK:
        data = load_cache(target)
        prev = data["connections"].get(cid)
        if prev is not None and rev and int(prev["revision"]) > rev:
            caps = prev.get("capabilities") or {}
            return {model: normalize_model_capabilities(caps.get(_safe_str(model, MAX_MODEL_LEN)))
                    for model in models}
        same_rev = prev is not None and not _entry_is_stale(prev, rev, fp)
        entry = dict(prev) if same_rev else {
            "revision": rev, "fingerprint": fp, "status": "unknown", "checked_at": now, "latency_ms": None,
            "model_count": 0, "auth_configured": False, "error_kind": "", "models": [], "capabilities": {},
        }
        if fp:
            entry["fingerprint"] = fp
        caps_map = dict(entry.get("capabilities") or {})
        result: dict[str, dict[str, dict[str, Any]]] = {}
        for model, updates in models.items():
            m_name = _safe_str(model, MAX_MODEL_LEN)
            current = normalize_model_capabilities(caps_map.get(m_name))
            for cap_name, raw_upd in (updates or {}).items():
                if cap_name in CAPABILITIES and isinstance(raw_upd, Mapping):
                    new_cap = normalize_capability_entry(cap_name, {**raw_upd, "updated_at": raw_upd.get("updated_at") or now})
                    # 利用者が明示入力した能力は推論テストや provider 応答で上書きしない。
                    if current[cap_name]["source"] == "user" and new_cap["source"] != "user":
                        continue
                    current[cap_name] = new_cap
            if m_name:
                caps_map[m_name] = current
            result[model] = current
        entry["capabilities"] = caps_map
        data["connections"][cid] = entry
        save_cache(data, target, raise_on_error=raise_on_error)
        return result


def record_runtime_auth_status(
    conn_id: str, revision: int, status_code: int, *,
    is_saved: bool, fingerprint: str = "", path: Path | None = None,
) -> bool:
    """実推論の 401/403 をキャッシュへ反映。保存接続でなくキャッシュ未作成なら新規作成しない。"""
    if status_code not in (401, 403) or not conn_id:
        return False
    target = path if path is not None else cache_path()
    if not is_saved and not target.is_file():
        return False
    st, err = status_from_http(status_code)
    try:
        update_connection_status(conn_id, revision, status=st, error_kind=err, fingerprint=fingerprint, path=target)
        return True
    except Exception:
        return False


def find_missing_selected_models(
    conn_id: str, discovered_models: Sequence[str], *, connection_model: str = "",
    role_connections: Mapping[str, str] | None = None, role_models: Mapping[str, str] | None = None,
) -> list[dict[str, str]]:
    found, warnings, seen = set(discovered_models or ()), [], set()
    if connection_model and connection_model not in found:
        seen.add(("connection", connection_model))
        warnings.append({"key": "model_not_in_list", "scope": "connection", "model": connection_model,
                         "reason": f"接続 '{conn_id}' のモデル '{connection_model}' は一覧にありません（自動変更しません）。"})
    rc = role_connections if isinstance(role_connections, Mapping) else {}
    for role, model in sorted((role_models or {}).items()):
        if rc.get(role, "default") == conn_id and model and model not in found and (role, model) not in seen:
            seen.add((role, model))
            warnings.append({"key": "model_not_in_list", "scope": f"role:{role}", "model": model,
                             "reason": f"役割 '{role}' のモデル '{model}' は一覧にありません（自動変更しません）。"})
    return warnings
