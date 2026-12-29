"""管理操作の監査ログ詳細を許可リストに基づき安全整形する純粋関数モジュール。

サーバー側（``MonitorServer.read_audit``）を唯一の正本とし、既存の保存済み
``management_audit.jsonl`` に旧仕様の未伏字 URL・秘密文字列・300 字切り詰めによる
不完全 URL が残っていても、API 応答へ生値を出さない。
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Mapping, Optional
from urllib.parse import urlsplit

from wscan import url_scope
from wscan.request_logger import redact_text

# 書き込み時の _audit() は 300 文字で切り詰めるため、300 文字以上の行は URL や秘密が
# 途中で切れて伏せ字規則をすり抜ける恐れがあり、詳細を出さない。
AUDIT_DETAIL_HIDDEN = "（詳細非表示）"
AUDIT_DETAIL_TRUNCATE_LIMIT = 300

_RE_ID = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_RE_HOST_PORT = re.compile(
    r"^(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::([1-9][0-9]{0,4}))?$"
)
_RE_HOST = re.compile(
    r"^(?:\[[0-9A-Fa-f:]+\]|[0-9A-Fa-f:]+|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)$"
)
_RE_UPLOAD = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_RE_PRUNE = re.compile(r"^\d+\s*件$")
_RE_BOOL = re.compile(r"^(?:True|False|true|false)$")
_RE_INT = re.compile(r"^\d{1,18}$")
_RE_KEYS = re.compile(r"^keys=[A-Za-z0-9_.,-]*$")
_RE_CONN_ID = re.compile(r"^id=[a-z0-9_-]{1,40}$")
_RE_PROVIDER = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
_RE_REASON = re.compile(r"^[A-Za-z0-9_.:-]{0,64}$")
_RE_SCHED_ADD = re.compile(r"^(\S+)\s+\((\d+(?:\.\d+)?)h\)$")
_RE_SCHED_TOGGLE = re.compile(r"^(\S+)\s+enabled=(True|False|true|false)$")
_RE_CHAT_CREATE = re.compile(r"^([A-Za-z0-9._:/-]{1,128})\s+scan=([A-Za-z0-9._:/-]{0,128})$")
_RE_CHAT_TURN = re.compile(r"^([A-Za-z0-9._:/-]{1,128})\s+status=([A-Za-z0-9_-]{1,32})\s+items=(\d{1,12})$")
_RE_EXECUTION_COMMAND = re.compile(r"^[A-Za-z0-9._:/-]{1,128} [a-z_]{1,64} [A-Za-z0-9._:/-]{1,128}$")

AUDIT_DETAIL_ACTIONS: frozenset[str] = frozenset({
    "scan_start",
    "scan_abort",
    "scan_delete",
    "scans_prune",
    "workspace_stop",
    "schedule_add",
    "schedule_toggle",
    "schedule_delete",
    "upload",
    "settings_update",
    "retention_update",
    "oob_settings_update",
    "oob_settings_delete",
    "oob_settings_test",
    "mfa_email_settings_update",
    "mfa_email_settings_delete",
    "mfa_email_settings_test",
    "server_settings_update",
    "server_settings_delete",
    "server_intel_test",
    "llm_connection_create",
    "llm_connection_update",
    "llm_connection_delete",
    "llm_connection_duplicate",
    "llm_connection_secret_delete",
    "llm_connection_test",
    "llm_models_fetch",
    "llm_infer_test",
    "llm_roles_update",
    "llm_limits_update",
    "llm_capabilities_update",
    "context_chat_create",
    "context_chat_turn",
    "context_chat_delete",
    "test_values_save",
    "test_values_reset",
    "test_values_import",
    "payload_catalog_save",
    "payload_catalog_import",
    "payload_catalog_restore",
    "payload_catalog_reject",
    "execution_command",
})


_RE_BOOL_OR_REDACTED = re.compile(r"^(?:True|False|true|false|<redacted>)$")
_RE_SCHED_ADD_WRITE = re.compile(r"^(\S+)(\s+\(\d+(?:\.\d+)?h\))$")
_RE_SCHED_TOGGLE_WRITE = re.compile(r"^(\S+)(\s+enabled=(?:True|False|true|false))$")
_RE_OOB_UPDATE_WRITE = re.compile(r"^host=(\S*)\s+password_set=(True|False|true|false)$")
_RE_MFA_UPDATE_WRITE = re.compile(r"^password_set=(True|False|true|false)$")


def redact_audit_detail_for_write(action: str, detail: str, *, mask_fn=None) -> str:
    """監査ログ書き込み前の伏せ字整形（純粋関数）。

    秘密の伏せ字は既存規則（mask_fn / url_scope.redact_url / redact_text）を弱めず維持しつつ、
    ``password_set=True/False`` の真偽値フラグや ``schedule_add`` の末尾間隔 ``(24.0h)`` が
    伏せ字で潰れないようにトークン単位で適用する。
    """
    raw = str(detail or "")
    masked = str(mask_fn(raw)) if mask_fn is not None else raw
    act = str(action or "").strip()

    if act == "schedule_add":
        m = _RE_SCHED_ADD_WRITE.fullmatch(masked.strip())
        if m:
            url_part = redact_text(url_scope.redact_url(m.group(1)))
            return f"{url_part}{m.group(2)}"
    elif act == "schedule_toggle":
        m = _RE_SCHED_TOGGLE_WRITE.fullmatch(masked.strip())
        if m:
            url_part = redact_text(url_scope.redact_url(m.group(1)))
            return f"{url_part}{m.group(2)}"
    elif act == "oob_settings_update":
        m = _RE_OOB_UPDATE_WRITE.fullmatch(masked.strip())
        if m:
            host_part = redact_text(m.group(1))
            return f"host={host_part} password_set={m.group(2)}"
    elif act == "mfa_email_settings_update":
        m = _RE_MFA_UPDATE_WRITE.fullmatch(masked.strip())
        if m:
            return f"password_set={m.group(1)}"

    return redact_text(masked)


def _safe_audit_ip(raw_ip: Any) -> str:
    """IPv4 / IPv6 として厳格に解釈できる値だけを返し、不正値は空文字にする。"""
    if not isinstance(raw_ip, str):
        return ""
    text = raw_ip.strip()
    if not text or "%" in text or any(ch.isspace() for ch in text):
        return ""
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return ""
    return text


def _is_unambiguous_host_for_at_in_tail(netloc: str) -> bool:
    """path / query に @ を含む URL で authority が曖昧な userinfo でないことを判定する。

    - authority 内に @ があれば曖昧（多重 @）のため拒否。
    - IPv4 / IPv6 / localhost（任意で有効ポート付き）は host[:port] として一意なので許可。
    - それ以外はコロン無しでドットを含むドメイン名（例: example.test）のみ許可し、
      ``admin:2024`` や単一ラベル ``admin`` は userinfo 断片の恐れがあるため拒否する。
    """
    if "@" in netloc or not netloc:
        return False
    m_hp = _RE_HOST_PORT.fullmatch(netloc)
    if not m_hp:
        return False
    port_str = m_hp.group(1)
    if port_str is not None and not (1 <= int(port_str) <= 65535):
        return False
    host_only = netloc[:-(len(port_str) + 1)] if port_str is not None else netloc
    bare_host = host_only[1:-1] if host_only.startswith("[") and host_only.endswith("]") else host_only
    if bare_host.lower() == "localhost":
        return True
    try:
        ipaddress.ip_address(bare_host)
        return True
    except ValueError:
        pass
    # 通常ドメイン名: ポート表記（:）無し＋ドット区切りラベルのみ許可（admin:2024/Secret@host 等を確実に拒否）
    return port_str is None and "." in host_only and all(host_only.split("."))


def _safe_audit_url(raw_url: str, mask_fn=None) -> Optional[str]:
    """監査詳細中の HTTP(S) URL を host/port まで厳格検証し、既存規則で伏せ字化して返す。"""
    text = str(raw_url or "").strip()
    if not text or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return None
    if not text.lower().startswith(("http://", "https://")):
        return None
    try:
        parsed = urlsplit(text)
    except Exception:
        return None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return None
    # split_config_url が None の場合（path/query に @ を含む等）は、authority が一意なホストのときだけ許可
    if url_scope.split_config_url(text) is None and not _is_unambiguous_host_for_at_in_tail(parsed.netloc):
        return None
    host_port = parsed.netloc.rpartition("@")[2]
    m_hp = _RE_HOST_PORT.fullmatch(host_port)
    if not m_hp:
        return None
    if m_hp.group(1) is not None and not (1 <= int(m_hp.group(1)) <= 65535):
        return None
    try:
        _ = parsed.port
    except ValueError:
        return None

    redacted = redact_text(url_scope.redact_url(text))
    if mask_fn is not None:
        redacted = str(mask_fn(redacted))
    try:
        redacted_parsed = urlsplit(redacted)
    except Exception:
        return None
    if "@" in redacted_parsed.netloc:
        userinfo = redacted_parsed.netloc.rpartition("@")[0]
        if userinfo not in (url_scope.REDACTED, url_scope.CONFIG_REDACTED):
            return None
    return redacted


def _safe_audit_host(value: str) -> Optional[str]:
    text = str(value or "").strip()
    if not text:
        return ""
    if any(ch.isspace() or ch in "@/\\?#" for ch in text):
        return None
    return text if _RE_HOST.fullmatch(text) else None


_KV_VALIDATORS = {
    "settings_update": {
        "webhook_set": lambda v, _m: v if _RE_BOOL.fullmatch(v) else None,
        "enabled": lambda v, _m: v if _RE_BOOL.fullmatch(v) else None,
    },
    "retention_update": {
        k: (lambda v, _m: v if _RE_INT.fullmatch(v) else None)
        for k in ("days", "scans", "bytes", "ws_q", "hist")
    },
    "oob_settings_update": {
        "host": lambda v, _m: _safe_audit_host(v),
        "password_set": lambda v, _m: v if _RE_BOOL_OR_REDACTED.fullmatch(v) else None,
    },
    "oob_settings_test": {
        "host": lambda v, _m: _safe_audit_host(v),
        "ok": lambda v, _m: v if _RE_BOOL.fullmatch(v) else None,
    },
    "mfa_email_settings_update": {"password_set": lambda v, _m: v if _RE_BOOL_OR_REDACTED.fullmatch(v) else None},
    "mfa_email_settings_test": {"ok": lambda v, _m: v if _RE_BOOL.fullmatch(v) else None},
    "llm_connection_test": {
        "id": lambda v, _m: v if _RE_CONN_ID.fullmatch(f"id={v}") else None,
        "provider": lambda v, _m: v if _RE_PROVIDER.fullmatch(v) else None,
        "destination": lambda v, m: "" if v == "" else _safe_audit_url(v, mask_fn=m),
        "allowed": lambda v, _m: v if _RE_BOOL.fullmatch(v) else None,
        "reason": lambda v, _m: v if _RE_REASON.fullmatch(v) else None,
    },
    "server_intel_test": {
        "service": lambda v, _m: v if v in ("nvd", "osv", "eol") else None,
        "result": lambda v, _m: v if v in ("success", "auth_failed", "rate_limited", "unreachable") else None,
    },
    "llm_roles_update": {"rev": lambda v, _m: v if _RE_INT.fullmatch(v) else None},
    "llm_limits_update": {"rev": lambda v, _m: v if _RE_INT.fullmatch(v) else None},
    "llm_capabilities_update": {
        "id": lambda v, _m: v if _RE_CONN_ID.fullmatch(f"id={v}") else None,
        "rev": lambda v, _m: v if _RE_INT.fullmatch(v) else None,
    },
    "test_values_save": {
        k: (lambda v, _m: v if _RE_INT.fullmatch(v) else None)
        for k in ("revision", "rules", "profiles")
    },
    "payload_catalog_save": {
        "old_rev": lambda v, _m: v if _RE_INT.fullmatch(v) else None,
        "new_rev": lambda v, _m: v if _RE_INT.fullmatch(v) else None,
        "entries": lambda v, _m: v if _RE_INT.fullmatch(v) else None,
        "sets": lambda v, _m: v if _RE_INT.fullmatch(v) else None,
        "result": lambda v, _m: v if v in ("ok", "rejected") else None,
    },
    "payload_catalog_import": {
        "old_rev": lambda v, _m: v if _RE_INT.fullmatch(v) else None,
        "new_rev": lambda v, _m: v if _RE_INT.fullmatch(v) else None,
        "entries": lambda v, _m: v if _RE_INT.fullmatch(v) else None,
        "sets": lambda v, _m: v if _RE_INT.fullmatch(v) else None,
        "format": lambda v, _m: v if v in ("json", "csv", "text") else None,
        "mode": lambda v, _m: v if v in ("replace", "append") else None,
        "recovered": lambda v, _m: v if _RE_BOOL.fullmatch(v) else None,
        "result": lambda v, _m: v if v in ("ok", "rejected") else None,
    },
    "payload_catalog_restore": {
        "old_rev": lambda v, _m: v if _RE_INT.fullmatch(v) else None,
        "new_rev": lambda v, _m: v if _RE_INT.fullmatch(v) else None,
        "restored_from": lambda v, _m: v if _RE_INT.fullmatch(v) else None,
        "entries": lambda v, _m: v if _RE_INT.fullmatch(v) else None,
        "sets": lambda v, _m: v if _RE_INT.fullmatch(v) else None,
        "result": lambda v, _m: v if v in ("ok", "rejected") else None,
    },
    "payload_catalog_reject": {
        "op": lambda v, _m: v if v in ("get", "save", "import", "restore", "export", "history") else None,
        "rev": lambda v, _m: v if (_RE_INT.fullmatch(v) or v == "none") else None,
        "reason": lambda v, _m: v if _RE_REASON.fullmatch(v) else None,
        "result": lambda v, _m: v if v == "rejected" else None,
    },
}
_KV_VALIDATORS["llm_models_fetch"] = _KV_VALIDATORS["llm_infer_test"] = _KV_VALIDATORS["llm_connection_test"]
_KV_VALIDATORS["test_values_reset"] = _KV_VALIDATORS["test_values_import"] = _KV_VALIDATORS["test_values_save"]


def _parse_kv(text: str, validators: dict, mask_fn=None) -> Optional[str]:
    tokens = text.split(" ")
    if not tokens or any("=" not in tok for tok in tokens):
        return None
    seen: set[str] = set()
    parts: list[str] = []
    for tok in tokens:
        key, _, val = tok.partition("=")
        if key not in validators or key in seen:
            return None
        seen.add(key)
        checked = validators[key](val, mask_fn)
        if checked is None:
            return None
        parts.append(f"{key}={checked}")
    return " ".join(parts)


def sanitize_audit_detail(action: str, raw_detail: Any, *, mask_fn=None) -> tuple[str, bool]:
    """監査ログ 1 行の detail を許可リストに基づき安全整形する（純粋関数）。"""
    if raw_detail is None or raw_detail == "":
        return "", False
    if not isinstance(raw_detail, str) or len(raw_detail) >= AUDIT_DETAIL_TRUNCATE_LIMIT:
        return AUDIT_DETAIL_HIDDEN, True
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_detail):
        return AUDIT_DETAIL_HIDDEN, True

    act = str(action or "").strip()
    if act not in AUDIT_DETAIL_ACTIONS:
        return AUDIT_DETAIL_HIDDEN, True

    text = raw_detail.strip()
    if not text:
        return "", False
    if act == "scan_start":
        safe = _safe_audit_url(text, mask_fn=mask_fn)
        return (safe, False) if safe is not None else (AUDIT_DETAIL_HIDDEN, True)
    if act in ("scan_abort", "scan_delete", "workspace_stop", "schedule_delete", "context_chat_delete"):
        return (text, False) if _RE_ID.fullmatch(text) else (AUDIT_DETAIL_HIDDEN, True)
    if act == "scans_prune":
        return (text, False) if _RE_PRUNE.fullmatch(text) else (AUDIT_DETAIL_HIDDEN, True)
    if act == "schedule_add":
        m = _RE_SCHED_ADD.fullmatch(text)
        safe = _safe_audit_url(m.group(1), mask_fn=mask_fn) if m else None
        return (f"{safe} ({m.group(2)}h)", False) if safe is not None else (AUDIT_DETAIL_HIDDEN, True)
    if act == "schedule_toggle":
        m = _RE_SCHED_TOGGLE.fullmatch(text)
        safe = _safe_audit_url(m.group(1), mask_fn=mask_fn) if m else None
        return (f"{safe} enabled={m.group(2)}", False) if safe is not None else (AUDIT_DETAIL_HIDDEN, True)
    if act == "upload":
        if _RE_UPLOAD.fullmatch(text) and ".." not in text and not url_scope.is_sensitive_query_key(text):
            return text, False
        return AUDIT_DETAIL_HIDDEN, True
    if act in ("oob_settings_delete", "mfa_email_settings_delete"):
        return (text, False) if text.lower() == "cleared=true" else (AUDIT_DETAIL_HIDDEN, True)
    if act in ("server_settings_update", "server_settings_delete"):
        return (text, False) if _RE_KEYS.fullmatch(text) else (AUDIT_DETAIL_HIDDEN, True)
    if act in ("llm_connection_create", "llm_connection_update", "llm_connection_delete",
               "llm_connection_duplicate", "llm_connection_secret_delete"):
        return (text, False) if _RE_CONN_ID.fullmatch(text) else (AUDIT_DETAIL_HIDDEN, True)
    if act == "context_chat_create":
        return (text, False) if _RE_CHAT_CREATE.fullmatch(text) else (AUDIT_DETAIL_HIDDEN, True)
    if act == "context_chat_turn":
        return (text, False) if _RE_CHAT_TURN.fullmatch(text) else (AUDIT_DETAIL_HIDDEN, True)
    if act == "execution_command":
        return (text, False) if _RE_EXECUTION_COMMAND.fullmatch(text) else (AUDIT_DETAIL_HIDDEN, True)
    if act in _KV_VALIDATORS:
        safe = _parse_kv(text, _KV_VALIDATORS[act], mask_fn=mask_fn)
        return (safe, False) if safe is not None else (AUDIT_DETAIL_HIDDEN, True)
    return AUDIT_DETAIL_HIDDEN, True


def sanitize_audit_entry(entry: Mapping[str, Any], *, mask_fn=None) -> dict[str, Any]:
    """監査ログ 1 レコードを読み出し用に安全整形する（純粋関数）。"""
    action = str(entry.get("action") or "")
    detail, suppressed = sanitize_audit_detail(action, entry.get("detail"), mask_fn=mask_fn)
    return {
        "ts": entry.get("ts") if isinstance(entry.get("ts"), str) else "",
        "ip": _safe_audit_ip(entry.get("ip")),
        "action": action,
        "detail": detail,
        "detail_suppressed": suppressed,
    }
