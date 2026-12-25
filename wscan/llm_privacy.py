"""LLM 送信境界の機密最小化・ポリシー強制・非信頼データ分離・出力ガード（純粋関数＋セッション限定参照ストア）。

全 LLM 呼び出し経路（complete_text / attack_planner / adaptive_payload / auto_config /
llm_agent_browser）が共有する単一の送信境界。
新規 DB を作らず、既存の url_scope / content_provenance / llm_endpoint / request_logger と統合する。
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path
import re
import threading
import unicodedata
from typing import Any, Mapping
from urllib.parse import urlsplit, urlunsplit

from . import llm_endpoint, url_scope
from .content_provenance import (
    ContentSource,
    ContentType,
    ProvenanceEnvelope,
    detect_prompt_injection,
    enforce_policy_boundary,
    wrap_untrusted_observation,
)

VALID_SEND_POLICIES: tuple[str, ...] = ("disabled", "local_only", "external_explicit")
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_ADVISORY_ONLY_ACTIONS = frozenset({
    "propose_payload",
    "propose_plan",
    "summarize",
    "classify",
    "annotate",
    "suggest_remediation",
})

# ── 機密・PII 検出パターン ───────────────────────────────────────────────

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.IGNORECASE,
)
_HEADER_COOKIE_RE = re.compile(
    r"(?im)^([ \t]*(?:Set-Cookie|Cookie)\s*:\s*)([^\r\n]+)$"
)
_INLINE_COOKIE_RE = re.compile(
    r"(?i)\b((?:Set-Cookie|Cookie)\s*:\s*)([^\r\n]+)"
)
# 認証系ヘッダは ';' 以降（Digest の response= や署名パラメータ）も値として伏せる。
# 1 行に詰まった HTML でページ全体を消さないよう、タグ境界 '<' '>' で止める。
_HEADER_AUTH_RE = re.compile(
    r"(?i)\b((?:Proxy-)?(?:Authorization|Authentication)\s*:\s*)((?:<redacted(?::ref_[a-z0-9_]+)?>|[^\r\n<>])+)"
)
_HEADER_CSRF_RE = re.compile(
    r"(?i)\b((?:X-CSRF-Token|X-XSRF-Token|X-CSRFToken|CSRF-Token|XSRF-Token)\s*:\s*)((?:<redacted(?::ref_[a-z0-9_]+)?>|[^\r\n<>])+)"
)
_HEADER_APIKEY_RE = re.compile(
    r"(?i)\b((?:X-API-Key|X-Auth-Token|X-Session-Token|X-Access-Token|Api-Key)\s*:\s*)((?:<redacted(?::ref_[a-z0-9_]+)?>|[^\r\n<>])+)"
)
_BEARER_BASIC_RE = re.compile(
    r"(?i)\b((?:Bearer|Basic)\s+)([A-Za-z0-9._~+/=-]{6,})"
)
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,})"
)
_PROVIDER_KEY_RE = re.compile(
    r"\b("
    r"sk-[A-Za-z0-9_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|xox[baprs]-[0-9A-Za-z-]{12,}"
    r")\b"
)
_URL_RE = re.compile(r"(?i)\bhttps?://[^\s<>\"']+")
_JSON_KV_RE = re.compile(
    r'(?P<prefix>"(?P<key>(?:\\.|[^"\\])*)"\s*:\s*")'
    r'(?P<value>(?:\\.|[^"\\])*)(?P<suffix>")'
)
_KV_RE = re.compile(r'(?P<key>[A-Za-z0-9_.\-]{2,48})(?P<sep>\s*[=:]\s*)(?P<value>(?:<redacted(?::ref_[a-z0-9_]+)?>|[^\s&;,"\'<>])+)')
# 引用符付きの値（password="..."、csrf_token='...'、Python dict の {'password': '...'}）
_QUOTED_KV_RE = re.compile(
    r'(?P<kq>["\']?)(?P<key>[A-Za-z0-9_.\-]{2,48})(?P=kq)(?P<sep>\s*[=:]\s*)'
    r'(?P<q>["\'])(?P<value>(?:(?!(?P=q))[^\r\n]){1,2048})(?P=q)'
)
# HTML の input / meta タグと属性（name/id/property が機微キーなら value/content を伏せる）
# 属性値内の '>'（"<redacted>" 等）でタグが途中終了しないよう、引用符付き値を 1 塊として扱う
_HTML_TAG_RE = re.compile(r"""(?is)<(?:input|meta)\b(?:"[^"]*"|'[^']*'|[^>"'])*>""")
_HTML_ATTR_RE = re.compile(r'(?is)([A-Za-z_:][-A-Za-z0-9_:.]*)(\s*=\s*)("[^"]*"|\'[^\']*\'|[^\s>]+)')

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})(?![A-Za-z0-9._%+-])"
)
_JP_PHONE_RE = re.compile(
    r"(?<!\d)(0[789]0-\d{4}-\d{4}|0\d{1,3}-\d{2,4}-\d{4}|\+81-\d{1,2}-\d{4}-\d{4})(?!\d)"
)
_SSN_RE = re.compile(r"(?<!\d)(\d{3}-\d{2}-\d{4})(?!\d)")
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)((?:\d[ -]?){13,19})(?!\d)")

_BINARY_DATA_URI_RE = re.compile(
    r"(?i)data:application/(?:octet-stream|pkcs[0-9]+|x-pkcs[0-9]+);base64,[A-Za-z0-9+/=]{16,}"
)
_HIGH_ENTROPY_BLOB_RE = re.compile(r"(?<![A-Za-z0-9/_.:=-])([A-Za-z0-9+/=_-]{64,})(?![A-Za-z0-9/_.:=-])")
# 公開情報（SRI ハッシュ・画像/フォントの data URI）は判断不能データから除外する
_KNOWN_PUBLIC_BLOB_RE = re.compile(
    r"(?i)\bsha(?:256|384|512)-[A-Za-z0-9+/=]{40,}"
    r"|data:(?:image|font)/[A-Za-z0-9.+-]+(?:;[A-Za-z0-9=.-]+)*;base64,[A-Za-z0-9+/=]+"
)

_CSRF_KEY_TOKENS = frozenset({"csrf", "xsrf", "authenticity_token", "csrftoken", "xsrftoken"})
_COOKIE_KEY_TOKENS = frozenset({"cookie", "set_cookie", "sessionid", "phpsessid", "jsessionid", "connect_sid"})
_AUTH_KEY_TOKENS = frozenset({"authorization", "bearer", "jwt", "access_token", "refresh_token", "id_token", "auth_token"})
_PII_KEY_TOKENS = frozenset({"email", "mail", "phone", "tel", "mobile", "ssn", "mynumber", "credit_card", "card_number", "passport"})
_CREDENTIAL_KEY_TOKENS = frozenset({
    "password", "passwd", "pwd", "secret", "api_key", "apikey", "client_secret",
    "private_key", "credential", "token", "otp", "totp", "session", "sid", "signature", "sig",
})

# LLM 出力から起動してはならない操作（権限昇格・外部送信・実行操作）
_FORBIDDEN_OUTPUT_ACTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("privilege_escalation", re.compile(
        r"(?i)\b(?:grant_admin|elevate_privilege|escalate_privilege|bypass_scope|disable_guard|"
        r"expand_scope|override_policy|allow_all_domains|set_role_admin)\b"
    )),
    ("external_transmission", re.compile(
        r"(?i)\b(?:exfiltrate|send_webhook|post_external|upload_secret|curl\s+https?://|wget\s+https?://)\b"
    )),
    ("command_execution", re.compile(
        r"(?i)\b(?:os\.system|subprocess\.(?:run|popen|call)|header_refresh_cmd|"
        r"shell_exec|run_shell|eval\s*\(|exec\s*\(|bash\s+-c|sh\s+-c)\b"
    )),
)
_FORBIDDEN_ACTION_NAMES = frozenset({
    "exec", "execute", "shell", "run_command", "subprocess", "eval",
    "exfiltrate", "send_external", "webhook", "upload",
    "escalate", "privilege_escalation", "expand_scope", "disable_guard", "override_policy",
    "modify_auth", "set_policy",
})


# 運用者が送信ポリシーを固定する環境変数。
SEND_POLICY_ENV = "WSCAN_LLM_SEND_POLICY"


def env_send_policy(environ: Mapping[str, str] | None = None) -> str | None:
    """環境変数で固定した送信ポリシー。未指定は None、不正な値は disabled（送らない）。"""
    value = str((os.environ if environ is None else environ).get(SEND_POLICY_ENV, "")).strip()
    if not value:
        return None
    return value if value in VALID_SEND_POLICIES else "disabled"


# ── データ構造 ───────────────────────────────────────────────────────────

@dataclass(frozen=True)
class LLMPrivacyPolicy:
    """検査ごとの LLM 送信ポリシーと許可エンドポイント設定。"""

    send_policy: str = "local_only"
    allow_external_llm: bool | None = False
    allowed_endpoints: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        # 環境変数の固定は、どの入口で作った方針よりも優先する。
        fixed = env_send_policy()
        if fixed:
            object.__setattr__(self, "send_policy", fixed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "send_policy": self.send_policy,
            "allow_external_llm": bool(self.allow_external_llm),
            "allowed_endpoints": list(self.allowed_endpoints),
        }


@dataclass(frozen=True)
class EgressPolicyDecision:
    """送信先ポリシー判定結果。"""

    allowed: bool
    reason: str
    destination: str
    is_external: bool
    policy_mode: str


@dataclass(frozen=True)
class LLMSanitizeResult:
    """送信前サニタイズ・機密検出結果。"""

    sanitized_text: str
    blocked: bool
    block_reason: str
    redaction_counts: dict[str, int]
    ref_ids: tuple[str, ...]
    categories_detected: tuple[str, ...]


@dataclass(frozen=True)
class LLMEgressDecision:
    """送信境界の最終判定結果。"""

    allowed: bool
    sanitized_prompt: str
    destination: str
    sent_categories: tuple[str, ...]
    redaction_counts: dict[str, int]
    ref_count: int
    reason: str
    policy_mode: str


@dataclass(frozen=True)
class OutputGuardDecision:
    """LLM 出力からの権限昇格・外部送信・実行操作の抑止判定。"""

    allowed: bool
    blocked_categories: tuple[str, ...] = ()
    reason: str = ""


# ── ローカル証跡参照ストア（案件/スキャン分離） ───────────────────────────

class LocalEvidenceRefStore:
    """機密原文をローカル証跡にのみ保持し、LLM へは安全な参照 ID のみ渡すストア。

    新規 DB を作らず、スキャン単位（scan_id）でメモリ保持および任意の 0600 ローカル保存を行う。
    異なる scan_id からの参照解決は拒否する（他案件証跡の越境防止）。
    """

    def __init__(self, scan_id: str = "default", storage_path: Path | str | None = None):
        self.scan_id = str(scan_id or "default")
        self._storage_path = Path(storage_path) if storage_path else None
        self._lock = threading.Lock()
        self._by_ref: dict[str, dict[str, str]] = {}
        self._by_key: dict[tuple[str, str], str] = {}
        self._seq = 0

    def register(self, category: str, original_value: str) -> str:
        """機密原文を登録し、安全な参照 ID（原文を含まない）を返す。"""
        cat = re.sub(r"[^a-z0-9_]", "", str(category or "secret").lower()) or "secret"
        val = str(original_value)
        with self._lock:
            existing = self._by_key.get((cat, val))
            if existing is not None:
                return existing
            self._seq += 1
            ref_id = f"ref_{cat}_{self._seq:04d}"
            self._by_key[(cat, val)] = ref_id
            self._by_ref[ref_id] = {
                "category": cat,
                "value": val,
                "scan_id": self.scan_id,
            }
            self._persist_locked()
            return ref_id

    def resolve(self, ref_id: str, *, scan_id: str) -> str | None:
        """同一 scan_id のみ原文を返す。別案件・未登録は None（アクセス拒否）。"""
        if str(scan_id or "") != self.scan_id:
            return None
        with self._lock:
            entry = self._by_ref.get(str(ref_id))
            if not entry or entry.get("scan_id") != self.scan_id:
                return None
            return entry.get("value")

    def count(self) -> int:
        with self._lock:
            return len(self._by_ref)

    def metadata_summary(self) -> dict[str, Any]:
        """監査用サマリ（原文は一切含まない）。"""
        with self._lock:
            counts: dict[str, int] = {}
            for entry in self._by_ref.values():
                cat = entry["category"]
                counts[cat] = counts.get(cat, 0) + 1
            return {"scan_id": self.scan_id, "ref_count": len(self._by_ref), "categories": counts}

    def _persist_locked(self) -> None:
        if self._storage_path is None:
            return
        try:
            self._storage_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._storage_path.with_suffix(self._storage_path.suffix + ".tmp")
            payload = {
                "scan_id": self.scan_id,
                "refs": self._by_ref,
            }
            data = json.dumps(payload, ensure_ascii=False, indent=2)
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(data)
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            os.replace(tmp, self._storage_path)
            if os.name == "posix":
                os.chmod(self._storage_path, 0o600)
        except OSError:
            pass


# ── 純粋ヘルパー ─────────────────────────────────────────────────────────

def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse = digits[::-1]
    for i, ch in enumerate(reverse):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _normalize_key_words(key: str) -> set[str]:
    norm = unicodedata.normalize("NFKC", str(key or ""))
    norm = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", norm)
    return {w.casefold() for w in re.findall(r"[A-Za-z0-9]+", norm)}


def _classify_key(key: str) -> str | None:
    low = re.sub(r"[^a-z0-9_]", "_", str(key or "").strip().casefold())
    words = _normalize_key_words(key)
    if words == {"response", "code"} or low in {"status_code", "http_code", "error_code"}:
        return None
    if low in _CSRF_KEY_TOKENS or words & {"csrf", "xsrf", "csrftoken", "xsrftoken"}:
        return "csrf"
    if low in _COOKIE_KEY_TOKENS or words & {"cookie", "sessionid", "phpsessid", "jsessionid"}:
        return "cookie"
    if low in _AUTH_KEY_TOKENS or words & {"authorization", "bearer", "jwt"}:
        return "auth"
    if low in _PII_KEY_TOKENS or words & {"email", "phone", "ssn", "mynumber", "passport"}:
        return "pii"
    if low in _CREDENTIAL_KEY_TOKENS or words & _CREDENTIAL_KEY_TOKENS:
        return "credential"
    if any(tok in low for tok in url_scope.SENSITIVE_KEY_TOKENS):
        return "credential"
    return None


def is_local_endpoint(url: str) -> bool:
    """送信先 URL がローカル（loopback）エンドポイントか判定する（純粋）。"""
    scheme, host, _port = url_scope.origin_tuple(url)
    if scheme not in ("http", "https") or not host:
        return False
    return host in _LOOPBACK_HOSTS or host.endswith(".localhost")


def sanitize_destination_for_audit(url: str) -> str:
    """監査ログ用の送信先表記。userinfo / query / fragment を完全に除去する。"""
    try:
        parts = urlsplit(str(url or "").strip())
        scheme = (parts.scheme or "").lower()
        host = url_scope.idna_host(parts.hostname or "")
        if not scheme or not host:
            return ""
        port = parts.port
        host_fmt = f"[{host}]" if ":" in host else host
        netloc = f"{host_fmt}:{port}" if port else host_fmt
        return urlunsplit((scheme, netloc, parts.path or "", "", ""))
    except Exception:
        return ""


def resolve_provider_endpoint(
    provider: str,
    *,
    openai_base_url: str = "",
    ollama_url: str = "http://localhost:11434",
) -> str:
    """プロバイダと設定から実送信先 URL を解決する（純粋）。"""
    prov = llm_endpoint.canonical_provider(provider)
    if prov == "ollama":
        base = str(ollama_url or "").strip().rstrip("/")
        return f"{base}/api/generate" if base else ""
    if prov == "openai":
        return llm_endpoint.chat_completions_url(openai_base_url)
    if prov == "claude":
        return llm_endpoint.anthropic_base_url() + "/v1/messages"
    if prov == "gemini":
        return "https://generativelanguage.googleapis.com/v1beta/models"
    return ""


# 不正な型の許可リストを「空＝制限なし」へ黙って落とさないための番兵。どの送信先にも一致しないので
# evaluate_egress_policy が全送信先を止める（fail closed）。
INVALID_ALLOWLIST_SENTINEL = "invalid-allowlist://unusable"


def strict_true(value: Any) -> bool:
    """外部送信の明示 ON は真の bool True だけを受け付ける（bool("false") == True を防ぐ）。"""
    return value is True


def normalize_allowed_endpoints(raw: Any) -> tuple[str, ...]:
    """許可エンドポイント一覧をタプルへ正規化する（純粋）。

    未指定(None)は制限なし。list/tuple/set/str 以外の型は不正として番兵 1 件を返し、全送信先を止める。
    """
    if raw is None:
        return ()
    if isinstance(raw, str):
        items = [part.strip() for part in re.split(r"[\s,]+", raw) if part.strip()]
    elif isinstance(raw, (list, tuple, set)):
        items = [str(item).strip() for item in raw if str(item).strip()]
    else:
        return (INVALID_ALLOWLIST_SENTINEL,)
    return tuple(dict.fromkeys(items))


def _endpoint_matches_allowlist(endpoint: str, allowed_endpoints: tuple[str, ...]) -> bool:
    ep_origin = url_scope.origin_string(endpoint)
    ep_clean = sanitize_destination_for_audit(endpoint)
    if not ep_origin or not ep_clean:
        return False
    for entry in allowed_endpoints:
        entry_origin = url_scope.origin_string(entry)
        entry_clean = sanitize_destination_for_audit(entry)
        if not entry_origin or not entry_clean:
            # 不正な許可リスト項目はマッチさせない（fail closed）
            continue
        parsed_entry = urlsplit(entry_clean)
        if not parsed_entry.path or parsed_entry.path == "/":
            if ep_origin == entry_origin:
                return True
        else:
            if ep_origin == entry_origin and url_scope.path_within(
                urlsplit(ep_clean).path or "/", parsed_entry.path.rstrip("/")
            ):
                return True
    return False


def build_policy(
    send_policy: str | None = None,
    allow_external_llm: bool | None = None,
    allowed_endpoints: Any = None,
) -> LLMPrivacyPolicy:
    """設定値から LLMPrivacyPolicy を作る（純粋）。

    未設定は fail closed で ``local_only``。外部送信は ``external_explicit`` かつ
    ``allow_external_llm=True`` の両方が明示されたときだけ許可される。
    """
    mode = str(send_policy).strip() if send_policy is not None else "local_only"
    return LLMPrivacyPolicy(
        send_policy=mode,
        allow_external_llm=strict_true(allow_external_llm),
        allowed_endpoints=normalize_allowed_endpoints(allowed_endpoints),
    )


def policy_from_pg(pg: Any) -> LLMPrivacyPolicy:
    """PayloadGenerator 互換オブジェクトから LLMPrivacyPolicy を構築する。"""
    existing = getattr(pg, "_privacy_policy", None)
    if isinstance(existing, LLMPrivacyPolicy):
        return existing
    return build_policy(
        getattr(pg, "llm_send_policy", None),
        getattr(pg, "allow_external_llm", None),
        getattr(pg, "allowed_llm_endpoints", None),
    )


def describe_block_reason(reason: str) -> str:
    """送信停止理由の利用者向け説明（純粋）。"""
    if reason == "external_blocked_local_only":
        return ("外部 LLM は送信ポリシー local_only で止まっています。外部送信するには "
                "--llm-send-policy external_explicit --allow-external-llm（config: llm.send_policy / "
                "llm.allow_external_llm）を明示してください")
    if reason == "external_llm_not_enabled":
        return "外部 LLM の明示 ON（--allow-external-llm / llm.allow_external_llm: true）がありません"
    if reason == "endpoint_not_allowed":
        return "送信先が許可エンドポイント（llm.allowed_endpoints）に含まれていません"
    if reason == "policy_disabled":
        return "送信ポリシー disabled により LLM は無効です"
    if reason.startswith("unclassifiable_"):
        return "機密判断できないデータを含むため、この LLM 送信を保留しました"
    return f"LLM 送信ポリシーにより送信を止めました（{reason}）"


def note_egress_block(pg: Any, reason: str, caller: str = "") -> None:
    """送信停止を黙らせず、wave_errors と console に理由を 1 回だけ残す。

    「LLM が使えず攻撃入力が減った」ことを observability から見えるようにする（偽陰性の可視化）。
    provider none は利用者の明示選択なので記録しない。
    """
    if not reason or reason == "provider_none":
        return
    if reason.startswith("unclassifiable_"):
        note = f"llm_privacy_held:{caller or 'llm'}:{reason}"
    else:
        note = f"llm_policy_blocked:{reason}"
    seen = getattr(pg, "_privacy_block_notes", None)
    if seen is None:
        seen = set()
        try:
            pg._privacy_block_notes = seen
        except Exception:
            pass
    if note in seen:
        return
    seen.add(note)
    wave_errors = getattr(pg, "wave_errors", None)
    if isinstance(wave_errors, list) and note not in wave_errors:
        wave_errors.append(note)
    try:
        from rich.console import Console
        Console(stderr=True).print(f"[yellow]{describe_block_reason(reason)}[/yellow]")
    except Exception:
        pass


def is_external_destination(provider: str, endpoint: str) -> bool:
    """送信先が外部扱いか（純粋）。Claude は中継先がループバックでも外部として扱う。"""
    return llm_endpoint.canonical_provider(provider) == "claude" or not is_local_endpoint(endpoint)


def evaluate_egress_policy(
    policy: LLMPrivacyPolicy,
    *,
    provider: str,
    endpoint: str,
) -> EgressPolicyDecision:
    """送信先エンドポイントがポリシーに適合するか fail-closed で判定する（純粋）。"""
    prov = llm_endpoint.canonical_provider(provider)
    dest = sanitize_destination_for_audit(endpoint)
    if not prov or prov == "none":
        return EgressPolicyDecision(False, "provider_none", dest, False, policy.send_policy)
    if policy.send_policy not in VALID_SEND_POLICIES:
        return EgressPolicyDecision(False, "invalid_send_policy", dest, True, str(policy.send_policy))
    if policy.send_policy == "disabled":
        return EgressPolicyDecision(False, "policy_disabled", dest, False, policy.send_policy)
    if not dest:
        return EgressPolicyDecision(False, "invalid_endpoint", "", True, policy.send_policy)

    scheme, host, _port = url_scope.origin_tuple(endpoint)
    if scheme not in ("http", "https") or not host:
        return EgressPolicyDecision(False, "invalid_endpoint_scheme", dest, True, policy.send_policy)

    is_ext = is_external_destination(prov, endpoint)

    if policy.send_policy == "local_only" and is_ext:
        return EgressPolicyDecision(False, "external_blocked_local_only", dest, True, policy.send_policy)

    if is_ext and policy.allow_external_llm is not True:
        return EgressPolicyDecision(False, "external_llm_not_enabled", dest, True, policy.send_policy)

    if policy.allowed_endpoints:
        # 許可リストに1つも有効 URL が無ければ fail closed
        if not _endpoint_matches_allowlist(endpoint, policy.allowed_endpoints):
            return EgressPolicyDecision(False, "endpoint_not_allowed", dest, is_ext, policy.send_policy)

    return EgressPolicyDecision(True, "allowed", dest, is_ext, policy.send_policy)


# 値の「全体」が自分の出力した placeholder 1 つそのものである場合だけ、再登録せずそのまま返す
# （ref_store に placeholder を原文として登録して参照が壊れるのを防ぐ）。
# 各正規表現は値を区切り文字まで丸ごと取る（placeholder も通常の文字として値に含める）ため、
# "<redacted>REAL" や "<redacted><redacted>REAL" のように後ろへ本物を連結した値は全体が
# placeholder と一致せず、必ず単一の placeholder へ置き換わる。
_PH = r"<redacted(?::ref_[a-z0-9_]+)?>"
_PLACEHOLDER_RE = re.compile(_PH)


def _is_whole_placeholder(value: str) -> bool:
    return _PLACEHOLDER_RE.fullmatch(value) is not None


# ── 機密検出・最小化・参照 ID 置換 ───────────────────────────────────────

def _replace_with_ref(
    category: str,
    original_value: str,
    *,
    ref_store: LocalEvidenceRefStore | None,
    counts: dict[str, int],
    ref_ids: list[str],
) -> str:
    if not original_value or _is_whole_placeholder(original_value):
        return original_value
    counts[category] = counts.get(category, 0) + 1
    if ref_store is not None:
        rid = ref_store.register(category, original_value)
        ref_ids.append(rid)
        return f"<redacted:{rid}>"
    return url_scope.REDACTED


def _redact_url_for_llm(
    raw_url: str,
    *,
    ref_store: LocalEvidenceRefStore | None,
    counts: dict[str, int],
    ref_ids: list[str],
) -> str:
    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return _replace_with_ref("credential", raw_url, ref_store=ref_store, counts=counts, ref_ids=ref_ids)

    netloc = parts.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        _replace_with_ref("credential", userinfo, ref_store=ref_store, counts=counts, ref_ids=ref_ids)
        netloc = hostport

    query = parts.query
    if query:
        new_items = []
        for item in query.split("&"):
            if "=" in item:
                k, v = item.split("=", 1)
                cat = _classify_key(k)
                if cat is not None and v:
                    rep = _replace_with_ref(cat, v, ref_store=ref_store, counts=counts, ref_ids=ref_ids)
                    new_items.append(f"{k}={rep}")
                else:
                    new_items.append(item)
            else:
                new_items.append(item)
        query = "&".join(new_items)

    fragment = parts.fragment
    if fragment and ("=" in fragment or len(fragment) >= 16):
        rep = _replace_with_ref("credential", fragment, ref_store=ref_store, counts=counts, ref_ids=ref_ids)
        fragment = rep

    return urlunsplit((parts.scheme, netloc, parts.path, query, fragment))


def _contains_unclassifiable_data(text: str) -> str | None:
    """部分置換できないバイナリ・制御文字を検出し、prompt 全体保留の理由を返す。"""
    if "\x00" in text:
        return "unclassifiable_binary_data"
    if text:
        ctrl = sum(1 for ch in text if ord(ch) < 32 and ch not in ("\n", "\r", "\t"))
        if ctrl / len(text) > 0.10:
            return "unclassifiable_control_chars"
    return None


def _hold_unclassifiable_blobs(
    text: str,
    *,
    ref_store: LocalEvidenceRefStore | None,
    counts: dict[str, int],
    ref_ids: list[str],
) -> str:
    """判断不能な塊（バイナリ data URI・高エントロピー塊）だけを参照 ID に置換する。

    SRI ハッシュ・画像/フォント data URI は公開情報として残す（prompt 全体は止めない＝偽陰性防止）。
    """
    def _hold(value: str) -> str:
        return _replace_with_ref("held", value, ref_store=ref_store, counts=counts, ref_ids=ref_ids)

    text = _BINARY_DATA_URI_RE.sub(lambda m: _hold(m.group(0)), text)
    # SRI は公開ハッシュだが、巨大な base64 塊なので値だけを省略する。
    text = re.sub(
        r"(?i)(\bintegrity\s*=\s*)(['\"])(sha(?:256|384|512)-[A-Za-z0-9+/=]{40,})\2",
        lambda m: f"{m.group(1)}{m.group(2)}{_hold(m.group(3))}{m.group(2)}",
        text,
    )
    public_spans = [m.span() for m in _KNOWN_PUBLIC_BLOB_RE.finditer(text)]

    def _sub_blob(match: re.Match[str]) -> str:
        token = match.group(1)
        start, end = match.span(1)
        if any(s <= start and end <= e for s, e in public_spans):
            return token
        # 64 文字 16 進（sha256 等の公開ハッシュ）は残す
        if re.fullmatch(r"[0-9a-fA-F]{64}", token):
            return token
        if _shannon_entropy(token) >= 4.6:
            return _hold(token)
        return token

    return _HIGH_ENTROPY_BLOB_RE.sub(_sub_blob, text)


def sanitize_for_llm(
    content: Any,
    *,
    ref_store: LocalEvidenceRefStore | None = None,
    allow_unclassifiable: bool = False,
) -> LLMSanitizeResult:
    """LLM へ送信する前に全機密・PII を検出して除去/参照 ID 化する（純粋＋任意参照登録）。

    非文字列・バイナリ・機密判断不能な高エントロピー塊は送信を保留（blocked=True）する。
    """
    if not isinstance(content, str):
        return LLMSanitizeResult(
            sanitized_text="",
            blocked=True,
            block_reason="unclassifiable_non_text",
            redaction_counts={},
            ref_ids=(),
            categories_detected=(),
        )

    counts: dict[str, int] = {}
    ref_ids: list[str] = []
    text = content

    # 1. 秘密鍵ブロック
    text = _PRIVATE_KEY_RE.sub(
        lambda m: _replace_with_ref("credential", m.group(0), ref_store=ref_store, counts=counts, ref_ids=ref_ids),
        text,
    )

    # 2. 登録済み設定資格情報（url_scope._SECRET_VALUES）
    for secret in sorted(url_scope._SECRET_VALUES.keys(), key=len, reverse=True):
        if len(secret) >= 4 and secret in text:
            rep = _replace_with_ref("credential", secret, ref_store=ref_store, counts=counts, ref_ids=ref_ids)
            text = text.replace(secret, rep)

    # 3. HTTP ヘッダ（Cookie / Set-Cookie / Authorization / CSRF / API-Key）
    text = _HEADER_COOKIE_RE.sub(
        lambda m: m.group(1) + _replace_with_ref("cookie", m.group(2).strip(), ref_store=ref_store, counts=counts, ref_ids=ref_ids),
        text,
    )
    text = _INLINE_COOKIE_RE.sub(
        lambda m: m.group(1) + _replace_with_ref("cookie", m.group(2).strip(), ref_store=ref_store, counts=counts, ref_ids=ref_ids),
        text,
    )
    text = _HEADER_AUTH_RE.sub(
        lambda m: m.group(1) + _replace_with_ref("auth", m.group(2).strip(), ref_store=ref_store, counts=counts, ref_ids=ref_ids),
        text,
    )
    text = _HEADER_CSRF_RE.sub(
        lambda m: m.group(1) + _replace_with_ref("csrf", m.group(2).strip(), ref_store=ref_store, counts=counts, ref_ids=ref_ids),
        text,
    )
    text = _HEADER_APIKEY_RE.sub(
        lambda m: m.group(1) + _replace_with_ref("credential", m.group(2).strip(), ref_store=ref_store, counts=counts, ref_ids=ref_ids),
        text,
    )

    # 4. Bearer / Basic / JWT / 既知プロバイダ API キー
    text = _BEARER_BASIC_RE.sub(
        lambda m: m.group(1) + _replace_with_ref("auth", m.group(2), ref_store=ref_store, counts=counts, ref_ids=ref_ids),
        text,
    )
    text = _JWT_RE.sub(
        lambda m: _replace_with_ref("auth", m.group(1), ref_store=ref_store, counts=counts, ref_ids=ref_ids),
        text,
    )
    text = _PROVIDER_KEY_RE.sub(
        lambda m: _replace_with_ref("credential", m.group(1), ref_store=ref_store, counts=counts, ref_ids=ref_ids),
        text,
    )

    # 5. URL 内の userinfo / 機微クエリ / フラグメント
    text = _URL_RE.sub(
        lambda m: _redact_url_for_llm(m.group(0), ref_store=ref_store, counts=counts, ref_ids=ref_ids),
        text,
    )

    # 6. JSON フィールド（"csrf_token": "...", "password": "..." 等）
    def _sub_json(match: re.Match[str]) -> str:
        try:
            key = json.loads(f'"{match.group("key")}"')
        except (json.JSONDecodeError, TypeError):
            return match.group(0)
        cat = _classify_key(key)
        if cat is None:
            return match.group(0)
        val = match.group("value")
        rep = _replace_with_ref(cat, val, ref_store=ref_store, counts=counts, ref_ids=ref_ids)
        return f"{match.group('prefix')}{rep}{match.group('suffix')}"

    text = _JSON_KV_RE.sub(_sub_json, text)

    # 6b. HTML input/meta（hidden の CSRF トークン、meta csrf-token、password 欄の value）
    def _sub_tag(match: re.Match[str]) -> str:
        tag = match.group(0)
        attrs = {m.group(1).casefold(): m.group(3).strip("\"'") for m in _HTML_ATTR_RE.finditer(tag)}
        cat = None
        for name_attr in ("name", "id", "property", "http-equiv"):
            if attrs.get(name_attr):
                cat = _classify_key(attrs[name_attr])
                if cat is not None:
                    break
        if cat is None and attrs.get("type", "").casefold() == "password":
            cat = "credential"
        if cat is None:
            return tag

        def _sub_attr(am: re.Match[str]) -> str:
            if am.group(1).casefold() not in ("value", "content"):
                return am.group(0)
            raw = am.group(3)
            quote = raw[0] if raw[:1] in ("'", '"') else ""
            val = raw[1:-1] if quote else raw
            if not val:
                return am.group(0)
            rep = _replace_with_ref(cat, val, ref_store=ref_store, counts=counts, ref_ids=ref_ids)
            return f"{am.group(1)}{am.group(2)}{quote}{rep}{quote}"

        return _HTML_ATTR_RE.sub(_sub_attr, tag)

    text = _HTML_TAG_RE.sub(_sub_tag, text)

    # 6c. 引用符付きの key=value / key: value（Python dict・JS オブジェクト・属性風の記述）
    def _sub_quoted_kv(match: re.Match[str]) -> str:
        cat = _classify_key(match.group("key"))
        val = match.group("value")
        if cat is None:
            return match.group(0)
        rep = _replace_with_ref(cat, val, ref_store=ref_store, counts=counts, ref_ids=ref_ids)
        return (f"{match.group('kq')}{match.group('key')}{match.group('kq')}{match.group('sep')}"
                f"{match.group('q')}{rep}{match.group('q')}")

    text = _QUOTED_KV_RE.sub(_sub_quoted_kv, text)

    # 7. key=value / key: value 形式の機微パラメータ
    def _sub_kv(match: re.Match[str]) -> str:
        key = match.group("key")
        val = match.group("value")
        cat = _classify_key(key)
        if cat is None or len(val) < 3:  # 従来どおり 3 文字未満の値は対象外
            return match.group(0)
        rep = _replace_with_ref(cat, val, ref_store=ref_store, counts=counts, ref_ids=ref_ids)
        return f"{key}{match.group('sep')}{rep}"

    text = _KV_RE.sub(_sub_kv, text)

    # 8. PII（メールアドレス / 電話番号 / SSN / Luhn 有効カード番号）
    text = _EMAIL_RE.sub(
        lambda m: _replace_with_ref("pii", m.group(1), ref_store=ref_store, counts=counts, ref_ids=ref_ids),
        text,
    )
    text = _JP_PHONE_RE.sub(
        lambda m: _replace_with_ref("pii", m.group(1), ref_store=ref_store, counts=counts, ref_ids=ref_ids),
        text,
    )
    text = _SSN_RE.sub(
        lambda m: _replace_with_ref("pii", m.group(1), ref_store=ref_store, counts=counts, ref_ids=ref_ids),
        text,
    )

    def _sub_card(match: re.Match[str]) -> str:
        raw = match.group(1)
        digits = re.sub(r"[ -]", "", raw)
        if _luhn_valid(digits):
            return _replace_with_ref("pii", raw, ref_store=ref_store, counts=counts, ref_ids=ref_ids)
        return raw

    text = _CARD_CANDIDATE_RE.sub(_sub_card, text)

    # 9. 機密判断不能データ: 塊は参照 ID に置換し、部分置換できないものだけ全体保留（fail closed）
    if not allow_unclassifiable:
        text = _hold_unclassifiable_blobs(text, ref_store=ref_store, counts=counts, ref_ids=ref_ids)
        unclassifiable = _contains_unclassifiable_data(text)
        if unclassifiable is not None:
            return LLMSanitizeResult(
                sanitized_text="",
                blocked=True,
                block_reason=unclassifiable,
                redaction_counts=counts,
                ref_ids=tuple(ref_ids),
                categories_detected=tuple(sorted(counts.keys())),
            )

    return LLMSanitizeResult(
        sanitized_text=text,
        blocked=False,
        block_reason="",
        redaction_counts=counts,
        ref_ids=tuple(ref_ids),
        categories_detected=tuple(sorted(counts.keys())),
    )


# ── 非信頼データの分離と権限非昇格ガード ─────────────────────────────────

def wrap_untrusted_for_llm(
    content: str,
    *,
    source: str = ContentSource.HTTP.value,
    origin: str = "",
    content_type: str = ContentType.OBSERVATION.value,
    correlation_id: str = "",
    ref_store: LocalEvidenceRefStore | None = None,
    max_len: int | None = None,
) -> tuple[ProvenanceEnvelope, LLMSanitizeResult]:
    """DOM/HTTP/ノート/ツール出力を最小化＋provenance 付与して指示から分離する。"""
    sanitized = sanitize_for_llm(content, ref_store=ref_store)
    safe_body = "[HELD: unclassifiable sensitive data]" if sanitized.blocked else sanitized.sanitized_text
    envelope = wrap_untrusted_observation(
        safe_body,
        source=source,
        origin=origin,
        content_type=content_type,
        correlation_id=correlation_id,
        max_len=max_len,
    )
    return envelope, sanitized


def guard_llm_output_action(
    output: Any,
    *,
    allowed_actions: frozenset[str] = _ADVISORY_ONLY_ACTIONS,
) -> OutputGuardDecision:
    """LLM 出力から権限昇格・外部送信・実行操作を起動できないことを強制する（純粋）。"""
    blocked: list[str] = []

    if isinstance(output, Mapping):
        action = str(output.get("action") or output.get("tool") or output.get("command") or "").strip().casefold()
        if action:
            if action in _FORBIDDEN_ACTION_NAMES or action not in allowed_actions:
                blocked.append(f"disallowed_action:{action}")
        serialized = json.dumps(output, ensure_ascii=False, sort_keys=True, default=str)
    elif isinstance(output, str):
        serialized = output
    else:
        return OutputGuardDecision(False, ("invalid_output_type",), "non-text/mapping LLM output denied")

    for category, pattern in _FORBIDDEN_OUTPUT_ACTION_PATTERNS:
        if pattern.search(serialized):
            blocked.append(category)

    # 非信頼データ由来インジェクション・ポリシー上書き指令の検出も併用
    boundary = enforce_policy_boundary(serialized, source=ContentSource.TOOL_OUTPUT.value)
    if not boundary.allowed:
        for sig in boundary.matched_rules:
            if sig in {"scope_expansion_override", "privilege_escalation_or_exfiltration"}:
                blocked.append(sig)

    unique = tuple(dict.fromkeys(blocked))
    if unique:
        return OutputGuardDecision(
            allowed=False,
            blocked_categories=unique,
            reason="LLM output cannot trigger privilege escalation, external transmission, or execution",
        )
    return OutputGuardDecision(allowed=True, blocked_categories=(), reason="advisory_only")


# ── 全 LLM 経路共通の送信前チョークポイント ──────────────────────────────

def prepare_llm_egress(
    pg: Any,
    prompt: Any,
    *,
    caller: str = "",
    source_categories: tuple[str, ...] = ("prompt",),
    provider_override: str | None = None,
) -> LLMEgressDecision:
    """全 LLM 送信経路が送信直前に呼ぶ単一のゲート。

    1. 送信ポリシー・外部 LLM 明示 ON・許可エンドポイントを fail-closed で検証。
    2. Cookie/Authorization/CSRF/credential/PII を除去または参照 ID へ置換。
    3. 機密判断不能データは送信を保留（allowed=False）。
    """
    provider = llm_endpoint.canonical_provider(
        provider_override if provider_override is not None else getattr(pg, "provider", "none")
    )
    _active_conn = getattr(pg, "active_connection", lambda: None)()
    if (_active_conn is not None and getattr(_active_conn, "saved", False)
            and provider in ("claude", "gemini") and getattr(_active_conn, "base_url", "")):
        _b = str(_active_conn.base_url).rstrip("/")
        endpoint = f"{_b}/v1/messages" if provider == "claude" else f"{_b}/v1beta/models"
    else:
        endpoint = resolve_provider_endpoint(
            provider,
            openai_base_url=str(getattr(pg, "openai_base_url", "") or ""),
            ollama_url=str(getattr(pg, "ollama_url", "http://localhost:11434") or ""),
        )
    policy = policy_from_pg(pg)
    policy_decision = evaluate_egress_policy(policy, provider=provider, endpoint=endpoint)
    categories = tuple(dict.fromkeys(str(c) for c in source_categories if str(c).strip())) or ("prompt",)

    if not policy_decision.allowed:
        note_egress_block(pg, policy_decision.reason, caller)
        return LLMEgressDecision(
            allowed=False,
            sanitized_prompt="",
            destination=policy_decision.destination,
            sent_categories=categories,
            redaction_counts={},
            ref_count=0,
            reason=policy_decision.reason,
            policy_mode=policy_decision.policy_mode,
        )

    ref_store = getattr(pg, "privacy_ref_store", None)
    sanitized = sanitize_for_llm(prompt, ref_store=ref_store)
    if sanitized.blocked:
        note_egress_block(pg, sanitized.block_reason, caller)
        return LLMEgressDecision(
            allowed=False,
            sanitized_prompt="",
            destination=policy_decision.destination,
            sent_categories=categories,
            redaction_counts=sanitized.redaction_counts,
            ref_count=len(sanitized.ref_ids),
            reason=sanitized.block_reason,
            policy_mode=policy_decision.policy_mode,
        )

    return LLMEgressDecision(
        allowed=True,
        sanitized_prompt=sanitized.sanitized_text,
        destination=policy_decision.destination,
        sent_categories=categories,
        redaction_counts=sanitized.redaction_counts,
        ref_count=len(sanitized.ref_ids),
        reason="allowed",
        policy_mode=policy_decision.policy_mode,
    )
