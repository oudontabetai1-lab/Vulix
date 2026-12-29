"""
WScan Payload Generator
Generates context-aware payloads using local LLM (Ollama) or cloud APIs
(Claude, OpenAI, Gemini). Falls back to default payloads when LLM is unavailable.
"""
import json
import os
import re
import httpx
from contextlib import asynccontextmanager, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Callable, Optional

from rich.console import Console

from . import llm_gate, output_masks
from .llm_client import complete_text

console = Console()

_active_role: ContextVar[str | None] = ContextVar("pg_active_role", default=None)
# (PayloadGenerator, EffectiveLLM, API キー)。フォールバック候補を試す間だけ、タスク単位で有効。
_active_fallback: ContextVar = ContextVar("wscan_llm_fallback", default=None)
_baseline_completion_status: ContextVar[str] = ContextVar("pg_baseline_completion_status", default="ok")
# LLM-001: 標準掃射で決定論 default を LLM より前に寄せる比率（default:LLM = N:1）。first-hit が
# 強い決定論証拠で止まりやすくしつつ、小さい --max-payloads でも LLM が全滅しないよう交互配置する。
_DETERMINISTIC_RATIO = 2


def baseline_status_requires_resume(status: str) -> bool:
    """一時失敗/空応答/送信境界の拒否・上限は baseline の check を resume 回収対象にする。"""
    return status in {"transient", "empty", "denied", "budget"}


def _order_deterministic_first(defaults: list, llm: list, ratio: int = _DETERMINISTIC_RATIO) -> list:
    """決定論 default を ratio:1 で LLM より前に寄せて交互配置する（純粋）。

    先頭に default を寄せて first-hit が強い決定論証拠で止まりやすくしつつ、LLM を早い位置にも
    残すことで小 cap（--max-payloads<=数個）でも LLM payload が生き残る（LLM-001 の cap 退行回避）。
    """
    out: list = []
    di = li = 0
    while di < len(defaults) or li < len(llm):
        for _ in range(max(1, ratio)):
            if di < len(defaults):
                out.append(defaults[di]); di += 1
        if li < len(llm):
            out.append(llm[li]); li += 1
    return out


def _format_prompt_template(template: str, *, field_name: str, url: str) -> str:
    """Fill only WScan placeholders, leaving payload syntax such as ${IFS} intact."""
    from .content_provenance import ContentSource, ContentType, wrap_untrusted_observation

    clean_field = wrap_untrusted_observation(
        field_name or "",
        source=ContentSource.DOM.value,
        origin=url or "",
        content_type=ContentType.OBSERVATION.value,
    ).format_tagged_block()
    clean_url = wrap_untrusted_observation(
        url or "",
        source=ContentSource.HTTP.value,
        origin=url or "",
        content_type=ContentType.OBSERVATION.value,
    ).format_tagged_block()
    return (
        template
        .replace("{field_name}", clean_field)
        .replace("{url}", clean_url)
    )


@dataclass(frozen=True)
class ActiveCallParams:
    """現在 active な接続の実行時パラメータ一式（保存接続・役割・能力の制約を 1 か所で適用する）。"""

    timeout: float
    max_retries: int
    max_output: int
    tls_verify: bool
    is_saved: bool
    headers_for: Callable[[str], dict[str, str]]
    gemini_url: Callable[[str], str]
    has_credentials: Callable[[str | None], bool]
    slot: Callable[[], Any]
    temperature: Optional[float] = None
    reasoning_effort: Optional[str] = None
    capabilities: dict = None  # type: ignore[assignment]
    conn_id: str = "default"
    conn_revision: int = 0
    conn_fingerprint: str = ""
    role_max_output_set: bool = False
    input_limit: int | None = None
    retry_limits: dict | None = None

    @property
    def client_kwargs(self) -> dict[str, Any]:
        return {"verify": self.tls_verify} if self.is_saved else {}

    def headers_kwargs(self, target_url: str) -> dict[str, Any]:
        hdrs = self.headers_for(target_url)
        return {"headers": hdrs} if hdrs else {}


def resolve_active_call_params(
    pg: Any,
    *,
    timeout: Optional[float] = None,
    default_timeout: Optional[float] = None,
    stream: bool = False,
    retries: Optional[int] = None,
    default_retries: Optional[int] = None,
    max_tokens: int = 500,
    temperature: Optional[float] = None,
    default_temperature: Optional[float] = None,
    model: str = "",
) -> ActiveCallParams:
    """``PayloadGenerator``（またはモック互換オブジェクト）から実行時パラメータを 1 回で解決する。

    - 優先: 呼び出し箇所の明示値 > 役割パラメータ > 既定値。
    - 最大出力: 明示値・役割・接続・確認済み能力の小さい方。
    - 明示した ``timeout`` / ``retries`` は保存接続の上限と小さい方を採る。
    """
    from . import llm_budget, llm_cache

    conn = pg.active_connection() if callable(getattr(pg, "active_connection", None)) else None
    is_saved = bool(conn is not None and getattr(conn, "saved", False) and getattr(pg, "_secret_store", None) is not None)
    snap = getattr(pg, "config_snapshot", None)
    role = pg.current_role() if callable(getattr(pg, "current_role", None)) else ""
    rp = snap.params_for_role(role) if (snap is not None and hasattr(snap, "params_for_role")) else None
    prov = getattr(pg, "provider", "none") or "none"
    eff_model = model or (getattr(pg, f"{prov}_model", "") or "")
    conn_id = conn.id if conn is not None else (pg.active_connection_id() if callable(getattr(pg, "active_connection_id", None)) else "default")
    conn_rev = int(conn.revision) if (conn is not None and getattr(conn, "saved", False)) else 0
    conn_base = conn.base_url if conn is not None else (
        getattr(pg, "openai_base_url", "") if prov == "openai" else (getattr(pg, "ollama_url", "") if prov == "ollama" else "")
    )
    conn_fp = llm_cache.connection_fingerprint(prov, conn_base)
    caps = llm_cache.get_model_capabilities(conn_id, conn_rev, eff_model, fingerprint=conn_fp)

    base_to = timeout if timeout is not None else (
        default_timeout if default_timeout is not None else (
            getattr(pg, "llm_stream_timeout_seconds", 90.0) if stream else getattr(pg, "llm_timeout_seconds", 30.0)
        )
    )
    act_to = getattr(pg, "active_timeout", None)
    eff_to = act_to(base_to, stream=stream, explicit=(timeout is not None)) if callable(act_to) else base_to

    base_ret = retries if retries is not None else (
        default_retries if default_retries is not None else getattr(pg, "llm_max_retries", 2)
    )
    act_ret = getattr(pg, "active_max_retries", None)
    eff_ret = act_ret(base_ret, explicit=(retries is not None)) if callable(act_ret) else base_ret

    act_out = getattr(pg, "active_max_output", None)
    eff_out = act_out(max_tokens) if callable(act_out) else max_tokens
    role_max_out = getattr(rp, "max_output", None)
    if role_max_out is not None:
        eff_out = min(int(eff_out), int(role_max_out))
    cap_max_out = caps.get("max_output_tokens") or {}
    if cap_max_out.get("state") == "supported" and isinstance(cap_max_out.get("value"), int) and cap_max_out["value"] > 0:
        eff_out = min(int(eff_out), int(cap_max_out["value"]))

    role_temp = getattr(rp, "temperature", None)
    eff_temp = temperature if temperature is not None else (role_temp if role_temp is not None else default_temperature)

    role_effort = getattr(rp, "reasoning_effort", None)
    cap_re = (caps.get("reasoning_effort") or {}).get("state", "unknown")
    eff_effort = role_effort if (role_effort and prov == "openai" and cap_re != "unsupported") else None

    act_verify = getattr(pg, "active_tls_verify", None)
    eff_verify = bool(act_verify()) if callable(act_verify) else True

    act_hdrs = getattr(pg, "active_request_headers", None)
    if callable(act_hdrs):
        headers_for = act_hdrs
    else:
        def headers_for(_url: str) -> dict[str, str]:
            if getattr(pg, "provider", "") == "openai" and getattr(pg, "openai_api_key", None):
                return {"Authorization": f"Bearer {pg.openai_api_key}"}
            return {}

    act_gem = getattr(pg, "active_gemini_url", None)
    if callable(act_gem):
        gemini_url = act_gem
    else:
        def gemini_url(m: str) -> str:
            return f"https://generativelanguage.googleapis.com/v1beta/models/{m}:generateContent?key={os.environ.get('GEMINI_API_KEY', '')}"

    act_creds = getattr(pg, "has_active_credentials", None)
    if callable(act_creds):
        has_creds = act_creds
    else:
        def has_creds(p_in: str | None = None) -> bool:
            p = p_in or getattr(pg, "provider", "")
            if p == "openai":
                return bool(getattr(pg, "openai_api_key", None))
            if p == "gemini":
                return bool(os.environ.get("GEMINI_API_KEY"))
            if p == "claude":
                return bool(os.environ.get("ANTHROPIC_API_KEY"))
            return p == "ollama"

    slot_fn = getattr(pg, "connection_slot", None)
    slot = slot_fn if callable(slot_fn) else (lambda: nullcontext())
    role_max_set = bool(
        role_max_out is not None
        or (conn is not None and getattr(conn, "max_output", None) is not None)
        or (cap_max_out.get("state") == "supported" and cap_max_out.get("value"))
    )
    if stream and prov == "gemini" and not role_max_set and llm_budget.budgeted(pg):
        # Gemini の逐次表示経路は出力上限を付けずに送るので、予算があるときは既定値を付ける。
        eff_out, role_max_set = llm_budget.DEFAULT_MAX_OUTPUT_TOKENS, True
    return ActiveCallParams(
        timeout=eff_to, max_retries=eff_ret, max_output=eff_out, tls_verify=eff_verify,
        is_saved=is_saved, headers_for=headers_for, gemini_url=gemini_url,
        has_credentials=has_creds, slot=slot,
        temperature=eff_temp, reasoning_effort=eff_effort, capabilities=caps,
        conn_id=conn_id, conn_revision=conn_rev, conn_fingerprint=conn_fp,
        role_max_output_set=role_max_set,
        input_limit=getattr(conn, "input_limit", None),
        retry_limits=getattr(conn, "retry_limits", None),
    )


def build_payload_generator_from_cfg(
    cfg: Optional[dict],
    *,
    allow_none_provider: bool = True,
    gate_base_on_compat: bool = True,
    saved_llm=None,
    **overrides,
) -> Optional["PayloadGenerator"]:
    """設定辞書（llm_cfg / default_scan_cfg / triage 設定等）から PayloadGenerator を構築する共通ヘルパー。"""
    src = dict(cfg or {})
    config_snapshot = overrides.pop("config_snapshot", None)
    secret_store = overrides.pop("secret_store", None)
    provider = str(
        overrides.pop("provider", src.get("provider", "none")) or "none"
    ).strip() or "none"
    connections = overrides.pop(
        "llm_connections", src.get("llm_connections", src.get("connections"))
    )
    role_connections = overrides.pop("role_connections", src.get("role_connections"))
    llm_fallback = overrides.pop("llm_fallback", src.get("llm_fallback"))
    raw_base = overrides.pop("openai_base_url", src.get("openai_base_url", "") or "")
    eff_base = raw_base if (not gate_base_on_compat or provider == "openai_compatible") else ""
    ollama_model = overrides.pop("ollama_model", src.get("ollama_model", "llama3") or "llama3")
    ollama_url = overrides.pop(
        "ollama_url", src.get("ollama_url", "http://localhost:11434") or "http://localhost:11434"
    )
    openai_model = overrides.pop("openai_model", src.get("openai_model", "gpt-4o-mini") or "gpt-4o-mini")
    gemini_model = overrides.pop("gemini_model", src.get("gemini_model", "gemini-2.0-flash") or "gemini-2.0-flash")
    claude_model = overrides.pop(
        "claude_model", src.get("claude_model", "claude-haiku-4-5-20251001") or "claude-haiku-4-5-20251001"
    )
    role_models = overrides.pop("role_models", src.get("role_models", {}) or {})

    has_role_conns = isinstance(role_connections, dict) and any(
        str(v or "").strip() for v in role_connections.values()
    )
    has_default_conn = isinstance(connections, (list, tuple)) and any(
        isinstance(c, dict) and c.get("id") == "default" and c.get("enabled", True) is not False
        for c in connections
    )
    kwargs = dict(
        provider=provider,
        ollama_model=ollama_model,
        ollama_url=ollama_url,
        openai_model=openai_model,
        gemini_model=gemini_model,
        claude_model=claude_model,
        openai_base_url=eff_base,
        role_models=role_models,
        llm_connections=connections,
        role_connections=role_connections,
        llm_fallback=llm_fallback,
        llm_timeout_seconds=overrides.pop("llm_timeout_seconds", src.get("llm_timeout_seconds", 30.0)),
        llm_send_policy=overrides.pop("llm_send_policy", src.get("llm_send_policy")),
        allow_external_llm=overrides.pop("allow_external_llm", src.get("allow_external_llm")),
        allowed_llm_endpoints=overrides.pop("allowed_llm_endpoints", src.get("allowed_llm_endpoints")),
        config_snapshot=config_snapshot,
        secret_store=secret_store,
        saved_llm=saved_llm,
    )
    kwargs.update(overrides)
    pg = PayloadGenerator(**kwargs)
    # 保存した default が選ばれることがあるので、「LLM なし」は解決した後の provider で決める。
    if (not allow_none_provider and pg.provider == "none" and not has_role_conns
            and not has_default_conn and not pg.config_snapshot.corrupt_blocked):
        return None
    return pg


def agent_fallback_targets(
    cfg: dict, *, provider: str, model: str, ollama_url: str, base_url: str,
    saved_llm=None, with_saved: bool = False, role: str = "agent",
):
    """Agent / Hybrid 偵察の起動前の候補選択に使う ``(EffectiveLLM, API キー)``。

    候補順は ``llm.role_fallbacks.<role>``、無ければ ``llm.fallback_connections``。
    ``with_saved`` なら ``(候補, スナップショット, 保存接続の秘密)`` を返す。
    """
    has_saved_fb = bool(saved_llm is not None and saved_llm.raw)
    if not cfg.get("llm_fallback") and not has_saved_fb:
        return ([], None, None) if with_saved else []
    primary = {
        "id": "agent-primary", "provider": provider, "model": model or "",
        "base_url": ollama_url if provider == "ollama" else base_url,
    }
    # 主接続は下の役割指定で決まる。土台に ``none`` を渡すと、利用者の none 指定と区別できない。
    base_provider = cfg.get("llm_provider") or "ollama"
    pg = PayloadGenerator(
        provider="ollama" if base_provider == "none" else base_provider,
        ollama_url=cfg.get("ollama_url") or "http://localhost:11434",
        openai_base_url=cfg.get("openai_base_url") or "",
        ollama_model=cfg.get("ollama_model") or "llama3",
        openai_model=cfg.get("openai_model") or "gpt-4o-mini",
        claude_model=cfg.get("claude_model") or "claude-haiku-4-5-20251001",
        llm_connections=[*(cfg.get("llm_connections") or []), primary],
        role_connections={role: "agent-primary"},
        llm_fallback=cfg.get("llm_fallback"),
        saved_llm=saved_llm,
    )
    targets = pg.fallback_targets(role)
    return (targets, pg.config_snapshot, pg._secret_store) if with_saved else targets


class PayloadGenerator:
    """Generates test payloads using LLM or falls back to defaults."""

    def __init__(
        self,
        provider: str = "ollama",
        ollama_model: str = "llama3",
        ollama_url: str = "http://localhost:11434",
        openai_model: str = "gpt-4o-mini",
        gemini_model: str = "gemini-2.0-flash",
        claude_model: str = "claude-haiku-4-5-20251001",
        default_payloads: Optional[dict] = None,
        prompt_templates: Optional[dict] = None,
        role_models: Optional[dict] = None,
        enable_web_browsing: bool = False,
        openai_base_url: str = "",
        llm_timeout_seconds: float = 30.0,
        llm_max_retries: int = 2,
        llm_stream_timeout_seconds: float = 90.0,
        llm_send_policy: Optional[str] = None,
        allow_external_llm: Optional[bool] = None,
        allowed_llm_endpoints: Optional[list[str] | tuple[str, ...]] = None,
        scan_id: str = "",
        privacy_ref_store=None,
        llm_connections: Optional[list] = None,
        role_connections: Optional[dict] = None,
        llm_fallback: Optional[dict] = None,
        config_snapshot=None,
        secret_store=None,
        saved_llm=None,
    ):
        from . import llm_endpoint, llm_privacy, llm_profiles
        # 接続プロファイルと役割別割当を不変スナップショットへ解決する（秘密値は保持しない）。
        snapshot_args = dict(
            provider=provider,
            ollama_url=ollama_url,
            openai_base_url=openai_base_url,
            ollama_model=ollama_model,
            openai_model=openai_model,
            gemini_model=gemini_model,
            claude_model=claude_model,
            role_models=role_models,
            connections=llm_connections,
            role_connections=role_connections,
            fallback=llm_fallback,
        )
        if config_snapshot is None and saved_llm is None:
            config_snapshot = llm_profiles.build_config_snapshot(**snapshot_args)
        elif config_snapshot is None:
            # 保存接続はここ 1 か所で、保存が無いときと同じ土台へ足す。
            config_snapshot = llm_profiles.attach_saved_connections(saved_llm, **snapshot_args)
            if any(c.saved for c in config_snapshot.connections):
                from . import llm_settings
                secret_store = llm_gate.RuntimeSecretStore.snapshot_from_saved(
                    llm_settings.load_saved_llm(saved_llm.raw).connections)
        self.config_snapshot = config_snapshot
        self._secret_store = secret_store
        # 接続の実効 URL（環境変数で決まる分も含む）は、ここで初めて揃う。
        output_masks.add_urls(output_masks.config_urls(
            llm_base_urls=[c.base_url for c in self.config_snapshot.connections]))
        # 候補尽き（pause/stop）の通知先。engine が配線する。
        self.on_llm_exhausted_hook = None
        self._llm_fallback_notes: set[str] = set()
        self._has_multi_connections: bool = self.config_snapshot.has_multi_connections()
        # OpenAI 互換プロファイルごとの API キーを構築時にスナップショットする（env は書き換えない）。
        # ConfigSnapshot 自体にはキー値を入れない。
        self._connection_api_keys: dict[str, Optional[str]] = {
            c.id: llm_profiles.resolve_connection_api_key(c)
            for c in self.config_snapshot.connections
            if c.enabled and c.provider == "openai"
        }
        _default_conn = self.config_snapshot.get_connection(
            self.config_snapshot.default_connection_id
        )
        # このインスタンスが使うベース URL を **構築時にスナップショット** する。
        # グローバル env を呼び出し時に読み直すと、長時間 serve プロセスで別スキャン/
        # リクエストが env を書き換えた際に、進行中スキャンの後続 LLM 呼び出しが
        # 別エンドポイントへ化ける。以降の OpenAI 呼び出しは self.openai_base_url を
        # 明示的に渡し、env に依存しない（元プロバイダ名で公式/互換を判定）。
        self._openai_base_url = (
            _default_conn.base_url
            if _default_conn is not None and _default_conn.provider == "openai"
            else llm_endpoint.resolve_instance_base(provider, openai_base_url)
        )
        # API キーも provider の意図でスナップショットする（公式 openai は
        # OPENAI_API_KEY のみ。互換キーを公式へ流用しない）。self.provider は正規化で
        # 公式/互換の区別が消えるため、正規化前の provider で解決しておく。
        self._openai_api_key = (
            self._connection_api_keys.get(_default_conn.id)
            if _default_conn is not None and _default_conn.provider == "openai"
            else llm_endpoint.resolve_api_key(provider, self._openai_base_url)
        )
        # ``openai_compatible``（tsuzumi2 等の外部 OpenAI 互換）は内部的には
        # ``openai`` と同じ経路で処理する。
        self._provider = (
            _default_conn.provider
            if _default_conn is not None
            else llm_endpoint.canonical_provider(provider)
        )
        self._ollama_model = (
            _default_conn.model
            if _default_conn is not None and _default_conn.provider == "ollama" and _default_conn.model
            else ollama_model
        )
        self._ollama_url = (
            _default_conn.base_url
            if _default_conn is not None and _default_conn.provider == "ollama"
            else ollama_url
        )
        self._openai_model = (
            _default_conn.model
            if _default_conn is not None and _default_conn.provider == "openai" and _default_conn.model
            else openai_model
        )
        self._gemini_model = (
            _default_conn.model
            if _default_conn is not None and _default_conn.provider == "gemini" and _default_conn.model
            else gemini_model
        )
        self._claude_model = (
            _default_conn.model
            if _default_conn is not None and _default_conn.provider == "claude" and _default_conn.model
            else claude_model
        )
        self.llm_max_retries = max(0, int(llm_max_retries))
        # one-shot / streaming の1回上限。不正値（0/負/NaN/inf・serve API 等 argparse を通らない
        # 経路の null/非数値）は既定へ安全に倒す（呼び出し側の eager float() で scan 開始前に落ちない
        # よう、正規化はここに集約する）。既定は従来のハードコード値を維持（回帰なし）。
        import math as _math

        def _norm_timeout(value, default: float) -> float:
            try:
                v = float(value)
            except (TypeError, ValueError):
                return default
            return v if (_math.isfinite(v) and v > 0) else default

        self.llm_timeout_seconds = _norm_timeout(llm_timeout_seconds, 30.0)
        self.llm_stream_timeout_seconds = _norm_timeout(llm_stream_timeout_seconds, 90.0)
        self.default_payloads = default_payloads or {}
        self.prompt_templates = prompt_templates or {}
        self.role_models = dict(self.config_snapshot.role_models)
        self.enable_web_browsing = enable_web_browsing
        self._clients = llm_gate.ClientRegistry()  # SDK クライアント
        self._llm_available: Optional[bool] = None
        # 鍵単位の恒久不達（モデル固有 4xx 等）。provider 全体の不達は
        # _provider_llm_unavailable / _llm_available で表す。
        self._provider_llm_unavailable: bool = False
        self._llm_unavailable_keys: set = set()
        self._connection_available: dict[tuple[str, str, str], bool] = {}
        self.llm_send_policy = llm_send_policy
        self.allow_external_llm = allow_external_llm
        self.allowed_llm_endpoints = llm_privacy.normalize_allowed_endpoints(allowed_llm_endpoints)
        self.scan_id = str(scan_id or "")
        self.privacy_ref_store = (
            privacy_ref_store
            if privacy_ref_store is not None
            else llm_privacy.LocalEvidenceRefStore(scan_id=self.scan_id or "default")
        )

    def _fallback_override(self):
        """試行中のフォールバック接続 ``(EffectiveLLM, API キー)``。無ければ None。"""
        current = _active_fallback.get()
        return (current[1], current[2]) if current and current[0] is self else None

    @contextmanager
    def use_connection(self, target):
        """``fallback_targets`` の 1 件を現在のタスクだけに適用する。None は主接続へ戻す。"""
        token = _active_fallback.set(None if target is None else (self, *target))
        try:
            yield
        finally:
            _active_fallback.reset(token)

    def fallback_targets(self, role: str | None = None) -> list:
        """役割の候補 ``(EffectiveLLM, API キー)`` を返す。主接続が none なら切り替えない。

        ``api_key_env`` を持たない OpenAI 互換の候補には、``default`` 接続と (宛先の origin, キー) が
        同じ場合だけ既定キーを渡す。役割の主接続が何であっても、環境変数の既定キーを別の宛先へ送らない。
        """
        from . import url_scope

        role = self.current_role() if role is None else role
        with self.use_connection(None), self.use_role(role):
            if self.provider == "none":
                return []
        default = self.config_snapshot.get_connection(self.config_snapshot.default_connection_id)
        default_pair = (
            (url_scope.origin_string(default.base_url), self._connection_api_keys.get(default.id))
            if default is not None and default.provider == "openai" else None
        )
        targets = []
        for eff in self.config_snapshot.fallback_targets(role):
            key = None
            if eff.provider == "openai":
                conn = self.config_snapshot.get_connection(eff.connection_id)
                if conn is not None and conn.saved:
                    targets.append((eff, None))
                    continue
                key = self._connection_api_keys.get(eff.connection_id)
                if (
                    key and not conn.explicit_api_key_env
                    and (url_scope.origin_string(eff.base_url), key) != default_pair
                ):
                    console.print(
                        f"[yellow]LLM fallback '{eff.connection_id}': 既定の API キーは default 接続の"
                        f"宛先にだけ送ります。接続に api_key_env を指定してください[/yellow]"
                    )
                    key = None
            targets.append((eff, key))
        return targets

    def active_connection_id(self) -> str:
        """現在の試行先の接続 ID（監査ログ用）。"""
        override = self._fallback_override()
        return override[0].connection_id if override else self.resolve_role().connection_id

    @property
    def key_env_scope(self) -> str:
        """同じ URL・モデルでも API キーが違う接続を、可用性の鍵で区別するための接尾辞。"""
        eff = self._active_role_override()
        if eff is None or eff.provider != "openai":
            return ""
        conn = self.config_snapshot.get_connection(eff.connection_id)
        return f"|{conn.api_key_env}" if conn and conn.explicit_api_key_env else ""

    async def report_llm_exhausted(self, reason: str) -> None:
        """主接続と候補がすべて使えなかったことを通知する（一時停止中はここで待たされる）。"""
        if self.on_llm_exhausted_hook is None:
            return
        if self.config_snapshot.on_llm_exhausted == "continue":
            return
        await self.on_llm_exhausted_hook(
            self.config_snapshot.on_llm_exhausted, self.current_role(), reason
        )

    def _active_role_override(self):
        """現在の接続上書き（フォールバック候補・無効化役割・エラー役割・role_connections）を返す。"""
        override = self._fallback_override()
        if override is not None:
            return override[0]
        role = _active_role.get()
        if role and (
            self.config_snapshot.is_role_disabled(role)
            or self.config_snapshot.role_error(role)
            or self.config_snapshot.has_role_override(role)
        ):
            return self.config_snapshot.resolve_role(role)
        return None

    def resolve_role(self, role: str | None = None):
        """指定役割（省略時は現在の active role）の実効 LLM 接続を返す。"""
        override = self._fallback_override()
        if override is not None:
            return override[0]
        return self.config_snapshot.resolve_role(
            role if role is not None else self.current_role()
        )

    @property
    def provider(self) -> str:
        eff = self._active_role_override()
        return eff.provider if eff is not None else self._provider

    @provider.setter
    def provider(self, value: str) -> None:
        self._provider = value

    @property
    def openai_base_url(self) -> str:
        eff = self._active_role_override()
        if eff is not None and eff.provider == "openai":
            return eff.base_url
        return self._openai_base_url

    @openai_base_url.setter
    def openai_base_url(self, value: str) -> None:
        self._openai_base_url = value

    @property
    def ollama_url(self) -> str:
        eff = self._active_role_override()
        if eff is not None and eff.provider == "ollama":
            return eff.base_url
        return self._ollama_url

    @ollama_url.setter
    def ollama_url(self, value: str) -> None:
        self._ollama_url = value

    @property
    def openai_api_key(self) -> Optional[str]:
        override = self._fallback_override()
        if override is not None:
            return override[1]
        eff = self._active_role_override()
        if eff is not None and eff.provider == "openai":
            return self._connection_api_keys.get(eff.connection_id)
        return self._openai_api_key

    @openai_api_key.setter
    def openai_api_key(self, value: Optional[str]) -> None:
        self._openai_api_key = value

    @property
    def claude_model(self) -> str:
        eff = self._active_role_override()
        if eff is not None and eff.model:
            return eff.model
        role = _active_role.get()
        if role:
            model = self.role_models.get(role) or self.role_models.get("default")
            if model:
                return model
        return self._claude_model

    @property
    def openai_model(self) -> str:
        eff = self._active_role_override()
        if eff is not None and eff.model:
            return eff.model
        role = _active_role.get()
        if role:
            model = self.role_models.get(role) or self.role_models.get("default")
            if model:
                return model
        return self._openai_model

    @property
    def gemini_model(self) -> str:
        eff = self._active_role_override()
        if eff is not None and eff.model:
            return eff.model
        role = _active_role.get()
        if role:
            model = self.role_models.get(role) or self.role_models.get("default")
            if model:
                return model
        return self._gemini_model

    @property
    def ollama_model(self) -> str:
        eff = self._active_role_override()
        if eff is not None and eff.model:
            return eff.model
        role = _active_role.get()
        if role:
            model = self.role_models.get(role) or self.role_models.get("default")
            if model:
                return model
        return self._ollama_model

    def get_model(self, role: str = "payload") -> str:
        """Return the configured model for a role, falling back to the provider default."""
        override = self._fallback_override()
        if override is not None:
            return override[0].model
        if self.config_snapshot.is_role_disabled(role) or self.config_snapshot.role_error(role):
            return ""
        if self.config_snapshot.has_role_override(role):
            return self.config_snapshot.resolve_role(role).model
        snap_models = dict(self.config_snapshot.role_models)
        role_model = self.role_models.get(role) or snap_models.get(role) or self.role_models.get("default") or snap_models.get("default")
        if role_model:
            return role_model
        if self._provider == "claude":
            return self._claude_model
        if self._provider == "openai":
            return self._openai_model
        if self._provider == "gemini":
            return self._gemini_model
        if self._provider == "ollama":
            return self._ollama_model
        return ""

    def role_model_summary(self) -> dict:
        roles = ["planner", "payload", "adaptive", "triage", "report"]
        return {role: self.get_model(role) for role in roles if self.get_model(role)}

    def current_role(self) -> str:
        """現在 active な role（use_role コンテキスト内）を返す。LLM 呼び出しログ記録用。既定は空文字。"""
        return _active_role.get() or ""

    def active_connection(self):
        return self.config_snapshot.get_connection(self.active_connection_id())

    def active_spec(self, provider: str | None = None):
        conn = self.active_connection()
        if conn is not None and conn.saved and self._secret_store is not None:
            if provider is None or conn.provider == provider:
                return llm_gate.spec_for_saved(conn, self._secret_store)
        return None

    def active_tls_verify(self) -> bool:
        conn = self.active_connection()
        return bool(conn.tls_verify) if (conn is not None and conn.saved) else True

    def active_timeout(self, default: float, *, stream: bool = False, explicit: bool = False) -> float:
        conn = self.active_connection()
        if conn is not None and conn.saved and conn.timeout is not None:
            return min(float(default), float(conn.timeout)) if (stream or explicit) else float(conn.timeout)
        return float(default)

    def active_max_retries(self, default: int, *, explicit: bool = False) -> int:
        conn = self.active_connection()
        if conn is not None and conn.saved and conn.max_retries is not None:
            return min(max(0, int(default)), max(0, int(conn.max_retries))) if explicit else max(0, int(conn.max_retries))
        return max(0, int(default))

    def active_max_output(self, requested: int) -> int:
        conn = self.active_connection()
        if conn is not None and conn.saved and conn.max_output is not None:
            return min(int(requested), int(conn.max_output))
        return int(requested)

    def active_concurrency(self) -> Optional[int]:
        conn = self.active_connection()
        if conn is not None and conn.saved and conn.concurrency is not None:
            return max(1, int(conn.concurrency))
        return None

    @asynccontextmanager
    async def connection_slot(self):
        limit = self.active_concurrency()
        if limit is None:
            yield
            return
        conn = self.active_connection()
        async with llm_gate.connection_semaphore(conn.id, conn.revision, limit):
            yield

    def active_request_headers(self, target_url: str) -> dict[str, str]:
        conn = self.active_connection()
        if conn is not None and conn.saved and self._secret_store is not None:
            return self._secret_store.auth_headers_for(conn.id, conn.revision, target_url)
        if self.provider == "openai" and self.openai_api_key:
            return {"Authorization": f"Bearer {self.openai_api_key}"}
        return {}

    def has_active_credentials(self, provider: str | None = None) -> bool:
        prov = provider or self.provider
        conn = self.active_connection()
        if conn is not None and conn.saved:
            if conn.auth_type == "none":
                return True
            return bool(self._secret_store and self._secret_store.get_secrets(conn.id, conn.revision))
        if prov == "claude":
            return bool(os.environ.get("ANTHROPIC_API_KEY"))
        if prov == "openai":
            return bool(self.openai_api_key)
        if prov == "gemini":
            return bool(os.environ.get("GEMINI_API_KEY"))
        return prov == "ollama"

    def active_gemini_url(self, model: str) -> str:
        conn = self.active_connection()
        if conn is not None and conn.saved:
            return f"{conn.base_url.rstrip('/')}/v1beta/models/{model}:generateContent"
        return f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={os.environ.get('GEMINI_API_KEY', '')}"

    @contextmanager
    def secret_scope(self):
        """スキャン全体の間だけ保存接続の秘密を ``output_masks`` に登録し、終了時に必ず消去する。"""
        if self._secret_store is None:
            yield
            return
        with self._secret_store:
            yield

    @contextmanager
    def use_role(self, role: str):
        """Expose a role-specific connection and model in the current task context."""
        if (self._provider == "none" and not self.config_snapshot.has_role_override(role)
                and not self.config_snapshot.is_role_disabled(role)
                and not self.config_snapshot.role_error(role)):
            yield
            return
        token = _active_role.set(role)
        try:
            yield
        finally:
            _active_role.reset(token)

    # ------------------------------------------------------------------
    # Client / availability helpers
    # ------------------------------------------------------------------

    def _anthropic_sdk_client(self, kind: str):
        """接続と revision に固定した SDK クライアント。鍵や宛先が変われば作り直す。"""
        conn = self.active_connection()
        is_saved = bool(conn is not None and conn.saved and self._secret_store is not None)
        if is_saved:
            if not self.has_active_credentials("claude"):
                return None
            api_key = ""
        else:
            api_key = os.environ.get("ANTHROPIC_API_KEY")
            if not api_key:
                return None
        try:
            import anthropic
        except ImportError:
            return None
        spec = llm_gate.spec_for_pg(self, provider="claude")

        def _make():
            # SDK の既定はリダイレクトを追うので切る。retry は呼び出し側のループだけにする。
            # 宛先は spec と同じ値を渡す（SDK に env を読み直させない）。
            client_kw = {"follow_redirects": False, "verify": spec.tls_verify}
            extra = {"auth_token": ""} if is_saved else {}
            if spec.timeout is not None:
                extra["timeout"] = float(spec.timeout)
            if kind == "async":
                client = anthropic.AsyncAnthropic(
                    api_key=api_key, base_url=spec.base_url, max_retries=0,
                    http_client=llm_gate.async_client(
                        getattr(anthropic, "DefaultAsyncHttpxClient", httpx.AsyncClient), **client_kw),
                    **extra,
                )
            else:
                client = anthropic.Anthropic(
                    api_key=api_key, base_url=spec.base_url, max_retries=0,
                    http_client=llm_gate.sync_client(
                        getattr(anthropic, "DefaultHttpxClient", httpx.Client), **client_kw),
                    **extra,
                )
            if is_saved:
                llm_gate.isolate_saved_sdk_client(
                    client, "claude", spec, self._secret_store,
                    max_retries_limit=conn.max_retries,
                )
            return client

        try:
            return self._clients.get(spec, kind, _make)
        except llm_gate.LLMDenied as exc:  # 検査できないクライアント型。使えないものとして扱う
            llm_gate.note(self, f"llm_denied:{exc.reason}")
            return None

    def _get_anthropic_client(self):
        return self._anthropic_sdk_client("sync")

    def _get_async_anthropic_client(self):
        """deadline 付き呼び出し用の AsyncAnthropic（キャッシュ）。

        sync client を executor で回すと wait_for でスレッドを止められず、SDK の read timeout は
        チャンク間隔にしか効かないため overall deadline にならない。async client なら wait_for の
        cancel で HTTP リクエストごと打ち切れる。
        """
        return self._anthropic_sdk_client("async")

    async def aclose(self) -> None:
        """キャッシュした SDK クライアントの接続プールを閉じる（スキャン終了時・冪等）。"""
        await self._clients.aclose()

    async def _check_llm_available(self) -> bool:
        """主接続かフォールバック候補のどれかが使えるか。全滅なら候補尽きを通知する。"""
        if await self._check_connection_available():
            return True
        if self.provider == "none":
            return False
        for target in self.fallback_targets():
            with self.use_connection(target):
                if await self._check_connection_available():
                    return True
        await self.report_llm_exhausted("unavailable")
        return False

    def is_probe_failed(self) -> bool:
        """現在の接続が事前確認（鍵の有無・送信ポリシー・Ollama 到達）で使えないと判明済みか。"""
        if not self._has_multi_connections:
            return False
        return self._connection_available.get(self._connection_cache_key()) is False

    def _connection_cache_key(self) -> tuple[str, str, str]:
        prov = self.provider
        base = (
            self.openai_base_url
            if prov == "openai"
            else (self.ollama_url if prov == "ollama" else "")
        )
        return (prov, base, self.active_connection_id())

    def _note_role_unavailable(self) -> str:
        """現在の役割が使えない構成理由（corrupt/disabled/role_error）を note し種別を返す。"""
        if getattr(self.config_snapshot, "corrupt_blocked", False):
            reason = (self.config_snapshot.unusable_reasons or ("settings_corrupt",))[0]
            llm_gate.note(self, f"llm_corrupt_settings:{reason}")
            console.print(f"[yellow]{reason}[/yellow]")
            return "corrupt"
        role = self.current_role()
        if role and self.config_snapshot.is_role_disabled(role):
            llm_gate.note(self, f"llm_role_disabled:{role}")
            return "disabled"
        if role and (rerr := self.config_snapshot.role_error(role)):
            llm_gate.note(self, rerr)
            return "role_error"
        return ""

    async def _check_connection_available(self) -> bool:
        # 破損退避と役割の指定ミスは役割ごとの判定。接続単位のキャッシュより先に見て、
        # キャッシュにも残さない（使える役割の結果で通さず、他の役割も落とさない）。
        if self._note_role_unavailable():
            return False
        prov = self.provider
        conn_key = self._connection_cache_key()
        if self._has_multi_connections:
            if conn_key in self._connection_available:
                return self._connection_available[conn_key]
        elif self._llm_available is not None:
            return self._llm_available

        def _store(val: bool) -> bool:
            if self._has_multi_connections:
                self._connection_available[conn_key] = val
            else:
                self._llm_available = val
            return val

        if prov == "none":
            return _store(False)
        conn = self.active_connection()
        is_saved = bool(conn is not None and conn.saved and self._secret_store is not None)
        if is_saved:
            spec = llm_gate.spec_for_saved(conn, self._secret_store)
            inf_op = llm_gate.INFERENCE.get(prov, "")
            if spec.allowed_ops is not None and inf_op and inf_op not in spec.allowed_ops:
                llm_gate.note(self, "llm_denied:operation_not_allowed")
                return _store(False)
        from . import llm_privacy
        # 判定するのは推論の宛先。ollama の /api/tags は送る直前に境界が別に確かめる。
        if is_saved and prov in ("claude", "gemini") and conn.base_url:
            endpoint = f"{conn.base_url.rstrip('/')}/v1/messages" if prov == "claude" else f"{conn.base_url.rstrip('/')}/v1beta/models"
        else:
            endpoint = llm_privacy.resolve_provider_endpoint(
                prov, openai_base_url=self.openai_base_url, ollama_url=self.ollama_url)
        decision = llm_privacy.evaluate_egress_policy(
            llm_privacy.policy_from_pg(self),
            provider=prov,
            endpoint=endpoint,
        )
        if not decision.allowed:
            # 送信ポリシーで止めた理由を wave_errors / console に残す（黙って既定 payload に落とさない）
            llm_privacy.note_egress_block(self, decision.reason, "payload_gen")
            return _store(False)
        if prov == "claude":
            return _store(self._get_anthropic_client() is not None)
        if prov == "openai":
            ok = self.has_active_credentials("openai")
            if not ok:
                console.print(
                    "[yellow]LLM API key not set (WSCAN_LLM_API_KEY / OPENAI_API_KEY), "
                    "using default payloads[/yellow]"
                )
            return _store(ok)
        if prov == "gemini":
            ok = self.has_active_credentials("gemini")
            if not ok:
                console.print("[yellow]GEMINI_API_KEY not set, using default payloads[/yellow]")
            return _store(ok)
        # Check Ollama
        if is_saved and spec.allowed_ops is not None and "GET /api/tags" not in spec.allowed_ops:
            return _store(True)
        try:
            tags_url = f"{self.ollama_url.rstrip('/')}/api/tags"
            tags_hdrs = self.active_request_headers(tags_url) if is_saved else {}
            tags_to = min(3.0, self.active_timeout(3.0, explicit=True))
            with llm_gate.bind_pg(self, purpose="availability", operation="GET /api/tags",
                                  provider="ollama"):
                async with llm_gate.async_client(
                    timeout=tags_to, **({"verify": self.active_tls_verify()} if is_saved else {})
                ) as client:
                    resp = await client.get(tags_url, **({"headers": tags_hdrs} if tags_hdrs else {}))
                    ok = resp.status_code == 200
        except llm_gate.LLMDenied as exc:
            # 許可先が推論のパスだけなら一覧は送れないので、確認を省いて推論へ進む。
            ok = exc.reason == "endpoint_not_allowed"
        except Exception:
            ok = False
        if not ok:
            console.print("[yellow]LLM not available, using default payloads[/yellow]")
        return _store(ok)

    def mark_llm_unavailable(self, status: str, caller: str = "", key=None) -> None:
        """恒久失敗で LLM 可用性を scan 内で一度だけ倒す。

        ``complete_text`` と自前 streaming 経路（planner/mutate）の共通の帰結先。
        ``unavailable``（provider none・キー/クライアント不在・不達ホスト）は
        単一接続構成では provider 全体を倒し、複数接続構成かつ鍵付きでは該当接続
        ``(provider, base URL, "*")`` のみを倒す（他接続の役割は生かす）。
        ``permanent``（モデル固有 4xx 等）は鍵 ``(provider, base URL, model)`` 単位で
        倒す — 別接続・別モデルを使う他 role の LLM は生かす（偽陰性防止）。
        """
        if key is None or (status == "unavailable" and not self._has_multi_connections):
            # provider 全体の恒久不備。
            if self._provider_llm_unavailable:
                return
            self._provider_llm_unavailable = True
            self._llm_available = False
            console.print(
                f"[yellow]LLM unavailable ({status}) — using default payloads / "
                f"heuristic fallbacks for the rest of this scan[/yellow]"
            )
            # 観測性：恒久不達を 1 行だけ残す（observability_summary の by_category に出る）。
            wave_errors = getattr(self, "wave_errors", None)
            if wave_errors is not None:
                note = f"llm_unavailable:{status}"
                if note not in wave_errors:
                    wave_errors.append(note)
            return
        # 複数接続時の unavailable は接続単位 (provider, base, "*")、permanent は鍵単位。
        eff_key = (
            (key[0], key[1], "*")
            if status == "unavailable" and isinstance(key, tuple) and len(key) >= 2
            else key
        )
        if eff_key in self._llm_unavailable_keys:
            return
        self._llm_unavailable_keys.add(eff_key)
        model = eff_key[2] if isinstance(eff_key, tuple) and len(eff_key) > 2 else ""
        console.print(
            f"[yellow]LLM model unavailable ({status}: {model}) — role falls back to "
            f"default payloads; other roles keep their models[/yellow]"
        )
        # 観測性：鍵ごとに 1 行（category は llm_unavailable のまま集計される）。
        wave_errors = getattr(self, "wave_errors", None)
        if wave_errors is not None:
            note = f"llm_unavailable:{status}:{model}"
            if note not in wave_errors:
                wave_errors.append(note)

    def is_llm_unavailable(self, key=None) -> bool:
        """指定鍵（省略時は provider 全体）の恒久不達を判定する。

        ``_check_llm_available``（config probe の provider 全体 gate）と併用され、
        ``complete_text`` 入口と streaming 経路（planner/mutate）の鍵チェックから
        呼ばれる。provider 全体の不達は全鍵で True。
        """
        if self._provider_llm_unavailable or self._llm_available is False:
            return True
        if key is None:
            return False
        if key in self._llm_unavailable_keys:
            return True
        if isinstance(key, tuple) and len(key) >= 2:
            return (key[0], key[1], "*") in self._llm_unavailable_keys
        return False

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _extract_json_list(self, text: str) -> Optional[list[str]]:
        """Extract a JSON array of strings from LLM response text (頑健版)。

        素朴な非貪欲 regex は配列内 `]`／前置き／コードフェンス／`<think>` で途中終了し、
        良質 payload を取りこぼしていた。フォールバック連鎖の純粋関数へ委譲する。
        壊れたら None＝呼び出し側は既定 payload へ安全側フォールバック。
        """
        from .llm_output_parser import extract_json_array_of_strings
        return extract_json_array_of_strings(text)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def generate(
        self,
        check_type: str,
        field_name: str,
        url: str,
        custom_payloads: Optional[list[str]] = None,
        attempt_history: Optional[list] = None,
        learning_summary_provider: "Optional[Callable[[], Optional[str]]]" = None,
        return_status: bool = False,
    ) -> list[str] | tuple[list[str], str]:
        """
        Generate payloads for a specific check type and field.

        Priority:
        1. Custom payloads (if provided)
        2. LLM-generated payloads + auto encoded variants
        3. Default payloads + auto encoded variants
        """
        from wscan.payload_encoder import expand_payloads, ENCODING_EXAMPLES
        status = "ok"

        if custom_payloads:
            return custom_payloads

        defaults = self.default_payloads.get(check_type, [])

        with self.use_role("payload"):
            block_kind = self._note_role_unavailable()
            llm_available = (not block_kind) and self.provider != "none" and await self._check_llm_available()
        if not llm_available:
            # 利用者が無効化した役割は完了扱い（unavailable）、壊れた接続参照・破損退避は
            # 直した後の --resume で回収できる状態（denied）にする。
            status = "denied" if block_kind in ("role_error", "corrupt") else "unavailable"
            _baseline_completion_status.set(status)
        if llm_available:
            template = self.prompt_templates.get(check_type, "")
            if template:
                # エンコード例を LLM プロンプトに注入して Ollama の出力を豊かにする
                encoding_hint = ENCODING_EXAMPLES.get(check_type, "")
                prompt = _format_prompt_template(
                    template, field_name=field_name, url=url
                )
                if encoding_hint:
                    prompt = encoding_hint + "\n" + prompt

                # これまで同じフィールドへ投げた payload と結果（status/len/反射/timing/
                # error）をプロンプトへ戻す（evaluator-optimizer ループの復元）。壊れたら
                # 安全側＝履歴節を足さないだけで従来生成に戻す。
                if attempt_history:
                    try:
                        from .attempt_ledger import format_history_for_prompt
                        from .content_provenance import (
                            ContentSource, ContentType, wrap_untrusted_observation,
                        )
                        history_block = format_history_for_prompt(attempt_history)
                        if history_block:
                            history_block = wrap_untrusted_observation(
                                history_block,
                                source=ContentSource.HTTP.value,
                                origin=url,
                                content_type=ContentType.EVIDENCE.value,
                            ).format_tagged_block()
                            prompt = prompt + "\n\n" + history_block
                    except Exception:
                        pass

                # 学習済みで効いた payload の要約をプロンプトへ注入（既存学習データの
                # 再利用）。ここは LLM 生成パス（provider!=none・LLM 可用・template あり・
                # custom 未指定）に入った後なので、要約構築を遅延実行させることで、消費され
                # ないケース（custom/none/template 無し/LLM 不在）での学習履歴の無駄な走査を
                # 避ける。壊れたら安全側＝節を足さないだけ。
                if learning_summary_provider is not None:
                    try:
                        learning_summary = learning_summary_provider()
                        if learning_summary:
                            from .content_provenance import (
                                ContentSource, ContentType, wrap_untrusted_observation,
                            )
                            learning_summary = wrap_untrusted_observation(
                                learning_summary,
                                source=ContentSource.HTTP.value,
                                origin=url,
                                content_type=ContentType.EVIDENCE.value,
                            ).format_tagged_block()
                            prompt = prompt + "\n\n" + learning_summary
                    except Exception:
                        pass

                # ── Web intelligence enrichment ──────────────────────────
                if self.enable_web_browsing:
                    from .llm_web_tools import research_vulnerability
                    try:
                        # LLM-007: 対象 URL/host を外部検索へ送らない。check_type の汎用検索のみ。
                        web_ctx = await research_vulnerability(check_type, "", pg=self)
                        if web_ctx:
                            prompt = (
                                f"{web_ctx}\n\n"
                                f"Use the above web intelligence to generate more targeted payloads.\n\n"
                                f"{prompt}"
                            )
                            console.print(
                                f"[dim cyan][Web] Research injected into payload prompt ({check_type})[/dim cyan]"
                            )
                    except Exception:
                        pass

                with self.use_role("payload"):
                    llm_payloads, status = await self._call_llm(
                        prompt, return_status=True, caller="payload"
                    )
                    _baseline_completion_status.set(status)
                if llm_payloads:
                    console.print(
                        f"[dim]LLM generated {len(llm_payloads)} payloads for {field_name}[/dim]"
                    )
                    # LLM ペイロードをエンコードバリアントで展開
                    expanded = expand_payloads(llm_payloads, check_type, max_variants_per_payload=2)
                    # デフォルトのうち未収録のものを末尾に追加
                    seen = set(expanded)
                    tail = [p for p in defaults if p not in seen]
                    # LLM-001: 決定論 default を LLM より前に寄せて first-hit が弱い LLM 反射で
                    # 止まるのを防ぐ。ratio:1 の交互配置で、小 cap でも LLM が全滅しない
                    # （LLM-only 脆弱性は adaptive も補完）。
                    result = _order_deterministic_first(tail, expanded)
                    return (result, status) if return_status else result

        # LLM なし/失敗 → デフォルトペイロードをエンコード展開して返す
        result = expand_payloads(defaults, check_type, max_variants_per_payload=1, max_total=40)
        _baseline_completion_status.set(status)
        return (result, status) if return_status else result

    async def _call_llm(
        self, prompt: str, *, return_status: bool = False, caller: str = "complete_text",
    ):
        """LLM の生テキストからペイロード配列を抽出する。"""
        result = await complete_text(
            self,
            prompt,
            max_tokens=500,
            default_temperature=0.7,
            return_status=True,
            caller=caller,
        )
        text, status = result
        if text is None:
            payloads = None
        else:
            payloads = self._extract_json_list(text)
            if payloads is None and status == "ok":
                status = "empty"
        return (payloads, status) if return_status else payloads
