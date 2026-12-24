"""
WScan Payload Generator
Generates context-aware payloads using local LLM (Ollama) or cloud APIs
(Claude, OpenAI, Gemini). Falls back to default payloads when LLM is unavailable.
"""
import json
import os
import re
import httpx
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Callable, Optional

from rich.console import Console

from . import output_masks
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
    """一時失敗/空応答だけ baseline の check を resume 回収対象にする。"""
    return status in {"transient", "empty"}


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


def build_payload_generator_from_cfg(
    cfg: Optional[dict],
    *,
    allow_none_provider: bool = True,
    gate_base_on_compat: bool = True,
    **overrides,
) -> Optional["PayloadGenerator"]:
    """設定辞書（llm_cfg / default_scan_cfg / triage 設定等）から PayloadGenerator を構築する共通ヘルパー。"""
    src = dict(cfg or {})
    provider = str(
        overrides.pop("provider", src.get("provider", "none")) or "none"
    ).strip() or "none"
    connections = overrides.pop(
        "llm_connections", src.get("llm_connections", src.get("connections"))
    )
    role_connections = overrides.pop("role_connections", src.get("role_connections"))
    has_role_conns = isinstance(role_connections, dict) and any(
        str(v or "").strip() for v in role_connections.values()
    )
    has_default_conn = isinstance(connections, (list, tuple)) and any(
        isinstance(c, dict) and c.get("id") == "default" and c.get("enabled", True) is not False
        for c in connections
    )
    if not allow_none_provider and provider == "none" and not has_role_conns and not has_default_conn:
        return None
    raw_base = overrides.pop("openai_base_url", src.get("openai_base_url", "") or "")
    eff_base = raw_base if (not gate_base_on_compat or provider == "openai_compatible") else ""
    kwargs = dict(
        provider=provider,
        ollama_model=overrides.pop("ollama_model", src.get("ollama_model", "llama3") or "llama3"),
        ollama_url=overrides.pop(
            "ollama_url", src.get("ollama_url", "http://localhost:11434") or "http://localhost:11434"
        ),
        openai_model=overrides.pop("openai_model", src.get("openai_model", "gpt-4o-mini") or "gpt-4o-mini"),
        gemini_model=overrides.pop("gemini_model", src.get("gemini_model", "gemini-2.0-flash") or "gemini-2.0-flash"),
        claude_model=overrides.pop(
            "claude_model", src.get("claude_model", "claude-haiku-4-5-20251001") or "claude-haiku-4-5-20251001"
        ),
        openai_base_url=eff_base,
        role_models=overrides.pop("role_models", src.get("role_models", {}) or {}),
        llm_connections=connections,
        role_connections=role_connections,
        llm_fallback=overrides.pop("llm_fallback", src.get("llm_fallback")),
        llm_timeout_seconds=overrides.pop("llm_timeout_seconds", src.get("llm_timeout_seconds", 30.0)),
        llm_send_policy=overrides.pop("llm_send_policy", src.get("llm_send_policy")),
        allow_external_llm=overrides.pop("allow_external_llm", src.get("allow_external_llm")),
        allowed_llm_endpoints=overrides.pop("allowed_llm_endpoints", src.get("allowed_llm_endpoints")),
    )
    kwargs.update(overrides)
    return PayloadGenerator(**kwargs)


def agent_fallback_targets(cfg: dict, *, provider: str, model: str, ollama_url: str, base_url: str) -> list:
    """Agent の起動前の候補選択に使う ``(EffectiveLLM, API キー)``。主接続は CLI/画面の指定。

    候補順は ``llm.role_fallbacks.agent``、無ければ ``llm.fallback_connections``。
    """
    if not cfg.get("llm_fallback"):
        return []
    primary = {
        "id": "agent-primary", "provider": provider, "model": model or "",
        "base_url": ollama_url if provider == "ollama" else base_url,
    }
    pg = PayloadGenerator(
        provider=cfg.get("llm_provider") or "ollama",
        ollama_url=cfg.get("ollama_url") or "http://localhost:11434",
        openai_base_url=cfg.get("openai_base_url") or "",
        ollama_model=cfg.get("ollama_model") or "llama3",
        openai_model=cfg.get("openai_model") or "gpt-4o-mini",
        claude_model=cfg.get("claude_model") or "claude-haiku-4-5-20251001",
        llm_connections=[*(cfg.get("llm_connections") or []), primary],
        role_connections={"agent": "agent-primary"},
        llm_fallback=cfg.get("llm_fallback"),
    )
    return pg.fallback_targets("agent")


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
    ):
        from . import llm_endpoint, llm_privacy, llm_profiles
        # 接続プロファイルと役割別割当を不変スナップショットへ解決する（秘密値は保持しない）。
        self.config_snapshot = llm_profiles.build_config_snapshot(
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
        self.role_models = {
            str(k): str(v).strip()
            for k, v in (role_models or {}).items()
            if str(v).strip()
        }
        self.enable_web_browsing = enable_web_browsing
        self._anthropic_client = None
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
        """現在の接続上書き（フォールバック候補、または role_connections の個別接続）を返す。"""
        override = self._fallback_override()
        if override is not None:
            return override[0]
        role = _active_role.get()
        if role and self.config_snapshot.has_role_override(role):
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
        if self.config_snapshot.has_role_override(role):
            return self.config_snapshot.resolve_role(role).model
        role_model = self.role_models.get(role) or self.role_models.get("default")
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

    @contextmanager
    def use_role(self, role: str):
        """Expose a role-specific connection and model in the current task context."""
        if self._provider == "none" and not self.config_snapshot.has_role_override(role):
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

    def _get_anthropic_client(self):
        if self._anthropic_client is None:
            api_key = os.environ.get("ANTHROPIC_API_KEY")
            if api_key:
                try:
                    import anthropic
                    # 共有 client は SDK 既定の retry を保つ。streaming caller（planner/adaptive の
                    # _call_claude/_stream_claude）は外側 retry を持たず SDK retry に依存するため、
                    # ここで無効化すると transient 失敗で即 None になり回帰する。
                    # complete_text は自前 retry を持つので、その呼び出し時だけ per-call で
                    # with_options(max_retries=0) にして監査 retries を正本化する。
                    # SDK の既定はリダイレクトを追う。送信判定した宛先以外へ送らない。
                    self._anthropic_client = anthropic.Anthropic(
                        api_key=api_key, http_client=getattr(anthropic, "DefaultHttpxClient", httpx.Client)(follow_redirects=False)
                    )
                except ImportError:
                    pass
        return self._anthropic_client

    def _get_async_anthropic_client(self):
        """deadline 付き呼び出し用の AsyncAnthropic（キャッシュ）。

        sync client を executor で回すと wait_for でスレッドを止められず、SDK の read timeout は
        チャンク間隔にしか効かないため overall deadline にならない。async client なら wait_for の
        cancel で HTTP リクエストごと打ち切れる。
        """
        if getattr(self, "_async_anthropic_client", None) is None:
            api_key = os.environ.get("ANTHROPIC_API_KEY")
            if not api_key:
                return None
            try:
                import anthropic
                self._async_anthropic_client = anthropic.AsyncAnthropic(
                    api_key=api_key, http_client=getattr(anthropic, "DefaultAsyncHttpxClient", httpx.AsyncClient)(follow_redirects=False)
                )
            except ImportError:
                return None
        return self._async_anthropic_client

    async def aclose(self) -> None:
        """キャッシュした AsyncAnthropic の接続プールを閉じる（スキャン終了時・冪等）。"""
        client = getattr(self, "_async_anthropic_client", None)
        self._async_anthropic_client = None
        if client is not None and hasattr(client, "close"):
            await client.close()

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

    async def _check_connection_available(self) -> bool:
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
        from . import llm_privacy
        endpoint = llm_privacy.resolve_provider_endpoint(
            prov,
            openai_base_url=self.openai_base_url,
            ollama_url=self.ollama_url,
        )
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
            ok = bool(self.openai_api_key)
            if not ok:
                console.print(
                    "[yellow]LLM API key not set (WSCAN_LLM_API_KEY / OPENAI_API_KEY), "
                    "using default payloads[/yellow]"
                )
            return _store(ok)
        if prov == "gemini":
            ok = bool(os.environ.get("GEMINI_API_KEY"))
            if not ok:
                console.print("[yellow]GEMINI_API_KEY not set, using default payloads[/yellow]")
            return _store(ok)
        # Check Ollama
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                resp = await client.get(f"{self.ollama_url}/api/tags")
                ok = resp.status_code == 200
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
            llm_available = self.provider != "none" and await self._check_llm_available()
        if not llm_available:
            status = "unavailable"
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
                        web_ctx = await research_vulnerability(check_type, "")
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
            temperature=0.7,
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

    # ------------------------------------------------------------------
    # Screenshot vision analysis
    # ------------------------------------------------------------------

    async def analyze_screenshot_for_vuln(
        self, screenshot_b64: str, page_url: str
    ) -> Optional[str]:
        """
        スクリーンショット画像を LLM ビジョン API で解析し、
        画面上に見えるセキュリティ上の問題を検出する。

        対応プロバイダー: claude, openai
        それ以外 (ollama / gemini / none) の場合は None を返す。

        Parameters
        ----------
        screenshot_b64 : base64 エンコードされた PNG 画像文字列
        page_url       : 画像の元になったページ URL (プロンプトに含める)

        Returns
        -------
        str  : LLM の分析テキスト (100 語以内)
        None : ビジョン未対応 / API キー未設定 / エラー時
        """
        from .content_provenance import ContentSource, ContentType, wrap_untrusted_observation
        clean_page_url = wrap_untrusted_observation(
            page_url or "",
            source=ContentSource.HTTP.value,
            origin=page_url or "",
            content_type=ContentType.OBSERVATION.value,
        ).format_tagged_block()
        vision_prompt = (
            f"This is a screenshot of the web page at {clean_page_url}.\n"
            "As a web security tester, identify any VISIBLE security issues:\n"
            "- Error messages leaking stack traces, file paths, or DB info\n"
            "- Unescaped HTML or <script> tags rendered in the page\n"
            "- Sensitive data exposure (tokens, keys, PII)\n"
            "- Unusual warning dialogs or unexpected redirects\n"
            "Reply in under 100 words. If no issues visible, reply 'No visible issues'."
        )

        from . import llm_privacy
        from .llm_client import record_llm_call
        egress = llm_privacy.prepare_llm_egress(
            self,
            vision_prompt,
            caller="payload_gen.analyze_screenshot",
            source_categories=("screenshot", "http", "prompt"),
        )
        if not egress.allowed:
            record_llm_call(
                self, provider=self.provider, role=self.current_role(),
                model=getattr(self, f"{self.provider}_model", "") or "",
                timeout_seconds=0.0, elapsed_seconds=0.0,
                status="blocked", retries=0,
                prompt_chars=len(vision_prompt), response_chars=0,
                caller="payload_gen.analyze_screenshot",
                destination=egress.destination,
                sent_categories=egress.sent_categories,
                redaction_counts=egress.redaction_counts,
                privacy_decision="blocked",
                privacy_reason=egress.reason,
            )
            return None
        vision_prompt = egress.sanitized_prompt

        if self.provider == "claude":
            client = self._get_anthropic_client()
            if not client:
                return None
            try:
                import asyncio
                msg = await asyncio.to_thread(
                    client.messages.create,
                    model=self.claude_model,
                    max_tokens=300,
                    messages=[{
                        "role": "user",
                        "content": [
                            {
                                "type": "image",
                                "source": {
                                    "type": "base64",
                                    "media_type": "image/png",
                                    "data": screenshot_b64,
                                },
                            },
                            {"type": "text", "text": vision_prompt},
                        ],
                    }],
                )
                return msg.content[0].text if msg.content else None
            except Exception as exc:
                console.print(f"[dim yellow]Screenshot analysis error (claude): {type(exc).__name__}[/dim yellow]")
                return None

        elif self.provider == "openai":
            from . import llm_endpoint
            api_key = self.openai_api_key
            if not api_key:
                return None
            try:
                async with httpx.AsyncClient(timeout=30.0) as hc:
                    r = await hc.post(
                        llm_endpoint.chat_completions_url(self.openai_base_url),
                        headers={"Authorization": f"Bearer {api_key}"},
                        json={
                            "model": self.openai_model,
                            "max_tokens": 300,
                            "messages": [{
                                "role": "user",
                                "content": [
                                    {
                                        "type": "image_url",
                                        "image_url": {
                                            "url": f"data:image/png;base64,{screenshot_b64}"
                                        },
                                    },
                                    {"type": "text", "text": vision_prompt},
                                ],
                            }],
                        },
                    )
                    r.raise_for_status()
                    return r.json()["choices"][0]["message"]["content"]
            except Exception as exc:
                console.print(f"[dim yellow]Screenshot analysis error (openai): {type(exc).__name__}[/dim yellow]")
                return None

        # ollama / gemini / none: ビジョン未対応
        return None
