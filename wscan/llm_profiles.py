"""LLM 接続プロファイルと役割別接続解決（純粋モジュール）。

複数の LLM 接続プロファイル（``llm.connections``）と役割別の割当
（``llm.role_connections``）を解決し、不変の :class:`ConfigSnapshot` と
役割ごとの :class:`EffectiveLLM` を生成する。

設計方針:
- ``ConfigSnapshot`` / ``EffectiveLLM`` / ``LLMConnection`` には API キーの値を
  一切保持しない（環境変数名 ``api_key_env`` のみ保持）。
- ``connections`` が無い古い config では、既存の ``llm.provider`` /
  ``openai_base_url`` / ``ollama_url`` / モデル設定から暗黙の ``default``
  プロファイルを 1 つ構築し、従来挙動を保つ（``dict.get`` 規約）。
- ``api_key_env`` のカスタム指定は OpenAI 互換プロバイダに限り有効とする。
  Claude は ``ANTHROPIC_API_KEY``、Gemini は ``GEMINI_API_KEY`` の既存経路を使う。
"""
from __future__ import annotations

from . import output_masks
from dataclasses import dataclass, field, replace
import os
import re
from typing import Any, Mapping

from . import llm_endpoint

STANDARD_ROLES: tuple[str, ...] = ("planner", "payload", "adaptive", "triage", "report")
EXTENDED_ROLES: tuple[str, ...] = (
    "page_analysis",
    "passive_alert",
    "manual_question",
    "agent",
    "recon",
)
ALL_ROLES: tuple[str, ...] = STANDARD_ROLES + EXTENDED_ROLES
_ALL_ROLE_SET: frozenset[str] = frozenset(ALL_ROLES)
_REASONING_EFFORTS: frozenset[str] = frozenset({"low", "medium", "high"})

VALID_PROVIDERS: frozenset[str] = frozenset({
    "ollama",
    "claude",
    "openai",
    "openai_compatible",
    "gemini",
    "none",
})

DEFAULT_MODELS: dict[str, str] = {
    "ollama": "llama3",
    "openai": "gpt-4o-mini",
    "gemini": "gemini-2.0-flash",
    "claude": "claude-haiku-4-5-20251001",
    "none": "",
}

DEFAULT_OLLAMA_URL = "http://localhost:11434"
EXHAUSTED_ACTIONS: tuple[str, ...] = ("continue", "pause", "stop")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class LLMConnection:
    """正規化済みの単一 LLM 接続プロファイル（秘密値は保持しない）。"""

    id: str
    provider: str
    raw_provider: str
    base_url: str
    model: str
    api_key_env: str
    enabled: bool = True
    base_url_from_env: bool = False
    explicit_api_key_env: bool = False
    implicit: bool = False  # llm.connections に無く、既存の LLM 設定から作った default 接続
    selected: bool = False  # 要求の ``llm_connection`` で選んだ、保存でも暗黙でもない接続
    source: str = "yaml"  # "request" | "cli" | "env" | "yaml" | "saved" | "default"
    revision: int = 0
    saved: bool = False
    name: str = ""
    auth_type: str = ""
    auth_header: str = ""
    header_names: tuple[str, ...] = ()
    api_key_set: bool = False
    api_key_destination: str = ""
    allowed_ops: tuple[str, ...] | None = None
    allow_private: bool = False
    tls_verify: bool = True
    timeout: float | None = None
    max_retries: int | None = None
    input_limit: int | None = None
    retry_limits: dict[str, int] | None = None
    max_output: int | None = None
    concurrency: int | None = None
    rpm: int | None = None
    tpm: int | None = None
    price_input: float | None = None  # 1k token あたり USD。0 は無料、None は不明
    price_output: float | None = None
    budget_tokens: int | None = None  # 接続の恒久上限（このプロセスで数える）
    budget_cost_usd: float | None = None


LIMIT_KEYS = ("rpm", "tpm", "price", "budget", "input_limit", "retry_limits")
LIMIT_FIELDS = ("rpm", "tpm", "price_input", "price_output", "budget_tokens", "budget_cost_usd", "input_limit", "retry_limits")
RETRY_KINDS = ("rate_limit", "server_error", "connection_error")


def _limit_number(value: Any, label: str, *, integer: bool, minimum: float) -> Any:
    kinds = int if integer else (int, float)
    if isinstance(value, bool) or not isinstance(value, kinds) or not minimum <= value < float("inf"):
        raise ValueError(f"{label} は {minimum:g} 以上の{'整数' if integer else '数値'}で指定してください。")
    return value if integer else float(value)


def parse_budget(raw: Any, label: str = "budget") -> dict[str, Any]:
    """``{tokens, cost_usd}`` を検証する（指定した項目だけを返す。純粋）。"""
    if raw is None:
        return {}
    if not isinstance(raw, Mapping) or set(raw) - {"tokens", "cost_usd"}:
        raise ValueError(f"{label} は tokens と cost_usd を持つオブジェクトで指定してください。")
    out: dict[str, Any] = {}
    if raw.get("tokens") is not None:
        out["tokens"] = _limit_number(raw["tokens"], f"{label}.tokens", integer=True, minimum=1)
    if raw.get("cost_usd") is not None:
        out["cost_usd"] = _limit_number(raw["cost_usd"], f"{label}.cost_usd", integer=False, minimum=1e-9)
    return out


def parse_connection_limits(raw: Mapping[str, Any]) -> dict[str, Any]:
    """接続の ``rpm`` / ``tpm`` / ``price`` / ``budget`` を検証し、接続の項目名で返す（純粋）。"""
    out: dict[str, Any] = {}
    if raw.get("input_limit") is not None:
        out["input_limit"] = _limit_number(raw["input_limit"], "input_limit", integer=True, minimum=1)
    retry = raw.get("retry_limits")
    if retry is not None:
        if not isinstance(retry, Mapping) or set(retry) - set(RETRY_KINDS):
            raise ValueError("retry_limits は rate_limit / server_error / connection_error のオブジェクトで指定してください。")
        out["retry_limits"] = {}
        for kind, value in retry.items():
            number = _limit_number(value, f"retry_limits.{kind}", integer=True, minimum=0)
            if number > 10:
                raise ValueError("retry_limits の回数は 10 以下で指定してください。")
            out["retry_limits"][kind] = number
    for key in ("rpm", "tpm"):
        if raw.get(key) is not None:
            out[key] = _limit_number(raw[key], key, integer=True, minimum=1)
    price = raw.get("price")
    if price is not None:
        if not isinstance(price, Mapping) or set(price) != {"input", "output"}:
            raise ValueError("price は input と output の両方を持つオブジェクトで指定してください。")
        for side in ("input", "output"):
            out[f"price_{side}"] = _limit_number(price[side], f"price.{side}", integer=False, minimum=0)
    out.update({f"budget_{key}": value for key, value in parse_budget(raw.get("budget")).items()})
    return out


def limits_of(conn: Any) -> dict[str, Any]:
    return {name: getattr(conn, name) for name in LIMIT_FIELDS}


@dataclass(frozen=True)
class EffectiveLLM:
    """ある役割に対して解決された実効 LLM 接続（秘密値は保持しない）。"""

    provider: str
    base_url: str
    model: str
    api_key_env: str
    connection_id: str
    source: str  # "role" | "default" | "env" | "legacy" | "fallback" | "saved" | "request" | "cli"
    field_sources: tuple[tuple[str, str], ...] = ()

    def source_of(self, field_name: str) -> str:
        return dict(self.field_sources).get(field_name, "")

    def to_public_dict(self, *, role: str = "") -> dict[str, str]:
        """API / UI 表示用の安全な辞書（キー値・env 値は含めない）。"""
        data = {
            "connection_id": self.connection_id,
            "provider": self.provider,
            "model": self.model,
            "source": self.source,
        }
        if role:
            data = {"role": role, **data}
        return data


@dataclass(frozen=True)
class RoleParams:
    """役割ごとの推論パラメータ（保存・設定された値だけを保持する）。"""

    temperature: float | None = None
    max_output: int | None = None
    reasoning_effort: str | None = None

    def is_empty(self) -> bool:
        return self.temperature is None and self.max_output is None and self.reasoning_effort is None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.temperature is not None:
            out["temperature"] = self.temperature
        if self.max_output is not None:
            out["max_output"] = self.max_output
        if self.reasoning_effort is not None:
            out["reasoning_effort"] = self.reasoning_effort
        return out


@dataclass(frozen=True)
class ConfigSnapshot:
    """全接続プロファイルと役割別解決結果を束ねる不変スナップショット。"""

    connections: tuple[LLMConnection, ...]
    role_connections: tuple[tuple[str, str], ...]
    role_models: tuple[tuple[str, str], ...]
    roles: tuple[tuple[str, EffectiveLLM], ...]
    default_connection_id: str
    default_models: tuple[tuple[str, str], ...]
    is_legacy_default: bool = True
    warnings: tuple[str, ...] = ()
    fallback_connections: tuple[str, ...] = ()
    role_fallbacks: tuple[tuple[str, tuple[str, ...]], ...] = ()
    on_llm_exhausted: str = "continue"
    field_sources: tuple[tuple[str, str], ...] = ()
    usable: bool = True
    unusable_reasons: tuple[str, ...] = ()
    shadowed_connections: tuple[tuple[str, str], ...] = ()
    role_errors: tuple[tuple[str, str], ...] = ()
    corrupt_blocked: bool = False
    fallback_errors: tuple[str, ...] = ()
    disabled_roles: tuple[str, ...] = ()
    disabled_role_sources: tuple[tuple[str, str], ...] = ()
    role_params: tuple[tuple[str, RoleParams], ...] = ()
    role_param_sources: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = ()

    @property
    def default_chosen(self) -> bool:
        """保存した接続か ``llm_connection`` で選んだ接続が default になっているか。"""
        conn = self.get_connection(self.default_connection_id)
        return conn is not None and (conn.saved or conn.selected)

    def is_role_disabled(self, role: str) -> bool:
        return str(role or "").strip() in self.disabled_roles

    def params_for_role(self, role: str) -> RoleParams:
        return dict(self.role_params).get(str(role or "").strip(), RoleParams())

    def param_sources_for_role(self, role: str) -> dict[str, str]:
        return dict(dict(self.role_param_sources).get(str(role or "").strip(), ()))

    def role_error(self, role: str) -> str:
        return dict(self.role_errors).get(str(role or "").strip(), "")

    def source_of(self, key: str) -> str:
        return dict(self.field_sources).get(key, "")

    def fallback_ids(self, role: str) -> tuple[str, ...]:
        """役割の候補順（自分自身を除く接続 ID）。

        ``role_fallbacks`` にキーがあればそれを使う（空リストは「切り替えない」）。
        キーが無ければ ``fallback_connections`` を継承する。
        無効化または設定エラーの役割には切り替え先を返さない。
        """
        role_key = str(role or "").strip()
        if role_key and (self.is_role_disabled(role_key) or self.role_error(role_key)):
            return ()
        ids = dict(self.role_fallbacks).get(role_key, self.fallback_connections)
        primary = self.resolve_role(role_key).connection_id
        return tuple(cid for cid in ids if cid != primary)

    def fallback_targets(self, role: str) -> tuple[EffectiveLLM, ...]:
        """役割の候補を実効接続にする。モデルは主接続の役割別指定を引き継がない。"""
        targets = []
        for cid in self.fallback_ids(role):
            conn = self.get_connection(cid)
            if conn is None:
                continue
            targets.append(EffectiveLLM(
                provider=conn.provider,
                base_url=conn.base_url,
                model=conn.model or dict(self.default_models).get(conn.provider)
                or DEFAULT_MODELS.get(conn.provider, ""),
                api_key_env=conn.api_key_env,
                connection_id=conn.id,
                source="fallback",
            ))
        return tuple(targets)

    def get_connection(self, connection_id: str) -> LLMConnection | None:
        for conn in self.connections:
            if conn.id == connection_id:
                return conn
        return None

    def resolve_role(self, role: str) -> EffectiveLLM:
        """指定役割の実効 LLM 接続を返す。優先順: disabled_roles -> role_connections -> role_models -> default。"""
        role_key = str(role or "").strip()
        for name, eff in self.roles:
            if name == role_key:
                return eff
        if role_key and self.is_role_disabled(role_key):
            return _disabled_effective(dict(self.disabled_role_sources).get(role_key, ""))
        if role_key and self.role_error(role_key):
            return _unusable_effective(dict(self.role_connections).get(role_key, "") or "unusable")
        return _resolve_single_role(
            role_key,
            connections_by_id={c.id: c for c in self.connections if c.enabled},
            role_connections=dict(self.role_connections),
            role_models=dict(self.role_models),
            default_conn=self.get_connection(self.default_connection_id),
            default_models=dict(self.default_models),
            is_legacy_default=self.is_legacy_default,
        )

    def has_role_override(self, role: str) -> bool:
        role_key = str(role or "").strip()
        return any(r == role_key for r, _ in self.role_connections)

    def has_multi_connections(self) -> bool:
        enabled_ids = {c.id for c in self.connections if c.enabled}
        return len(enabled_ids) > 1

    def to_public_dict(self, *, policy: Any = None, all_roles: bool = False) -> dict[str, Any]:
        """API / UI へ安全に返せる公開用サマリ（API キー値・env 値・URL は一切含めない）。

        候補を持つ役割には ``fallbacks``（順序・外部/ローカル・現在の送信ポリシーでの可否）を付ける。
        ``policy`` 省略時は fail closed の ``local_only`` で判定する。
        ``all_roles=False``（既定）は既存 5 役割の互換形を維持し、``all_roles=True`` は
        全 10 役割と出所・無効化・パラメータを含む詳細を返す。
        """
        from . import llm_privacy

        policy = policy or llm_privacy.build_policy()
        selected = self.roles if all_roles else tuple(
            (role, eff) for role, eff in self.roles if role in STANDARD_ROLES
        )
        roles = []
        for role, eff in selected:
            row: dict[str, Any] = eff.to_public_dict(role=role)
            if all_roles:
                row["disabled"] = self.is_role_disabled(role)
                if eff.field_sources:
                    row["sources"] = dict(eff.field_sources)
                rp = self.params_for_role(role)
                if not rp.is_empty():
                    row["params"] = rp.to_dict()
                ps = self.param_sources_for_role(role)
                if ps:
                    row["param_sources"] = ps
                if rerr := self.role_error(role):
                    row["error"] = rerr
            fallbacks = []
            for target in self.fallback_targets(role):
                endpoint = llm_privacy.resolve_provider_endpoint(
                    target.provider,
                    openai_base_url=target.base_url,
                    ollama_url=target.base_url,
                )
                decision = llm_privacy.evaluate_egress_policy(
                    policy, provider=target.provider, endpoint=endpoint
                )
                fallbacks.append({
                    "connection_id": target.connection_id,
                    "provider": target.provider,
                    "model": target.model,
                    "external": bool(endpoint) and llm_privacy.is_external_destination(
                        target.provider, endpoint),
                    "allowed": decision.allowed,
                    "reason": decision.reason,
                })
            if fallbacks:
                row["fallbacks"] = fallbacks
            roles.append(row)
        return {
            "default_connection_id": self.default_connection_id,
            "roles": roles,
            "warnings": [_sanitize_public_warning(w) for w in self.warnings],
        }


def _sanitize_public_warning(text: str, *, max_len: int = 160) -> str:
    """公開 API 向け警告文の機密マスクと長さ制限（純粋）。"""
    raw = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    if not raw:
        return ""
    try:
        from . import llm_privacy
        cleaned = llm_privacy.sanitize_for_llm(raw, allow_unclassifiable=True).sanitized_text
    except Exception:
        cleaned = raw
    cleaned = output_masks.mask(cleaned)
    if len(cleaned) > max_len:
        return cleaned[: max(0, max_len - 3)] + "..."
    return cleaned


def _default_api_key_env(raw_provider: str, canonical: str) -> str:
    if canonical == "claude":
        return "ANTHROPIC_API_KEY"
    if canonical == "gemini":
        return "GEMINI_API_KEY"
    if canonical == "openai":
        if raw_provider == llm_endpoint.OPENAI_COMPATIBLE:
            return llm_endpoint.ENV_API_KEY
        return "OPENAI_API_KEY"
    return ""


def _resolve_connection_base_url(
    raw_provider: str,
    canonical: str,
    explicit_base_url: Any,
    *,
    default_ollama_url: str,
    conn_id: str,
    warnings: list[str],
) -> tuple[str, bool]:
    raw_base = str(explicit_base_url or "").strip() if explicit_base_url is not None else ""
    if canonical == "openai":
        if raw_base:
            return raw_base.rstrip("/"), False
        if raw_provider == llm_endpoint.OPENAI_COMPATIBLE:
            from_env = bool(
                (os.environ.get(llm_endpoint.ENV_BASE_URL) or "").strip()
                or (os.environ.get("OPENAI_BASE_URL") or "").strip()
            )
            return llm_endpoint.resolve_instance_base(raw_provider, ""), from_env
        return llm_endpoint.DEFAULT_OPENAI_BASE, False
    if canonical == "ollama":
        base = raw_base or default_ollama_url or DEFAULT_OLLAMA_URL
        return base.rstrip("/"), False
    if raw_base and canonical in ("claude", "gemini"):
        warnings.append(
            f"connection '{conn_id}': base_url は {canonical} では使用されないため無視しました"
        )
    return "", False


def _disabled_effective(source: str = "") -> EffectiveLLM:
    """利用者が明示的に無効化した役割の実効接続（他役割を止めない）。"""
    fs = tuple((k, source) for k in ("disabled", "connection", "provider", "base_url", "model")) if source else ()
    return EffectiveLLM(
        provider="none", base_url="", model="", api_key_env="",
        connection_id="", source="disabled", field_sources=fs,
    )


def _parse_disabled_roles(raw: Any, warnings: list[str] | None = None) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple, set, frozenset)):
        if warnings is not None:
            warnings.append("llm.disabled_roles はリスト形式である必要があります（無視しました）")
        return ()
    out: list[str] = []
    for item in raw:
        rk = str(item or "").strip() if isinstance(item, str) else ""
        if rk not in _ALL_ROLE_SET:
            if warnings is not None:
                warnings.append(f"llm.disabled_roles: 不明な役割 '{rk}' を無視しました")
            continue
        if rk not in out:
            out.append(rk)
    return tuple(sorted(out))


def _parse_role_params(raw: Any, warnings: list[str] | None = None) -> dict[str, RoleParams]:
    import math as _math

    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        if warnings is not None:
            warnings.append("llm.params はマッピング形式である必要があります（無視しました）")
        return {}
    out: dict[str, RoleParams] = {}
    for rk_raw, entry in raw.items():
        rk = str(rk_raw or "").strip() if isinstance(rk_raw, str) else ""
        if rk not in _ALL_ROLE_SET or not isinstance(entry, Mapping):
            if warnings is not None and rk:
                warnings.append(f"llm.params['{rk}']: 不明な役割または不正な形式を無視しました")
            continue
        temp = None
        raw_t = entry.get("temperature")
        if raw_t is not None and not isinstance(raw_t, bool) and isinstance(raw_t, (int, float)):
            if _math.isfinite(float(raw_t)) and 0.0 <= float(raw_t) <= 2.0:
                temp = float(raw_t)
        max_out = None
        raw_m = entry.get("max_output")
        if raw_m is not None and not isinstance(raw_m, bool) and isinstance(raw_m, int) and 1 <= raw_m <= 1_000_000:
            max_out = int(raw_m)
        effort = None
        raw_e = entry.get("reasoning_effort")
        if isinstance(raw_e, str) and raw_e.strip() in _REASONING_EFFORTS:
            effort = raw_e.strip()
        rp = RoleParams(temperature=temp, max_output=max_out, reasoning_effort=effort)
        if not rp.is_empty():
            out[rk] = rp
    return out


def _resolve_single_role(
    role: str,
    *,
    connections_by_id: Mapping[str, LLMConnection],
    role_connections: Mapping[str, str],
    role_models: Mapping[str, str],
    default_conn: LLMConnection | None,
    default_models: Mapping[str, str],
    is_legacy_default: bool,
    disabled_roles: frozenset[str] | tuple[str, ...] = (),
    legacy_overrides: Mapping[str, Any] | None = None,
) -> EffectiveLLM:
    def _fallback_model(provider: str) -> str:
        return default_models.get(provider) or DEFAULT_MODELS.get(provider, "")

    # 0. 明示的に無効化された役割は即座に provider=none
    if role and role in disabled_roles:
        return _disabled_effective()

    # 1. role_connections が指定されていれば最優先
    if role and role in role_connections:
        conn_id = role_connections[role]
        conn = connections_by_id.get(conn_id)
        if conn is not None:
            model = conn.model or role_models.get(role) or _fallback_model(conn.provider)
            return EffectiveLLM(
                provider=conn.provider,
                base_url=conn.base_url,
                model=model,
                api_key_env=conn.api_key_env,
                connection_id=conn.id,
                source="role",
            )

    # 1.5. agent / recon の既存レガシー設定（既定の上書き。role_connections / models が優先）
    ov = legacy_overrides if isinstance(legacy_overrides, Mapping) else {}
    if role == "recon" and any(ov.get(k) for k in ("hybrid_llm", "hybrid_model", "hybrid_ollama_url")):
        raw_hp = str(ov.get("hybrid_llm") or (default_conn.raw_provider if default_conn else "claude")).strip()
        if raw_hp not in VALID_PROVIDERS:
            raw_hp = "none"
        hp = llm_endpoint.canonical_provider(raw_hp)
        h_oll = str(ov.get("hybrid_ollama_url") or (
            default_conn.base_url if (default_conn and default_conn.provider == "ollama") else DEFAULT_OLLAMA_URL
        )).strip().rstrip("/")
        if hp == "ollama":
            h_base = h_oll
        elif hp == "openai":
            raw_hb = str(ov.get("openai_base_url") or "").strip() if raw_hp == llm_endpoint.OPENAI_COMPATIBLE else ""
            h_base = (raw_hb.rstrip("/") if raw_hb else llm_endpoint.resolve_instance_base(raw_hp, ""))
        else:
            h_base = ""
        h_model = role_models.get("recon") or str(ov.get("hybrid_model") or "").strip() or _fallback_model(hp)
        same_conn = bool(default_conn and not default_conn.saved and default_conn.provider == hp and not ov.get("hybrid_llm"))
        return EffectiveLLM(
            provider=hp,
            base_url=h_base,
            model=h_model,
            api_key_env=_default_api_key_env(raw_hp, hp),
            connection_id=default_conn.id if same_conn else "",
            source="role" if role_models.get("recon") else "legacy",
        )

    if default_conn is None:
        return EffectiveLLM(
            provider="none",
            base_url="",
            model="",
            api_key_env="",
            connection_id="default",
            source="legacy",
        )

    if role == "agent" and any(ov.get(k) for k in ("agent_model", "agent_ollama_url")):
        a_base = (
            str(ov["agent_ollama_url"]).strip().rstrip("/")
            if (default_conn.provider == "ollama" and ov.get("agent_ollama_url"))
            else default_conn.base_url
        )
        a_model = (
            role_models.get("agent")
            or str(ov.get("agent_model") or "").strip()
            or default_conn.model
            or role_models.get("default")
            or _fallback_model(default_conn.provider)
        )
        keep_conn = not (default_conn.saved and ov.get("agent_ollama_url") and default_conn.provider == "ollama")
        return EffectiveLLM(
            provider=default_conn.provider,
            base_url=a_base,
            model=a_model,
            api_key_env=default_conn.api_key_env,
            connection_id=default_conn.id if keep_conn else "",
            source="role" if role_models.get("agent") else "legacy",
        )

    # 2. 既存 role_models（モデル名のみの上書き）
    if role and role_models.get(role):
        return EffectiveLLM(
            provider=default_conn.provider,
            base_url=default_conn.base_url,
            model=role_models[role],
            api_key_env=default_conn.api_key_env,
            connection_id=default_conn.id,
            source="role",
        )

    # 3. default 接続
    model = (
        default_conn.model
        or role_models.get("default")
        or _fallback_model(default_conn.provider)
    )
    if default_conn.base_url_from_env:
        source = "env"
    elif is_legacy_default:
        source = "legacy"
    else:
        source = "default"
    return EffectiveLLM(
        provider=default_conn.provider,
        base_url=default_conn.base_url,
        model=model,
        api_key_env=default_conn.api_key_env,
        connection_id=default_conn.id,
        source=source,
    )


def build_config_snapshot(
    llm_cfg: Mapping[str, Any] | None = None,
    *,
    provider: str | None = None,
    ollama_url: str | None = None,
    openai_base_url: str | None = None,
    ollama_model: str | None = None,
    openai_model: str | None = None,
    gemini_model: str | None = None,
    claude_model: str | None = None,
    role_models: Mapping[str, str] | None = None,
    connections: Any = None,
    role_connections: Any = None,
    fallback: Any = None,
    disabled_roles: Any = None,
    role_params: Any = None,
    legacy_role_overrides: Mapping[str, Any] | None = None,
) -> ConfigSnapshot:
    """llm 設定辞書（または明示引数）から不変の :class:`ConfigSnapshot` を構築する。"""
    raw = llm_cfg if isinstance(llm_cfg, Mapping) else {}
    warnings: list[str] = []

    raw_provider_val = str(
        provider if provider is not None else raw.get("provider", "ollama")
    ).strip() or "ollama"
    if raw_provider_val not in VALID_PROVIDERS:
        warnings.append(
            f"不明な provider '{raw_provider_val}' が指定されたため 'none' として扱います"
        )
        raw_provider_val = "none"

    eff_ollama_url = str(
        ollama_url if ollama_url is not None else raw.get("ollama_url", DEFAULT_OLLAMA_URL)
    ).strip() or DEFAULT_OLLAMA_URL
    eff_openai_base = str(
        openai_base_url if openai_base_url is not None else raw.get("openai_base_url", "")
    ).strip()

    default_models = {
        "ollama": str(
            ollama_model if ollama_model is not None else raw.get("ollama_model", DEFAULT_MODELS["ollama"])
        ).strip() or DEFAULT_MODELS["ollama"],
        "openai": str(
            openai_model if openai_model is not None else raw.get("openai_model", DEFAULT_MODELS["openai"])
        ).strip() or DEFAULT_MODELS["openai"],
        "gemini": str(
            gemini_model if gemini_model is not None else raw.get("gemini_model", DEFAULT_MODELS["gemini"])
        ).strip() or DEFAULT_MODELS["gemini"],
        "claude": str(
            claude_model if claude_model is not None else raw.get("claude_model", DEFAULT_MODELS["claude"])
        ).strip() or DEFAULT_MODELS["claude"],
        "none": "",
    }

    raw_role_models = role_models if role_models is not None else raw.get("models", {})
    clean_role_models: dict[str, str] = {}
    if isinstance(raw_role_models, Mapping):
        for k, v in raw_role_models.items():
            rk = str(k or "").strip()
            rv = str(v or "").strip() if v is not None else ""
            if rk and rv:
                clean_role_models[rk] = rv
    elif raw_role_models is not None:
        warnings.append("llm.models はマッピング形式である必要があります（無視しました）")

    raw_conns = connections if connections is not None else raw.get("connections")
    parsed_connections: list[LLMConnection] = []
    seen_ids: set[str] = set()

    if raw_conns is not None:
        if not isinstance(raw_conns, (list, tuple)):
            warnings.append("llm.connections はリスト形式である必要があります（無視しました）")
        else:
            for idx, item in enumerate(raw_conns):
                if not isinstance(item, Mapping):
                    warnings.append(f"llm.connections[{idx}]: 辞書ではないため無視しました")
                    continue
                conn_id_raw = item.get("id")
                conn_id = str(conn_id_raw).strip() if isinstance(conn_id_raw, str) else ""
                if not conn_id:
                    warnings.append(f"llm.connections[{idx}]: id が空または文字列ではないため無視しました")
                    continue
                if conn_id in seen_ids:
                    warnings.append(f"llm.connections[{idx}]: 重複した id '{conn_id}' を無視しました")
                    continue
                prov_raw_val = item.get("provider")
                prov_raw = str(prov_raw_val).strip() if isinstance(prov_raw_val, str) else ""
                if prov_raw not in VALID_PROVIDERS:
                    warnings.append(
                        f"llm.connections[{idx}] ('{conn_id}'): 不正な provider '{prov_raw}' のため無視しました"
                    )
                    continue
                canonical = llm_endpoint.canonical_provider(prov_raw)
                enabled_val = item.get("enabled", True)
                enabled = bool(enabled_val) if isinstance(enabled_val, bool) else True
                if not isinstance(enabled_val, bool):
                    warnings.append(
                        f"llm.connections[{idx}] ('{conn_id}'): enabled が真偽値ではないため true として扱います"
                    )

                base_url, from_env = _resolve_connection_base_url(
                    prov_raw,
                    canonical,
                    item.get("base_url"),
                    default_ollama_url=eff_ollama_url,
                    conn_id=conn_id,
                    warnings=warnings,
                )

                raw_key_env = item.get("api_key_env")
                key_env_str = str(raw_key_env).strip() if isinstance(raw_key_env, str) else ""
                explicit_key_env = False
                if key_env_str:
                    if canonical != "openai":
                        warnings.append(
                            f"llm.connections[{idx}] ('{conn_id}'): api_key_env は OpenAI 互換専用のため無視しました"
                        )
                        api_key_env = _default_api_key_env(prov_raw, canonical)
                    elif not _ENV_NAME_RE.fullmatch(key_env_str):
                        warnings.append(
                            f"llm.connections[{idx}] ('{conn_id}'): 不正な環境変数名 api_key_env を無視しました"
                        )
                        api_key_env = _default_api_key_env(prov_raw, canonical)
                    else:
                        api_key_env = key_env_str
                        explicit_key_env = True
                else:
                    if raw_key_env is not None and raw_key_env != "":
                        warnings.append(
                            f"llm.connections[{idx}] ('{conn_id}'): api_key_env が文字列ではないため無視しました"
                        )
                    api_key_env = _default_api_key_env(prov_raw, canonical)

                model_raw = item.get("model")
                model = str(model_raw).strip() if isinstance(model_raw, str) else ""

                try:
                    limits = parse_connection_limits(item)
                except ValueError as exc:
                    # 上限を無視すると無制限に送ってしまうので、直すまで何も送れない接続にする。
                    warnings.append(f"llm.connections[{idx}] ('{conn_id}'): {exc} 直すまで送信しません。")
                    limits = {"budget_tokens": 0}

                seen_ids.add(conn_id)
                parsed_connections.append(
                    LLMConnection(
                        id=conn_id,
                        provider=canonical,
                        raw_provider=prov_raw,
                        base_url=base_url,
                        model=model,
                        api_key_env=api_key_env,
                        enabled=enabled,
                        base_url_from_env=from_env,
                        explicit_api_key_env=explicit_key_env,
                        **limits,
                    )
                )

    # default 接続の確定（明示の enabled な 'default' が無ければ既存設定から暗黙生成）
    enabled_by_id = {c.id: c for c in parsed_connections if c.enabled}
    if "default" in enabled_by_id:
        default_conn = enabled_by_id["default"]
        is_legacy_default = False
    else:
        canonical_legacy = llm_endpoint.canonical_provider(raw_provider_val)
        legacy_base, legacy_from_env = _resolve_connection_base_url(
            raw_provider_val,
            canonical_legacy,
            eff_openai_base if canonical_legacy == "openai" else (
                eff_ollama_url if canonical_legacy == "ollama" else ""
            ),
            default_ollama_url=eff_ollama_url,
            conn_id="default",
            warnings=warnings,
        )
        default_conn = LLMConnection(
            id="default",
            provider=canonical_legacy,
            raw_provider=raw_provider_val,
            base_url=legacy_base,
            model=default_models.get(canonical_legacy, ""),
            api_key_env=_default_api_key_env(raw_provider_val, canonical_legacy),
            enabled=True,
            base_url_from_env=legacy_from_env,
            explicit_api_key_env=False,
            implicit=True,
        )
        is_legacy_default = True
        if "default" in seen_ids:
            warnings.append("llm.connections: 'default' が無効なため既存設定の既定接続を使用します")
            parsed_connections = [c for c in parsed_connections if c.id != "default"]
        parsed_connections.insert(0, default_conn)
        enabled_by_id["default"] = default_conn

    # role_connections の検証
    raw_role_conns = role_connections if role_connections is not None else raw.get("role_connections")
    clean_role_conns: dict[str, str] = {}
    if raw_role_conns is not None:
        if not isinstance(raw_role_conns, Mapping):
            warnings.append("llm.role_connections はマッピング形式である必要があります（無視しました）")
        else:
            for k, v in raw_role_conns.items():
                rk = str(k or "").strip()
                cid = str(v).strip() if isinstance(v, str) else ""
                if not rk or not cid:
                    warnings.append(f"llm.role_connections['{rk}']: 接続 id が空または不正なため無視しました")
                    continue
                if cid not in enabled_by_id:
                    warnings.append(
                        f"llm.role_connections['{rk}']: 接続 '{cid}' は未定義または無効なため default を使用します"
                    )
                    continue
                clean_role_conns[rk] = cid

    # フォールバック候補（明示した接続 ID だけ。警告には ID だけを残す）
    fb = fallback if isinstance(fallback, Mapping) else raw

    def _clean_ids(value: Any, label: str, self_id: str) -> tuple[str, ...]:
        if value is None:
            return ()
        if not isinstance(value, (list, tuple)):
            warnings.append(f"{label} はリスト形式である必要があります（無視しました）")
            return ()
        clean: list[str] = []
        for item in value:
            cid = item.strip() if isinstance(item, str) else ""
            if not cid or cid not in enabled_by_id:
                warnings.append(f"{label}: 接続 '{cid}' は未定義または無効なため除外しました")
            elif cid in clean:
                warnings.append(f"{label}: 接続 '{cid}' が重複しているため除外しました")
            elif cid == self_id:
                warnings.append(f"{label}: 接続 '{cid}' は自分自身のため除外しました")
            else:
                clean.append(cid)
        return tuple(clean)

    # 全役割の既定順は役割ごとに主接続が違うため、自分自身の除外は解決時にも行う。
    clean_fallbacks = _clean_ids(fb.get("fallback_connections"), "llm.fallback_connections", "")
    clean_role_fallbacks: dict[str, tuple[str, ...]] = {}
    raw_role_fallbacks = fb.get("role_fallbacks")
    if isinstance(raw_role_fallbacks, Mapping):
        for k, v in raw_role_fallbacks.items():
            rk = str(k or "").strip()
            if not rk:
                continue
            # 値が None（YAML の空値）は「キー無し」と同じ扱いにして既定を継承する。
            if v is None:
                continue
            clean_role_fallbacks[rk] = _clean_ids(
                v, f"llm.role_fallbacks['{rk}']",
                clean_role_conns.get(rk, default_conn.id),
            )
    elif raw_role_fallbacks is not None:
        warnings.append("llm.role_fallbacks はマッピング形式である必要があります（無視しました）")

    action = str(fb.get("on_llm_exhausted") or "continue").strip()
    if action not in EXHAUSTED_ACTIONS:
        warnings.append("llm.on_llm_exhausted は continue/pause/stop のいずれかです（continue として扱います）")
        action = "continue"

    clean_disabled = _parse_disabled_roles(
        disabled_roles if disabled_roles is not None else raw.get("disabled_roles"),
        warnings,
    )
    clean_params = _parse_role_params(
        role_params if role_params is not None else raw.get("params"),
        warnings,
    )
    resolved_roles = tuple(
        (
            r,
            _resolve_single_role(
                r,
                connections_by_id=enabled_by_id,
                role_connections=clean_role_conns,
                role_models=clean_role_models,
                default_conn=default_conn,
                default_models=default_models,
                is_legacy_default=is_legacy_default,
                disabled_roles=clean_disabled,
                legacy_overrides=legacy_role_overrides,
            ),
        )
        for r in ALL_ROLES
    )

    return ConfigSnapshot(
        connections=tuple(parsed_connections),
        role_connections=tuple(sorted(clean_role_conns.items())),
        role_models=tuple(sorted(clean_role_models.items())),
        roles=resolved_roles,
        default_connection_id=default_conn.id,
        default_models=tuple(sorted(default_models.items())),
        is_legacy_default=is_legacy_default,
        warnings=tuple(warnings),
        fallback_connections=clean_fallbacks,
        role_fallbacks=tuple(sorted(clean_role_fallbacks.items())),
        on_llm_exhausted=action,
        disabled_roles=clean_disabled,
        role_params=tuple(sorted(clean_params.items())),
    )


def resolve_role(snapshot_or_cfg: ConfigSnapshot | Mapping[str, Any] | None, role: str) -> EffectiveLLM:
    """``ConfigSnapshot`` または ``llm`` 設定辞書から指定役割の :class:`EffectiveLLM` を返す。"""
    if isinstance(snapshot_or_cfg, ConfigSnapshot):
        return snapshot_or_cfg.resolve_role(role)
    return build_config_snapshot(snapshot_or_cfg).resolve_role(role)


def resolve_connection_api_key(conn: LLMConnection) -> str | None:
    """接続プロファイルに対応する API キーを環境変数から読み取る（OpenAI 互換の api_key_env のみ個別対応）。

    env は一切書き換えない。Claude は ``ANTHROPIC_API_KEY``、Gemini は ``GEMINI_API_KEY`` の
    既存経路を使い、OpenAI 互換で ``api_key_env`` が明示された場合だけその env を読む。
    """
    if conn.saved:
        return None  # 画面で保存した接続は env のキーを使わない
    if conn.provider == "claude":
        val = os.environ.get("ANTHROPIC_API_KEY")
        return val.strip() if val and val.strip() else None
    if conn.provider == "gemini":
        val = os.environ.get("GEMINI_API_KEY")
        return val.strip() if val and val.strip() else None
    if conn.provider == "openai":
        if conn.explicit_api_key_env and conn.api_key_env:
            val = os.environ.get(conn.api_key_env)
            return val.strip() if val and val.strip() else None
        if conn.selected:
            # llm_connection で選んだ接続には、その接続が名指ししたキーだけを付ける。
            # api_key_env が無ければ、宛先が公式に固定のときだけ公式のキー、ほかは中身の無い値で送る。
            official = conn.raw_provider == "openai" and conn.base_url == llm_endpoint.DEFAULT_OPENAI_BASE
            return llm_endpoint.resolve_api_key("openai") if official else llm_endpoint.NO_API_KEY
        # 暗黙の default 接続の送信先は、要求の openai_base_url でありうる。
        return llm_endpoint.resolve_api_key(conn.raw_provider, conn.base_url if conn.implicit else None)
    return None


CORRUPT_SETTINGS_REASON = (
    "設定ファイル wscan_settings.json が壊れているか読めません（壊れたファイルは .corrupt へ退避します）。"
    "意図しない既定先への送信を防ぐため LLM を開始しません。"
    "id が default の接続を保存し直すか、退避ファイルを片付けて（DELETE /api/v1/settings/llm/unreadable）から再実行してください。"
)
LOST_DEFAULT_REASON = (
    "保存した接続 default（または llm 節）が読めません。意図しない既定先への送信を防ぐため LLM を開始しません。"
    "default の行が読めない場合は DELETE /api/v1/settings/llm/connections/default?revision=0 で削除し、"
    "llm 節の構造が壊れている場合は DELETE /api/v1/settings/llm/unreadable で片付けてから、保存し直してください。"
)


def _saved_item_to_connection(item: Mapping[str, Any], *, model_override: str = "") -> LLMConnection:
    return LLMConnection(
        id=item["id"], provider=llm_endpoint.canonical_provider(item["provider"]), raw_provider=item["provider"],
        base_url=item["base_url"], model=model_override or item["model"], api_key_env="",
        enabled=bool(item["enabled"]), source="saved", revision=int(item["revision"]), saved=True,
        name=item["name"], auth_type=item["auth"]["type"], auth_header=item["auth"]["header"],
        header_names=tuple(sorted(item["headers"])), api_key_set=bool(item["api_key"]),
        api_key_destination=item["api_key_destination"], allowed_ops=tuple(item["allow"]),
        allow_private=bool(item["allow_private"]), tls_verify=bool(item["tls_verify"]),
        timeout=item["timeout"], max_retries=item["max_retries"],
        max_output=item["max_output"], concurrency=item["concurrency"],
        **parse_connection_limits(item),
    )


def _missing_tag(
    cid: str,
    saved_by_id: Mapping[str, Any],
    unreadable_ids: set[str],
    lost: bool,
    *,
    saved_revisions: Mapping[str, Any] | None = None,
    force_missing: bool = False,
) -> str:
    """使えない接続 ID が、保存した接続だった（だったかもしれない）理由。無関係なら空。"""
    if cid in saved_by_id and not saved_by_id[cid].get("enabled", True):
        return "disabled"
    if cid in unreadable_ids:
        return "unreadable"
    if lost:
        return "corrupt_missing"
    if force_missing or (isinstance(saved_revisions, Mapping) and cid in saved_revisions):
        return "missing"
    return ""


def _collect_role_errors(
    raw_role_conns: Any,
    *,
    enabled_ids: set[str],
    saved_by_id: Mapping[str, Mapping[str, Any]],
    unreadable_ids: set[str],
    lost: bool,
    disabled_roles: frozenset[str] | tuple[str, ...] = (),
    saved_role_conns: Mapping[str, str] | None = None,
    saved_revisions: Mapping[str, Any] | None = None,
) -> tuple[list[tuple[str, str]], dict[str, str]]:
    """主接続が無効・読めない・削除済み・破損で欠けた役割を検出する（default へ落とさない）。"""
    role_errors: list[tuple[str, str]] = []
    unusable_role_map: dict[str, str] = {}
    saved_rc = saved_role_conns if isinstance(saved_role_conns, Mapping) else {}
    if isinstance(raw_role_conns, Mapping):
        for rk_raw, cid_raw in sorted(raw_role_conns.items()):
            rk = str(rk_raw or "").strip()
            cid = str(cid_raw or "").strip() if isinstance(cid_raw, str) else ""
            if not rk or not cid or cid in enabled_ids or rk in disabled_roles:
                continue
            from_saved = saved_rc.get(rk) == cid
            if tag := _missing_tag(
                cid, saved_by_id, unreadable_ids, lost,
                saved_revisions=saved_revisions, force_missing=from_saved,
            ):
                role_errors.append((rk, f"llm_connection_unusable:{cid}:{tag}"))
                unusable_role_map[rk] = cid
    return role_errors, unusable_role_map


def _collect_fallback_errors(
    raw_fallback: Any,
    *,
    enabled_ids: set[str],
    saved_by_id: Mapping[str, Mapping[str, Any]],
    unreadable_ids: set[str],
    lost: bool,
    saved_revisions: Mapping[str, Any] | None = None,
) -> tuple[str, ...]:
    """使えない予備の接続。候補から外すだけで、主接続と役割は止めず、理由を残す。"""
    if not isinstance(raw_fallback, Mapping):
        return ()
    role_fallbacks = raw_fallback.get("role_fallbacks")
    notes: list[str] = []
    for ids in [raw_fallback.get("fallback_connections"),
                *(role_fallbacks.values() if isinstance(role_fallbacks, Mapping) else ())]:
        for item in ids if isinstance(ids, (list, tuple)) else ():
            cid = item.strip() if isinstance(item, str) else ""
            if not cid or cid in enabled_ids:
                continue
            tag = _missing_tag(cid, saved_by_id, unreadable_ids, lost, saved_revisions=saved_revisions)
            if tag and (note := f"llm_fallback_skipped:{cid}:{tag}") not in notes:
                notes.append(note)
    return tuple(notes)


def _unusable_effective(connection_id: str) -> EffectiveLLM:
    """使えない役割の実効接続（LLM を呼ばない）。"""
    return EffectiveLLM(
        provider="none", base_url="", model="", api_key_env="",
        connection_id=connection_id, source="unusable",
        field_sources=tuple((key, "unusable") for key in ("connection", "provider", "base_url", "model")),
    )


def settings_block_reason(loaded: Any, *, corrupt_backup: bool, builtin: bool) -> str:
    """内蔵の既定へ落ちるのに保存した接続を失っていれば、LLM を始めない理由を返す。"""
    if not builtin:
        return ""
    if corrupt_backup:
        return CORRUPT_SETTINGS_REASON
    # 無効にした default は利用者の操作なので対象外。
    lost = loaded.broken or (
        not any(c["id"] == "default" for c in loaded.connections)
        and any(e.get("id") == "default" and "index" in e for e in loaded.errors))
    return LOST_DEFAULT_REASON if lost else ""


@dataclass(frozen=True)
class SavedLLM:
    """画面で保存した接続の状態と、運用者がこの実行で指定したもの。"""

    raw: Any = None  # ``wscan_settings.json`` の ``llm``
    corrupt_backup: bool = False
    yaml_cfg: Mapping[str, Any] | None = None
    explicit_default: bool = False  # 要求・CLI で provider / URL を指定した
    connection_id: str = ""  # 要求の ``llm_connection``
    models: Mapping[str, str] = field(default_factory=dict)  # 要求・CLI が明示した provider → model
    req_role_models: Mapping[str, str] = field(default_factory=dict)  # 要求・CLI が明示した role → model
    # ``explicit_default`` を別の目的で立てる呼び出し側が、実際に指定があったかを渡す。
    explicit_target: bool | None = None


def _merge_role_layers(
    *,
    req_rc: Mapping[str, str] | None = None,
    yaml_rc: Mapping[str, str] | None = None,
    saved_rc: Mapping[str, str] | None = None,
    req_models: Mapping[str, str] | None = None,
    yaml_models: Mapping[str, str] | None = None,
    saved_models: Mapping[str, str] | None = None,
    req_disabled: Any = None,
    yaml_disabled: Any = None,
    saved_disabled: Any = None,
    req_params: Any = None,
    yaml_params: Any = None,
    saved_params: Any = None,
    yaml_fb: Mapping[str, Any] | None = None,
    saved_fb: Mapping[str, Any] | None = None,
    request_source: str = "request",
    request_none: bool = False,
    request_explicit: bool = False,
    legacy_layers: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """要求/CLI > env > YAML > 保存 の順で役割設定を統合し、各項目の出所を返す（純粋）。

    層の順は同じ項目どうしで比べる。全体の provider・URL・model と役割ごとの指定は別の項目で、
    役割の指定が勝つ。例外は次の 2 つ。
    ``request_none``（要求/CLI が ``none``）は下の層の役割指定をすべて使わない。
    ``request_explicit``（要求/CLI が provider・model・URL・接続を指定）は保存の役割指定と予備を使わない。
    ``legacy_layers`` は agent/recon の専用キーを指定した層で、それより下の層の割当・モデルに勝つ。
    """
    def _clean_map(m: Any) -> dict[str, str]:
        if not isinstance(m, Mapping):
            return {}
        return {
            str(k).strip(): str(v).strip()
            for k, v in m.items()
            if str(k or "").strip() and isinstance(v, str) and v.strip()
        }

    def _allowed(src: str) -> bool:
        return src == request_source or not (request_none or (request_explicit and src == "saved"))

    def _shadowed_by_legacy(src: str, role: str) -> bool:
        layer = (legacy_layers or {}).get(role)
        return bool(layer) and (src == "saved" or (src == "yaml" and layer == request_source))

    rc: dict[str, str] = {}
    rc_src: dict[str, str] = {}
    for src, m in (("saved", saved_rc), ("yaml", yaml_rc), (request_source, req_rc)):
        for k, v in _clean_map(m).items():
            if _allowed(src) and not _shadowed_by_legacy(src, k):
                rc[k] = v
                rc_src[k] = src

    models: dict[str, str] = {}
    models_src: dict[str, str] = {}
    for src, m in (("saved", saved_models), ("yaml", yaml_models), (request_source, req_models)):
        for k, v in _clean_map(m).items():
            if _allowed(src) and not _shadowed_by_legacy(src, k):
                models[k] = v
                models_src[k] = src

    # disabled_roles は上位層の無効化を下位層が緩めない（和集合・最も強い出所を記録）。
    dis_src: dict[str, str] = {}
    for src, raw in (("saved", saved_disabled), ("yaml", yaml_disabled), (request_source, req_disabled)):
        for r in _parse_disabled_roles(raw):
            dis_src[r] = src
    disabled = tuple(sorted(dis_src))

    # params は (role, field) 単位で上位層が優先。
    p_vals: dict[str, dict[str, Any]] = {}
    p_srcs: dict[str, dict[str, str]] = {}
    for src, raw in (("saved", saved_params), ("yaml", yaml_params), (request_source, req_params)):
        for rk, rp in _parse_role_params(raw).items():
            if not _allowed(src):
                continue
            row_v = p_vals.setdefault(rk, {})
            row_s = p_srcs.setdefault(rk, {})
            for fname, fval in rp.to_dict().items():
                row_v[fname] = fval
                row_s[fname] = src
    params = {rk: RoleParams(**vals) for rk, vals in sorted(p_vals.items()) if vals}

    # fallback / on_llm_exhausted: YAML > 保存。内蔵値と同じ YAML の指定（空の予備・continue）は指定なし。
    yfb = yaml_fb if isinstance(yaml_fb, Mapping) else {}
    sfb = saved_fb if isinstance(saved_fb, Mapping) else {}
    if request_explicit:  # 明示した宛先を、保存の予備で別の宛先へ変えない。
        sfb = {"on_llm_exhausted": sfb.get("on_llm_exhausted")}
    merged_fb: dict[str, Any] = {}
    if yfb.get("fallback_connections"):
        merged_fb["fallback_connections"] = yfb["fallback_connections"]
    elif sfb.get("fallback_connections"):
        merged_fb["fallback_connections"] = list(sfb["fallback_connections"])
    merged_rf: dict[str, Any] = {}
    if isinstance(sfb.get("role_fallbacks"), Mapping):
        merged_rf.update(sfb["role_fallbacks"])
    if isinstance(yfb.get("role_fallbacks"), Mapping):
        for rk, val in yfb["role_fallbacks"].items():
            if val is not None:
                merged_rf[rk] = val
    if merged_rf:
        merged_fb["role_fallbacks"] = merged_rf
    if str(yfb.get("on_llm_exhausted") or "continue").strip() != "continue":
        merged_fb["on_llm_exhausted"] = yfb["on_llm_exhausted"]
    elif sfb.get("on_llm_exhausted") is not None:
        merged_fb["on_llm_exhausted"] = sfb["on_llm_exhausted"]

    return {
        "role_connections": rc,
        "role_connection_sources": rc_src,
        "role_models": models,
        "role_model_sources": models_src,
        "disabled_roles": disabled,
        "disabled_role_sources": tuple(sorted(dis_src.items())),
        "role_params": params,
        "role_param_sources": tuple((rk, tuple(sorted(s.items()))) for rk, s in sorted(p_srcs.items()) if s),
        "fallback": merged_fb,
    }


def attach_saved_connections(saved: SavedLLM, **args: Any) -> ConfigSnapshot:
    """``build_config_snapshot(**args)`` に、実際に使う保存接続と役割設定だけを足す（純粋）。

    保存接続・役割設定が選ばれも参照もされなければ、土台のスナップショットをそのまま返す。
    """
    from . import llm_settings

    base = build_config_snapshot(**args)
    loaded = llm_settings.load_saved_llm(saved.raw)
    yaml_cfg = saved.yaml_cfg if isinstance(saved.yaml_cfg, Mapping) else {}
    operator = set(llm_settings.operator_connection_owners(yaml_cfg, os.environ))
    operator.update(c.id for c in base.connections if not c.implicit)
    saved_by_id = {c["id"]: c for c in loaded.connections}
    usable = {cid for cid, c in saved_by_id.items() if c["enabled"] and cid not in operator}

    # 内蔵の既定（誰も指定していない）のときだけ、保存した default を使う。
    default = base.get_connection(base.default_connection_id)
    builtin = (
        not saved.explicit_default and "default" not in operator and default.implicit
        and (default.raw_provider == "none"
             or (default.raw_provider == "ollama" and default.base_url == DEFAULT_OLLAMA_URL))
    )
    selected = saved.connection_id or ("default" if builtin and "default" in usable else "")

    saved_fb = {
        "fallback_connections": loaded.fallback_connections,
        "role_fallbacks": loaded.role_fallbacks,
        "on_llm_exhausted": loaded.on_llm_exhausted,
    } if loaded.has_role_settings else {}
    request_none = bool(
        saved.explicit_default and not saved.connection_id and str(args.get("provider")) == "none"
    )
    merged = _merge_role_layers(
        yaml_rc=args.get("role_connections"),
        saved_rc=loaded.role_connections if loaded.has_role_settings else None,
        req_models=saved.req_role_models or None,
        yaml_models=args.get("role_models"),
        saved_models=loaded.models if loaded.has_role_settings else None,
        yaml_disabled=args.get("disabled_roles") if args.get("disabled_roles") is not None else yaml_cfg.get("disabled_roles"),
        saved_disabled=loaded.disabled_roles if loaded.has_role_settings else None,
        yaml_params=args.get("role_params") if args.get("role_params") is not None else yaml_cfg.get("params"),
        saved_params=loaded.params if loaded.has_role_settings else None,
        yaml_fb=args.get("fallback") if isinstance(args.get("fallback"), Mapping) else None,
        saved_fb=saved_fb or None,
        request_none=request_none,
        request_explicit=(saved.explicit_target if saved.explicit_target is not None
                          else bool(saved.explicit_default or saved.models or saved.connection_id)),
    )
    role_conns = merged["role_connections"]
    fallback = merged["fallback"]
    disabled_roles = merged["disabled_roles"]
    # ``none`` のときは、土台に残る YAML の役割指定を外して作り直す。
    has_role_extras = bool(
        role_conns or merged["role_models"] or disabled_roles or merged["role_params"]
        or loaded.has_role_settings or request_none
    )

    refs: list[Any] = [selected]
    refs += list(role_conns.values())
    if isinstance(fallback, Mapping):
        role_fallbacks = fallback.get("role_fallbacks")
        for ids in [fallback.get("fallback_connections"),
                    *(role_fallbacks.values() if isinstance(role_fallbacks, Mapping) else ())]:
            if isinstance(ids, (list, tuple)):
                refs += list(ids)
    used = usable & {r.strip() for r in refs if isinstance(r, str)}

    missing = dict(
        enabled_ids={c.id for c in base.connections if c.enabled} | usable,
        saved_by_id=saved_by_id,
        unreadable_ids={str(e.get("id") or "").strip() for e in loaded.errors if e.get("id")},
        lost=saved.corrupt_backup or loaded.broken,
        saved_revisions=loaded.revisions,
    )
    role_errors, unusable_roles = _collect_role_errors(
        role_conns, disabled_roles=disabled_roles, saved_role_conns=loaded.role_connections, **missing
    )
    fallback_errors = _collect_fallback_errors(fallback, **missing)
    block = settings_block_reason(
        loaded, corrupt_backup=saved.corrupt_backup,
        builtin=builtin and (not selected or (selected == "default" and "default" not in usable)))
    if not (selected or used or role_errors or fallback_errors or block or has_role_extras):
        return base

    connections = args.get("connections")
    extra = [{
        "id": cid, "provider": saved_by_id[cid]["provider"], "model": saved_by_id[cid]["model"],
        "base_url": "" if saved_by_id[cid]["provider"] in ("claude", "gemini") else saved_by_id[cid]["base_url"],
    } for cid in sorted(used)]
    snap = build_config_snapshot(**{
        **args,
        "connections": [*(connections if isinstance(connections, (list, tuple)) else ()), *extra],
        "role_connections": role_conns,
        "role_models": merged["role_models"],
        "fallback": fallback or args.get("fallback"),
        "disabled_roles": disabled_roles,
        "role_params": {k: v.to_dict() for k, v in merged["role_params"].items()},
    })
    conns = [_saved_item_to_connection(saved_by_id[c.id]) if c.id in used else c for c in snap.connections]
    default_id = selected or snap.default_connection_id
    if selected:
        conns = [replace(c, model=saved.models.get(c.provider) or c.model,
                         selected=bool(saved.connection_id) and not (c.saved or c.implicit))
                 if c.id == selected else c for c in conns]
    by_id = {c.id: c for c in conns if c.enabled}
    if default_id not in by_id:  # 検証の後に消えた接続を default へ落とさない
        raise RequestConnectionError("指定された llm_connection が見つかりません。")
    dis_src_map = dict(merged["disabled_role_sources"])
    roles = tuple((role, (
        _disabled_effective(dis_src_map.get(role, ""))
        if role in disabled_roles else
        _unusable_effective(unusable_roles[role])
        if role in unusable_roles else
        _resolve_single_role(
            role, connections_by_id=by_id, role_connections=dict(snap.role_connections),
            role_models=dict(snap.role_models), default_conn=by_id[default_id],
            default_models=dict(snap.default_models),
            is_legacy_default=snap.is_legacy_default and not selected,
            disabled_roles=disabled_roles,
            legacy_overrides=args.get("legacy_role_overrides"),
        )
    )) for role in ALL_ROLES)

    reasons = [_sanitize_public_warning(e.get("reason", "")) for e in loaded.errors if e.get("reason")]
    if block:
        reasons.insert(0, block)
    return replace(
        snap, connections=tuple(conns), roles=roles, default_connection_id=default_id,
        is_legacy_default=snap.is_legacy_default and not selected,
        usable=loaded.usable and not block and not role_errors,
        unusable_reasons=tuple(reasons), role_errors=tuple(role_errors), corrupt_blocked=bool(block),
        fallback_errors=fallback_errors,
        disabled_roles=disabled_roles,
        disabled_role_sources=merged["disabled_role_sources"],
        role_params=tuple(sorted(merged["role_params"].items())),
        role_param_sources=merged["role_param_sources"],
    )


def _pick_first(layers: tuple[tuple[str, Any], ...], default: Any) -> tuple[Any, str]:
    for source, value in layers:
        if value is not None and value != "":
            return value, source
    return default, "default"


def resolve_llm_config(
    cfg: Mapping[str, Any] | None = None,
    environ: Mapping[str, str] | None = None,
    saved: Any = None,
    request: Mapping[str, Any] | None = None,
    *,
    request_source: str = "request",
    corrupt_backup: bool = False,
) -> ConfigSnapshot:
    """要求/CLI > env > YAML > 保存 > 内蔵 の順で LLM 設定を解決する（純粋・秘密なし）。

    provider・base_url・model・接続 id・キーの出所は 1 つの接続からまとめて取る（別接続の値を混ぜない）。
    保存値が読めない・不正な場合は ``usable=False`` と理由を返す（他接続は落とさない）。
    保存値が空なら ``to_public_dict()`` は従来の ``build_config_snapshot`` と 1 バイトも変わらない。
    """
    from . import llm_settings

    raw_cfg = cfg if isinstance(cfg, Mapping) else {}
    env = os.environ if environ is None else environ
    req = request if isinstance(request, Mapping) else {}
    loaded = llm_settings.load_saved_llm(saved)
    unusable = tuple(_sanitize_public_warning(e.get("reason", "")) for e in loaded.errors if e.get("reason"))

    # 一覧 API と同じ関数で「運用者が所有する接続 ID」を確定する。
    operator_ids = llm_settings.operator_connection_owners(raw_cfg, env, req, request_source=request_source)
    env_openai = (env.get(llm_endpoint.ENV_BASE_URL) or env.get("OPENAI_BASE_URL") or "").strip()
    env_anthropic = (env.get("ANTHROPIC_BASE_URL") or "").strip()

    saved_by_id = {c["id"]: c for c in loaded.connections}
    saved_def = saved_by_id.get("default")
    use_saved_def = saved_def if (saved_def and saved_def.get("enabled", True) and "default" not in operator_ids) else None

    # 1. default 接続を 1 つの接続として一貫解決する（env base URL は provider を決めず、別接続の値を混ぜない）
    req_prov = req.get("provider") if req.get("provider") is not None else req.get("llm")
    cfg_prov = raw_cfg.get("provider") if raw_cfg.get("provider") is not None else raw_cfg.get("llm_provider")
    if use_saved_def is not None:
        provider, prov_src = use_saved_def["provider"], "saved"
        canon = llm_endpoint.canonical_provider(provider)
        base_url, base_src = use_saved_def["base_url"], "saved"
        model_key = f"{canon}_model" if canon in ("ollama", "openai", "gemini", "claude") else ""
        req_model = req.get("model") or (req.get(model_key) if model_key else None)
        eff_model, model_src = _pick_first((
            (request_source, req_model), ("saved", use_saved_def["model"]),
        ), DEFAULT_MODELS.get(canon, ""))
    else:
        provider, prov_src = _pick_first((
            (request_source, req_prov),
            ("yaml", cfg_prov or None),
        ), "ollama")
        canon = llm_endpoint.canonical_provider(str(provider))
        req_base = req.get("openai_base_url") or req.get("llm_base_url") or req.get("base_url")
        if canon == "openai":
            base_url, base_src = _pick_first((
                (request_source, req_base),
                ("yaml", raw_cfg.get("openai_base_url")),
                ("env", env_openai if str(provider) == llm_endpoint.OPENAI_COMPATIBLE else ""),
            ), llm_endpoint.DEFAULT_OPENAI_BASE)
        elif canon == "ollama":
            base_url, base_src = _pick_first((
                (request_source, req.get("ollama_url") or req.get("base_url")), ("yaml", raw_cfg.get("ollama_url")),
            ), DEFAULT_OLLAMA_URL)
        elif canon == "claude":
            base_url, base_src = _pick_first((("env", env_anthropic),), "https://api.anthropic.com")
        else:
            base_url, base_src = "", "default"
        model_key = f"{canon}_model" if canon in ("ollama", "openai", "gemini", "claude") else ""
        req_model = req.get("model") or (req.get(model_key) if model_key else None)
        eff_model, model_src = _pick_first((
            (request_source, req_model),
            ("yaml", raw_cfg.get(model_key) if model_key else None),
        ), DEFAULT_MODELS.get(canon, ""))

    _, policy_src = _pick_first((
        ("env", (env.get("WSCAN_LLM_SEND_POLICY") or "").strip()),
        (request_source, req.get("llm_send_policy") or req.get("send_policy")),
        ("yaml", raw_cfg.get("llm_send_policy") or raw_cfg.get("send_policy")),
    ), "local_only")
    _, timeout_src = _pick_first((
        (request_source, req.get("llm_timeout_seconds") if req.get("llm_timeout_seconds") is not None else req.get("timeout")),
        ("yaml", raw_cfg.get("llm_timeout_seconds") if raw_cfg.get("llm_timeout_seconds") is not None else raw_cfg.get("timeout_seconds")),
        ("saved", use_saved_def["timeout"] if use_saved_def else None),
    ), 30.0)
    _, retries_src = _pick_first((
        (request_source, req.get("llm_max_retries") if req.get("llm_max_retries") is not None else req.get("max_retries")),
        ("yaml", raw_cfg.get("llm_max_retries") if raw_cfg.get("llm_max_retries") is not None else raw_cfg.get("max_retries")),
        ("saved", use_saved_def["max_retries"] if use_saved_def else None),
    ), 2)

    # 2. 非シャドウの有効な保存接続を含めて build_config_snapshot を構築する。
    #    無効な保存 default は active_saved から外し、暗黙の接続を保存値で上書きしない。
    shadowed = tuple((item["id"], operator_ids[item["id"]]) for item in loaded.connections if item["id"] in operator_ids)
    active_saved = {
        item["id"]: item for item in loaded.connections
        if item["id"] not in operator_ids and not (item["id"] == "default" and not item.get("enabled", True))
    }

    # 2.5. 役割設定（要求/CLI > env > YAML > 保存）と agent/recon の既存レガシー上書きを合流する。
    yaml_conns = raw_cfg.get("connections") if "connections" in raw_cfg else raw_cfg.get("llm_connections")
    legacy_ov: dict[str, Any] = {}
    legacy_ov_src: dict[str, str] = {}
    for lk in ("agent_model", "agent_ollama_url", "hybrid_llm", "hybrid_model", "hybrid_ollama_url"):
        val, src = _pick_first(((request_source, req.get(lk)), ("yaml", raw_cfg.get(lk))), "")
        if val:
            legacy_ov[lk] = val
            legacy_ov_src[lk] = src
    if legacy_ov.get("hybrid_llm") == llm_endpoint.OPENAI_COMPATIBLE:
        hb, hb_src = _pick_first((
            (request_source, req.get("openai_base_url") or req.get("llm_base_url")),
            ("yaml", raw_cfg.get("openai_base_url")),
            ("env", env_openai),
        ), "")
        if hb:
            legacy_ov["openai_base_url"] = hb
            legacy_ov_src["hybrid_openai_base_url"] = hb_src

    legacy_layers: dict[str, str] = {}
    for role, keys in (("recon", ("hybrid_llm", "hybrid_model", "hybrid_ollama_url")),
                       ("agent", ("agent_model", "agent_ollama_url"))):
        if srcs := {legacy_ov_src[k] for k in keys if k in legacy_ov_src}:
            legacy_layers[role] = request_source if request_source in srcs else "yaml"

    # llm_connection 指定も「要求が接続を指定した」に含む（保存の役割指定は使わない）。
    request_explicit = req_prov not in (None, "") or any(
        req.get(k) not in (None, "")
        for k in ("llm_connection", "model", "openai_base_url", "llm_base_url", "base_url", "ollama_url",
                  "ollama_model", "openai_model", "gemini_model", "claude_model"))

    saved_fb = {
        "fallback_connections": loaded.fallback_connections,
        "role_fallbacks": loaded.role_fallbacks,
        "on_llm_exhausted": loaded.on_llm_exhausted,
    } if loaded.has_role_settings else {}
    yaml_fb = raw_cfg.get("llm_fallback") if isinstance(raw_cfg.get("llm_fallback"), Mapping) else raw_cfg
    merged_roles = _merge_role_layers(
        req_rc=req.get("role_connections") if isinstance(req.get("role_connections"), Mapping) else None,
        yaml_rc=raw_cfg.get("role_connections") if isinstance(raw_cfg.get("role_connections"), Mapping) else None,
        saved_rc=loaded.role_connections if loaded.has_role_settings else None,
        req_models=(req.get("models") if isinstance(req.get("models"), Mapping)
                    else req.get("role_models") if isinstance(req.get("role_models"), Mapping) else None),
        yaml_models=(raw_cfg.get("models") if isinstance(raw_cfg.get("models"), Mapping)
                     else raw_cfg.get("role_models") if isinstance(raw_cfg.get("role_models"), Mapping) else None),
        saved_models=loaded.models if loaded.has_role_settings else None,
        req_disabled=req.get("disabled_roles"),
        yaml_disabled=raw_cfg.get("disabled_roles"),
        saved_disabled=loaded.disabled_roles if loaded.has_role_settings else None,
        req_params=req.get("params"),
        yaml_params=raw_cfg.get("params"),
        saved_params=loaded.params if loaded.has_role_settings else None,
        yaml_fb=yaml_fb,
        saved_fb=saved_fb or None,
        request_source=request_source,
        request_none=str(req_prov or "").strip() == "none",
        request_explicit=request_explicit,
        legacy_layers=legacy_layers,
    )

    base_kw: dict[str, Any] = {
        "role_connections": merged_roles["role_connections"],
        "role_models": merged_roles["role_models"],
    }
    if req_prov is not None or use_saved_def is not None:
        base_kw["provider"] = str(provider)
    if canon == "openai" and (base_src in (request_source, "saved")):
        base_kw["openai_base_url"] = str(base_url)
    elif canon == "ollama" and (base_src in (request_source, "saved")):
        base_kw["ollama_url"] = str(base_url)
    if model_key and (req_model or model_src == "saved"):
        base_kw[model_key] = str(eff_model)
    if merged_roles["disabled_roles"]:
        base_kw["disabled_roles"] = merged_roles["disabled_roles"]
    if merged_roles["role_params"]:
        base_kw["role_params"] = {k: v.to_dict() for k, v in merged_roles["role_params"].items()}
    if merged_roles["fallback"]:
        base_kw["fallback"] = merged_roles["fallback"]
    if legacy_ov:
        base_kw["legacy_role_overrides"] = legacy_ov

    if active_saved:
        combined_raw = list(yaml_conns) if isinstance(yaml_conns, (list, tuple)) else []
        for item in active_saved.values():
            item_canon = llm_endpoint.canonical_provider(item["provider"])
            combined_raw.append({
                "id": item["id"], "provider": item["provider"],
                "base_url": "" if item_canon in ("claude", "gemini") else item["base_url"],
                "model": eff_model if (item["id"] == "default" and model_src == request_source) else item["model"],
                "enabled": bool(item["enabled"]),
            })
        base_kw["connections"] = combined_raw
    snap = build_config_snapshot(raw_cfg, **base_kw)

    # 実際に採った default 接続に合わせて provider / base_url / model の出所を確定する。
    def_conn = snap.get_connection(snap.default_connection_id)
    if def_conn is not None and not def_conn.implicit and def_conn.id not in active_saved:
        prov_src = "yaml"
        base_src = "env" if def_conn.base_url_from_env else "yaml"
        if def_conn.model and model_src == "default":
            model_src = "yaml"

    field_sources: dict[str, str] = {
        "provider": prov_src, "base_url": base_src, "model": model_src,
        "send_policy": policy_src, "timeout": timeout_src, "max_retries": retries_src,
    }
    merged_conns: list[LLMConnection] = []
    for conn in snap.connections:
        if not conn.implicit and conn.id in active_saved:
            item = active_saved[conn.id]
            merged_conns.append(LLMConnection(
                id=conn.id, provider=llm_endpoint.canonical_provider(item["provider"]), raw_provider=item["provider"],
                base_url=item["base_url"], model=conn.model, api_key_env="", enabled=bool(item["enabled"]),
                source="saved", revision=int(item["revision"]), saved=True, name=item["name"],
                auth_type=item["auth"]["type"], auth_header=item["auth"]["header"],
                header_names=tuple(sorted(item["headers"])), api_key_set=bool(item["api_key"]),
                api_key_destination=item["api_key_destination"], allowed_ops=tuple(item["allow"]),
                allow_private=bool(item["allow_private"]), tls_verify=bool(item["tls_verify"]),
                timeout=item["timeout"], max_retries=item["max_retries"],
                max_output=item["max_output"], concurrency=item["concurrency"],
                **parse_connection_limits(item),
            ))
            field_sources[f"connection:{conn.id}"] = "saved"
        else:
            conn_src = operator_ids.get(conn.id, "env" if conn.base_url_from_env else ("default" if conn.implicit else "yaml"))
            merged_conns.append(LLMConnection(
                id=conn.id, provider=conn.provider, raw_provider=conn.raw_provider, base_url=conn.base_url,
                model=conn.model, api_key_env=conn.api_key_env, enabled=conn.enabled,
                base_url_from_env=conn.base_url_from_env, explicit_api_key_env=conn.explicit_api_key_env,
                implicit=conn.implicit, source=conn_src, **limits_of(conn),
            ))
            field_sources[f"connection:{conn.id}"] = conn_src

    # YAML / 保存の role_connections / fallback_connections が無効・読めない・破損退避で欠けた
    # 保存接続 ID を指すときは default へ落とさず「使えない」役割として記録する（全 10 役割）。
    # YAML の role_connections / fallback_connections が無効・読めない・破損退避で欠けた
    # 保存接続 ID を指すときは default へ落とさず「使えない」役割として記録する。
    unreadable_ids = {str(e.get("id") or "").strip() for e in loaded.errors if e.get("id")}
    enabled_ids = {c.id for c in merged_conns if c.enabled}
    missing = dict(enabled_ids=enabled_ids, saved_by_id=saved_by_id,
                   unreadable_ids=unreadable_ids, lost=corrupt_backup or loaded.broken,
                   saved_revisions=loaded.revisions)
    disabled_roles = merged_roles["disabled_roles"]
    dis_src_map = dict(merged_roles["disabled_role_sources"])
    rc_src_map = merged_roles["role_connection_sources"]
    rm_src_map = merged_roles["role_model_sources"]
    role_errors, unusable_role_map = _collect_role_errors(
        merged_roles["role_connections"], disabled_roles=disabled_roles,
        saved_role_conns=loaded.role_connections, **missing
    )
    fallback_errors = _collect_fallback_errors(merged_roles["fallback"] or raw_cfg, **missing)

    conn_by_id = {c.id: c for c in merged_conns}

    def _role_field_sources(rname: str, eff: EffectiveLLM) -> tuple[tuple[str, str], ...]:
        c_used = conn_by_id.get(eff.connection_id)
        if rname in merged_roles["role_connections"] and eff.connection_id == merged_roles["role_connections"][rname]:
            c_src = rc_src_map.get(rname, field_sources.get(f"connection:{eff.connection_id}", eff.source))
            p_src = "saved" if (c_used and c_used.saved) else field_sources.get(f"connection:{eff.connection_id}", c_src)
            b_src = p_src
            if c_used and c_used.model:
                m_src = p_src
            elif rname in rm_src_map:
                m_src = rm_src_map[rname]
            else:
                m_src = "default"
            return (("connection", c_src), ("provider", p_src), ("base_url", b_src), ("model", m_src))
        if rname == "recon" and any(k in legacy_ov for k in ("hybrid_llm", "hybrid_model", "hybrid_ollama_url")):
            p_src = legacy_ov_src.get("hybrid_llm", prov_src)
            b_src = legacy_ov_src.get("hybrid_ollama_url") or legacy_ov_src.get("hybrid_openai_base_url") or base_src
            m_src = rm_src_map.get("recon") or legacy_ov_src.get("hybrid_model") or "default"
            return (("connection", p_src), ("provider", p_src), ("base_url", b_src), ("model", m_src))
        if rname == "agent" and any(k in legacy_ov for k in ("agent_model", "agent_ollama_url")):
            c_src = field_sources.get(f"connection:{eff.connection_id}", eff.source)
            p_src = "saved" if (c_used and c_used.saved) else prov_src
            b_src = legacy_ov_src.get("agent_ollama_url") or ("saved" if (c_used and c_used.saved) else base_src)
            m_src = rm_src_map.get("agent") or legacy_ov_src.get("agent_model") or model_src
            return (("connection", c_src), ("provider", p_src), ("base_url", b_src), ("model", m_src))
        c_src = field_sources.get(f"connection:{eff.connection_id}", eff.source)
        p_src = "saved" if (c_used and c_used.saved) else prov_src
        b_src = "saved" if (c_used and c_used.saved) else base_src
        m_src = rm_src_map.get(rname) or (model_src if eff.connection_id == "default" else c_src)
        return (("connection", c_src), ("provider", p_src), ("base_url", b_src), ("model", m_src))

    roles_with_sources = tuple((role_name, (
        _disabled_effective(dis_src_map.get(role_name, ""))
        if role_name in disabled_roles else
        _unusable_effective(unusable_role_map[role_name])
        if role_name in unusable_role_map else
        EffectiveLLM(
            provider=eff.provider,
            base_url=conn_by_id[eff.connection_id].base_url if (eff.connection_id in conn_by_id and conn_by_id[eff.connection_id].saved) else eff.base_url,
            model=eff.model,
            api_key_env="" if (conn_by_id.get(eff.connection_id) and conn_by_id[eff.connection_id].saved) else eff.api_key_env,
            connection_id=eff.connection_id, source=eff.source,
            field_sources=_role_field_sources(role_name, eff),
        )
    )) for role_name, eff in snap.roles)

    # 要求/CLI/env/YAML/保存で接続が決まれば続行し、内蔵の既定へ落ちるときだけ止める。
    block = settings_block_reason(loaded, corrupt_backup=corrupt_backup, builtin=bool(
        def_conn is not None and def_conn.implicit and prov_src == "default" and base_src == "default"))
    unusable_list = [block, *unusable] if block else list(unusable)

    return ConfigSnapshot(
        connections=tuple(merged_conns), role_connections=snap.role_connections, role_models=snap.role_models,
        roles=roles_with_sources, default_connection_id=snap.default_connection_id, default_models=snap.default_models,
        is_legacy_default=snap.is_legacy_default, warnings=snap.warnings,
        fallback_connections=snap.fallback_connections, role_fallbacks=snap.role_fallbacks,
        on_llm_exhausted=snap.on_llm_exhausted, field_sources=tuple(sorted(field_sources.items())),
        usable=loaded.usable and not block and not role_errors, unusable_reasons=tuple(unusable_list),
        shadowed_connections=shadowed, role_errors=tuple(role_errors), corrupt_blocked=bool(block),
        fallback_errors=fallback_errors,
        disabled_roles=disabled_roles,
        disabled_role_sources=merged_roles["disabled_role_sources"],
        role_params=tuple(sorted(merged_roles["role_params"].items())),
        role_param_sources=merged_roles["role_param_sources"],
    )


class RequestConnectionError(ValueError):
    """要求の ``llm_connection`` または接続指定の検証失敗。"""

    def __init__(self, message: str, *, status: int = 400, reason_code: str = "invalid_llm_connection") -> None:
        super().__init__(message)
        self.message, self.status, self.reason_code = message, status, reason_code


@dataclass(frozen=True)
class ResolvedRequestLLM:
    """要求（scan / hybrid / agent / probe）から解決した LLM 接続とポリシー。"""

    provider: str
    ollama_url: str
    base_url: str
    model: str
    endpoint: str
    policy: Any
    key_bound: bool
    connection_id: str = "default"
    saved_connection: LLMConnection | None = None
    snapshot: ConfigSnapshot | None = None
    secret_store: Any = None
    corrupt_blocked: bool = False
    unusable_reasons: tuple[str, ...] = ()
    # ``llm_connection`` で選んだ OpenAI 系の接続に付けるキー（"" は api_key_env の値が無い、None は対象外）。
    selected_key: str | None = None
    role_disabled: bool = False
    role_error: str = ""
    role_params: RoleParams | None = None

    def to_probe_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider, "ollama_url": self.ollama_url, "endpoint": self.endpoint,
            "base_url": self.base_url, "policy": self.policy, "key_bound": self.key_bound,
            "connection_id": self.connection_id, "saved_connection": self.saved_connection,
            "secret_store": self.secret_store, "corrupt_blocked": self.corrupt_blocked,
            "unusable_reasons": self.unusable_reasons, "selected_key": self.selected_key,
        }


def _narrow_policy(body: Mapping[str, Any], srv: Mapping[str, Any]):
    from . import llm_privacy

    rank = {"disabled": 0, "local_only": 1, "external_explicit": 2}
    srv_mode = str(srv.get("llm_send_policy") or "local_only").strip()
    srv_rank = rank.get(srv_mode, 0)
    mode_rank = srv_rank
    if "llm_send_policy" in body:
        b = str(body.get("llm_send_policy") or "").strip()
        mode_rank = min(mode_rank, rank.get(b, 0))
    send_policy = next(k for k, v in rank.items() if v == mode_rank)
    srv_allow = llm_privacy.strict_true(srv.get("allow_external_llm", False))
    allow_external = srv_allow
    if "allow_external_llm" in body:
        allow_external = allow_external and llm_privacy.strict_true(body.get("allow_external_llm"))
    srv_allowed = llm_privacy.normalize_allowed_endpoints(srv.get("allowed_llm_endpoints"))
    allowed = srv_allowed
    if "allowed_llm_endpoints" in body:
        requested = llm_privacy.normalize_allowed_endpoints(body.get("allowed_llm_endpoints"))
        if requested:
            allowed = (
                tuple(e for e in requested if e in allowed) or (llm_privacy.INVALID_ALLOWLIST_SENTINEL,)
                if allowed else requested
            )
    return (
        llm_privacy.LLMPrivacyPolicy(send_policy=send_policy, allow_external_llm=allow_external, allowed_endpoints=allowed),
        (srv_rank, srv_allow, srv_allowed),
    )


def _snapshot_with_selected_default(snap: ConfigSnapshot, conn: LLMConnection, model_override: str) -> ConfigSnapshot:
    """``llm_connection`` で選んだ接続を ``default`` として解決し直したスナップショットを返す。"""
    selected = replace(conn, model=model_override or conn.model, selected=not (conn.saved or conn.implicit))
    conns = tuple(selected if c.id == conn.id else c for c in snap.connections)
    by_id = {c.id: c for c in conns if c.enabled}
    role_conns = dict(snap.role_connections)
    role_models = dict(snap.role_models)
    default_models = dict(snap.default_models)
    roles = []
    for role_name, existing_eff in snap.roles:
        if snap.is_role_disabled(role_name) or role_name in dict(snap.role_errors):
            roles.append((role_name, existing_eff))
            continue
        eff = _resolve_single_role(
            role_name, connections_by_id=by_id, role_connections=role_conns, role_models=role_models,
            default_conn=selected, default_models=default_models, is_legacy_default=False,
            disabled_roles=snap.disabled_roles,
        )
        c_used = by_id.get(eff.connection_id)
        roles.append((role_name, EffectiveLLM(
            provider=eff.provider,
            base_url=c_used.base_url if (c_used and c_used.saved) else eff.base_url,
            model=eff.model,
            api_key_env="" if (c_used and c_used.saved) else eff.api_key_env,
            connection_id=eff.connection_id, source=eff.source,
            field_sources=existing_eff.field_sources,
        )))
    return replace(snap, connections=conns, roles=tuple(roles), default_connection_id=selected.id,
                   is_legacy_default=False)


def _probe_endpoint_for_conn(conn: LLMConnection | None) -> str:
    from . import llm_privacy

    if conn is None:
        return llm_privacy.resolve_provider_endpoint("ollama")
    if conn.provider == "ollama":
        return f"{conn.base_url.rstrip('/')}/api/tags"
    if conn.provider == "openai":
        return llm_endpoint.models_url(conn.base_url)
    if conn.provider == "claude" and conn.saved:
        return f"{conn.base_url.rstrip('/')}/v1/models"
    return llm_privacy.resolve_provider_endpoint(
        conn.raw_provider,
        openai_base_url=conn.base_url if conn.provider == "openai" else "",
        ollama_url=conn.base_url if conn.provider == "ollama" else "",
    )


def _resolved_from_conn(
    conn: LLMConnection | None, *, endpoint: str, policy: Any, key_bound: bool,
    snapshot: ConfigSnapshot, secret_store: Any, corrupt_blocked: bool,
    unusable_reasons: tuple[str, ...], fallback_ollama: str = "http://localhost:11434",
) -> ResolvedRequestLLM:
    canon = conn.provider if conn is not None else "ollama"
    b_url = conn.base_url if conn is not None else ""
    return ResolvedRequestLLM(
        provider=conn.raw_provider if conn else "ollama",
        ollama_url=b_url if canon == "ollama" else fallback_ollama,
        base_url=b_url if canon != "ollama" else "",
        model=conn.model if conn else "",
        endpoint=endpoint, policy=policy, key_bound=key_bound,
        connection_id=conn.id if conn else "default",
        saved_connection=conn if (conn and conn.saved) else None,
        snapshot=snapshot, secret_store=secret_store,
        corrupt_blocked=corrupt_blocked, unusable_reasons=unusable_reasons,
        selected_key=((resolve_connection_api_key(conn) or "")
                      if (conn and conn.selected and conn.provider == "openai") else None),
    )


def resolve_request_connection(
    body: Mapping[str, Any] | None,
    *,
    yaml_cfg: Mapping[str, Any] | None = None,
    default_scan_cfg: Mapping[str, Any] | None = None,
    saved_raw: Any = None,
    corrupt_backup: bool = False,
    environ: Mapping[str, str] | None = None,
    mode: str = "scan",
    request_source: str = "request",
    scan_request: bool = False,
) -> ResolvedRequestLLM:
    """検査要求（scan/hybrid/agent）と ``/llm/test``・``/llm/models`` の共有接続解決器。

    - ``llm_connection`` 指定時は実在し有効な接続だけを選び、宛先・認証・許可を変える同時指定は 400。
    - ``model`` の上書きは許す（Gemini 保存接続はモデル名の形式も検査）。
    - ``llm_connection`` 未指定時は既存規約（縮小ポリシー・``key_bound``）と ``resolve_llm_config`` を適用。
    """
    from . import llm_gate, llm_privacy, llm_settings, url_scope

    srv = default_scan_cfg if isinstance(default_scan_cfg, Mapping) else {}
    raw_body = body if isinstance(body, Mapping) else {}
    restored = url_scope.restore_config_urls(dict(raw_body), dict(srv))
    env = os.environ if environ is None else environ
    policy, (srv_rank, srv_allow, srv_allowed) = _narrow_policy(restored, srv)

    raw_conn_id = restored.get("llm_connection")
    if raw_conn_id is not None and not isinstance(raw_conn_id, str):
        raise RequestConnectionError("llm_connection は文字列で指定してください。", status=400)
    conn_id = (raw_conn_id or "").strip()

    loaded = llm_settings.load_saved_llm(saved_raw)
    if conn_id:
        if any(str(e.get("id") or "").strip() == conn_id for e in loaded.errors):
            raise RequestConnectionError("指定された llm_connection は設定が読めないため使用できません。", status=400)
        snap = resolve_llm_config(yaml_cfg, env, saved_raw, request={"llm_connection": conn_id},
                                  corrupt_backup=corrupt_backup)
        conn = snap.get_connection(conn_id)
        if conn is None:
            saved_disabled = next((c for c in loaded.connections if c["id"] == conn_id and not c.get("enabled", True)), None)
            if saved_disabled is not None:
                raise RequestConnectionError("指定された llm_connection は無効のため使用できません。", status=400)
            raise RequestConnectionError("指定された llm_connection が見つかりません。", status=400)
        if not conn.enabled:
            raise RequestConnectionError("指定された llm_connection は無効のため使用できません。", status=400)

        # 宛先・認証・許可を変える同時指定は 400（model の上書きは許す）。
        # Scan target transport settings never configure the selected LLM connection.
        forbidden_keys = ("auth", "api_key", "allow", "allow_private")
        if not scan_request:
            forbidden_keys += ("headers", "tls_verify")
        for forbidden in forbidden_keys:
            if restored.get(forbidden) not in (None, "", {}, []):
                raise RequestConnectionError(f"llm_connection 指定時は {forbidden} を上書きできません。", status=400)
        prov_keys = ("provider", "llm", "hybrid_llm") if mode == "hybrid" else ("provider", "llm")
        for pk in prov_keys:
            pv = str(restored.get(pk) or "").strip()
            if pv and pv not in (conn.raw_provider, conn.provider):
                raise RequestConnectionError("llm_connection と異なる provider は指定できません。", status=400)
        for uk in ("base_url", "openai_base_url", "llm_base_url", "ollama_url", "agent_ollama_url", "hybrid_ollama_url"):
            uv = str(restored.get(uk) or "").strip()
            if not uv:
                continue
            if not conn.base_url or not llm_settings.same_origin(uv, conn.base_url) or uv.rstrip("/") != conn.base_url.rstrip("/"):
                raise RequestConnectionError("llm_connection と異なる送り先 URL は指定できません。", status=400)
        rank = {"disabled": 0, "local_only": 1, "external_explicit": 2}
        for spk in ("llm_send_policy", "send_policy"):
            if spk in restored and restored.get(spk) not in (None, ""):
                req_rank = rank.get(str(restored.get(spk) or "").strip(), -1)
                if req_rank < 0 or req_rank != srv_rank:
                    raise RequestConnectionError("llm_connection 指定時は送信ポリシーを変更できません。", status=400)
        if "allow_external_llm" in restored and restored.get("allow_external_llm") is not None:
            if llm_privacy.strict_true(restored.get("allow_external_llm")) != srv_allow:
                raise RequestConnectionError("llm_connection 指定時は外部送信許可を変更できません。", status=400)
        if "allowed_llm_endpoints" in restored and restored.get("allowed_llm_endpoints") not in (None, [], ""):
            req_eps = llm_privacy.normalize_allowed_endpoints(restored.get("allowed_llm_endpoints"))
            if req_eps != srv_allowed:
                raise RequestConnectionError("llm_connection 指定時は許可エンドポイントを変更できません。", status=400)

        model_override = ""
        for mk in (("hybrid_model", "model", f"{conn.provider}_model") if mode == "hybrid"
                   else ("agent_model", "model", f"{conn.provider}_model") if mode == "agent"
                   else ("model", f"{conn.provider}_model")):
            mv = str(restored.get(mk) or "").strip()
            if mv:
                model_override = mv
                break
        if conn.saved and conn.provider == "gemini" and model_override and not llm_settings._GEMINI_MODEL_RE.fullmatch(model_override):
            raise RequestConnectionError("gemini の model 形式が不正です。", status=400)

        store = llm_gate.RuntimeSecretStore.snapshot_from_saved(loaded.connections) if loaded.connections else None
        selected_snap = _snapshot_with_selected_default(snap, conn, model_override)
        selected_conn = selected_snap.get_connection(conn.id) or conn
        role_name = "agent" if mode == "agent" else ("recon" if mode == "hybrid" else "")
        res = _resolved_from_conn(
            selected_conn, endpoint=_probe_endpoint_for_conn(selected_conn), policy=policy,
            key_bound=selected_conn.saved or selected_conn.implicit,
            snapshot=selected_snap, secret_store=store,
            corrupt_blocked=selected_conn.implicit and snap.corrupt_blocked,
            unusable_reasons=snap.unusable_reasons if not snap.usable else (),
        )
        if role_name:
            res = replace(
                res,
                role_disabled=selected_snap.is_role_disabled(role_name),
                role_error=selected_snap.role_error(role_name),
                role_params=selected_snap.params_for_role(role_name),
            )
        return res

    # llm_connection 未指定
    if mode == "probe":
        explicit_probe_target = any(restored.get(k) not in (None, "") for k in ("provider", "openai_base_url", "ollama_url"))
        if not explicit_probe_target:
            snap_def = resolve_llm_config(yaml_cfg, env, saved_raw, request=None, corrupt_backup=corrupt_backup)
            def_c = snap_def.get_connection(snap_def.default_connection_id)
            if snap_def.corrupt_blocked or (def_c is not None and def_c.saved):
                store = llm_gate.RuntimeSecretStore.snapshot_from_saved(loaded.connections) if loaded.connections else None
                return _resolved_from_conn(
                    def_c, endpoint=_probe_endpoint_for_conn(def_c), policy=policy,
                    key_bound=bool(def_c and def_c.saved), snapshot=snap_def, secret_store=store,
                    corrupt_blocked=snap_def.corrupt_blocked, unusable_reasons=snap_def.unusable_reasons,
                )
        provider = str(restored.get("provider") or "ollama").strip()
        ollama_url = str(restored.get("ollama_url") or "http://localhost:11434").strip()
        configured_base = str(srv.get("openai_base_url") or "").strip()
        base_url = str(restored.get("openai_base_url") or "").strip() or configured_base
        is_openai = provider in ("openai", "openai_compatible")
        resolved_base = llm_endpoint.resolve_instance_base(provider, base_url) if is_openai else ""
        configured_resolved = llm_endpoint.resolve_instance_base(provider, configured_base) if is_openai else ""
        canon = llm_endpoint.canonical_provider(provider)
        endpoint = (
            f"{ollama_url.rstrip('/')}/api/tags" if canon == "ollama"
            else llm_endpoint.models_url(resolved_base) if canon == "openai"
            else llm_privacy.resolve_provider_endpoint(provider, openai_base_url=resolved_base, ollama_url=ollama_url)
        )
        key_bound = bool(is_openai) and (
            llm_endpoint.models_url(resolved_base) == llm_endpoint.models_url(configured_resolved)
        )
        return ResolvedRequestLLM(
            provider=provider, ollama_url=ollama_url, base_url=resolved_base, model="",
            endpoint=endpoint, policy=policy, key_bound=key_bound,
        )

    # scan / hybrid / agent（llm_connection 未指定）
    mode_keys = (
        (("hybrid_llm", "hybrid_llm"), ("hybrid_model", "hybrid_model"),
         ("hybrid_ollama_url", "hybrid_ollama_url"), ("openai_base_url", "openai_base_url"))
        if mode == "hybrid" else
        (("llm", "provider"), ("agent_model", "agent_model"),
         ("agent_ollama_url", "agent_ollama_url"), ("openai_base_url", "openai_base_url"))
        if mode == "agent" else
        (("llm", "provider"), ("openai_base_url", "openai_base_url"), ("ollama_url", "ollama_url"),
         ("ollama_model", "ollama_model"), ("openai_model", "openai_model"), ("claude_model", "claude_model"), ("gemini_model", "gemini_model"))
    )
    req_map = {dst: restored[src] for src, dst in mode_keys if restored.get(src) not in (None, "")}
    snap = resolve_llm_config(
        yaml_cfg, env, saved_raw, request=req_map or None,
        request_source=request_source, corrupt_backup=corrupt_backup,
    )
    role_name = "agent" if mode == "agent" else ("recon" if mode == "hybrid" else "")
    has_saved = any(c.saved for c in snap.connections)
    store = llm_gate.RuntimeSecretStore.snapshot_from_saved(loaded.connections) if (has_saved and loaded.connections) else None
    if role_name:
        eff_role = snap.resolve_role(role_name)
        role_conn = snap.get_connection(eff_role.connection_id) if eff_role.connection_id else None
        role_disabled = snap.is_role_disabled(role_name)
        rerr = snap.role_error(role_name)
        has_mode_req = (
            any(restored.get(k) not in (None, "") for k in ("hybrid_llm", "hybrid_model", "hybrid_ollama_url"))
            if mode == "hybrid" else
            any(restored.get(k) not in (None, "") for k in ("llm", "agent_model", "agent_ollama_url", "openai_base_url"))
        )
        use_conn = (
            role_conn
            if (role_conn is not None
                and role_conn.provider == eff_role.provider
                and (snap.has_role_override(role_name)
                     or (role_conn.saved and not has_mode_req)))
            else None
        )
        if use_conn is not None:
            res = _resolved_from_conn(
                replace(use_conn, model=eff_role.model or use_conn.model),
                endpoint="", policy=policy, key_bound=use_conn.saved,
                snapshot=snap, secret_store=store, corrupt_blocked=snap.corrupt_blocked,
                unusable_reasons=snap.unusable_reasons,
                fallback_ollama=str(restored.get("ollama_url") or "http://localhost:11434"),
            )
            return replace(res, role_disabled=role_disabled, role_error=rerr,
                           role_params=snap.params_for_role(role_name))
        canon = eff_role.provider
        raw_prov = (
            str(restored.get("hybrid_llm") or "") if mode == "hybrid"
            else str(restored.get("llm") or "")
        ).strip() or (role_conn.raw_provider if role_conn else canon)
        if llm_endpoint.canonical_provider(raw_prov) != canon:
            raw_prov = canon
        return ResolvedRequestLLM(
            provider=raw_prov,
            ollama_url=eff_role.base_url if canon == "ollama" else str(restored.get("ollama_url") or "http://localhost:11434"),
            base_url=eff_role.base_url if canon != "ollama" else "",
            model=eff_role.model,
            endpoint="", policy=policy, key_bound=False,
            connection_id=eff_role.connection_id or "default",
            saved_connection=None, snapshot=snap, secret_store=store,
            corrupt_blocked=snap.corrupt_blocked, unusable_reasons=snap.unusable_reasons,
            role_disabled=role_disabled, role_error=rerr,
            role_params=snap.params_for_role(role_name),
        )
    def_c = snap.get_connection(snap.default_connection_id)
    return _resolved_from_conn(
        def_c, endpoint="", policy=policy, key_bound=bool(def_c and def_c.saved),
        snapshot=snap, secret_store=store, corrupt_blocked=snap.corrupt_blocked,
        unusable_reasons=snap.unusable_reasons,
        fallback_ollama=str(restored.get("ollama_url") or "http://localhost:11434"),
    )
