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

from dataclasses import dataclass
import os
import re
from typing import Any, Mapping

from . import llm_endpoint

STANDARD_ROLES: tuple[str, ...] = ("planner", "payload", "adaptive", "triage", "report")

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


@dataclass(frozen=True)
class EffectiveLLM:
    """ある役割に対して解決された実効 LLM 接続（秘密値は保持しない）。"""

    provider: str
    base_url: str
    model: str
    api_key_env: str
    connection_id: str
    source: str  # "role" | "default" | "env" | "legacy"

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

    def get_connection(self, connection_id: str) -> LLMConnection | None:
        for conn in self.connections:
            if conn.id == connection_id:
                return conn
        return None

    def resolve_role(self, role: str) -> EffectiveLLM:
        """指定役割の実効 LLM 接続を返す。優先順: role_connections -> role_models -> default。"""
        role_key = str(role or "").strip()
        for name, eff in self.roles:
            if name == role_key:
                return eff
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

    def to_public_dict(self) -> dict[str, Any]:
        """API / UI へ安全に返せる公開用サマリ（API キー値・env 値は一切含めない）。"""
        return {
            "default_connection_id": self.default_connection_id,
            "roles": [eff.to_public_dict(role=role) for role, eff in self.roles],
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


def _resolve_single_role(
    role: str,
    *,
    connections_by_id: Mapping[str, LLMConnection],
    role_connections: Mapping[str, str],
    role_models: Mapping[str, str],
    default_conn: LLMConnection | None,
    default_models: Mapping[str, str],
    is_legacy_default: bool,
) -> EffectiveLLM:
    def _fallback_model(provider: str) -> str:
        return default_models.get(provider) or DEFAULT_MODELS.get(provider, "")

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

    if default_conn is None:
        return EffectiveLLM(
            provider="none",
            base_url="",
            model="",
            api_key_env="",
            connection_id="default",
            source="legacy",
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
            ),
        )
        for r in STANDARD_ROLES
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
        return llm_endpoint.resolve_api_key(conn.raw_provider)
    return None
