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
    max_output: int | None = None
    concurrency: int | None = None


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

    def source_of(self, key: str) -> str:
        return dict(self.field_sources).get(key, "")

    def fallback_ids(self, role: str) -> tuple[str, ...]:
        """役割の候補順（自分自身を除く接続 ID）。

        ``role_fallbacks`` にキーがあればそれを使う（空リストは「切り替えない」）。
        キーが無ければ ``fallback_connections`` を継承する。
        """
        ids = dict(self.role_fallbacks).get(str(role or ""), self.fallback_connections)
        primary = self.resolve_role(role).connection_id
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

    def to_public_dict(self, *, policy: Any = None) -> dict[str, Any]:
        """API / UI へ安全に返せる公開用サマリ（API キー値・env 値・URL は一切含めない）。

        候補を持つ役割には ``fallbacks``（順序・外部/ローカル・現在の送信ポリシーでの可否）を付ける。
        ``policy`` 省略時は fail closed の ``local_only`` で判定する。
        """
        from . import llm_privacy

        policy = policy or llm_privacy.build_policy()
        roles = []
        for role, eff in self.roles:
            row: dict[str, Any] = eff.to_public_dict(role=role)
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
    fallback: Any = None,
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
        fallback_connections=clean_fallbacks,
        role_fallbacks=tuple(sorted(clean_role_fallbacks.items())),
        on_llm_exhausted=action,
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
        # 暗黙の default 接続の送信先は、要求の openai_base_url でありうる。
        return llm_endpoint.resolve_api_key(conn.raw_provider, conn.base_url if conn.implicit else None)
    return None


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
) -> ConfigSnapshot:
    """要求/CLI > env > YAML > 保存 > 内蔵 の順で LLM 設定を解決する（純粋・秘密なし）。

    保存値が読めない・不正な場合は ``usable=False`` と理由を返す（他接続は落とさない）。
    保存値が空なら ``to_public_dict()`` は従来の ``build_config_snapshot`` と 1 バイトも変わらない。
    """
    from . import llm_settings

    raw_cfg = cfg if isinstance(cfg, Mapping) else {}
    env = os.environ if environ is None else environ
    req = request if isinstance(request, Mapping) else {}
    loaded = llm_settings.load_saved_llm(saved)
    unusable_reasons = tuple(_sanitize_public_warning(e.get("reason", "")) for e in loaded.errors if e.get("reason"))

    # YAML / 要求の接続と既定値を既存ロジックで構築し、保存層と項目ごとの出所を重ねる。
    req_provider = req.get("provider") if req.get("provider") is not None else req.get("llm")
    cfg_provider = raw_cfg.get("provider") if raw_cfg.get("provider") is not None else raw_cfg.get("llm_provider")
    saved_by_id = {c["id"]: c for c in loaded.connections}
    saved_default = saved_by_id.get("default")
    saved_default_enabled = saved_default if (saved_default and saved_default.get("enabled", True)) else None

    yaml_conns_raw = raw_cfg.get("connections") if "connections" in raw_cfg else raw_cfg.get("llm_connections")
    yaml_explicit_ids = {
        str(c.get("id") or "").strip()
        for c in (yaml_conns_raw if isinstance(yaml_conns_raw, (list, tuple)) else ())
        if isinstance(c, Mapping) and str(c.get("id") or "").strip()
    }
    env_openai_base = (env.get(llm_endpoint.ENV_BASE_URL) or env.get("OPENAI_BASE_URL") or "").strip()
    env_anthropic_base = (env.get("ANTHROPIC_BASE_URL") or "").strip()
    env_model = (env.get(llm_endpoint.ENV_MODEL) or "").strip()
    env_policy = (env.get("WSCAN_LLM_SEND_POLICY") or "").strip()
    env_has_default = bool(env_openai_base or env_anthropic_base)

    # 1. スカラー項目ごとの優先解決（要求/CLI > env > YAML > 保存 > 内蔵）
    provider, provider_src = _pick_first((
        (request_source, req_provider),
        ("yaml", cfg_provider if cfg_provider not in (None, "") else None),
        ("saved", saved_default_enabled["provider"] if saved_default_enabled and "default" not in yaml_explicit_ids and not env_has_default else None),
    ), "ollama")
    canon = llm_endpoint.canonical_provider(str(provider))

    req_base = req.get("openai_base_url") or req.get("llm_base_url") or req.get("base_url")
    req_ollama = req.get("ollama_url")
    cfg_openai_base = raw_cfg.get("openai_base_url")
    cfg_ollama = raw_cfg.get("ollama_url")
    saved_base = saved_default_enabled["base_url"] if (saved_default_enabled and "default" not in yaml_explicit_ids and not env_has_default) else None

    if canon == "openai":
        env_base = env_openai_base if str(provider) == llm_endpoint.OPENAI_COMPATIBLE else ""
        base_url, base_src = _pick_first((
            (request_source, req_base),
            ("env", env_base),
            ("yaml", cfg_openai_base),
            ("saved", saved_base if saved_default_enabled and llm_endpoint.canonical_provider(saved_default_enabled["provider"]) == "openai" else None),
        ), llm_endpoint.DEFAULT_OPENAI_BASE)
    elif canon == "ollama":
        base_url, base_src = _pick_first((
            (request_source, req_ollama or req.get("base_url")),
            ("yaml", cfg_ollama),
            ("saved", saved_base if saved_default_enabled and llm_endpoint.canonical_provider(saved_default_enabled["provider"]) == "ollama" else None),
        ), DEFAULT_OLLAMA_URL)
    elif canon == "claude":
        base_url, base_src = _pick_first((
            ("env", env_anthropic_base),
            ("saved", saved_base if saved_default_enabled and llm_endpoint.canonical_provider(saved_default_enabled["provider"]) == "claude" else None),
        ), "https://api.anthropic.com")
    else:
        base_url, base_src = _pick_first((
            ("saved", saved_base if saved_default_enabled and llm_endpoint.canonical_provider(saved_default_enabled["provider"]) == canon else None),
        ), "")

    model_key = f"{canon}_model" if canon in ("ollama", "openai", "gemini", "claude") else ""
    req_model = req.get("model") or (req.get(model_key) if model_key else None)
    cfg_model = raw_cfg.get(model_key) if model_key else None
    saved_model = (saved_default_enabled["model"] if saved_default_enabled and "default" not in yaml_explicit_ids else None)
    eff_model, model_src = _pick_first((
        (request_source, req_model),
        ("env", env_model if str(provider) == llm_endpoint.OPENAI_COMPATIBLE else ""),
        ("yaml", cfg_model),
        ("saved", saved_model),
    ), DEFAULT_MODELS.get(canon, ""))

    _policy_val, policy_src = _pick_first((
        ("env", env_policy),
        (request_source, req.get("llm_send_policy") or req.get("send_policy")),
        ("yaml", raw_cfg.get("llm_send_policy") or raw_cfg.get("send_policy")),
    ), "local_only")
    _timeout_val, timeout_src = _pick_first((
        (request_source, req.get("llm_timeout_seconds") if req.get("llm_timeout_seconds") is not None else req.get("timeout")),
        ("yaml", raw_cfg.get("llm_timeout_seconds") if raw_cfg.get("llm_timeout_seconds") is not None else raw_cfg.get("timeout_seconds")),
        ("saved", saved_default_enabled["timeout"] if saved_default_enabled else None),
    ), 30.0)
    _retries_val, retries_src = _pick_first((
        (request_source, req.get("llm_max_retries") if req.get("llm_max_retries") is not None else req.get("max_retries")),
        ("yaml", raw_cfg.get("llm_max_retries") if raw_cfg.get("llm_max_retries") is not None else raw_cfg.get("max_retries")),
        ("saved", saved_default_enabled["max_retries"] if saved_default_enabled else None),
    ), 2)

    # 2. 既存の build_config_snapshot で YAML/既定の土台を作る（保存が無い場合の完全互換）
    base_kwargs: dict[str, Any] = {}
    if req_provider is not None:
        base_kwargs["provider"] = str(req_provider)
    elif cfg_provider is None and saved_default_enabled and "default" not in yaml_explicit_ids and not env_has_default:
        base_kwargs["provider"] = saved_default_enabled["provider"]
    if canon == "openai" and (req_base or (base_src == "saved" and base_url)):
        base_kwargs["openai_base_url"] = str(base_url)
    elif canon == "ollama" and (req_ollama or req.get("base_url") or (base_src == "saved" and base_url)):
        base_kwargs["ollama_url"] = str(base_url)
    if model_key and (req_model or model_src in ("env", "saved")):
        base_kwargs[model_key] = str(eff_model)

    snap = build_config_snapshot(raw_cfg, **base_kwargs)

    # 3. 接続一覧へ env/YAML > 保存 の優先順で合流する（秘密値は一切入れない）
    operator_ids: dict[str, str] = {}
    if env_has_default:
        operator_ids["default"] = "env"
    for cid in yaml_explicit_ids:
        operator_ids.setdefault(cid, "yaml")

    shadowed: list[tuple[str, str]] = []
    field_sources: dict[str, str] = {
        "provider": provider_src,
        "base_url": base_src,
        "model": model_src,
        "send_policy": policy_src,
        "timeout": timeout_src,
        "max_retries": retries_src,
    }

    merged_conns: list[LLMConnection] = []
    present_ids: set[str] = set()
    for conn in snap.connections:
        conn_src = operator_ids.get(conn.id, "env" if conn.base_url_from_env else ("default" if conn.implicit else "yaml"))
        if conn.implicit and conn.id == "default" and saved_default_enabled and conn.id not in operator_ids:
            # 暗黙の default は、非シャドウの保存 default で置き換える
            continue
        merged_conns.append(LLMConnection(
            id=conn.id, provider=conn.provider, raw_provider=conn.raw_provider,
            base_url=conn.base_url, model=conn.model, api_key_env=conn.api_key_env,
            enabled=conn.enabled, base_url_from_env=conn.base_url_from_env,
            explicit_api_key_env=conn.explicit_api_key_env, implicit=conn.implicit,
            source=conn_src,
        ))
        present_ids.add(conn.id)
        field_sources[f"connection:{conn.id}"] = conn_src

    for item in loaded.connections:
        cid = item["id"]
        if cid in operator_ids:
            shadowed.append((cid, operator_ids[cid]))
            continue
        if cid in present_ids:
            continue
        saved_conn = LLMConnection(
            id=cid,
            provider=llm_endpoint.canonical_provider(item["provider"]),
            raw_provider=item["provider"],
            base_url=item["base_url"],
            model=item["model"],
            api_key_env="",  # 保存接続は env キーを使わない
            enabled=bool(item["enabled"]),
            source="saved",
            revision=int(item["revision"]),
            saved=True,
            name=item["name"],
            auth_type=item["auth"]["type"],
            auth_header=item["auth"]["header"],
            header_names=tuple(sorted(item["headers"].keys())),
            api_key_set=bool(item["api_key"]),
            api_key_destination=item["api_key_destination"],
            allowed_ops=tuple(item["allow"]),
            allow_private=bool(item["allow_private"]),
            tls_verify=bool(item["tls_verify"]),
            timeout=item["timeout"],
            max_retries=item["max_retries"],
            max_output=item["max_output"],
            concurrency=item["concurrency"],
        )
        if cid == "default":
            merged_conns.insert(0, saved_conn)
        else:
            merged_conns.append(saved_conn)
        present_ids.add(cid)
        field_sources[f"connection:{cid}"] = "saved"

    roles_with_sources = tuple(
        (role_name, EffectiveLLM(
            provider=eff.provider, base_url=eff.base_url, model=eff.model,
            api_key_env="" if (saved_by_id.get(eff.connection_id) and eff.connection_id not in operator_ids) else eff.api_key_env,
            connection_id=eff.connection_id, source=eff.source,
            field_sources=(
                ("connection", field_sources.get(f"connection:{eff.connection_id}", eff.source)),
                ("provider", provider_src),
                ("base_url", base_src),
                ("model", model_src),
            ),
        ))
        for role_name, eff in snap.roles
    )

    return ConfigSnapshot(
        connections=tuple(merged_conns),
        role_connections=snap.role_connections,
        role_models=snap.role_models,
        roles=roles_with_sources,
        default_connection_id=snap.default_connection_id,
        default_models=snap.default_models,
        is_legacy_default=snap.is_legacy_default,
        warnings=snap.warnings,
        fallback_connections=snap.fallback_connections,
        role_fallbacks=snap.role_fallbacks,
        on_llm_exhausted=snap.on_llm_exhausted,
        field_sources=tuple(sorted(field_sources.items())),
        usable=loaded.usable,
        unusable_reasons=unusable_reasons,
        shadowed_connections=tuple(shadowed),
    )
