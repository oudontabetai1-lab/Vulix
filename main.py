#!/usr/bin/env python3
"""
WScan - Web Security Scanner
Automated security testing with real-time monitoring dashboard.

Usage:
  python main.py scan <url>
  python main.py scan <url> --payloads custom_payloads.yaml
  python main.py scan <url> --checks sqli xss
  python main.py scan <url> --depth 3 --headless --llm ollama
"""
import asyncio
import contextlib
import argparse
import json
import os
import sys
import webbrowser
from datetime import datetime
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

# Ensure the wscan package is importable
sys.path.insert(0, str(Path(__file__).parent))

from wscan import llm_privacy as _llm_privacy  # noqa: E402
# rich の Console が差し替えられる前に読み込み、本物へ当てる。
from wscan import output_masks  # noqa: E402
from wscan.settings_schema import (
    SOURCES, engine_args_from_args, engine_args_from_request, form_defaults, merge_exclusions,
    setting_sources,
)
from wscan.request_paths import REQUEST_PATH_FIELDS, RequestPathError  # noqa: E402
from wscan.mfa import (  # noqa: E402
    MAIL_KEYS, imap_destination, mail_layers, merge_saved_mail, own_mailbox_problems, saved_mail_conflicts,
)

# ──────────────────────────────────────────────────────────────────
# Config file loader (config/wscan.yaml)
# ──────────────────────────────────────────────────────────────────
_CONFIG_PATH = Path(__file__).parent / "config" / "wscan.yaml"
HYBRID_RECON_MAX_RETRIES = 2


def _positive_float(value):
    """argparse 用: 正の有限 float だけを受ける（0/負/NaN/inf を開始前に拒否）。"""
    import argparse
    from wscan.timeout_validation import validate_positive_timeout
    try:
        return validate_positive_timeout(value, "タイムアウト")
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _positive_int_or_float(value):
    """argparse 用: 正の有限 int または float を受ける（0/負/NaN/inf を開始前に拒否）。"""
    import argparse
    from wscan.timeout_validation import validate_positive_timeout
    try:
        f = validate_positive_timeout(value, "タイムアウト")
        return int(f) if float(f).is_integer() else f
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _cfg_timeout(value, default: float) -> float:
    """YAML の timeout 値を正規化する（空/非数値/非有限/非正は既定・純粋）。

    import 時の eager float() が空キー（None）や非数値で例外を投げ ``--help`` すら落ちるのを防ぐ。
    
    """
    import math
    try:
        v = float(value)
    except (TypeError, ValueError):
        return default
    return v if math.isfinite(v) and v > 0 else default


def _yaml_error_summary(exc: Exception) -> str:
    """YAML 読み込み失敗の要約。例外文は該当行（秘密値を含み得る）を引用するので使わない。"""
    mark = getattr(exc, "problem_mark", None)
    where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
    return f"{type(exc).__name__}{where}"


def _cfg_list(value, key: str) -> list[str]:
    """設定ファイルの一覧の値を文字列の一覧にする。文字列は 1 行 1 件。

    扱えない形と、区切りがあいまいな書き方は止める。黙って通すと除外が外れて攻撃対象になる。
    """
    if value is None:
        return []
    text_form = isinstance(value, str)
    items = value.splitlines() if text_form else value
    if isinstance(items, list) and all(
        not isinstance(v, bool) and (v is None or isinstance(v, (str, int, float))) for v in items
    ):
        # 空の要素は捨てる（空のパターンは全 URL に当たる）。
        texts = [text for v in items if v is not None and (text := str(v).strip())]
        # 一覧の要素のカンマは URL に含まれうるので受ける。
        spaced = (text_form or key.endswith("_urls")) and any(len(t.split()) > 1 for t in texts)
        if not spaced and not (text_form and any(c in t for t in texts for c in ",、，")):
            return texts
    raise SystemExit(
        f"[wscan] ERROR: 設定ファイルの {key} は、文字列（1 行 1 件）か、文字列の一覧で指定してください。"
        "カンマや空白で並べず、1 件ずつ一覧（- で始まる行）で書いてください。"
    )


def _load_config(path: Path = _CONFIG_PATH) -> dict:
    """
    Load config/wscan.yaml and return a flat dict of resolved values.
    Returns defaults silently if the file is missing or unparseable.
    """
    cfg: dict = {}
    if not path.exists():
        return cfg
    try:
        import yaml
        from wscan.textio import read_text_resilient
        raw = yaml.safe_load(read_text_resilient(path)) or {}
    except Exception as _yaml_exc:
        import sys
        print(
            f"[wscan] WARNING: failed to parse {path}: {_yaml_error_summary(_yaml_exc)} — using defaults.",
            file=sys.stderr,
        )
        return cfg

    # ── Flatten into a single namespace ──────────────────────────
    cfg["setting_sources"] = setting_sources(raw, os.environ)
    if "test_values" in raw:
        from wscan.test_values import validate as validate_test_values
        cfg["test_values"] = validate_test_values(raw.get("test_values"))
    memory_cfg = raw.get("assessment_memory", {})
    cfg["assessment_memory"] = memory_cfg if isinstance(memory_cfg, dict) else {}
    from wscan.workspace_model import load_workspace_config
    cfg["workspace"] = load_workspace_config(raw)
    s   = raw.get("scan",     {})
    b   = raw.get("browser",  {})
    l   = raw.get("llm",      {})
    m   = raw.get("monitor",  {})
    pl  = raw.get("planner",  {})
    a   = raw.get("auth",     {})
    f   = raw.get("features", {})
    le  = raw.get("learning", {})
    ct  = raw.get("ctf",      {})
    o   = raw.get("output",   {})

    from wscan.capability_manifest import get_default_checks
    from wscan.i18n import normalize_lang
    cfg["agent_vision"] = raw.get("agent_vision", "auto")
    cfg["agent_runtime_profile"] = str(raw.get("agent_runtime_profile", "standard") or "standard")
    cfg["report_lang"] = normalize_lang(o.get("language", "ja"))
    _cfg_checks = s.get("checks")
    cfg["checks"]                  = list(_cfg_checks) if _cfg_checks is not None else get_default_checks()
    cfg["depth"]                   = int(s.get("depth",     2))
    cfg["max_forms"]               = int(s.get("max_forms", 50))
    cfg["timeout"]                 = int(s.get("timeout",   30))
    cfg["request_delay"]           = float(s.get("request_delay", 0.5))
    cfg["navigation_retries"]      = int(s.get("navigation_retries", 2))
    cfg["exclude_fields"]          = _cfg_list(s.get("exclude_fields"), "scan.exclude_fields")
    cfg["exclude_urls"]            = _cfg_list(s.get("exclude_urls"), "scan.exclude_urls")
    cfg["target_urls"]             = _cfg_list(s.get("target_urls"), "scan.target_urls")
    cfg["access_urls"]             = _cfg_list(s.get("access_urls"), "scan.access_urls")
    cfg["manual_crawl_file"]       = str(s.get("manual_crawl_file", "") or "")
    cfg["proxy_export_file"]       = str(s.get("proxy_export_file", s.get("proxy_export", "")) or "")
    cfg["allow_state_changing_probes"] = bool(s.get("allow_state_changing_probes", False))
    cfg["state_profile"]           = str(s.get("state_profile", "unrestricted") or "unrestricted")
    cfg["llm_concurrency"]         = int(l.get("concurrency", 0) or 0)
    cfg["llm_budget"]              = l.get("budget")

    cfg["headless"]                = bool(b.get("headless", False))
    cfg["proxy"]                   = str(b.get("proxy", "") or "")
    cfg["tls_client_cert"]         = str(b.get("tls_client_cert", "") or "")
    cfg["tls_client_key"]          = str(b.get("tls_client_key", "") or "")
    cfg["tls_client_pfx"]          = str(b.get("tls_client_pfx", "") or "")
    cfg["tls_client_cert_password"] = str(b.get("tls_client_cert_password", "") or "")
    cfg["tls_ca_cert"]             = str(b.get("tls_ca_cert", "") or "")
    cfg["tls_verify"]              = bool(b.get("tls_verify", False))
    cfg["header_scope_enforce"]     = bool(b.get("header_scope_enforce", True))
    cfg["popup_header_intercept"]   = bool(b.get("popup_header_intercept", False))
    cfg["sasori_required"]          = bool(b.get("sasori_required", False))
    # オペレーター専用（YAML / WSCAN_SASORI_DIR のみ。ダッシュボード・REST・WS へ公開/受理しない）
    cfg["sasori_dir"]               = str(b.get("sasori_dir", "") or "")

    from copy import deepcopy as _deepcopy
    cfg["llm_raw"] = _deepcopy(l) if isinstance(l, dict) else {}
    cfg["llm_provider"]            = str(l.get("provider",     "ollama"))
    cfg["ollama_model"]            = str(l.get("ollama_model", "llama3"))
    cfg["ollama_url"]              = str(l.get("ollama_url") or "http://localhost:11434")
    cfg["openai_model"]            = str(l.get("openai_model", "gpt-4o-mini"))
    cfg["gemini_model"]            = str(l.get("gemini_model", "gemini-2.0-flash"))
    cfg["claude_model"]            = str(l.get("claude_model", "claude-haiku-4-5-20251001"))
    cfg["llm_timeout_seconds"]     = _cfg_timeout(l.get("timeout_seconds"), 30.0)
    cfg["llm_stream_timeout_seconds"] = _cfg_timeout(l.get("stream_timeout_seconds"), 90.0)
    cfg["llm_max_retries"]         = int(l.get("max_retries", 2))
    cfg["llm_send_policy"]         = (_llm_privacy.env_send_policy()
                                      or str(l.get("send_policy", "local_only") or "local_only"))
    cfg["allow_external_llm"]      = _llm_privacy.strict_true(l.get("allow_external_llm", False))
    # 不正な型の allowed_endpoints は番兵で全送信先を止める（黙って空＝制限なしにしない）
    cfg["allowed_llm_endpoints"]   = list(_llm_privacy.normalize_allowed_endpoints(l.get("allowed_endpoints", [])))
    # 外部 OpenAI 互換 LLM（tsuzumi2 等）のベース URL。config ファイルの値のみを
    # CLI/ダッシュボードの既定にする。env(WSCAN_LLM_BASE_URL/OPENAI_BASE_URL)は
    # ここで畳み込まない — 畳み込むと --llm openai(公式) 実行時に env 値が「明示指定」
    # として渡り、公式リクエストが互換エンドポイントへ飛んでしまう。env は
    # llm_endpoint 側で openai_compatible のときだけ解決される。
    cfg["openai_base_url"]         = str(l.get("openai_base_url", "") or "")
    cfg["role_models"]             = {
        str(k): str(v).strip()
        for k, v in (l.get("models", {}) or {}).items()
        if str(v).strip()
    }
    cfg["llm_connections"]         = l.get("connections")
    cfg["role_connections"]        = l.get("role_connections")
    # フォールバック（書いたキーだけを渡す。無い古い config は従来どおり）
    cfg["llm_fallback"]            = {
        k: l[k] for k in ("fallback_connections", "role_fallbacks", "on_llm_exhausted") if k in l
    }
    from wscan.llm_runtime import runtime_config_from_mapping
    cfg["llm_runtime"]             = runtime_config_from_mapping({"runtime": l.get("runtime", {})}).to_dict()

    cfg["monitor_enabled"]         = bool(m.get("enabled", True))
    cfg["port"]                    = int(m.get("port", 8765))
    cfg["host"]                    = str(m.get("host", "0.0.0.0"))
    cfg["auth_token"]              = str(m.get("auth_token", ""))
    # 出力の保持ポリシーと配信バッファ上限（0=無制限）。serve モードで自動削除・有界化に使う。
    from wscan.storage_ports import RetentionPolicy as _RetentionPolicy
    _ret_policy = _RetentionPolicy.from_mapping(m)
    cfg["retention_days"]          = _ret_policy.retention_days
    cfg["retention_max_scans"]     = _ret_policy.retention_max_scans
    cfg["retention_max_bytes"]     = _ret_policy.retention_max_bytes
    cfg["ws_queue_limit"]          = _ret_policy.ws_queue_limit
    cfg["event_history_limit"]     = _ret_policy.event_history_limit
    cfg["ws_send_timeout_seconds"] = _ret_policy.ws_send_timeout_seconds
    # スキャン対象スコープ（serve モードの誤爆・悪用防止。空=無制限）。
    cfg["allowed_target_hosts"]    = list(m.get("allowed_target_hosts", []) or [])
    cfg["denied_target_hosts"]     = list(m.get("denied_target_hosts", []) or [])
    # スキャンのウォッチドッグ（分。0=無効）。ハングしたスキャンを自動中断。
    cfg["scan_timeout_minutes"]    = float(m.get("scan_timeout_minutes", 0) or 0)
    # ダッシュボードの WebSocket で、同一オリジン以外に信頼する Origin（空=同一のみ）。
    cfg["allowed_ws_origins"]      = m.get("allowed_ws_origins", []) or []
    # 信頼できるリバースプロキシ配下で X-Forwarded-For を実クライアントIPとして使う。
    cfg["trust_proxy"]             = bool(m.get("trust_proxy", False))

    cfg["use_planner"]             = bool(pl.get("enabled",     True))
    cfg["interactive_plan"]        = bool(pl.get("interactive", False))

    cfg["login_url"]               = str(a.get("login_url",               "") or "")
    cfg["login_user_field"]        = str(a.get("login_user_field",        "username"))
    cfg["login_pass_field"]        = str(a.get("login_pass_field",        "password"))
    cfg["login_success_indicator"] = str(a.get("login_success_indicator", "") or "")
    cfg["auth_user"]               = str(a.get("auth_user", "") or "")
    cfg["auth_pass"]               = str(a.get("auth_pass", "") or "")
    cfg["mfa_type"]                = str(a.get("mfa_type", "") or "")
    cfg["mfa_field"]               = str(a.get("mfa_field", "") or "")
    cfg["mfa_selector"]            = str(a.get("mfa_selector", "") or "")
    cfg["mfa_email_account"]       = str(a.get("mfa_email_account", "") or "")
    cfg["mfa_email_address"]       = str(a.get("mfa_email_address", "") or "")
    cfg["mfa_email_imap_host"]     = str(a.get("mfa_email_imap_host", "") or "")
    cfg["mfa_email_imap_port"]     = str(a.get("mfa_email_imap_port", "") or "")
    cfg["mfa_email_imap_user"]     = str(a.get("mfa_email_imap_user", "") or "")
    cfg["mfa_email_imap_password"] = str(a.get("mfa_email_imap_password", "") or "")
    cfg["mfa_email_imap_ssl"]      = a.get("mfa_email_imap_ssl", None)
    cfg["mfa_totp_uri"]            = str(a.get("mfa_totp_uri", "") or "")
    cfg["mfa_totp_secret"]         = str(a.get("mfa_totp_secret", "") or "")
    cfg["mfa_totp_qr"]             = str(a.get("mfa_totp_qr", "") or "")
    cfg["mfa_totp_digits"]         = str(a.get("mfa_totp_digits", "") or "")
    cfg["mfa_totp_period"]         = str(a.get("mfa_totp_period", "") or "")
    cfg["mfa_totp_algorithm"]      = str(a.get("mfa_totp_algorithm", "") or "")
    cfg["bearer_token"]            = str(a.get("bearer_token", "") or "")
    cfg["headers_text"]            = str(a.get("headers_text", "") or "")

    cfg["dom_xss"]                 = bool(f.get("dom_xss",          False))
    cfg["ai_analysis"]             = bool(f.get("ai_analysis",      True))
    cfg["waf_detection"]           = bool(f.get("waf_detection",    True))
    cfg["payload_learning"]        = bool(f.get("payload_learning", True))
    cfg["community_payloads"]      = bool(f.get("community_payloads", True))
    cfg["component_intel"]         = bool(f.get("component_intel",   False))
    cfg["tls_scan"]                = bool(f.get("tls_scan",         False))
    cfg["sitemap_crawl"]           = bool(f.get("sitemap_crawl",    True))
    cfg["cvss_scores"]             = bool(f.get("cvss_scores",      True))
    cfg["skip_registration"]       = bool(f.get("skip_registration", True))
    cfg["open_report"]             = bool(f.get("open_report",      True))
    cfg["auto_config"]             = bool(f.get("auto_config",      False))
    cfg["spa_crawl"]               = bool(f.get("spa_crawl",        False))
    cfg["auto_spa_crawl"]          = bool(f.get("auto_spa_crawl",   True))
    cfg["interactive_crawl_review"] = bool(f.get("interactive_crawl_review", False))
    cfg["passive_observation"]     = bool(f.get("passive_observation", False))
    cfg["agent_jit_context"]       = bool(f.get("agent_jit_context", False))
    cfg["agent_experience_memory"] = bool(f.get("agent_experience_memory", False))
    cfg["agent_grounding_tools"]   = bool(f.get("agent_grounding_tools", True))
    cfg["exploration_only_profile"] = bool(f.get("exploration_only_profile", False))
    # engine も同じ設定ファイルから読む値。画面の初期値を合わせる。
    cfg["payload_evolution"]        = bool(f.get("payload_evolution", True))
    cfg["payload_mutation"]         = bool(f.get("payload_mutation", True))
    cfg["token_lifecycle_manager"]  = bool(f.get("token_lifecycle_manager", False))
    cfg["sasori_crawl"]             = bool(f.get("sasori_crawl", False))

    cfg["learning_file"]           = str(le.get("file", "") or "")

    cfg["ctf_mode"]                = bool(ct.get("enabled",      False))
    cfg["ctf_flag_pattern"]        = str(ct.get("flag_pattern",  "") or "")

    cfg["output_dir"]              = str(o.get("dir",           "") or "")
    cfg["payloads_file"]           = str(o.get("payloads_file", "") or "")

    acc = raw.get("accounts", {})
    acc = acc if isinstance(acc, dict) else {}
    # "false" などの文字列で自動登録が有効にならないよう、YAML の真偽値 true だけを採る。
    cfg["auto_register"] = acc.get("auto_register", False) is True
    count = acc.get("auto_register_count", 2)
    cfg["auto_register_count"] = count if type(count) is int and count >= 0 else 2
    cfg["accounts"] = _config_accounts(acc.get("list", []))

    n = raw.get("notifications", {})
    n = n if isinstance(n, dict) else {}
    url = n.get("webhook_url", "")
    cfg["notify_webhook"] = url.strip() if isinstance(url, str) else ""
    severity = n.get("min_severity", "high")
    cfg["notify_severity"] = severity if severity in ("critical", "high", "medium", "low") else "high"

    return cfg


def _operator_paths(config: dict) -> dict[str, tuple]:
    """serve の要求がそのまま送り返してよい、運用者指定のパス（項目名 → 値の並び）。"""
    qr = (config.get("mfa_totp_qr", ""), os.environ.get("WSCAN_MFA_TOTP_QR", ""))
    paths = {name: (config.get(name, ""),) for name in REQUEST_PATH_FIELDS}
    paths["mfa_totp_qr"] = paths["totp_qr"] = qr
    paths["proxy_export"] = paths["proxy_export_file"]
    return paths


def _config_accounts(entries) -> list[dict]:
    """YAML の accounts.list を正規化する。捨てた件数だけを警告し、値は出さない。"""
    if entries is None:
        return []
    if not isinstance(entries, list):
        print("[wscan] WARNING: accounts.list is not a list — ignored.", file=sys.stderr)
        return []
    accounts = []
    for entry in entries:
        if (isinstance(entry, dict) and isinstance(entry.get("username"), str)
                and isinstance(entry.get("password"), str)):
            role = entry.get("role")
            accounts.append({
                "username": entry["username"],
                "password": entry["password"],
                "role": role if isinstance(role, str) and role else "user",
            })
    if len(accounts) != len(entries):
        print(
            f"[wscan] WARNING: ignored {len(entries) - len(accounts)} invalid accounts.list entries.",
            file=sys.stderr,
        )
    return accounts


# Load once at import time so parse_args() can reference it
_CFG = _load_config()


def _apply_ws_origins(monitor) -> None:
    """/ws の追加の信頼 Origin を設定する（env が config より優先）。"""
    from wscan.url_scope import invalid_origins

    raw = os.environ.get("WSCAN_ALLOWED_WS_ORIGINS", "").strip() or _CFG.get("allowed_ws_origins") or []
    if isinstance(raw, str):
        raw = raw.replace(",", " ").split()
    monitor.allowed_ws_origins = [str(v).strip() for v in raw]
    for bad in invalid_origins(monitor.allowed_ws_origins):
        print(
            "[wscan] WARNING: allowed_ws_origins の値は無効です"
            f"（scheme://host[:port] のみ。ワイルドカード不可）: {bad!r}",
            file=sys.stderr,
        )


def _fast_mode_deterministic_note(
    *, llm, no_planner, no_ai_analysis, no_waf_detection, no_sitemap_crawl
) -> str:
    """FAST MODE が決定論寄りに落とした機能を明示する1行（LLM-008）。

    --fast は既定と組み合わさると LLM/planner/AI 分析を無効化するため、実行前に何が off に
    なったかを明示して「LLM 無効化が隠れる」のを防ぐ。上書き可能なのは LLM（--llm）のみで、
    他は fast が強制 off にする（enable フラグ無し）ことを正確に案内する。
    """
    parts = [
        f"LLM={llm}",
        "planner=" + ("off" if no_planner else "on"),
        "AI分析=" + ("off" if no_ai_analysis else "on"),
        "WAF検出=" + ("off" if no_waf_detection else "on"),
        "sitemap=" + ("off" if no_sitemap_crawl else "on"),
    ]
    # 上書き可能性を正確に案内する: LLM のみ --llm で維持できる（preset は既定 ollama のときだけ
    # none にするため）。planner/AI分析/WAF検出/sitemap は fast が強制 off にし enable フラグも
    # 無いため、維持したい場合は --fast を使わない（誤った「個別上書き可」を書かない・LLM-008）。
    return (
        "決定論寄り: " + " / ".join(parts)
        + "（LLM は --llm で維持可。planner/AI分析/WAF検出/sitemap は fast で off＝維持は --fast 非使用）"
    )


def _fast_mode_llm(current: str, *, explicit: bool, default: str = "ollama") -> str:
    """FAST MODE の LLM 決定（純粋）。--llm を明示したら（ollama 含め）尊重し、既定 provider の
    ときだけ none へ落とす。明示指定を尊重しないと ``--fast --llm ollama`` が none 化して
    「--llm で維持可」の案内が破綻する（LLM-008）。"""
    if explicit:
        return current
    return "none" if current == default else current


def _coerce_popup_header_intercept(value, default: bool = False) -> bool:
    """popup 初回ヘッダ傍受の明示 opt-in 値を安全に bool 化する。"""
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    normalized = str(value).strip().lower()
    if normalized in {"1", "true"}:
        return True
    if normalized in {"0", "false"}:
        return False
    return default


def _popup_header_intercept_default() -> bool:
    """env を config より優先して CLI の既定値を解決する。"""
    configured = _coerce_popup_header_intercept(
        _CFG.get("popup_header_intercept", False)
    )
    return _coerce_popup_header_intercept(
        os.environ.get("WSCAN_POPUP_HEADER_INTERCEPT"),
        default=configured,
    )


# 設定スナップショット等で永続化してはいけない秘匿フィールド。キー名に以下の
# 語を含む値（パスワード/シークレット/トークン/APIキー）は伏字にする。
_SECRET_KEY_TOKENS = ("password", "secret", "token", "bearer", "api_key", "apikey")
# 部分一致では拾えない明示キー（"auth_pass" は "password" を含まない、Cookie 系、
# TOTP QR の画像パスなど）。login_pass_field 等の「フィールド名」は秘匿でないため対象にしない。
# mfa_totp_qr はパス自体がシークレットを符号化した画像の所在を示すため伏せる。
# auth_user は資格情報（ログインユーザー名）のため、パスワードと同じく保存・配信しない。
# username は複数アカウント設定（accounts[]）のログインユーザー名で、3 文字以下でも伏せる。
_SECRET_EXACT_KEYS = (
    "auth_user",
    "auth_pass",
    "cookies",
    "low_priv_cookies",
    "mfa_totp_qr",
    "username",
)

# 値ベースの伏字でも変えない識別子キー。flow の field/selector、検査名、URL は
# 診断・再実行に必要な識別子なので、資格情報と一致しても置換しない。
_REDACT_IDENTIFIER_KEYS = frozenset(
    ("field", "field_name", "selector", "name", "action", "check_type", "type", "method",
     "id", "url", "landed_url")
)
# flow step の入力値キー。同じ step の field/name/selector が秘匿キーを含むときだけ伏せる
# （scan_config.json に flow の入力値が平文で残らないようにする）。
_REDACT_VALUE_KEYS = frozenset(("value", "input"))
# 入力欄名（field/selector）から資格情報らしさを判定する語。flow step の field/selector だけに
# 使い、トップレベルの設定キー判定（_SECRET_KEY_TOKENS）には広げない。ログインユーザー系の欄も
# 資格情報として扱う（4 文字未満の値は値ベース登録の対象外なので、欄名でしか伏せられない）。
_SECRET_HINT_TOKENS = _SECRET_KEY_TOKENS + (
    "passwd", "pwd", "pass", "username", "user", "login", "email", "auth_user",
)

# ダッシュボードへは空で配信する秘匿フィールド。空で戻ってきたら config へ
# フォールバックする。headers は値に認証情報を含み得るため同様に扱う。
_SERVE_SECRET_FALLBACK_KEYS = (
    "auth_user",
    "auth_pass",
    "cookies",
    "low_priv_cookies",
    "bearer",
    "mfa_totp_secret",
    "mfa_totp_uri",
    "mfa_totp_qr",
    "mfa_email_imap_password",
    "tls_client_cert_password",
    "headers",
)

_SERVE_SECRET_CONFIG_KEYS = {
    "bearer": "bearer_token",
    "headers": "headers_text",
}

_TOTP_SOURCE_KEYS = (
    "mfa_totp_uri",
    "mfa_totp_secret",
    "mfa_totp_qr",
)


def _credential_values(cfg: dict) -> set[str]:
    """cfg から値ベース伏字の対象になる資格情報値の集合を返す（純粋関数）。

    登録（``url_scope.register_secret_values``）と同じ閾値（``MIN_SECRET_LEN`` 以上）を使い、
    ``collect_configured_secret_values`` が集める値を対象にする。入れ子（accounts[] /
    flows[]）の値を「登録済みの資格情報と一致するか」で伏せるために使う。
    """
    from wscan.url_scope import MIN_SECRET_LEN

    items, _cookie_names = _configured_secret_values(cfg or {})
    values: set[str] = set()
    for _label, value in items:
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            continue
        text = str(value)
        if len(text) >= MIN_SECRET_LEN:
            values.add(text)
    return values


def _has_secret_hint(text: str) -> bool:
    """入力欄名などが資格情報らしい語を含むか（flow step の field/selector 判定用）。

    ログインユーザー系（username/user/login/email/auth_user 等）も対象。値ベース登録は
    4 文字未満を登録しないため、短いユーザー名や flow にだけ書かれたユーザー名はここでしか
    伏せられない。判定材料は field/selector 名だけで、識別子そのものは置換しない。
    """
    low = str(text or "").lower()
    return any(tok in low for tok in _SECRET_HINT_TOKENS)


def _redact_nested(key, value, placeholder: str, secret_values: set[str], hint: str = ""):
    """1 つの値を再帰的に伏字化する（dict/list の入れ子にも適用）。

    *hint* は同じ step の field/selector 名（flow の入力値が資格情報かを判定する材料）。
    識別子キー（field/selector/url/action 等）は値ベース置換の対象にしない。
    """
    lname = str(key).lower()
    if lname == "headers" and isinstance(value, dict):
        # ヘッダ名は診断に有用だが、値にはトークンや証明情報が含まれ得るため保存しない。
        return {str(name): placeholder for name in value}
    if lname == "headers" and isinstance(value, str) and value.strip():
        # headers_text 形式（"Name: Value" 複数行の文字列。config 由来）。
        return placeholder
    if lname == "mfa_totp_uri" and value not in ("", None):
        # otpauth URI はクエリに Base32 シークレットを含むため値全体を伏字にする。
        return placeholder
    if lname in _SECRET_EXACT_KEYS and value not in ("", None):
        # 部分一致では拾えない明示キー（ログインPW・Cookie 等）を伏字にする。
        return placeholder
    # 真偽値は秘密を持たない。名前に token などを含むスイッチまで伏せると値が変わる。
    if value not in ("", None) and not isinstance(value, bool) and any(tok in lname for tok in _SECRET_KEY_TOKENS):
        # 秘匿キーの値は中身の形（list/dict 等）に依らず丸ごと伏せる。
        return placeholder
    if isinstance(value, dict):
        step_hint = " ".join(
            str(v) for k, v in value.items()
            if str(k).lower() in ("field", "field_name", "name", "selector")
            and v not in ("", None)
        )
        return {
            k: _redact_nested(k, v, placeholder, secret_values, step_hint)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [
            _redact_nested(key, item, placeholder, secret_values, hint)
            for item in value
        ]
    if lname in _REDACT_IDENTIFIER_KEYS:
        # フィールド名・セレクタ・検査名・URL は識別子なので変えない。
        return value
    if isinstance(value, str):
        if value in secret_values:
            # 設定済みの資格情報と完全一致する値（flows[] の入力値など）。
            return placeholder
        if lname in _REDACT_VALUE_KEYS and _has_secret_hint(hint):
            # 登録済みでない値でも、password/token 欄への入力なら資格情報として伏せる。
            return placeholder
    return value


def _redact_secrets(cfg: dict, placeholder: str = "***REDACTED***") -> dict:
    """秘匿値を伏字にした設定のコピーを返す（ディスク保存・共有・配信用）。

    ダッシュボードは IMAP アプリパスワード等を「送信のみ・非保存」として扱うため、
    成果物（``scan_config.json``）や再接続クライアントへ平文で書き出さない。
    トップレベルのキー名判定に加え、``accounts[]`` や ``flows[]`` のような入れ子の
    list/dict にも再帰して適用する（追加アカウントの資格情報、flow の入力値）。

    *placeholder* を ``""`` にすると値を空にできる。フォーム初期値
    （``/api/config/defaults``。未認証 serve では誰でも読める）へ秘匿値を
    載せないために使う（``"***REDACTED***"`` を入れると欄に文字列が入ってしまう）。
    """
    source = cfg if isinstance(cfg, dict) else {}
    secret_values = _credential_values(source)
    return {
        key: _redact_nested(key, value, placeholder, secret_values)
        for key, value in source.items()
    }


def scan_config_snapshot(cfg: dict, submitted_at: str) -> dict:
    """``output/<scan>/scan_config.json`` の内容を返す（秘匿値は伏字。純粋関数）。"""
    return {
        "tool": "WScan",
        "kind": "wscan-scan-config-snapshot",
        "submitted_at": submitted_at,
        "config": _redact_secrets(cfg),
    }


def _configured_secret_values(cfg: dict):
    """送信設定から redaction 登録用の ``(items, cookie_names)`` を作る（純粋関数）。

    serve の ``scan_started`` はエンジンより先に配信されるため、エンジン構築時と同じ
    値集合を先に登録する必要がある。値集合の正典は
    ``url_scope.collect_configured_secret_values`` で、engine と共有する。

    ヘッダは engine へ渡すのと同じ有効ヘッダ（文字列形式の解釈＋Bearer 合成）に
    正規化してから渡す（Bearer はキー名で伏字にならない自由文へも現れ得るため）。
    """
    from wscan import url_scope
    from wscan.header_manager import apply_bearer

    headers = apply_bearer(
        _coerce_headers(cfg.get("headers")), cfg.get("bearer", "") or ""
    )
    return url_scope.collect_configured_secret_values(
        auth_user=cfg.get("auth_user"),
        auth_pass=cfg.get("auth_pass"),
        accounts=cfg.get("accounts") or [],
        cookies=cfg.get("cookies") or "",
        low_priv_cookies=cfg.get("low_priv_cookies") or "",
        # serve は Cookie ファイルを読み込まない（エンジンへも空リストを渡す）。
        cookie_list=[],
        low_priv_cookie_list=[],
        headers=headers,
    )


def _register_scan_secret_values(cfg: dict) -> None:
    """送信設定の資格情報値を値ベース redaction に登録する。

    ``scan_started`` はどのエンジンよりも先に配信されるため、エンジン構築時の
    登録（``ScanEngine._register_configured_secret_values``）に頼れない。最初の
    イベントから他のイベントと同じ伏字を通すため、配信前にここで登録する。
    値集合は engine と共有する純粋関数から作る（Bearer/文字列ヘッダも含む）。
    """
    from wscan import url_scope

    items, _cookie_names = _configured_secret_values(cfg)
    url_scope.register_secret_values(items)


def _clear_scan_secret_values() -> None:
    """値ベース redaction の登録を捨てる（スキャン境界・終了時）。"""
    from wscan import url_scope

    url_scope.clear_secret_values()


async def emit_scan_started(monitor, cfg: dict) -> None:
    """scan_started を他のイベントと同じ伏字経路で配信する（serve の最初のイベント）。"""
    _register_scan_secret_values(cfg)
    await monitor.emit_scan_started(_redact_secrets(cfg))


def resolve_submitted_totp_sources(
    cfg: dict,
    config_defaults: dict,
) -> tuple[str, str, str]:
    """serve で使う TOTP の (uri, secret, qr) を排他的に解決する。

    ダッシュボードから1つでも非空値が送られた場合は、送信された3項目だけを
    採用し、空だった項目を config で補わない。3項目とも空の場合に限り config
    の値へフォールバックする。
    """
    # 空白だけの値は未指定。後段のパス検査が空にするので、ここで指定ありと数えると判定がずれる。
    submitted = tuple(
        str((cfg or {}).get(key) or "").strip() for key in _TOTP_SOURCE_KEYS
    )
    if any(submitted):
        return submitted
    defaults = config_defaults or {}
    return tuple(defaults.get(key, "") or "" for key in _TOTP_SOURCE_KEYS)


def _origin(url) -> tuple | None:
    """秘密の送り先の比較用。ブラウザと解釈が割れ得る URL は None（どれとも一致させない）。"""
    text = str(url or "").strip()
    # ブラウザは "\\" を "/" と読むので、ホストの解釈が Python と変わる。
    if "\\" in text or any(c.isspace() or not c.isprintable() for c in text):
        return None
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return None
    return scheme, parts.hostname, port or (80 if scheme == "http" else 443)


def _route_unchanged(cfg: dict, defaults: dict) -> bool:
    """要求が通信の経路を変えていないか（proxy の指定、TLS 検証の緩和、CA の追加）。"""
    proxy, configured = cfg.get("proxy"), defaults.get("proxy")
    if proxy and proxy != configured and (_origin(proxy) is None or _origin(proxy) != _origin(configured)):
        return False
    # 要求の省略は検証しない指定になるので、緩和に含める。
    if defaults.get("tls_verify") and not cfg.get("tls_verify"):
        return False
    return not cfg.get("tls_ca_cert") or cfg.get("tls_ca_cert") == defaults.get("tls_ca_cert")


def _url_values(value) -> list | None:
    """要求の URL 一覧の項目を並びにする。型が違えば None。"""
    if value in (None, ""):
        return []
    if isinstance(value, str):
        return value.replace(",", "\n").split()
    return list(value) if isinstance(value, (list, tuple)) else None


def _login_destination_matches(cfg: dict, defaults: dict) -> bool:
    """要求の送り先がすべて、設定ファイルが指す送り先に含まれるか（scheme・host・port で比べる）。

    秘密はログインだけでなく対象のフォームや全ての要求に載るので、ブラウザが開く先を全部比べる。
    設定ファイルに送り先（login_url / target_urls / access_urls）が無ければ、どの URL とも一致しない。
    """
    configured_urls = [defaults.get("login_url"), *(defaults.get("target_urls") or []),
                       *(defaults.get("access_urls") or [])]
    configured = {_origin(u) for u in configured_urls if u} - {None}
    requested = [cfg.get("login_url"), cfg.get("url")]
    for key in ("target_urls", "access_urls"):
        values = _url_values(cfg.get(key))
        if values is None:
            return False
        requested += values
    flows = cfg.get("flows")
    for flow in flows if isinstance(flows, list) else []:
        steps = flow.get("steps") if isinstance(flow, dict) else None
        requested += [step.get("url") for step in steps or [] if isinstance(step, dict)]
    return _route_unchanged(cfg, defaults) and all(_origin(u) in configured for u in requested if u)


def _header_scope_widened(cfg: dict, defaults: dict) -> bool:
    """要求が認証ヘッダーの対象限定を外すか（外すと対象以外のホストにもヘッダーが届く）。"""
    from wscan.engine import _coerce_header_scope_enforce, env_locked_settings
    if "header_scope_enforce" in env_locked_settings():  # 環境変数の指定が要求より優先
        return False
    return (_coerce_header_scope_enforce(cfg.get("header_scope_enforce"), default=None) is False
            and _coerce_header_scope_enforce(defaults.get("header_scope_enforce"), default=True))


def _secret_destination_matches(key: str, cfg: dict, defaults: dict) -> bool:
    """サーバーに設定した秘密を、設定ファイルと同じ送り先へだけ補う（純粋関数）。

    要求で指定の無い項目は、設定ファイルと同じとみなす。
    """
    if key == "mfa_email_imap_password":
        configured = {name: defaults.get(k) for name, k in MAIL_KEYS.items()}
        requested = {name: cfg[k] if cfg.get(k) not in (None, "") else configured[name]
                     for name, k in MAIL_KEYS.items()}
        return imap_destination(requested) == imap_destination(configured)
    if key == "tls_client_cert_password":  # 証明書の読み出しにだけ使い、送らない
        return True
    if key in ("auth_user", "auth_pass"):
        user = cfg.get("auth_user")
        if user and user != defaults.get("auth_user"):
            return False
    if key in ("bearer", "headers") and _header_scope_widened(cfg, defaults):
        return False
    return _login_destination_matches(cfg, defaults)


def _is_blank_secret(key: str, value) -> bool:
    return value in ("", None) or (key == "headers" and value == {})


def apply_config_secret_fallback(cfg: dict, config_defaults: dict) -> dict:
    """空で届いた秘匿フィールドを config の値で補う（浅いコピーを返す。純粋関数）。

    ブラウザへ秘密を配信しない代償として、画面から空で戻る値は「未入力」とみなし
    サーバ側の設定値へフォールバックする。非空なら画面の入力値を優先する。
    TOTP の3ソースだけは1つでも画面入力があれば、他ソースを補完せず排他的に扱う。
    """
    resolved = dict(cfg or {})
    defaults = config_defaults or {}
    for key in _SERVE_SECRET_FALLBACK_KEYS:
        if key in _TOTP_SOURCE_KEYS:
            continue
        if not _is_blank_secret(key, resolved.get(key)) or not _secret_destination_matches(key, resolved, defaults):
            continue
        config_key = _SERVE_SECRET_CONFIG_KEYS.get(key, key)
        config_value = defaults.get(config_key)
        if config_value not in ("", None):
            resolved[key] = config_value
    # accounts.list は補わない: 要求側が login_url を選べるので、資格情報を任意の先へ送れてしまう。
    for key in ("auto_register", "auto_register_count"):
        if resolved.get(key) is None and key in defaults:
            resolved[key] = defaults[key]
    if any(key in resolved or key in defaults for key in _TOTP_SOURCE_KEYS):
        resolved.update(
            zip(
                _TOTP_SOURCE_KEYS,
                resolve_submitted_totp_sources(
                    cfg, defaults if _secret_destination_matches("mfa_totp", resolved, defaults) else {}),
            )
        )
    return resolved


_WITHHELD_LLM_KEY_REASON = (
    "LLM の送信先が設定ファイル（llm.openai_base_url）と環境変数 WSCAN_LLM_BASE_URL / OPENAI_BASE_URL の"
    "どちらとも違うため、サーバーの API キーは付けずに送ります。キーが要る場合は、このどちらかに送信先を書いてください。"
)
_WITHHELD_REASON = (
    "送り先か通信の扱い（proxy・CA・TLS 検証・認証ヘッダーの対象限定）が設定ファイルの指定と違うため、"
    "サーバーに設定した値は使いません。"
    "使うには {fix} に送り先を書いてください。")
_WITHHELD_MAIL_HINT = (
    "検査の画面のメール MFA 欄にメールアドレス・IMAP ホスト・パスワードを指定すると、そのメールはこの条件なしで使います。")
_INCOMPLETE_MAIL_REASON = (
    "パスワードを指定したメール（画面の保存値を含む）は利用者のメールとして使いますが、{items} が足りないか不正です。"
    "登録アカウントなどには切り替えません。{fix}")
_SAVED_MAIL_CONFLICT_REASON = (
    "画面で保存した MFA メールは、{items} と送り先が違うため使いません。どちらかをそろえる（設定ファイルと環境変数の変更は"
    "サーバーの再起動が必要）か、検査の画面のメール MFA 欄にメールアドレス・IMAP ホスト・パスワードを指定してください。")
_NO_MAIL_REASON = (
    "この検査にはメールの指定が無く、送り先が設定ファイルと違うため、メール MFA を使いません。"
    "検査の画面のメール MFA 欄にメールアドレス・IMAP ホスト・パスワードを指定してください。")
_MAIL_ITEM_NAMES = {
    "mfa_email_address": "メールアドレス（mfa_email_address、name@example.com の形）",
    "mfa_email_imap_host": "IMAP ホスト（mfa_email_imap_host）",
    "mfa_email_imap_port": "ポート（mfa_email_imap_port、1〜65535 か空欄）",
}


def bind_server_secrets(cfg: dict, defaults: dict, environ, saved=None) -> tuple[dict, list[dict]]:
    """serve の要求へサーバーの秘密と画面の保存メールを補い、使わない項目を [{key, reason}] で返す。

    環境変数の TOTP と IMAP パスワードは engine が直接読むので、使わないときは MFA を無効にする。
    利用者のメールかどうかはここだけで決め、engine へは ``mfa_own_mailbox`` で伝える。
    """
    from wscan import llm_endpoint

    resolved = apply_config_secret_fallback(cfg, defaults)
    resolved.pop("mfa_own_mailbox", None)  # 判定の結果は要求から受け取らない
    # engine と同じ決め方: 要求の指定が無ければ env、TOTP の値があれば env の指定が無い限り TOTP。
    declared = resolved.get("mfa_type")
    mfa_type = str(environ.get("WSCAN_MFA_TYPE", "") if declared is None else declared).strip().lower()
    env_totp = any(environ.get(name, "").strip() for key in _TOTP_SOURCE_KEYS for name in SOURCES[key][1])
    yaml_totp = any(defaults.get(key) for key in _TOTP_SOURCE_KEYS)
    totp_used = mfa_type == "totp" or (declared is None and (yaml_totp or "WSCAN_MFA_TYPE" not in environ))
    # 秘密を外部の TOTP プロバイダ（MCP）が持つ構成も、サーバーの秘密として扱う。
    external_totp = mfa_type == "totp" and bool(str(environ.get("WSCAN_MFA_TOTP_ARGS", "")).strip())
    withheld = [
        key for key in _SERVE_SECRET_FALLBACK_KEYS
        if key not in _TOTP_SOURCE_KEYS and (key != "mfa_email_imap_password" or mfa_type == "email")
        and _is_blank_secret(key, resolved.get(key))
        and defaults.get(_SERVE_SECRET_CONFIG_KEYS.get(key, key)) not in ("", None)
    ]
    if (totp_used and (env_totp or yaml_totp or external_totp) and not any(resolved.get(k) for k in _TOTP_SOURCE_KEYS)
            and not _secret_destination_matches("mfa_totp", resolved, defaults)):
        withheld.append("mfa_totp")
        if env_totp or external_totp:
            resolved["mfa_type"] = ""
    configured_mail, env_mail = mail_layers(defaults, environ)
    if mfa_type == "email" and env_mail.get("password") and not resolved.get("mfa_email_imap_password"):
        operator = {**env_mail, **configured_mail}
        target = {**operator, **{name: resolved[k] for name, k in MAIL_KEYS.items()
                                 if resolved.get(k) not in (None, "")}}
        if target.get("host") and (not operator.get("host")
                                   or imap_destination(target) != imap_destination(operator)):
            if "mfa_email_imap_password" not in withheld:
                withheld.append("mfa_email_imap_password")
            resolved["mfa_type"] = ""
    password_before_saved = resolved.get("mfa_email_imap_password")
    resolved = merge_saved_mail(resolved, defaults, environ, saved or {})  # 画面の保存値は一番弱い層
    mail_reason = _WITHHELD_REASON.format(fix="scan.target_urls か auth.login_url") + _WITHHELD_MAIL_HINT
    if mfa_type == "email":
        # 受け取ったコードはログイン先へ入力される。パスワードを出した層で決める：
        # 要求か画面の保存値なら利用者のメール、それ以外（設定ファイル・env・登録アカウント）はサーバーのメール。
        typed = str(cfg.get("mfa_email_imap_password") or "").strip()
        from_screen = not password_before_saved and bool(resolved.get("mfa_email_imap_password"))
        if typed or from_screen:
            problems = own_mailbox_problems(resolved)
            if problems:
                mail_reason = _INCOMPLETE_MAIL_REASON.format(
                    items="、".join(_MAIL_ITEM_NAMES[key] for key in problems),
                    fix="検査の画面のメール MFA 欄で指定してください。" if typed else
                    "設定画面の MFA メールを保存し直すか、検査の画面のメール MFA 欄で指定してください。")
                withheld.append("mfa_email")
                resolved["mfa_type"] = ""
            else:
                resolved["mfa_own_mailbox"] = True
        else:
            if not _secret_destination_matches("mfa_email", resolved, defaults):
                withheld.append("mfa_email")
                resolved["mfa_type"] = ""
                named = ("mfa_email_account", *(k for name, k in MAIL_KEYS.items() if name != "ssl"))
                if not (any(resolved.get(k) for k in named) or configured_mail or env_mail
                        or defaults.get("mfa_email_account")
                        or environ.get("WSCAN_MFA_EMAIL_ACCOUNT", "").strip()):
                    mail_reason = _NO_MAIL_REASON
            # 保存したパスワードが要るのに、ほかの指定と送り先が違って補えなかった。
            conflicts = [] if password_before_saved or env_mail.get("password") else saved_mail_conflicts(
                cfg, defaults, environ, saved or {})
            if conflicts:
                mail_reason = _SAVED_MAIL_CONFLICT_REASON.format(items="、".join(conflicts))
                if "mfa_email" not in withheld:
                    withheld.append("mfa_email")
    # 実際の送信先が設定外の検査には、環境変数の API キーを付けない（llm_endpoint.resolve_api_key）。
    # 要求が base URL を省くと env か公式の宛先になるので、要求の欄でなく解決後の値で判定する。
    providers = (cfg.get("llm"), cfg.get("hybrid_llm") if cfg.get("hybrid_mode") else None)
    if (llm_endpoint.OPENAI_COMPATIBLE in providers
            and any(environ.get(n, "").strip() for n in (llm_endpoint.ENV_API_KEY, "OPENAI_API_KEY"))
            and not llm_endpoint.key_destination_allowed(
                llm_endpoint.OPENAI_COMPATIBLE,
                llm_endpoint.resolve_instance_base(llm_endpoint.OPENAI_COMPATIBLE, cfg.get("openai_base_url")),
                defaults.get("openai_base_url"), environ)):
        withheld.append("llm_api_key")
    reasons = {
        "llm_api_key": _WITHHELD_LLM_KEY_REASON,
        "mfa_email": mail_reason,
        "mfa_email_imap_password": _WITHHELD_REASON.format(fix="auth.mfa_email_imap_host などメールの接続先の項目"),
    }
    default = _WITHHELD_REASON.format(fix="scan.target_urls か auth.login_url")
    return resolved, [{"key": key, "reason": reasons.get(key, default)} for key in withheld]


def _record_withheld(engine, monitor) -> None:
    """使わなかったサーバーの秘密を、レポートの observability に残す。"""
    if monitor.withheld:
        engine.wave_errors.extend(f"secret_withheld:{n['key']}" for n in monitor.withheld)


def _coerce_headers(value) -> dict:
    """config/ダッシュボード由来の headers を dict へ正規化する（純粋関数）。

    文字列（headers_text 形式）は parse_header_lines で解釈し、dict はコピーを返す。
    None/空/解釈不能は空 dict。
    """
    if isinstance(value, dict):
        return dict(value)
    if not isinstance(value, str) or not value.strip():
        return {}
    try:
        from wscan.header_manager import parse_header_lines

        return parse_header_lines(value)
    except Exception:
        return {}


def _safe_int(value, default: int = 0) -> int:
    """数値に解釈できない入力を default に落とす（純粋関数）。"""
    if value in ("", None):
        return default
    try:
        if isinstance(value, str) and not value.strip().isascii():
            return default
        parsed = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return parsed if parsed >= 0 else default


_SERVE_INT_DEFAULTS = {
    "agent_max_steps": 50,
    "hybrid_max_steps": 30,
    "depth": 2,
    "timeout": 30,
    "max_forms": 50,
    "concurrency": 1,
    "llm_max_retries": 2,
    "mfa_totp_digits": 0,
    "mfa_totp_period": 0,
    "max_payloads": 0,
    "navigation_retries": 2,
    "auto_register_count": 2,
}


def _coerce_serve_ints(cfg: dict) -> tuple[dict, dict]:
    """serve の整数設定を正規化し、実際の誤入力を返す（純粋関数）。"""
    values: dict = {}
    invalid: dict = {}
    source = cfg or {}
    for key, default in _SERVE_INT_DEFAULTS.items():
        raw = source.get(key, default)
        parsed = _safe_int(raw, -1)
        if parsed < 0:
            parsed = default
            # 空欄/None はダッシュボード上の「未指定」なので警告対象にしない。
            if raw not in ("", None):
                invalid[key] = raw
        values[key] = parsed
    return values, invalid


def _scan_window_wait_seconds(
    now: datetime,
    allowed_hours=None,
    forbidden_hours=None,
):
    """Agent 系処理を開始できるまでの秒数を返す純粋関数。

    時間帯設定が無ければ ``None``、現在許可中なら ``0.0`` を返す。
    指定済みルールが全て不正、または探索範囲内に許可時間が無い場合は
    fail-closed を示す ``float("inf")`` を返す。
    """
    if not allowed_hours and not forbidden_hours:
        return None

    from wscan import time_window

    allowed = time_window.parse_windows(allowed_hours)
    forbidden = time_window.parse_windows(forbidden_hours)
    if (
        (bool(allowed_hours) and not allowed)
        or (bool(forbidden_hours) and not forbidden)
    ):
        return float("inf")
    if time_window.is_allowed(now, allowed, forbidden):
        return 0.0
    return time_window.seconds_until_allowed(now, allowed, forbidden)


def _hybrid_recon_wait_seconds(
    now: datetime,
    allowed_hours=None,
    forbidden_hours=None,
):
    """後方互換用: Hybrid 偵察の時間帯判定。"""
    return _scan_window_wait_seconds(now, allowed_hours, forbidden_hours)


async def _wait_for_scan_window(
    monitor,
    allowed_hours=None,
    forbidden_hours=None,
    *,
    phase_label: str,
    now_fn=None,
    sleep_fn=None,
) -> bool:
    """serve の Agent 系フェーズ前で時間帯ゲートを待つ。

    待機中は dashboard の既存 command queue を短い間隔で確認し、abort を
    受けたら ``False`` を返す。後続フェーズ向けのその他のコマンドは、ゲート通過時に
    元の queue へ戻す。
    """
    if not allowed_hours and not forbidden_hours:
        return not _scan_abort_requested(monitor)

    now_fn = now_fn or datetime.now
    sleep_fn = sleep_fn or asyncio.sleep
    deferred_commands = []
    announced = False

    while True:
        abort_requested = _scan_abort_requested(monitor)
        while True:
            try:
                command = monitor.command_queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            if str(command).lower().strip() in ("abort", "q"):
                _mark_scan_aborted(monitor)
                abort_requested = True
            else:
                deferred_commands.append(command)

        if abort_requested:
            await monitor.emit_status(f"{phase_label} を中断しました。", "aborted")
            return False

        wait = _scan_window_wait_seconds(
            now_fn(), allowed_hours, forbidden_hours
        )
        if wait is None or wait <= 0:
            if _scan_abort_requested(monitor):
                await monitor.emit_status(f"{phase_label} を中断しました。", "aborted")
                return False
            for command in deferred_commands:
                monitor.command_queue.put_nowait(command)
            if announced:
                await monitor.emit_status(
                    f"検査可能時間帯になりました。{phase_label} を開始します。",
                    "running",
                )
            return True

        if wait == float("inf"):
            if _scan_abort_requested(monitor):
                await monitor.emit_status(f"{phase_label} を中断しました。", "aborted")
                return False
            await monitor.emit_status(
                "検査可能時間帯に到達できない設定のため、"
                f"{phase_label} を中断しました。",
                "warning",
            )
            return False

        if not announced:
            await monitor.emit_status(
                f"検査可能時間外 — {phase_label} を約 {int(wait)} 秒待機",
                "paused",
            )
            announced = True

        # dashboard の abort に素早く反応できるよう、長い待機を細かく刻む。
        await sleep_fn(min(0.5, max(0.05, wait)))


def _scan_abort_event(monitor):
    """Return the per-scan abort latch, creating it for lightweight test doubles."""
    event = getattr(monitor, "scan_abort_event", None)
    if event is None:
        event = asyncio.Event()
        monitor.scan_abort_event = event
    return event


def _scan_abort_requested(monitor) -> bool:
    return _scan_abort_event(monitor).is_set()


def _mark_scan_aborted(monitor) -> None:
    _scan_abort_event(monitor).set()


async def _wait_for_hybrid_recon_window(
    monitor,
    allowed_hours=None,
    forbidden_hours=None,
    *,
    now_fn=None,
    sleep_fn=None,
) -> bool:
    """後方互換用: serve Hybrid の Phase 1 前で時間帯ゲートを待つ。"""
    return await _wait_for_scan_window(
        monitor,
        allowed_hours,
        forbidden_hours,
        phase_label="ハイブリッド Phase 1",
        now_fn=now_fn,
        sleep_fn=sleep_fn,
    )


async def _run_with_time_window_monitor(
    operation,
    monitor,
    allowed_hours=None,
    forbidden_hours=None,
    *,
    phase_label: str,
    terminal_on_interrupt: bool = False,
    now_fn=None,
    sleep_fn=None,
):
    """Agent 系処理を実行し、許可時間外へ変わったら task cancel で停止する。

    戻り値は ``(result, interrupted)``。時間帯未設定時は監視タスクを作らず、
    従来どおり operation をそのまま実行する。単独スキャンなど中断がスキャン
    自体の終了を意味する呼び出し元は ``terminal_on_interrupt=True`` を指定する。
    """
    if not allowed_hours and not forbidden_hours:
        if _scan_abort_requested(monitor):
            return None, True
        result = await operation()
        return (None, True) if _scan_abort_requested(monitor) else (result, False)

    now_fn = now_fn or datetime.now
    sleep_fn = sleep_fn or asyncio.sleep

    async def watch_window():
        while True:
            wait = _scan_window_wait_seconds(
                now_fn(), allowed_hours, forbidden_hours
            )
            if wait is not None and wait > 0:
                return
            await sleep_fn(0.5)

    operation_task = asyncio.create_task(operation())
    watcher_task = asyncio.create_task(watch_window())
    try:
        done, _pending = await asyncio.wait(
            {operation_task, watcher_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        if operation_task in done:
            watcher_task.cancel()
            await asyncio.gather(watcher_task, return_exceptions=True)
            if _scan_abort_requested(monitor):
                return None, True
            return operation_task.result(), False

        operation_task.cancel()
        await asyncio.gather(operation_task, return_exceptions=True)
        if _scan_abort_requested(monitor):
            await monitor.emit_status(f"{phase_label} を中断しました。", "aborted")
            return None, True
        if terminal_on_interrupt:
            message = (
                f"検査時間帯を外れたため {phase_label} を中断しました。"
            )
            state = "done"
        else:
            message = (
                f"検査可能時間外へ移行したため {phase_label} を停止しました。"
            )
            state = "paused"
        await monitor.emit_status(
            message,
            state,
        )
        return None, True
    finally:
        for task in (operation_task, watcher_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(
            operation_task, watcher_task, return_exceptions=True
        )


async def _run_with_abort_monitor(operation, monitor, *, phase_label: str):
    """Agent 系処理を dashboard の abort command で cancel し、終了を待つ。

    Agent 実行中は通常スキャンの command consumer が動かないため、この境界で abort を
    消費する。キャンセル後に operation の cleanup が完了してから terminal 状態を通知する。
    """
    if _scan_abort_requested(monitor):
        await monitor.emit_status(f"{phase_label} を中断しました。", "aborted")
        return None, True
    operation_task = asyncio.create_task(operation())
    unsupported_command_reported = False

    async def report_unsupported_command():
        nonlocal unsupported_command_reported
        await monitor.emit_status(
            "Agent モードでは一時停止・再開はできません。実行中のスキャンは中断できます。",
            "running",
        )
        unsupported_command_reported = True

    async def wait_for_abort():
        while True:
            command = await monitor.command_queue.get()
            if str(command).lower().strip() in ("abort", "q"):
                _mark_scan_aborted(monitor)
                return
            if str(command).lower().strip() in ("resume", "r") and getattr(monitor, "agent_budget_resume", None) is not None:
                monitor.agent_budget_resume.set()
            elif not unsupported_command_reported:
                await report_unsupported_command()

    abort_task = asyncio.create_task(wait_for_abort())
    try:
        done, _pending = await asyncio.wait(
            {operation_task, abort_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        if operation_task in done and not _scan_abort_requested(monitor):
            return operation_task.result(), False

        operation_task.cancel()
        await asyncio.gather(operation_task, return_exceptions=True)
        _mark_scan_aborted(monitor)
        await monitor.emit_status(f"{phase_label} を中断しました。", "aborted")
        return None, True
    finally:
        if not operation_task.done():
            operation_task.cancel()
        if not abort_task.done():
            abort_task.cancel()
        await asyncio.gather(operation_task, abort_task, return_exceptions=True)
        unsupported_command_pending = False
        while True:
            try:
                command = monitor.command_queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            if str(command).lower().strip() not in ("abort", "q"):
                unsupported_command_pending = True
            else:
                _mark_scan_aborted(monitor)
        if unsupported_command_pending and not unsupported_command_reported:
            await report_unsupported_command()


async def _run_hybrid_recon_with_retries(
    operation,
    monitor,
    allowed_hours=None,
    forbidden_hours=None,
    *,
    now_fn=None,
    sleep_fn=None,
    max_retries=None,
    on_retry=None,
):
    """時間帯中断された Hybrid 偵察を、次の許可枠で上限付き再実行する。

    戻り値は ``(handoff, continue_to_phase2)``。偵察が完了しないすべての終了経路で
    incomplete reason を持つ handoff を返し、再試行上限時は seed 無しで Phase 2 へ進む。
    ゲート待機中に abort された場合は incomplete handoff を返して Phase 2 を止める。
    """
    from wscan.agent_engine import AgentHandoffData

    def incomplete_handoff(reason):
        return AgentHandoffData(
            coverage_complete=False,
            coverage_gaps=[f"hybrid_recon_incomplete:{reason}"],
            incomplete_reason=reason,
        )

    if max_retries is None:
        max_retries = HYBRID_RECON_MAX_RETRIES

    async def run_with_monitors():
        result, interrupted = await _run_with_time_window_monitor(
            lambda: _run_with_abort_monitor(
                operation, monitor, phase_label="ハイブリッド Phase 1"
            ),
            monitor,
            allowed_hours,
            forbidden_hours,
            phase_label="ハイブリッド Phase 1",
            now_fn=now_fn,
            sleep_fn=sleep_fn,
        )
        if interrupted:
            if _scan_abort_requested(monitor):
                return None, False, True
            return None, True, False
        handoff, aborted = result
        if _scan_abort_requested(monitor) and not aborted:
            return None, False, True
        return handoff, False, aborted

    handoff, interrupted, aborted = await run_with_monitors()
    if aborted or _scan_abort_requested(monitor):
        return incomplete_handoff("recon_aborted"), False
    retries = 0

    while interrupted and retries < max_retries:
        retries += 1
        await monitor.emit_status(
            "ハイブリッド Phase 1 が時間帯終了で中断されました。"
            f"次の許可枠で再試行します ({retries}/{max_retries})。",
            "paused",
        )
        if not await _wait_for_hybrid_recon_window(
            monitor,
            allowed_hours,
            forbidden_hours,
            now_fn=now_fn,
            sleep_fn=sleep_fn,
        ):
            return incomplete_handoff("retry_window_aborted"), False
        await monitor.emit_status(
            f"ハイブリッド Phase 1: 再試行 {retries}/{max_retries} を開始します。",
            "running",
        )
        if on_retry:
            on_retry()
        handoff, interrupted, aborted = await run_with_monitors()
        if aborted:
            return incomplete_handoff("recon_aborted"), False

    if interrupted:
        await monitor.emit_status(
            "ハイブリッド Phase 1 は時間帯終了による再試行上限"
            f" ({max_retries} 回) に達しました。"
            "URL シードなしで Phase 2 を続行します。",
            "warning",
        )
        return incomplete_handoff("retry_limit"), True

    if handoff is None:
        return incomplete_handoff("empty_handoff"), True
    if (
        hasattr(handoff, "discovered_urls")
        and not getattr(handoff, "discovered_urls", None)
        and not getattr(handoff, "findings", None)
    ):
        return incomplete_handoff("empty_handoff"), True

    return handoff, True


def _mark_hybrid_handoff_incomplete(handoff, reason: str):
    """Hybrid 偵察/時間帯ゲートの未完了理由を handoff へ集約する。"""
    from wscan.agent_engine import AgentHandoffData

    if handoff is None:
        handoff = AgentHandoffData()
    handoff.coverage_complete = False
    if handoff.incomplete_reason and reason not in handoff.incomplete_reason.split(";"):
        handoff.incomplete_reason = f"{handoff.incomplete_reason};{reason}"
    else:
        handoff.incomplete_reason = handoff.incomplete_reason or reason
    marker = f"hybrid_recon_incomplete:{reason}"
    if marker not in handoff.coverage_gaps:
        handoff.coverage_gaps.append(marker)
    return handoff


def _hybrid_handoff_wave_errors(handoff) -> list[str]:
    """handoff の incomplete 情報を Phase 2 の observability error に変換する。"""
    if handoff is None:
        return ["hybrid_agent_recon_incomplete:empty_handoff"]
    urls = getattr(handoff, "discovered_urls", None) or []
    findings = getattr(handoff, "findings", None) or []
    network_errors = list(getattr(handoff, "network_guard_errors", []) or [])
    gaps = list(getattr(handoff, "coverage_gaps", []) or [])
    incomplete = (
        not getattr(handoff, "coverage_complete", True)
        or not urls and not findings
        or bool(network_errors)
    )
    errors = []
    if incomplete:
        reason = getattr(handoff, "incomplete_reason", "") or (
            "empty_handoff" if not urls and not findings else "coverage_incomplete"
        )
        errors.append(f"hybrid_agent_recon_incomplete:{reason}")
    errors.extend(network_errors)
    errors.extend(f"hybrid_agent_recon_coverage_gap:{gap}" for gap in gaps)
    return list(dict.fromkeys(errors))


async def _emit_hybrid_incomplete_terminal(monitor, handoff):
    """Phase 2 を開始できない偵察終了も dashboard の terminal truth に残す。"""
    from wscan.terminal_outcome import terminal_outcome

    current = terminal_outcome(getattr(monitor, "api_scan_status", "idle"))
    if current["status"] in {"done", "incomplete", "failed", "aborted"}:
        return
    reason = getattr(handoff, "incomplete_reason", "") or "recon_incomplete"
    message = (
        f"ハイブリッド偵察は不完全です ({reason})。"
        "0 件は安全・完了を意味しません。"
    )
    # status event は warning に留め、terminal status は scan_complete で一度だけ確定する。
    await monitor.emit_status(message, "warning")
    findings = [finding.to_dict() for finding in (getattr(handoff, "findings", []) or [])]
    await monitor.emit("scan_complete", {
        "status": "incomplete",
        "findings": findings,
        "total_findings": len(findings),
        "coverage_gaps": list(getattr(handoff, "coverage_gaps", []) or []),
    })


def _effective_totp_sources(args) -> tuple[str, str, str]:
    """(uri, secret, qr) の実効値を返す。

    CLI で1つでも明示された場合は CLI で明示されたものだけを使い、config 由来の
    他ソースは無視する。CLI 未指定なら config の値をそのまま使う。
    """
    cli_sources = (
        getattr(args, "mfa_totp_uri", "") or "",
        getattr(args, "mfa_totp_secret", "") or "",
        getattr(args, "mfa_totp_qr", "") or "",
    )
    if any(cli_sources):
        return cli_sources
    return (
        _CFG.get("mfa_totp_uri", "") or "",
        _CFG.get("mfa_totp_secret", "") or "",
        _CFG.get("mfa_totp_qr", "") or "",
    )


def _effective_mfa_type(args):
    """ScanEngine へ渡す mfa_type を決める。

    - `--mfa-type` を明示した場合はそれを使う（最優先）。
    - 未指定でも `--mfa-totp-*`（native TOTP）を渡した場合は、config の mfa_type
      （例: email）を「明示 type」として扱わず None を返し、TOTP 自動昇格に委ねる。
      config type を焼き込むと per-scan の TOTP 入力が無視されるため。
    - それ以外は config(wscan.yaml) の mfa_type を既定として使う（無ければ None）。
    """
    explicit = getattr(args, "mfa_type", None)
    if explicit is not None:
        return explicit
    native_totp = bool(
        (getattr(args, "mfa_totp_secret", "") or "")
        or (getattr(args, "mfa_totp_uri", "") or "")
        or (getattr(args, "mfa_totp_qr", "") or "")
    )
    if native_totp:
        return None
    return _CFG.get("mfa_type") or None


def _add_llm_policy_args(p) -> None:
    """LLM 送信ポリシーの CLI 引数（scan/agent/triage/setup 共通）。"""
    p.add_argument(
        "--llm-send-policy",
        choices=["disabled", "local_only", "external_explicit"],
        default=_CFG.get("llm_send_policy", "local_only"),
        help="LLM 送信ポリシー: disabled(LLM無効) / local_only(ローカルのみ) / "
             "external_explicit(--allow-external-llm と併用で外部許可)。",
    )
    p.add_argument(
        "--allow-external-llm",
        action="store_true",
        default=_CFG.get("allow_external_llm", False),
        help="外部 LLM（Claude/OpenAI/Gemini/外部 OpenAI 互換）への送信を明示的に許可する"
             "（--llm-send-policy external_explicit と併用。既定: off）。",
    )
    p.add_argument(
        "--allowed-llm-endpoints",
        nargs="*",
        default=_CFG.get("allowed_llm_endpoints", []),
        metavar="URL",
        help="送信を許可する LLM エンドポイント URL/オリジン一覧（空欄=プロバイダ既定）。",
    )


class _SkipHybridRecon(Exception):
    """保存接続の非互換・破損で Hybrid Phase 1 偵察だけスキップする内部制御例外。"""


def _test_values_for_scan(request=None, monitor=None):
    """要求 > YAML > 保存 > 内蔵。検査開始時に写しを確定する。"""
    from wscan.test_values import ValueErrorConfig, select_config
    if monitor is not None:
        saved = monitor._load_settings().get("test_values")
    else:
        from wscan.monitor import OUTPUT_BASE
        path = OUTPUT_BASE / "wscan_settings.json"
        try:
            saved = json.loads(path.read_text(encoding="utf-8")).get("test_values") if path.exists() else None
        except (ValueError, OSError, AttributeError):
            raise ValueErrorConfig("保存された正常入力値を読めません。") from None
    return select_config(saved=saved, yaml=_CFG.get("test_values"), request=(request or {}).get("test_values"))


def _build_shared_test_values_runtime(cfg, monitor, *, output_dir, resume_dir="", target_url="", checks=None):
    """実行開始時に一度だけ ValueRuntime を確定し、送信前に象徴スナップショットを保存する。"""
    from wscan.agent_test_values import save_test_values_snapshot
    from wscan.checkpoint import load_checkpoint
    from wscan.test_values import ValueErrorConfig
    from wscan.test_values_runtime import ValueRuntime

    out_path = Path(output_dir) if output_dir else None
    runtime_ref: list[Any] = [None]

    def _persist():
        if out_path is None or runtime_ref[0] is None:
            return True
        return save_test_values_snapshot(out_path, runtime_ref[0])

    if resume_dir:
        cp = load_checkpoint(resume_dir)
        compat = cp is not None and (not target_url or cp.is_compatible_with(target_url, checks or []))
        snap = cp.test_values if (compat and cp.test_values is not None) else None
        runtime = ValueRuntime(
            snapshot=snap,
            legacy_resume=snap is None,
            persist=_persist,
        )
    else:
        resolved_cfg = _test_values_for_scan(cfg, monitor)
        profile = str((cfg or {}).get("test_value_profile") or "").strip()
        overrides = (cfg or {}).get("test_value")
        runtime = ValueRuntime(
            resolved_cfg,
            profile=profile,
            overrides=overrides,
            persist=_persist,
        )
    runtime_ref[0] = runtime
    runtime.register_secrets()
    if out_path is not None:
        runtime.save()
    return runtime


def _load_saved_llm_state(monitor=None) -> tuple[Any, bool]:
    """``wscan_settings.json`` が存在するときだけ ``llm`` 節と ``.corrupt`` 有無を読む（ファイルは作らない）。"""
    import json as _json
    from wscan import monitor as _monitor_mod

    path = monitor._settings_path() if monitor is not None else (_monitor_mod.OUTPUT_BASE / "wscan_settings.json")
    backup = path.with_suffix(".json.corrupt")
    if not path.exists():
        return None, backup.exists()
    if monitor is not None:
        data = monitor._load_settings()  # 壊れていればここで退避される
        return data.get("llm"), backup.exists()
    try:
        data = _json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("settings must be a JSON object")
    except (OSError, ValueError):
        from rich.console import Console
        Console().print(f"[yellow]設定ファイル {path.name} を読めません。[/yellow]")
        return None, True
    return data.get("llm"), backup.exists()


def _has_yaml_role_settings(yaml_cfg) -> bool:
    return bool(isinstance(yaml_cfg, dict) and (yaml_cfg.get("disabled_roles") or yaml_cfg.get("params")))


def _cli_saved_llm(args):
    """CLI の検査で使う保存接続・役割設定の状態。保存も YAML 役割設定も無ければ None。"""
    saved_raw, corrupt = _load_saved_llm_state()
    yaml_cfg = _CFG.get("llm_raw") if isinstance(_CFG.get("llm_raw"), dict) else {}
    # 引数で指定したか、fast モードなどが既定から変えた provider は保存値より優先する。
    explicit = getattr(args, "llm_explicit", True) or args.llm != _CFG.get("llm_provider", "ollama")
    # URL だけの指定は、設定ファイルの ``none`` を利用者の ``none`` 指定にしない。
    if args.llm == "none" == _CFG.get("llm_provider") and not getattr(args, "llm_provider_explicit", False):
        explicit = False
    # ``none`` の指定は YAML の役割の割り当ても使わないので、割り当てがあれば接続の解決を通す。
    if (saved_raw is None and not corrupt and not _has_yaml_role_settings(yaml_cfg)
            and not (explicit and args.llm == "none" and yaml_cfg.get("role_connections"))):
        return None
    from wscan.llm_profiles import SavedLLM

    models = {p: getattr(args, f"{p}_model") for p in getattr(args, "llm_model_explicit", ())}
    req_rm = {
        r: m for r, m in (getattr(args, "role_models", {}) or {}).items()
        if (getattr(args, "role_model_explicit", {}) or {}).get(r)
    }
    return SavedLLM(saved_raw, corrupt, yaml_cfg, explicit, models=models, req_role_models=req_rm)


def _serve_saved_llm(cfg: dict, monitor):
    """serve の scan（Hybrid の Phase 2 を含む）で使う保存接続・役割設定の状態。無ければ None。"""
    conn_id = str(cfg.get("llm_connection") or "").strip()
    saved_raw, corrupt = _load_saved_llm_state(monitor)
    yaml_cfg = (monitor.llm_yaml_cfg if (monitor is not None and monitor.llm_yaml_cfg is not None)
                else (_CFG.get("llm_raw") if isinstance(_CFG.get("llm_raw"), dict) else {}))
    if (saved_raw is None and not corrupt and not conn_id and not _has_yaml_role_settings(yaml_cfg)
            and not (cfg.get("llm") == "none" and yaml_cfg.get("role_connections"))):
        return None
    from wscan import llm_endpoint
    from wscan.llm_profiles import SavedLLM

    models = {p: str(cfg[f"{p}_model"]) for p in ("ollama", "openai", "gemini", "claude") if cfg.get(f"{p}_model")}
    if conn_id:
        resolved = _resolve_serve_llm(cfg, monitor, mode="scan")
        models = {llm_endpoint.canonical_provider(resolved.provider): resolved.model}
    explicit = any(cfg.get(k) for k in ("llm", "openai_base_url", "ollama_url"))
    req_rm = {str(k): str(v) for k, v in (cfg.get("role_models") or {}).items() if str(v or "").strip()} if isinstance(cfg.get("role_models"), dict) else {}
    return SavedLLM(saved_raw, corrupt, yaml_cfg, explicit, conn_id, models, req_role_models=req_rm)


def _resolve_serve_llm(cfg: dict, monitor, *, mode: str, request_source: str = "request"):
    """serve / CLI の scan・hybrid・agent 要求から保存接続・役割設定を含む LLM 設定を解決する。"""
    from wscan.llm_profiles import resolve_request_connection

    saved_raw, corrupt = _load_saved_llm_state(monitor)
    yaml_cfg = (monitor.llm_yaml_cfg if (monitor is not None and monitor.llm_yaml_cfg is not None)
                else (_CFG.get("llm_raw") if isinstance(_CFG.get("llm_raw"), dict) else {}))
    if (saved_raw is None and not corrupt and not str(cfg.get("llm_connection") or "").strip()
            and not _has_yaml_role_settings(yaml_cfg)
            and not (isinstance(yaml_cfg.get("role_connections"), dict) and any(k in yaml_cfg["role_connections"] for k in ("agent", "recon")))
            and not (isinstance(yaml_cfg.get("models"), dict) and any(k in yaml_cfg["models"] for k in ("agent", "recon")))):
        return None
    default_cfg = monitor.default_scan_cfg if monitor is not None else _CFG
    return resolve_request_connection(
        cfg, yaml_cfg=yaml_cfg, default_scan_cfg=default_cfg,
        saved_raw=saved_raw, corrupt_backup=corrupt, mode=mode,
        request_source=request_source, scan_request=True,
    )


def _resolve_agent_mode_llm(
    cfg: dict,
    monitor,
    *,
    mode: str,
    default_provider: str,
    default_model: str,
    default_ollama: str,
    default_base: str,
    request_source: str = "request",
):
    """serve / CLI の Agent・Hybrid 偵察で共通の LLM 解決を行い、拒否理由と実効値を返す。"""
    role = "agent" if mode == "agent" else "recon"
    # 要求が ``llm=none`` で偵察の指定が無ければ、偵察も送らない。
    if role == "recon" and cfg.get("llm") == "none" and not cfg.get("hybrid_llm"):
        return "llm_provider_none:recon", "none", "", default_ollama, "", None, None, None
    resolved = _resolve_serve_llm(cfg, monitor, mode=mode, request_source=request_source)
    saved_conn = resolved.saved_connection if resolved else None
    secret_store = resolved.secret_store if saved_conn else None
    block = ""
    if resolved and resolved.role_disabled:
        block = f"llm_role_disabled:{role}"
    elif resolved and resolved.role_error:
        block = resolved.role_error
    elif resolved and resolved.corrupt_blocked:
        block = (resolved.unusable_reasons or ("settings_corrupt",))[0]
    elif saved_conn is not None:
        from wscan.llm_agent_browser import agent_saved_connection_error
        block = agent_saved_connection_error(saved_conn, secret_store) or ""
    has_role = bool(resolved and resolved.snapshot and (
        resolved.snapshot.has_role_override(role)
        or role in dict(resolved.snapshot.role_models)
    ))
    use_res = bool(resolved and (saved_conn or has_role or cfg.get("llm_connection")))
    prov = (saved_conn.raw_provider if saved_conn else (resolved.provider if use_res else default_provider))
    model = ((resolved.model if use_res else "") or default_model or "")
    oll = (
        saved_conn.base_url if (saved_conn and saved_conn.provider == "ollama")
        else (resolved.ollama_url if (resolved and has_role and prov == "ollama") else default_ollama)
    )
    base = (
        saved_conn.base_url if (saved_conn and saved_conn.provider != "ollama")
        else (resolved.base_url if use_res else default_base)
    )
    return block, prov, model, oll, base, saved_conn, secret_store, resolved


def _agent_llm_fallbacks(provider: str, model: str, ollama_url: str, base_url: str,
                         monitor=None, *, role: str = "agent") -> list:
    """Agent の起動前の候補選択に使う、config の明示されたフォールバック候補。"""
    from wscan.payload_gen import agent_fallback_targets

    return agent_fallback_targets(
        _CFG, provider=provider, model=model or "", ollama_url=ollama_url, base_url=base_url or "", role=role,
    )


def _agent_llm_fallback_args(provider: str, model: str, ollama_url: str, base_url: str,
                             saved_llm, secret_store, *, role: str = "agent", snapshot=None) -> dict:
    """``AgentEngine`` へ渡す候補。保存接続があれば、候補が使う接続と秘密も添える。"""
    if saved_llm is None:
        return {"llm_fallbacks": _agent_llm_fallbacks(provider, model, ollama_url, base_url, role=role),
                "config_snapshot": snapshot, "secret_store": secret_store}
    from wscan.payload_gen import agent_fallback_targets

    targets, fb_snap, fallback_store = agent_fallback_targets(
        _CFG, provider=provider, model=model or "", ollama_url=ollama_url, base_url=base_url or "",
        saved_llm=saved_llm, with_saved=True, role=role,
    )
    return {"llm_fallbacks": targets, "config_snapshot": snapshot or fb_snap,
            "secret_store": secret_store or fallback_store}


def _agent_selected_key_args(resolved) -> dict:
    """``llm_connection`` で選んだ OpenAI 系の接続は、そのキーだけを Agent に渡す（env の既定を使わせない）。"""
    if resolved is None or resolved.selected_key is None:
        return {}
    return {"llm_api_key": resolved.selected_key}


def _agent_saved_fallback_state(monitor, cfg: dict, role: str, base: str = ""):
    """Agent の候補だけに使う保存接続の状態（主接続は呼び出し側が決め、``base`` で渡す）。"""
    saved_raw, corrupt = _load_saved_llm_state(monitor)
    if saved_raw is None and not corrupt:
        return None
    from wscan.llm_profiles import SavedLLM

    yaml_cfg = (monitor.llm_yaml_cfg if (monitor is not None and monitor.llm_yaml_cfg is not None)
                else (_CFG.get("llm_raw") if isinstance(_CFG.get("llm_raw"), dict) else {}))
    # 偵察の指定は hybrid_*。``llm`` は Phase 2 のもので、``openai_base_url`` は実際に偵察の宛先になるときだけ数える。
    keys = (("llm", "agent_model", "agent_ollama_url", "openai_base_url") if role == "agent"
            else ("hybrid_llm", "hybrid_model", "hybrid_ollama_url"))
    url = str(cfg.get("openai_base_url") or "").strip().rstrip("/")
    explicit = any(cfg.get(k) for k in (*keys, "llm_connection")) or (
        role == "recon" and bool(url) and str(base or "").rstrip("/") == url)
    return SavedLLM(saved_raw, corrupt, yaml_cfg, explicit_default=True, explicit_target=explicit)


def _agent_scan_budget(monitor, cfg=None):
    """Agent と偵察に共通の検査予算を解決する。"""
    from wscan import llm_budget, llm_settings
    cfg = cfg or {}
    raw, _corrupt = _load_saved_llm_state(monitor)
    saved = llm_settings.load_saved_llm(raw).budget
    yaml_cfg = (monitor.llm_yaml_cfg if monitor is not None and monitor.llm_yaml_cfg is not None
                else _CFG.get("llm_raw")) or {}
    budget = llm_budget.resolve_scan_budget(
        {key: cfg.get(f"llm_budget_{key}") for key in llm_budget.ENV_BUDGET},
        llm_budget.env_budget(), yaml_cfg.get("budget"), saved)
    state = llm_budget.ScanBudgetState(budget) if budget else None
    if cfg.get("hybrid_mode") and monitor is not None and monitor.resume_dir(cfg):
        if error := monitor.resume_error(cfg):
            raise llm_budget.BudgetConfigError(error[1])
        from wscan import checkpoint
        source = monitor.resume_dir(cfg)
        saved_state = checkpoint.load_checkpoint(source)
        if saved_state is None:
            raise llm_budget.BudgetConfigError("再開元の checkpoint を読めません。")
        if state is not None:
            state.restore(saved_state.llm_usage)
            state.resume_source_restored = True
            def persist():
                saved_state.llm_usage = state.snapshot()
                try:
                    checkpoint.save_checkpoint(source, saved_state)
                    return True
                except (OSError, ValueError):
                    return False
            state.on_change = persist
    return state


def _saved_limit(cfg: dict, key: str, value, saved_value):
    """保存した上限と要求の明示値は小さい方。要求に無ければ保存値を使う。"""
    if saved_value is None:
        return value
    return min(value, saved_value) if cfg.get(key) not in (None, "") else saved_value


def _llm_policy_kwargs(src) -> dict:
    """args（vars）/ダッシュボード cfg から送信ポリシー引数を作る。欠落は config 既定（local_only）。"""
    return {
        "llm_send_policy": src.get("llm_send_policy") or _CFG.get("llm_send_policy", "local_only"),
        "allow_external_llm": _llm_privacy.strict_true(src.get("allow_external_llm", _CFG.get("allow_external_llm", False))),
        "allowed_llm_endpoints": src.get("allowed_llm_endpoints", _CFG.get("allowed_llm_endpoints", [])),
    }


def _build_parser():
    parser = argparse.ArgumentParser(
        description="WScan - Web Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py scan https://example.com
  python main.py scan https://example.com --payloads my_payloads.yaml
  python main.py scan https://example.com --checks sqli xss --depth 3
  python main.py scan https://example.com --headless --llm claude
  python main.py scan https://example.com --no-monitor
        """,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    checks = sub.add_parser("checks", help="List catalog check descriptions and declared support")
    checks.add_argument("--lang", choices=("ja", "en"), default="ja", help="Display language")
    check = sub.add_parser("check", help="Show one catalog check and its declared capabilities")
    check.add_argument("check_id", help="Stable scanner check ID")
    check.add_argument("--lang", choices=("ja", "en"), default="ja", help="Display language")

    # ── scan subcommand ────────────────────────────────────────────
    # `replay` は scan の別名（Vulix 語彙）。flow/HAR 再生は
    # scan と同じ --flows/--har 経路で行うため、独立実装せず alias で委譲する
    # （args.command は "replay" になるが dispatch の catch-all で run_scan に入る）。
    scan = sub.add_parser(
        "scan", aliases=["replay"],
        help="Run a security scan（別名 replay: 記録した flow/HAR を --flows/--har で再生）",
    )
    # --ollama-url の引数は無い。送信先は設定ファイル（llm.ollama_url）に従う。
    scan.set_defaults(ollama_url=_CFG.get("ollama_url", "http://localhost:11434"))
    scan.add_argument(
        "--report-lang", choices=("ja", "en"), default=_CFG.get("report_lang", "ja"),
        help="HTML/SARIF レポートの言語 (既定: ja)",
    )
    scan.add_argument("--preflight", action="store_true", help="Run setup readiness checks before scanning.")
    scan.add_argument("--preflight-only", action="store_true", help="Run readiness checks and stop without scanning.")
    scan.add_argument(
        "url", nargs="+",
        help="対象 URL。複数指定すると 1 回のスキャン（＝同一ログインセッション）で "
             "全 URL を攻撃スコープとして巡回する（例: scan https://a https://b）。"
             "先頭がクロール起点、2 つ目以降は --target-url と同義。"
             "ログインが別々のサイトを個別に並行スキャンするなら `batch` を使う。",
    )

    scan.add_argument("--test-value-profile", default="", metavar="NAME", help="正常入力値のプロファイル")
    scan.add_argument("--test-value", action="append", default=None, metavar="NAME=VALUE", help="正常入力値の個別指定（複数可）")
    scan.add_argument(
        "--payloads", "-p", metavar="FILE",
        default=_CFG.get("payloads_file") or None,
        help="Custom payloads YAML file (see config/default_payloads.yaml for format)",
    )
    from wscan.capability_manifest import get_default_checks as _get_default_checks
    from wscan.scanners import SCANNERS as _REGISTERED_SCANNERS
    _ALL_CHECKS = list(_REGISTERED_SCANNERS.keys())
    _default_checks = list(_CFG.get("checks")) if _CFG.get("checks") is not None else _get_default_checks()
    scan.add_argument(
        "--checks", nargs="+",
        choices=_ALL_CHECKS,
        default=_default_checks,
        metavar="CHECK",
        help=(
            f"Security checks to run (default: {len(_default_checks)} safe checks derived from SCANNERS). "
            "Available: " + ", ".join(_ALL_CHECKS)
        ),
    )
    scan.add_argument(
        "--all-checks", action="store_true", default=False,
        help=(
            "登録済みの全 scanner を実行する（--checks を上書き）。状態変更を伴う検査や "
            "opt-in 検査も含めて全検査を実行したいときに使う。"
        ),
    )
    scan.add_argument(
        "--depth", "-d", type=int, default=_CFG.get("depth", 2), metavar="N",
        help=f"Crawl depth (default: {_CFG.get('depth', 2)})",
    )
    scan.add_argument(
        "--headless", action="store_true", default=_CFG.get("headless", False),
        help="Run browser in headless mode (no visible window)",
    )
    scan.add_argument(
        "--no-monitor", action="store_true",
        default=not _CFG.get("monitor_enabled", True),
        help="Disable the real-time monitoring dashboard",
    )
    scan.add_argument(
        "--llm",
        choices=["ollama", "claude", "openai", "openai_compatible", "gemini", "none"],
        default=_CFG.get("llm_provider", "ollama"),
        help=(
            f"LLM for payload generation (default from config: {_CFG.get('llm_provider','ollama')}). "
            "openai requires OPENAI_API_KEY. gemini requires GEMINI_API_KEY. "
            "openai_compatible は外部 OpenAI 互換 LLM（tsuzumi2 等）。--llm-base-url と "
            "WSCAN_LLM_API_KEY（または OPENAI_API_KEY）を指定。"
        ),
    )
    scan.add_argument(
        "--ollama-model", default=_CFG.get("ollama_model", "llama3"), metavar="MODEL",
        help=f"Ollama model name (default: {_CFG.get('ollama_model','llama3')})",
    )
    scan.add_argument(
        "--openai-model", default=_CFG.get("openai_model", "gpt-4o-mini"), metavar="MODEL",
        help=f"OpenAI (互換) model name (default: {_CFG.get('openai_model','gpt-4o-mini')}). "
             "openai_compatible では tsuzumi-2 等のモデル名を指定。",
    )
    scan.add_argument(
        "--llm-base-url", default=None, metavar="URL",
        help="外部 OpenAI 互換エンドポイントのベース URL（例: https://host/v1）。"
             "env WSCAN_LLM_BASE_URL / OPENAI_BASE_URL でも指定可。",
    )
    scan.add_argument(
        "--gemini-model", default=_CFG.get("gemini_model", "gemini-2.0-flash"), metavar="MODEL",
        help=f"Google Gemini model name (default: {_CFG.get('gemini_model','gemini-2.0-flash')})",
    )
    scan.add_argument(
        "--claude-model", default=_CFG.get("claude_model", "claude-haiku-4-5-20251001"), metavar="MODEL",
        help=f"Claude model name (default: {_CFG.get('claude_model','claude-haiku-4-5-20251001')})",
    )
    for role in ("planner", "payload", "adaptive", "triage", "report"):
        scan.add_argument(
            f"--{role}-model",
            default=_CFG.get("role_models", {}).get(role, ""),
            metavar="MODEL",
            help=f"Override the {role} LLM model. Defaults to the provider model.",
        )
    scan.add_argument(
        "--output", "-o", metavar="DIR",
        default=_CFG.get("output_dir") or None,
        help="Output directory for evidence and reports (default: output/<timestamp>)",
    )
    scan.add_argument(
        "--port", type=int, default=_CFG.get("port", 8765),
        help=f"Monitoring dashboard port (default: {_CFG.get('port', 8765)})",
    )
    scan.add_argument(
        "--timeout", type=_positive_int_or_float, default=_CFG.get("timeout", 30), metavar="SECS",
        help=f"HTTP/ページ読み込みのタイムアウト秒（LLM ではない。default: {_CFG.get('timeout', 30)}）",
    )
    scan.add_argument(
        "--llm-timeout", type=_positive_float, default=None, metavar="SECS",
        help="LLM 1回（one-shot: baseline/adaptive/report/triage）の応答上限秒（HTTP/ページ読み込み上限ではない）。"
             f"未指定は config llm.timeout_seconds（既定 {_CFG.get('llm_timeout_seconds', 30)}）。",
    )
    scan.add_argument(
        "--llm-stream-timeout", type=_positive_float, default=None, metavar="SECS",
        help="LLM streaming（planner・適応ペイロード変異）の1回応答上限秒（HTTP/ページ読み込み上限ではない）。"
             f"未指定は config llm.stream_timeout_seconds（既定 {_CFG.get('llm_stream_timeout_seconds', 90)}）。",
    )
    _add_llm_policy_args(scan)
    scan.add_argument(
        "--max-forms", type=int, default=_CFG.get("max_forms", 50), metavar="N",
        help=f"Max forms to test per page (default: {_CFG.get('max_forms', 50)})",
    )
    scan.add_argument(
        "--exclude", "-e", nargs="+", metavar="PARAM",
        default=_CFG.get("exclude_fields", []),
        help="Parameter/field names to skip (e.g. --exclude csrf_token __token)",
    )
    scan.add_argument(
        "--exclude-file", metavar="FILE",
        help="Text file with one excluded parameter name per line",
    )
    scan.add_argument(
        "--exclude-urls-file", metavar="FILE",
        help=(
            "Text file with URLs/prefixes to skip during crawl and attack "
            "(one entry per line, lines starting with # are ignored)."
        ),
    )
    scan.add_argument(
        "--target-url", dest="target_urls", action="append", default=[],
        metavar="URL_OR_PREFIX",
        help=(
            "Additional URL/origin/prefix to crawl and attack. Repeat for multiple "
            "applications or separate authenticated areas."
        ),
    )
    scan.add_argument(
        "--target-urls-file", metavar="FILE",
        help="Text file with additional crawl-and-attack URL scopes, one per line.",
    )
    scan.add_argument(
        "--access-url", dest="access_urls", action="append", default=[],
        metavar="URL_OR_PREFIX",
        help=(
            "URL/origin/prefix that may be visited for login or supporting flows "
            "but must not be attacked. Repeat for external IdP or utility domains."
        ),
    )
    scan.add_argument(
        "--access-urls-file", metavar="FILE",
        help="Text file with access-only URL scopes, one per line.",
    )
    scan.add_argument(
        "--ctf", action="store_true", default=_CFG.get("ctf_mode", False),
        help="CTF mode: adds SSTI scanner and halves sleep delays for faster scanning",
    )
    scan.add_argument(
        "--ctf-flag-format", metavar="REGEX", default=_CFG.get("ctf_flag_pattern", ""),
        help=(
            "Regex pattern to search for CTF flags (default: auto-detect FLAG/CTF/HTB formats). "
            "Example: 'HTB{[^}]+}' or 'picoCTF{[^}]+}'"
        ),
    )
    scan.add_argument(
        "--cookie", metavar="COOKIES", default="",
        help="Pre-set cookies before scanning (e.g. 'session=abc; token=xyz')",
    )
    scan.add_argument(
        "--cookie-file", metavar="FILE", default="",
        help=(
            "JSON file containing cookies from a successful login session "
            "(browser export format: list of {name, value, domain, path, …} objects)."
        ),
    )
    scan.add_argument(
        "--low-priv-cookies", metavar="COOKIES", default="",
        help=(
            "Cookie string for a low-privilege session used to test vertical "
            "privilege escalation (e.g. 'session=lowprivtoken')."
        ),
    )
    scan.add_argument(
        "--low-priv-cookie-file", metavar="FILE", default="",
        help="JSON file containing low-privilege session cookies (same format as --cookie-file).",
    )
    # Custom HTTP headers (Authorization, X-API-Key, …) — applied to BOTH the
    # Playwright browser context and every direct httpx call site.
    scan.add_argument(
        "-H", "--header", metavar="HEADER", action="append", default=[],
        help=(
            "Custom HTTP header to send with every request, "
            "in 'Name: Value' form. Repeat to send multiple "
            "(e.g. -H 'Authorization: Bearer abc' -H 'X-Tenant: foo')."
        ),
    )
    scan.add_argument(
        "--header-file", metavar="FILE", default="",
        help=(
            "File containing custom HTTP headers. Accepts JSON object, YAML "
            "map, or one 'Name: Value' line per row."
        ),
    )
    scan.add_argument(
        "--header-refresh-cmd", metavar="CMD", default="",
        help=(
            "Shell command whose stdout supplies refreshed HTTP headers "
            "(same format as --header-file). Useful for systems whose "
            "Authorization token must be rotated periodically."
        ),
    )
    scan.add_argument(
        "--header-refresh-interval", metavar="SECONDS", type=float, default=0.0,
        help=(
            "Re-run --header-refresh-cmd this often during the scan "
            "(seconds). 0 disables periodic refresh."
        ),
    )
    scan.add_argument(
        "--popup-header-intercept",
        action="store_true",
        default=_popup_header_intercept_default(),
        help=(
            "Open a local unauthenticated DevTools port so scoped custom headers "
            "can be attached before a popup's first request. Disabled by default; "
            "do not use on shared hosts."
        ),
    )
    scan.add_argument(
        # 注意: serve の保護トークン WSCAN_AUTH_TOKEN は control-plane 用であり、
        # スキャン対象へ Bearer として送る認証情報ではない。両者を取り違えると
        # ダッシュボードの管理トークンが検査対象へ漏れるため、ここでは参照しない。
        "--bearer", metavar="TOKEN",
        default=os.environ.get("WSCAN_BEARER", _CFG.get("bearer_token", "")),
        help=(
            "Bearerトークンの近道。'Authorization: Bearer <TOKEN>' を全リクエスト"
            "(crawl+httpx)へ付与。Cognito等のBearer認証向け。env WSCAN_BEARER。"
            "--header の Authorization を明示指定した場合はそちらが優先。"
        ),
    )
    scan.add_argument(
        "--auth-user", metavar="USER", default=_CFG.get("auth_user", ""),
        help="Username/email for login form auto-fill",
    )
    scan.add_argument(
        "--auth-pass", metavar="PASS", default=_CFG.get("auth_pass", ""),
        help="Password for login form auto-fill",
    )
    scan.add_argument(
        "--include-registration", action="store_true",
        default=not _CFG.get("skip_registration", True),
        help=(
            "Also test registration / sign-up forms (config default: "
            f"{'include' if not _CFG.get('skip_registration', True) else 'skip'})."
        ),
    )
    scan.add_argument(
        "--allow-state-changing-probes", action="store_true",
        default=_CFG.get("allow_state_changing_probes", False),
        help=(
            "Permit intrusive probes that may mutate server state, e.g. privesc "
            "verb tampering with POST/PUT/PATCH against blocked privileged URLs. "
            "Off by default; only enable against systems you are authorised to "
            "modify (a staging/test environment)."
        ),
    )
    scan.add_argument(
        "--state-profile",
        choices=("unrestricted", "controlled-write", "read-only"),
        default=_CFG.get("state_profile", "unrestricted"),
        help=(
            "Control injection submissions that may change server state: "
            "unrestricted (default, legacy behaviour), controlled-write "
            "(skip destructive-looking writes), or read-only (skip POST/PUT/PATCH/DELETE)."
        ),
    )
    scan.add_argument(
        "--no-planner", action="store_true",
        default=not _CFG.get("use_planner", True),
        help="Disable the AI attack planner.",
    )
    scan.add_argument(
        "--interactive-plan", action="store_true",
        default=_CFG.get("interactive_plan", False),
        help="Open the interactive plan editor before attacking.",
    )
    scan.add_argument(
        "--no-open-report", action="store_true",
        default=not _CFG.get("open_report", True),
        help="Do not automatically open the HTML report after scanning.",
    )
    scan.add_argument(
        "--open-report", action="store_true", default=False,
        help=(
            "Force-open the HTML report even with --no-monitor "
            "(overrides the --no-monitor auto-suppression)."
        ),
    )
    # CI-3: Proxy support
    scan.add_argument(
        "--proxy", metavar="URL", default=_CFG.get("proxy", ""),
        help=(
            "HTTP proxy URL for all browser/HTTP requests "
            "(e.g. http://127.0.0.1:8080 for Burp Suite / mitmproxy)."
        ),
    )
    scan.add_argument("--tls-client-cert", metavar="FILE", default=_CFG.get("tls_client_cert", ""),
                      help="PEM client certificate for mutual TLS targets.")
    scan.add_argument("--tls-client-key", metavar="FILE", default=_CFG.get("tls_client_key", ""),
                      help="PEM private key for --tls-client-cert.")
    scan.add_argument("--tls-client-pfx", metavar="FILE", default=_CFG.get("tls_client_pfx", ""),
                      help="PKCS#12/PFX client certificate for Playwright browser access.")
    scan.add_argument("--tls-client-cert-password", metavar="TEXT", default=_CFG.get("tls_client_cert_password", ""),
                      help="Passphrase for the client certificate key or PFX file.")
    scan.add_argument("--tls-ca-cert", metavar="FILE", default=_CFG.get("tls_ca_cert", ""),
                      help="CA bundle used to verify the target certificate for httpx requests.")
    scan.add_argument("--tls-verify", action="store_true", default=_CFG.get("tls_verify", False),
                      help="Verify target TLS certificates. By default WScan keeps browser compatibility by ignoring HTTPS errors.")
    # Auth-1: Login automation
    scan.add_argument(
        "--login-url", metavar="URL", default=_CFG.get("login_url", ""),
        help="URL of the login page for automatic authentication before scanning.",
    )
    scan.add_argument(
        "--login-user-field", metavar="NAME", default=_CFG.get("login_user_field", "username"),
        help=f"Username input field name on the login form (default: {_CFG.get('login_user_field','username')}).",
    )
    scan.add_argument(
        "--login-pass-field", metavar="NAME", default=_CFG.get("login_pass_field", "password"),
        help=f"Password input field name on the login form (default: {_CFG.get('login_pass_field','password')}).",
    )
    scan.add_argument(
        "--login-success", metavar="TEXT", default=_CFG.get("login_success_indicator", ""),
        help="Substring expected in the post-login URL or page to confirm success.",
    )
    # MFA (2FA) automation. TOTP はネイティブ生成または外部 MCP、メールは外部 MCP。
    # 秘匿情報は WSCAN_MFA_* 等の env または都度 CLI で渡す。
    scan.add_argument(
        # 既定は None（＝CLI 未指定）。config(wscan.yaml)の mfa_type は「明示指定」ではなく
        # 既定として扱いたいため、ここには焼き込まず後段(_effective_mfa_type)で適用する。
        # config を焼き込むと、per-scan の --mfa-totp-* を渡しても config の type=email が
        # 明示 override 扱いになり TOTP 自動昇格を塞いでしまう。
        "--mfa-type", metavar="KIND", choices=["totp", "email"],
        default=None,
        help="ログインMFA方式。'totp'（ネイティブまたはmcp-totp-authenticator）/ "
             "'email'（mcp-email-server）。WSCAN_MFA_* envでも設定可能。"
             "未指定時は config の mfa_type / WSCAN_MFA_TYPE へフォールバック"
             "（ただし --mfa-totp-* を明示した場合は TOTP を優先）。",
    )
    scan.add_argument(
        "--mfa-field", metavar="NAME", default=_CFG.get("mfa_field", ""),
        help="One-time-code input field name/id on the login form (default: otp).",
    )
    scan.add_argument(
        "--mfa-selector", metavar="CSS", default=_CFG.get("mfa_selector", ""),
        help="OTP 入力欄の完全 CSS selector。指定時は name/id・自動検出より優先。",
    )
    # uri/secret/qr は CLI の明示有無を保持し、後段(_effective_totp_sources)で config
    # 既定を解決する。config/env の URI をここへ焼き込むと、明示 secret/qr より URI が
    # 優先され、別アカウントの TOTP を生成し得るため。
    scan.add_argument(
        "--mfa-totp-uri", metavar="URI",
        default="",
        help="TOTPの otpauth:// URI（Authenticator登録画面の「セットアップキー/URI」）。"
             "未指定時は config / env WSCAN_MFA_TOTP_URI。",
    )
    scan.add_argument(
        "--mfa-totp-secret", metavar="BASE32",
        default="",
        help="TOTPの生Base32シークレット。未指定時は config / env WSCAN_MFA_TOTP_SECRET。",
    )
    scan.add_argument(
        "--mfa-totp-qr", metavar="FILE",
        default="",
        help="TOTPのQRコード画像ファイル（PNG等）。QR読み取りには qr extra が必要"
             "（python3 -m pip install '.[qr]' または -r requirements-qr.txt）。"
             "未指定時は config / env WSCAN_MFA_TOTP_QR。",
    )
    # digits/period/algorithm は config(wscan.yaml)の値を既定として尊重する
    # （0/空だと ScanEngine が override を送らず 6/30/SHA1 に落ちるため。他の
    # --mfa-* と同様に _CFG を参照する）。otpauth URI 指定時は URI の値が優先。
    scan.add_argument(
        "--mfa-totp-digits", metavar="N", type=int,
        default=_safe_int(_CFG.get("mfa_totp_digits", 0), 0),
        help="TOTP桁数（既定6, otpauth URI指定時はURI優先）。",
    )
    scan.add_argument(
        "--mfa-totp-period", metavar="SEC", type=int,
        default=_safe_int(_CFG.get("mfa_totp_period", 0), 0),
        help="TOTP周期秒（既定30, URI優先）。",
    )
    scan.add_argument(
        "--mfa-totp-algorithm", metavar="ALG",
        choices=["SHA1", "SHA256", "SHA512"],
        default=(_CFG.get("mfa_totp_algorithm", "") or ""),
        help="TOTPハッシュ（既定SHA1, URI優先）。",
    )
    scan.add_argument(
        "--mfa-email-account", metavar="EMAIL", default=_CFG.get("mfa_email_account", ""),
        help="MFA メール受信に使うアカウント名（mcp-email-server に登録済みの "
             "account_name。通常はメールアドレス）。空ならば WSCAN_MFA_EMAIL_ACCOUNT "
             "env を使う（既存設定をそのまま利用可能）。",
    )
    # 動的 IMAP 認証情報: ツールから直接渡すとサーバ側の事前登録なしで任意アドレス
    # を受信できる（mcp-email-server サブプロセスへ MCP_EMAIL_SERVER_* を注入）。
    # パスワードは環境変数 WSCAN_MFA_EMAIL_IMAP_PASSWORD でも渡せる（プロセス一覧
    # への露出を避けたい場合に推奨）。
    scan.add_argument(
        "--mfa-email-address", metavar="EMAIL", default=_CFG.get("mfa_email_address", ""),
        help="MFA メールのアドレス（動的 IMAP 設定。account 未指定時はこれを account_name に流用）。",
    )
    scan.add_argument(
        "--mfa-email-imap-host", metavar="HOST", default=_CFG.get("mfa_email_imap_host", ""),
        help="動的 IMAP: 受信サーバのホスト（指定すると動的設定モードになる）。",
    )
    scan.add_argument(
        "--mfa-email-imap-port", metavar="PORT", default=_CFG.get("mfa_email_imap_port", ""),
        help="動的 IMAP: ポート（既定 993）。",
    )
    scan.add_argument(
        "--mfa-email-imap-user", metavar="USER", default=_CFG.get("mfa_email_imap_user", ""),
        help="動的 IMAP: ログインユーザー名（既定はメールアドレス）。",
    )
    scan.add_argument(
        "--mfa-email-imap-password", metavar="PASS",
        default=_CFG.get("mfa_email_imap_password", ""),
        help="動的 IMAP: パスワード。WSCAN_MFA_EMAIL_IMAP_PASSWORD env でも可（推奨）。",
    )
    # config の値（bool/文字列）を choices に合う "true"/"false" へ正規化して既定にする。
    _imap_ssl_default = _CFG.get("mfa_email_imap_ssl", None)
    if isinstance(_imap_ssl_default, bool):
        _imap_ssl_default = "true" if _imap_ssl_default else "false"
    elif _imap_ssl_default is not None:
        _imap_ssl_default = str(_imap_ssl_default).strip().lower()
        if _imap_ssl_default not in ("true", "false"):
            _imap_ssl_default = None
    scan.add_argument(
        "--mfa-email-imap-ssl", metavar="BOOL", choices=["true", "false"],
        default=_imap_ssl_default,
        help="動的 IMAP: SSL を使うか（true/false、既定 true）。",
    )
    # A-3: Payload learning
    scan.add_argument(
        "--learning-file", metavar="FILE", default=_CFG.get("learning_file", ""),
        help="JSON file for payload continuous learning (default: <state dir>/payload_learning.json).",
    )
    # S-1: DOM XSS
    scan.add_argument(
        "--dom-xss", action="store_true", default=_CFG.get("dom_xss", False),
        help=(
            "Add dom_xss to --checks when checks are explicitly selected. "
            "dom_xss is already in the default 27 checks, so features.dom_xss: false "
            "does not disable it; use --checks to exclude it. "
            "(hooks browser DOM sinks via Playwright)"
        ),
    )
    # Feature flags that can also be toggled via config
    scan.add_argument(
        "--no-ai-analysis", action="store_true",
        default=not _CFG.get("ai_analysis", True),
        help="Disable post-scan AI comprehensive analysis report.",
    )
    scan.add_argument(
        "--no-waf-detection", action="store_true",
        default=not _CFG.get("waf_detection", True),
        help="Disable WAF auto-detection probe before crawling.",
    )
    scan.add_argument(
        "--no-payload-learning", action="store_true",
        default=not _CFG.get("payload_learning", True),
        help="Disable payload continuous learning (don't load/save success rates).",
    )
    scan.add_argument(
        "--community-payloads",
        action=argparse.BooleanOptionalAction,
        default=_CFG.get("community_payloads", True),
        help="Enable generated community payloads from config/community_payloads.yaml.",
    )
    scan.add_argument(
        "--no-adaptive-payloads", action="store_true",
        default=False,
        help="Disable the second-pass LLM adaptive payload refinement per field.",
    )
    scan.add_argument(
        "--no-sitemap-crawl", action="store_true",
        default=not _CFG.get("sitemap_crawl", True),
        help="Disable sitemap.xml / robots.txt crawl seeding.",
    )
    scan.add_argument(
        "--concurrency", "-j", type=int, default=1, metavar="N",
        help=(
            "Number of parallel browser workers for Phase 3 (default: 1 = serial). "
            "Each worker gets its own Playwright page so N pages are attacked simultaneously. "
            "Recommended range: 2-4. Higher values increase speed but also server load."
        ),
    )
    scan.add_argument(
        "--llm-concurrency", type=int, default=_CFG.get("llm_concurrency", 0), metavar="N",
        help=(
            "LLM 呼び出しの並列度上限 (0=自動: ollama/none は 1、cloud は 3)。planner の "
            "ページ単位 LLM call を絞り、ローカルモデルの timeout 連発を防ぐ。ブラウザ worker "
            "数 (--concurrency) とは独立。"
        ),
    )
    scan.add_argument(
        "--llm-budget-tokens", type=int, default=None, metavar="N",
        help="この検査で使う LLM の token の上限。--resume では大きい値を指定すると残りを検査します。",
    )
    scan.add_argument(
        "--llm-budget-cost-usd", type=float, default=None, metavar="USD",
        help="この検査で使う LLM の費用の上限。使う可能性のある接続すべてに単価の設定が必要です。",
    )
    scan.add_argument(
        "--fast", "-F", action="store_true", default=False,
        help=(
            "高速スキャンモード (ベストエフォート): ペイロード上限 12・深さ 1・遅延 0 で "
            "高リスク脆弱性を素早く発見する。各フラグで個別上書き可能。"
        ),
    )
    scan.add_argument(
        "--max-payloads", type=int, default=0, metavar="N",
        help=(
            "フィールド・チェックタイプ毎のペイロード上限 (0=無制限)。"
            "--fast 時のデフォルトは 12。単独でも指定可能。"
        ),
    )
    scan.add_argument(
        "--flows", nargs="+", metavar="FILE", default=None,
        help="record で保存した flow JSON を1つ以上、攻撃前に再生する（例: --flows flows/recording.json）",
    )
    scan.add_argument(
        "--delay", type=float, default=_CFG.get("request_delay", 0.5), metavar="SECS",
        help=(
            "リクエスト間の待機秒数 (デフォルト: config scan.request_delay または 0.5)。"
            "--fast 指定時は 0 に上書きされる。本番環境への負荷軽減に活用。"
        ),
    )
    scan.add_argument(
        "--navigation-retries", type=int, default=_CFG.get("navigation_retries", 2), metavar="N",
        help=(
            "ページ遷移がタイムアウト/一時失敗した場合の再試行回数 "
            "(デフォルト: config scan.navigation_retries または 2)。"
        ),
    )
    scan.add_argument(
        "--no-sarif", action="store_true", default=False,
        help="SARIF 2.1.0 レポートファイル (report.sarif) の出力を無効にする。",
    )
    scan.add_argument(
        "--notify-webhook", metavar="URL", default=_CFG.get("notify_webhook", ""),
        help="脆弱性検出時に通知を POST する Slack / Webhook の URL。",
    )
    scan.add_argument(
        "--notify-severity", choices=["critical", "high", "medium", "low"],
        default=_CFG.get("notify_severity", "high"), metavar="LEVEL",
        help="通知する最低重大度 (デフォルト: high)。",
    )
    scan.add_argument(
        "--har", metavar="FILE", default="",
        help="HAR ファイルからエンドポイントと Cookie をインポートしてスキャンのシードに使用する。",
    )
    scan.add_argument(
        "--manual-crawl", metavar="FILE", default=_CFG.get("manual_crawl_file", ""),
        help="手動巡回で保存した JSON から URL と Cookie をインポートしてスキャンのシードに使用する。",
    )
    # API ファースト検査
    scan.add_argument(
        "--api-spec", metavar="FILE", default="",
        help=(
            "OpenAPI/Swagger(JSON/YAML) または Postman Collection からエンドポイント・"
            "共通ヘッダ・JSON 操作を取り込み、API を直接攻撃面にする。"
        ),
    )
    # Proxy エクスポート取り込み
    scan.add_argument(
        "--proxy-export", metavar="PATH", default="",
        help=(
            "OWASP ZAP (JSON) または Burp Suite (XML) のエクスポートからエンドポイント・"
            "共通ヘッダ・JSON 操作を取り込み、スキャンのシードに使用する。"
        ),
    )
    # 再開可能スキャン
    scan.add_argument(
        "--resume", metavar="DIR", default="",
        help=(
            "前回スキャンの出力ディレクトリの checkpoint.json を読み、完了済みの"
            "(URL×フィールド×チェック)単位を飛ばして再開する。"
        ),
    )
    scan.add_argument(
        "--no-checkpoint", action="store_true",
        help="チェックポイント(checkpoint.json)の保存を無効化する。",
    )
    # 検査時間帯ゲート
    scan.add_argument(
        "--allowed-hours", metavar="WINDOW", action="append", default=None,
        help=(
            "検査を許可する時間帯。複数指定可。例: --allowed-hours '22:00-06:00' "
            "--allowed-hours 'Sat,Sun 00:00-24:00'。この時間帯以外は自動的に待機する。"
        ),
    )
    scan.add_argument(
        "--forbidden-hours", metavar="WINDOW", action="append", default=None,
        help=(
            "検査を禁止する時間帯（業務ピーク保護等）。複数指定可。例: "
            "--forbidden-hours 'Mon-Fri 09:00-18:00'。この時間帯は攻撃を停止し待機する。"
        ),
    )
    # セッション自動再ログイン
    scan.add_argument(
        "--no-relogin", action="store_true",
        help="長時間スキャン中のセッション失効を検知しての自動再ログインを無効化する。",
    )
    scan.add_argument(
        "--logged-in-marker", metavar="TEXT", default="",
        help=(
            "認証済みページに必ず現れる文字列。セッション失効検知の精度を上げる"
            "（未指定時は --login-success を流用）。"
        ),
    )
    # A: Multi-account privilege escalation
    scan.add_argument(
        "--accounts", metavar="USER:PASS,...",
        default="",
        help=(
            "Comma-separated list of user:password pairs for multi-account "
            "privilege escalation testing. "
            "Example: --accounts admin:admin123,user1:pass1,user2:pass2"
        ),
    )
    scan.add_argument(
        "--accounts-file", metavar="FILE",
        default="",
        help=(
            "YAML file with account list for privilege escalation testing. "
            "Format: accounts: [{username: x, password: y, role: z}]"
        ),
    )
    scan.add_argument(
        "--auto-register", action="store_true",
        default=_CFG.get("auto_register", False),
        help=(
            "Automatically register test accounts via detected registration forms "
            "and use them for privilege escalation testing."
        ),
    )
    scan.add_argument(
        "--auto-register-count", type=int, default=_CFG.get("auto_register_count", 2), metavar="N",
        help="Number of test accounts to auto-register (default: 2).",
    )
    # ①: SPA crawl
    scan.add_argument(
        "--spa-crawl", action="store_true",
        default=_CFG.get("spa_crawl", False),
        help=(
            "Enable SPA/dynamic content crawl: click interactive elements "
            "to discover routes rendered by React/Vue/Angular."
        ),
    )
    scan.add_argument(
        "--no-auto-spa", action="store_false", dest="auto_spa_crawl",
        default=_CFG.get("auto_spa_crawl", True),
        help=(
            "Disable conservative SPA marker detection and automatic SPA crawl "
            "enablement. Explicit --spa-crawl remains enabled."
        ),
    )
    scan.add_argument(
        "--passive-observation", action="store_true",
        default=_CFG.get("passive_observation", False),
        help=(
            "Enable passive observation envelope pipeline for configured scope "
            "(fail closed by default; never resends requests)."
        ),
    )
    scan.add_argument(
        "--sasori-crawl", action="store_true",
        default=_CFG.get("sasori_crawl", False),
        help=(
            "Enable optional OWASP Sasori browser crawler provider "
            "(default: off; Phase 2 supports HTTP loopback targets only; "
            "HTTPS targets are unsupported because TLS decryption is not implemented)."
        ),
    )
    scan.add_argument(
        "--sasori-required", action="store_true",
        default=_CFG.get("sasori_required", False),
        help=(
            "Fail closed instead of falling back to Playwright BFS when Sasori "
            "is unavailable, crashes, or times out."
        ),
    )

    # I: Diff scan — previous output directory
    scan.add_argument(
        "--previous-scan", metavar="DIR",
        default=None,
        help=(
            "Path to a previous scan output directory (containing evidence.json). "
            "When specified, the report will highlight new / fixed / persistent findings."
        ),
    )

    # Auto-config wizard
    _ac_default = _CFG.get("auto_config", False)
    scan.add_argument(
        "--auto-config",
        action=argparse.BooleanOptionalAction,
        default=_ac_default,
        help=(
            "Run the LLM-powered scan configuration wizard before scanning. "
            "Interviews you about the target and auto-generates optimal settings. "
            "Use --no-auto-config to disable."
        ),
    )

    # ── import-payloads サブコマンド ───────────────────────────────
    import_payloads = sub.add_parser(
        "import-payloads",
        help="Fetch public payload lists and write config/community_payloads.yaml",
    )
    import_payloads.add_argument(
        "--output",
        default=None,
        metavar="FILE",
        help="Output YAML path (default: <state dir>/community_payloads.yaml; "
             "WSCAN_STATE_DIR / XDG_STATE_HOME / ~/.local/state/vulix, source checkout: config/).",
    )
    import_payloads.add_argument(
        "--allow-destructive",
        action="store_true",
        default=False,
        help="Keep destructive payload patterns that are filtered by default.",
    )
    import_payloads.add_argument(
        "--per-type-cap",
        type=int,
        default=None,
        metavar="N",
        help="Maximum payload count per check_type.",
    )
    import_payloads.add_argument(
        "--check",
        default="",
        metavar="xss,sqli",
        help="Comma-separated check_type list to import.",
    )

    # ── agent subcommand ───────────────────────────────────────────
    agent = sub.add_parser(
        "agent",
        help=(
            "Agent Browser Mode: LLM directly controls a real browser to autonomously "
            "discover and exploit vulnerabilities (requires browser-use)"
        ),
    )
    agent.add_argument("--agent-vision", choices=("auto", "on", "off"),
                       default=_CFG.get("agent_vision", "auto"), help="Agent image input")
    agent.add_argument(
        "--runtime-profile", dest="agent_runtime_profile", type=_runtime_profile_arg,
        default=_CFG.get("agent_runtime_profile", "standard"),
        help="Agent の Runtime Profile: minimal（実験機能なし・最大50ステップ）/ standard（既定・設定どおり）"
             " / experimental（実験機能をすべて有効）",
    )
    agent.add_argument(
        "--execution-profile", dest="execution_profile", type=_execution_profile_arg,
        default="agent",
        help="実行権限プロファイル: agent（既定）/ exploration_only（低影響探索専用）/ advisor（ローカル証跡助言専用）",
    )
    agent.add_argument(
        "--exploration-only-profile", dest="exploration_only_profile",
        action=argparse.BooleanOptionalAction,
        default=_CFG.get("exploration_only_profile", False),
        help="探索専用/Advisor プロファイルの機能フラグを有効化（既定: config features.exploration_only_profile）",
    )
    agent.add_argument("url", help="Target URL (e.g. https://example.com)")
    _add_llm_policy_args(agent)
    agent.add_argument(
        "--proxy", metavar="URL", default=_CFG.get("proxy", ""),
        help="HTTP proxy URL for the Agent browser (e.g. http://127.0.0.1:8080)",
    )
    agent.add_argument(
        "--report-lang", choices=("ja", "en"), default=_CFG.get("report_lang", "ja"),
        help="HTML レポートの言語 (既定: ja)",
    )
    agent.add_argument(
        "--llm-timeout", type=_positive_float, default=None, metavar="SECS",
        help="LLM（Chat クライアント）の応答上限秒（HTTP/ページ読み込み上限ではない）。"
             f"未指定は config llm.timeout_seconds（既定 {_CFG.get('llm_timeout_seconds', 30)}）。",
    )
    agent.add_argument(
        "--llm",
        choices=["claude", "openai", "openai_compatible", "ollama"],
        default=_CFG.get("llm_provider", "claude"),
        help=(
            "LLM provider that drives the browser agent "
            "(default: claude). Requires corresponding API key. "
            "openai_compatible は外部 OpenAI 互換 LLM（tsuzumi2 等、--llm-base-url 指定）。"
        ),
    )
    agent.add_argument(
        "--llm-base-url", default=None, metavar="URL",
        help="外部 OpenAI 互換エンドポイントのベース URL（tsuzumi2 等、provider=openai_compatible 用）。",
    )
    agent.add_argument(
        "--model", metavar="MODEL", default="",
        help=(
            "Model name (default: claude-sonnet-4-5-20250929 / gpt-4o-mini / llama3). "
            "Leave blank to use provider default."
        ),
    )
    agent.add_argument(
        "--ollama-url", metavar="URL",
        default=_CFG.get("ollama_url", "http://localhost:11434"),
        help=f"Ollama endpoint (default: {_CFG.get('ollama_url','http://localhost:11434')})",
    )
    _AGENT_CHECKS = [
        "xss", "sqli", "ssti", "os", "path_traversal",
        "ssrf", "open_redirect", "csrf", "header_injection",
    ]
    agent.add_argument(
        "--checks", nargs="+",
        choices=_AGENT_CHECKS,
        default=["xss", "sqli", "ssti", "os", "path_traversal", "ssrf"],
        metavar="CHECK",
        help=(
            "Vulnerability checks for the agent to test "
            "(default: xss sqli ssti os path_traversal ssrf). "
            "Available: " + ", ".join(_AGENT_CHECKS)
        ),
    )
    agent.add_argument("--llm-budget-tokens", type=int, default=None, metavar="N",
                       help="この Agent 実行の LLM token 上限（resume では使用量を引き継ぎます）。")
    agent.add_argument("--llm-budget-cost-usd", type=float, default=None, metavar="USD",
                       help="この Agent 実行の LLM 費用上限。すべての候補の単価が必要です。")
    agent.add_argument(
        "--max-steps", type=int, default=100, metavar="N",
        help="Maximum agent steps before stopping (default: 100)",
    )
    agent.add_argument(
        "--headless", action="store_true", default=_CFG.get("headless", True),
        help="Run browser in headless mode (default: true)",
    )
    agent.add_argument(
        "--no-headless", action="store_true", default=False,
        help="Show browser window (disables headless)",
    )
    agent.add_argument(
        "--auth-user", metavar="USER", default=_CFG.get("auth_user", ""),
        help="Username for pre-scan login",
    )
    agent.add_argument(
        "--auth-pass", metavar="PASS", default=_CFG.get("auth_pass", ""),
        help="Password for pre-scan login",
    )
    agent.add_argument(
        "--login-url", metavar="URL", default=_CFG.get("login_url", ""),
        help="Login page URL (agent will log in before testing)",
    )
    agent.add_argument(
        "--totp-secret", metavar="SECRET",
        default=os.environ.get("WSCAN_TOTP_SECRET", ""),
        help="TOTP secret for login (env WSCAN_TOTP_SECRET; never written to evidence)",
    )
    agent.add_argument(
        "--storage-state", metavar="FILE", default="",
        help="Playwright/browser-use storage-state JSON used for authenticated sessions",
    )
    agent.add_argument(
        "-H", "--header", metavar="HEADER", action="append", default=[],
        help=(
            "Agentブラウザの全リクエストへ追加するHTTPヘッダ。"
            "'Name: Value' 形式で複数指定可。"
        ),
    )
    agent.add_argument(
        "--header-file", metavar="FILE", default="",
        help=(
            "Agent用カスタムヘッダファイル。JSON/YAML/"
            "1行1ヘッダ形式を受け付ける。"
        ),
    )
    agent.add_argument(
        # WSCAN_AUTH_TOKEN はダッシュボード保護用であり、対象へ送信しない。
        "--bearer", metavar="TOKEN",
        default=os.environ.get("WSCAN_BEARER", _CFG.get("bearer_token", "")),
        help=(
            "Agentブラウザへ Authorization: Bearer <TOKEN> を付与。"
            "env WSCAN_BEARER。--header の明示指定を優先。"
        ),
    )
    agent.add_argument(
        "--output", "-o", metavar="DIR",
        default=_CFG.get("output_dir") or None,
        help="Output directory for report and evidence (default: output/agent_<timestamp>)",
    )
    agent.add_argument(
        "--resume", action="store_true", default=False,
        help="Resume the exact Agent run in --output using its checkpoint and remaining budget",
    )
    agent.add_argument(
        "--jit-context", "--agent-jit-context", dest="agent_jit_context", action="store_true",
        default=_CFG.get("agent_jit_context", False),
        help="Agent の JIT コンテキストと構造化ノートを有効化（最小の高signal証拠のみを上限付きで供給）",
    )
    agent.add_argument(
        "--experience-memory", "--agent-experience-memory", dest="agent_experience_memory",
        action="store_true", default=_CFG.get("agent_experience_memory", False),
        help="Agent の経験記憶を有効化（同じ出力先の過去 episode の結果を参考情報として文脈へ載せ、--resume で引き継ぐ）",
    )
    agent.add_argument(
        "--grounding-tools", dest="agent_grounding_tools", action=argparse.BooleanOptionalAction,
        default=_CFG.get("agent_grounding_tools", True),
        help="Agent に決定論の確認ツール（注入オラクル・JS 静的解析・バイパス変種・技術特定）を渡す"
             "（既定: 有効。--no-grounding-tools で無効）",
    )
    agent.add_argument("--test-value-profile", default="", metavar="NAME", help="正常入力値のプロファイル")
    agent.add_argument("--test-value", action="append", default=None, metavar="NAME=VALUE", help="正常入力値の個別指定（複数可）")
    agent.add_argument(
        "--port", type=int, default=_CFG.get("port", 8765),
        help=f"Monitoring dashboard port (default: {_CFG.get('port', 8765)})",
    )
    agent.add_argument(
        "--no-monitor", action="store_true", default=False,
        help="Disable the real-time monitoring dashboard",
    )
    agent.add_argument(
        "--no-open-report", action="store_true", default=False,
        help="Do not automatically open the HTML report after scanning",
    )

    # triage subcommand
    triage = sub.add_parser(
        "triage",
        help="Fast vulnerability assessment: crawl and analyse page structure without sending payloads",
    )
    triage.set_defaults(ollama_url=_CFG.get("ollama_url", "http://localhost:11434"))
    triage.add_argument("url", help="Target URL")
    _add_llm_policy_args(triage)
    triage.add_argument(
        "--depth", "-d", type=int, default=_CFG.get("depth", 2), metavar="N",
        help=f"Crawl depth (default: {_CFG.get('depth', 2)})",
    )
    triage.add_argument(
        "--headless", action="store_true", default=True,
        help="Run browser in headless mode (default: true for triage)",
    )
    triage.add_argument(
        "--proxy", metavar="URL", default=_CFG.get("proxy", ""),
        help="HTTP proxy URL",
    )
    triage.add_argument(
        "--timeout", type=int, default=_CFG.get("timeout", 20), metavar="SECS",
        help=f"Page load timeout in seconds (default: {_CFG.get('timeout', 20)})",
    )
    triage.add_argument(
        "--llm", choices=["ollama", "claude", "openai", "openai_compatible", "gemini", "none"],
        default=_CFG.get("llm_provider", "none"),
        help="LLM provider for AI attack-strategy insights (default: none). "
             "openai_compatible は外部 OpenAI 互換 LLM（tsuzumi2 等）。",
    )
    triage.add_argument(
        "--ollama-model", default=_CFG.get("ollama_model", "llama3"), metavar="MODEL",
    )
    triage.add_argument(
        "--openai-model", default=_CFG.get("openai_model", "gpt-4o-mini"), metavar="MODEL",
    )
    triage.add_argument(
        "--llm-base-url", default=None, metavar="URL",
        help="外部 OpenAI 互換エンドポイントのベース URL（tsuzumi2 等）。",
    )
    triage.add_argument(
        "--gemini-model", default=_CFG.get("gemini_model", "gemini-2.0-flash"), metavar="MODEL",
    )
    triage.add_argument(
        "--claude-model", default=_CFG.get("claude_model", "claude-haiku-4-5-20251001"), metavar="MODEL",
    )
    triage.add_argument(
        "--llm-timeout", type=_positive_float, default=None, metavar="SECS",
        help="triage の LLM 1回（one-shot）応答上限秒。未指定は config llm.timeout_seconds。",
    )
    for role in ("planner", "payload", "adaptive", "triage", "report"):
        triage.add_argument(
            f"--{role}-model",
            default=_CFG.get("role_models", {}).get(role, ""),
            metavar="MODEL",
            help=f"Override the {role} LLM model. Defaults to the provider model.",
        )
    triage.add_argument(
        "--output", "-o", metavar="FILE",
        help="Save triage report as JSON to this file path",
    )

    # ── serve subcommand (GUI-first: start dashboard, configure via browser) ──
    serve = sub.add_parser(
        "serve",
        help="Start the dashboard server only — configure and launch scans from the browser",
    )
    serve.add_argument(
        "--port", type=int, default=_CFG.get("port", 8765),
        help=f"Dashboard port (default: {_CFG.get('port', 8765)})",
    )
    serve.add_argument(
        "--host", default=os.environ.get("WSCAN_HOST", _CFG.get("host", "0.0.0.0")),
        metavar="ADDR",
        help="Interface to bind (default: 0.0.0.0 — reachable from the intranet). "
             "Use 127.0.0.1 to restrict to localhost.",
    )
    serve.add_argument(
        "--auth-token", default=os.environ.get("WSCAN_AUTH_TOKEN", _CFG.get("auth_token", "")),
        metavar="TOKEN",
        help="Shared access token. When set, the web UI requires login and the "
             "API requires an 'Authorization: Bearer <token>' header. "
             "Can also be supplied via the WSCAN_AUTH_TOKEN environment variable.",
    )
    serve.add_argument(
        "--insecure", dest="insecure", action="store_true", default=False,
        help="Allow binding to a PUBLIC (non-private) address WITHOUT an auth token. "
             "Intranet binds (loopback / private IPs) are already allowed unauthenticated "
             "for in-house use; this flag is only needed to expose the control panel "
             "unauthenticated on a global IP (strongly discouraged).",
    )
    serve.add_argument(
        "--open-browser", dest="open_browser", action="store_true", default=None,
        help="Open a browser on the host after start (default: only when bound to localhost).",
    )
    serve.add_argument(
        "--no-open-browser", dest="open_browser", action="store_false",
        help="Never open a browser on the host (recommended for headless servers).",
    )

    # A-4: Natural language setup subcommand
    setup = sub.add_parser("setup", help="Interactively configure scan options via natural language")
    setup.add_argument("description", nargs="?", default="",
                       help="Natural language description of the target")
    _add_llm_policy_args(setup)
    setup.add_argument("--llm", choices=["ollama", "claude", "openai", "openai_compatible", "gemini", "none"],
                       default=_CFG.get("llm_provider", "ollama"),
                       help="LLM プロバイダー。openai_compatible は外部 OpenAI 互換 LLM（tsuzumi2 等）。")
    setup.add_argument("--ollama-model", default=_CFG.get("ollama_model", "llama3"), metavar="MODEL")
    setup.add_argument("--ollama-url", default=_CFG.get("ollama_url", "http://localhost:11434"), metavar="URL")
    setup.add_argument("--openai-model", default=_CFG.get("openai_model", "gpt-4o-mini"), metavar="MODEL",
                       help="OpenAI(互換) モデル名。openai_compatible では tsuzumi-2 等。")
    setup.add_argument("--llm-base-url", default=None, metavar="URL",
                       help="外部 OpenAI 互換エンドポイントのベース URL（tsuzumi2 等）。")

    # M: Batch scan subcommand
    batch_cmd = sub.add_parser(
        "batch",
        help="複数ターゲットを YAML ファイルで一括スキャンする",
        description="YAML ファイルに定義された複数 URL を順次スキャンし、統合サマリーを生成します。",
    )
    batch_cmd.add_argument(
        "--report-lang", choices=("ja", "en"), default=_CFG.get("report_lang", "ja"),
        help="HTML/SARIF レポートの言語 (既定: ja)",
    )
    batch_cmd.add_argument(
        "targets_file", metavar="TARGETS_YAML",
        help="バッチ定義 YAML ファイルのパス",
    )
    batch_cmd.add_argument(
        "--output", "-o", metavar="DIR", default="",
        help="統合レポートの出力ベースディレクトリ (デフォルト: output/batch_<timestamp>/)",
    )

    # H: Flow recorder subcommand
    record = sub.add_parser(
        "record",
        help="Record browser interactions as a replayable JSON flow file",
    )
    record.add_argument("url", help="Start URL to navigate to when recording begins")
    record.add_argument(
        "--output", "-o", default="flows/recording.json", metavar="FILE",
        help="Output path for the recorded flow JSON (default: flows/recording.json)",
    )
    record.add_argument(
        "--headless", action="store_true", default=False,
        help="Run in headless mode (not recommended for recording)",
    )
    record.add_argument(
        "--proxy", metavar="URL", default=_CFG.get("proxy", ""),
        help="HTTP proxy URL for the flow recorder browser",
    )

    manual = sub.add_parser(
        "manual-crawl",
        help="Open a visible browser, record manual browsing, and save scan seed JSON",
    )
    manual.add_argument("url", help="Start URL to navigate to when manual crawling begins")
    manual.add_argument(
        "--output", "-o", default="flows/manual_crawl.json", metavar="FILE",
        help="Output path for the manual crawl JSON (default: flows/manual_crawl.json)",
    )
    manual.add_argument(
        "--headless", action="store_true", default=False,
        help="Run in headless mode (not recommended for manual crawling)",
    )
    manual.add_argument(
        "--proxy", metavar="URL", default=_CFG.get("proxy", ""),
        help="HTTP proxy URL for the manual crawl browser",
    )

    # ── capability-matrix subcommand（scanner capability の可視化） ──
    cap_matrix = sub.add_parser(
        "capability-matrix",
        help="全 scanner の carrier 別 capability matrix を表示する",
    )
    cap_matrix.add_argument(
        "--json", action="store_true", default=False,
        help="Markdown ではなく JSON で出力する",
    )
    cap_matrix.add_argument(
        "--output", "-o", metavar="FILE", default="",
        help="標準出力ではなくファイルへ書き出す",
    )

    return parser


def parse_args(argv=None):
    args = _build_parser().parse_args(argv)
    argv_list = sys.argv[1:] if argv is None else argv
    args.ollama_model_explicit = any(
        a == "--ollama-model" or a.startswith("--ollama-model=")
        for a in argv_list
    )
    # 省略形（--llm-base など）も明示として数える。
    given = {a.split("=", 1)[0] for a in argv_list if a.startswith("--")}

    def _given(flag: str) -> bool:
        return any(len(opt) > 4 and flag.startswith(opt) for opt in given)

    args.llm_explicit = any(_given(f) for f in ("--llm", "--llm-base-url", "--ollama-url"))
    args.llm_provider_explicit = _given("--llm")
    args.ollama_url_explicit = _given("--ollama-url")
    args.llm_base_url_explicit = _given("--llm-base-url")
    args.agent_model_explicit = _given("--model")
    args.llm_model_explicit = tuple(
        p for p in ("ollama", "openai", "gemini", "claude") if _given(f"--{p}-model"))
    args.role_model_explicit = {
        role: any(
            a == f"--{role}-model" or a.startswith(f"--{role}-model=")
            for a in argv_list
        )
        for role in ("planner", "payload", "adaptive", "triage", "report")
    }
    args.role_models = {
        role: getattr(args, f"{role}_model", "").strip()
        for role in ("planner", "payload", "adaptive", "triage", "report")
        if getattr(args, f"{role}_model", "").strip()
    }
    return args


def _load_cookie_file(path: str, console) -> list:
    """Load cookies from a JSON export file. Returns a list of cookie dicts."""
    if not path:
        return []
    try:
        from wscan.textio import read_text_resilient
        raw = read_text_resilient(path).strip()
        data = json.loads(raw)
        if isinstance(data, list):
            return data
        # Some exporters wrap as {"cookies": [...]}
        if isinstance(data, dict):
            for key in ("cookies", "Cookie", "cookie"):
                if isinstance(data.get(key), list):
                    return data[key]
        console.print(f"[yellow]Warning: unexpected cookie file format in {path}[/yellow]")
        return []
    except Exception as ex:
        console.print(f"[yellow]Warning: could not load cookie file '{path}': {ex}[/yellow]")
        return []


def _effective_llm_base_url(args) -> str:
    """provider を考慮した実効ベース URL を返す。

    - ``--llm-base-url`` を明示指定していればそれ（最優先）。
    - 未指定かつ provider が ``openai_compatible`` のときだけ config
      (``llm.openai_base_url``) を採用する。
    - それ以外（公式 ``openai`` 等）は空。config のベース URL を公式リクエストに
      流用しない（config が互換用に設定されていても ``--llm openai`` は公式へ）。
      env は下流の ``resolve_instance_base``（openai_compatible のみ）で解決される。
    """
    explicit = getattr(args, "llm_base_url", None)
    if explicit is not None and str(explicit).strip():
        return str(explicit).strip()
    if getattr(args, "llm", "") == "openai_compatible":
        return str(_CFG.get("openai_base_url", "") or "")
    return ""


def _effective_open_report(args) -> bool:
    """`--no-monitor` などを踏まえた HTML レポート自動オープンの実効値を返す。

    - テスト/CI の no-auto-open ポリシー下では、明示指定にかかわらず開かない。
    - 通常環境では ``--open-report`` を明示指定していれば開く（``--no-monitor`` より優先）。
    - ``--no-open-report``（明示 or config 由来の既定）が真なら開かない。
    - ``--no-monitor``（ダッシュボード無し＝自動化/テスト文脈）では自動表示しない。
    - それ以外は従来どおり開く。
    """
    from wscan.open_policy import auto_open_disabled
    if auto_open_disabled():
        return False
    if getattr(args, "open_report", False):
        return True
    if getattr(args, "no_open_report", False):
        return False
    if getattr(args, "no_monitor", False):
        return False
    return True


def _effective_serve_open_report(open_browser: bool, requested: bool = True, env=None) -> bool:
    """serve 経由で起動したスキャンの HTML レポート自動オープンの実効値を返す。

    - テスト/CI の no-auto-open ポリシー下、または ``--no-open-browser``（非ローカルバインド等）
      の場合は開かない。
    - それ以外は設定値（``cfg.get("open_report", True)``）に従う。
    """
    from wscan.open_policy import auto_open_disabled
    if auto_open_disabled(env) or not open_browser:
        return False
    return bool(requested)


def get_dashboard_url(
    port: int,
    scan_id: str | None = None,
    view: str | None = None,
    monitor: Any = None,
) -> str:
    """Return the dashboard URL for the given port, optional scan_id / monitor, and view.

    When scan_id is provided (or monitor has a non-empty live scan identity),
    deep-links straight to the live Monitor view of that scan
    (#/monitor?scan=<scan_id>).
    When view is 'monitor' without a live scan ID (e.g. custom output directory
    or identity unset), opens the live Monitor view without a scan ID
    (#/monitor). Otherwise returns the root /app shell.
    """
    if not scan_id and monitor is not None:
        scan_id = (
            getattr(monitor, "current_scan_id", "")
            or getattr(monitor, "api_scan_id", "")
            or ""
        )
    clean_scan_id = (scan_id or "").strip()
    if clean_scan_id:
        return f"http://localhost:{port}/app#/monitor?scan={clean_scan_id}"
    if view == "monitor":
        return f"http://localhost:{port}/app#/monitor"
    return f"http://localhost:{port}/app"


def _effective_checks(args) -> list[str]:
    """`scan` が実際に実行する check 一覧を解決する（表示と実行の一元ソース）。

    表示（起動バナー・auto-config 行）と実行（engine へ渡す checks_list）が
    構造的に食い違わないよう、``--all-checks``（登録済み全 scanner で ``--checks`` を上書き）
    と ``--dom-xss``（dom_xss を追加）の解決をここへ集約する。呼び出し時の args を都度読むので、
    auto-config ウィザードが ``args.checks`` を更新した後に呼んでも正しい実効値を返す。
    """
    if getattr(args, "all_checks", False):
        from wscan.scanners import SCANNERS as _ALL_SCANNERS
        checks = list(_ALL_SCANNERS.keys())
    else:
        checks = list(getattr(args, "checks", None) or [])
    if getattr(args, "dom_xss", False) and "dom_xss" not in checks:
        checks.append("dom_xss")
    return checks


def _checks_display(args) -> str:
    """起動バナー等に出す実効 check の表示文字列（空なら IPA 既定を示す）。"""
    checks = _effective_checks(args)
    return ", ".join(checks) if checks else "all IPA checks"


def _runtime_profile_arg(value: str) -> str:
    """argparse 用。未知の profile は入力エラー（config 由来の既定値にも適用される）。"""
    from wscan.agent_harness import parse_runtime_profile
    try:
        return parse_runtime_profile(value).value
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _execution_profile_arg(value: str) -> str:
    """argparse 用。未知の実行権限プロファイルは入力エラーにする。"""
    from wscan.permission_boundary import parse_execution_profile
    try:
        return parse_execution_profile(value).value
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _agent_exit_code(result) -> int:
    """Agent 結果だけを対象に CLI 終了コードを決める純粋関数。

    終了状態は Agent result helper を通して canonical outcome に変換する。
    partial/incomplete に findings があっても結果は保存する一方、run が未完なら成功 exit にしない。
    """
    if result is None:
        return 0
    from wscan.terminal_outcome import agent_result_outcome

    return agent_result_outcome(result)["exit_code"]


def _batch_exit_code(results) -> int:
    """batch 結果から CLI 終了コードを決める純粋関数。

    1 件でも失敗（例外/開始不能＝``success`` が偽）があれば非0。全成功・空リストは 0。
    全対象失敗でも 0 を返し「合計0件」を成功と誤認させていた問題を防ぐ。
    """
    from wscan.terminal_outcome import terminal_outcome

    outcomes = [
        terminal_outcome(
            getattr(result, "status", "done") if getattr(result, "success", False) else "failed",
            getattr(result, "error", "") or getattr(result, "status_reason", ""),
        )
        for result in (results or [])
    ]
    codes = [outcome["exit_code"] for outcome in outcomes]
    return 1 if 1 in codes else 2 if 2 in codes else 0


def _scan_exit_code(status: str) -> int:
    """通常 scan の終端 status を CLI に反映する。"""
    from wscan.terminal_outcome import terminal_outcome
    return terminal_outcome(status)["exit_code"]


def _print_terminal_outcome(console, status: str, reason: str = "", report_path: str = "") -> dict:
    """Print a scan terminal result using the canonical outcome presentation."""
    from wscan.terminal_outcome import terminal_outcome
    outcome = terminal_outcome(status, reason)
    suffix = f"  Report: [cyan]{report_path}[/cyan]" if report_path else ""
    console.print(f"\n[{outcome['console_style']}]{outcome['message']}[/]{suffix}")
    return outcome


def _llm_model_display(args) -> str:
    """Return a short model info string for the startup banner."""
    role_models = getattr(args, "role_models", {}) or {}
    role_suffix = ""
    if role_models:
        role_suffix = "  [dim]roles: " + ", ".join(
            f"{role}={model}" for role, model in sorted(role_models.items())
        ) + "[/dim]"
    if args.llm == "ollama":
        return f"Model    : [blue]{args.ollama_model}[/blue] (Ollama){role_suffix}"
    if args.llm == "openai":
        return f"Model    : [blue]{args.openai_model}[/blue] (OpenAI){role_suffix}"
    if args.llm == "openai_compatible":
        # 明示 --llm-base-url が無ければ env(WSCAN_LLM_BASE_URL/OPENAI_BASE_URL)から解決した値を表示。
        from wscan import llm_endpoint
        base = _effective_llm_base_url(args) or llm_endpoint.resolve_base_url()
        return f"Model    : [blue]{args.openai_model}[/blue] (OpenAI互換 @ {base}){role_suffix}"
    if args.llm == "gemini":
        return f"Model    : [blue]{args.gemini_model}[/blue] (Gemini){role_suffix}"
    if args.llm == "claude":
        return f"Model    : [blue]{args.claude_model}[/blue] (Claude){role_suffix}"
    return "Model    : [dim]none[/dim]"


async def _resolve_ollama_model(args, console) -> None:
    """Choose an installed Ollama model when the user did not specify one."""
    if getattr(args, "llm", "") != "ollama":
        return

    # モデル一覧取得も LLM 接続なので送信ポリシー（local_only 既定・許可エンドポイント）を通す。
    _tags_url = f"{str(getattr(args, 'ollama_url', 'http://localhost:11434')).rstrip('/')}/api/tags"
    _policy = _llm_privacy.build_policy(
        getattr(args, "llm_send_policy", None),
        getattr(args, "allow_external_llm", None),
        getattr(args, "allowed_llm_endpoints", None),
    )
    _decision = _llm_privacy.evaluate_egress_policy(_policy, provider="ollama", endpoint=_tags_url)
    if not _decision.allowed:
        console.print(f"[dim]Ollama モデル自動選択をスキップ: {_llm_privacy.describe_block_reason(_decision.reason)}[/dim]")
        return

    try:
        from wscan import llm_gate

        spec = llm_gate.spec_for("ollama", ollama_url=_tags_url[:-len("/api/tags")])
        with llm_gate.bind_spec(spec, purpose="model_list", operation="GET /api/tags", policy=_policy):
            async with llm_gate.async_client(timeout=3.0) as client:
                resp = await client.get(_tags_url, follow_redirects=False)
        if resp.status_code != 200:
            return
        names = [m.get("name", "") for m in resp.json().get("models", []) if m.get("name")]
    except Exception:
        return

    if not names:
        return

    def _select(current: str) -> str:
        if current in names:
            return current
        preferred_exact = [
            "qwen2.5-coder:latest",
            "qwen2.5-coder",
            "qwen3:8b",
            "qwen3:latest",
            "llama3.1:8b",
            "llama3.1:latest",
            "llama3:latest",
        ]
        selected = next((name for name in preferred_exact if name in names), "")
        if not selected:
            for prefix in ("qwen2.5-coder", "qwen3", "llama3.1", "llama3", "gemma3"):
                selected = next((name for name in names if name.startswith(prefix)), "")
                if selected:
                    break
        return selected or current

    if not getattr(args, "ollama_model_explicit", False):
        selected = _select(getattr(args, "ollama_model", ""))
        if selected != getattr(args, "ollama_model", ""):
            console.print(
                f"[cyan]Ollama model auto-selected:[/cyan] "
                f"[green]{selected}[/green] "
                f"[dim](configured default '{args.ollama_model}' is not installed)[/dim]"
            )
            args.ollama_model = selected

    role_models = dict(getattr(args, "role_models", {}) or {})
    explicit = getattr(args, "role_model_explicit", {}) or {}
    changed_roles = []
    for role, model in list(role_models.items()):
        if explicit.get(role):
            continue
        selected = _select(model)
        if selected != model:
            role_models[role] = selected
            changed_roles.append(f"{role}={selected}")
            setattr(args, f"{role}_model", selected)
    if changed_roles:
        console.print(
            "[cyan]Ollama role model auto-selected:[/cyan] "
            + "[green]" + ", ".join(changed_roles) + "[/green]"
        )
    args.role_models = role_models


async def run_agent(args):
    """Agent Browser Mode — LLM autonomously controls the browser to find vulnerabilities."""
    import uvicorn
    from rich.console import Console
    from rich.panel import Panel
    from wscan.monitor import MonitorServer
    from wscan.agent_engine import AgentEngine
    from wscan.llm_agent_browser import AgentScanResult
    from wscan import llm_endpoint

    console = Console()

    if getattr(args, "resume", False) and not (getattr(args, "output", "") or ""):
        return AgentScanResult(
            target_url=getattr(args, "url", ""),
            error="--resume には元の Agent 出力先を --output DIR で指定してください。",
        )

    # 外部 OpenAI 互換（tsuzumi2 等）のベース URL は AgentEngine 経由で明示的に渡す。
    # グローバル env は書き換えない（serve での operator 設定を壊さないため）。
    _agent_base = _effective_llm_base_url(args)
    _cli_agent_req: dict = {}
    if getattr(args, "llm_provider_explicit", False):
        _cli_agent_req["llm"] = args.llm
    if getattr(args, "agent_model_explicit", False) or (getattr(args, "model", "") or ""):
        _cli_agent_req["agent_model"] = args.model
    if getattr(args, "ollama_url_explicit", False):
        _cli_agent_req["agent_ollama_url"] = getattr(args, "ollama_url", "http://localhost:11434")
    if getattr(args, "llm_base_url_explicit", False) and _agent_base:
        _cli_agent_req["openai_base_url"] = _agent_base
    if getattr(args, "llm_timeout", None) is not None:
        _cli_agent_req["llm_timeout_seconds"] = args.llm_timeout
    for _pk in ("llm_send_policy", "allow_external_llm", "allowed_llm_endpoints"):
        if hasattr(args, _pk):
            _cli_agent_req[_pk] = getattr(args, _pk)
    (
        _agent_block, _ag_prov, _ag_model, _ag_oll, _ag_base,
        _agent_saved, _agent_store, _resolved_agent,
    ) = _resolve_agent_mode_llm(
        _cli_agent_req, None, mode="agent",
        default_provider=args.llm,
        default_model=args.model or "",
        default_ollama=getattr(args, "ollama_url", "http://localhost:11434"),
        default_base=_agent_base,
        request_source="cli",
    )
    if _agent_block:
        return AgentScanResult(target_url=getattr(args, "url", ""), error=_agent_block)

    # ヘッダ値は表示・監査・タスク文字列へ入れず、AgentEngine へだけ渡す。
    from wscan.header_manager import apply_bearer, load_header_file, parse_header_args
    _agent_headers: dict = {}
    _agent_header_file = getattr(args, "header_file", "") or ""
    if _agent_header_file:
        try:
            _agent_headers.update(load_header_file(_agent_header_file))
        except Exception:
            # 例外文へヘッダ値が混入する可能性を避け、詳細は表示しない。
            console.print("[yellow]Warning: could not load header file.[/yellow]")
    _agent_headers = apply_bearer(
        _agent_headers, getattr(args, "bearer", "") or ""
    )
    _agent_cli_headers = parse_header_args(getattr(args, "header", []) or [])
    if any(str(key).lower() == "authorization" for key in _agent_cli_headers):
        _agent_headers = {
            key: value
            for key, value in _agent_headers.items()
            if str(key).lower() != "authorization"
        }
    _agent_headers.update(_agent_cli_headers)

    headless = not getattr(args, "no_headless", False)

    model_display = _ag_model or "(default)"
    console.print(Panel.fit(
        f"[bold magenta]WScan — Agent Browser Mode[/bold magenta]\n"
        f"Target  : [yellow]{args.url}[/yellow]\n"
        f"LLM     : [blue]{_ag_prov}[/blue] / {model_display}\n"
        f"Checks  : [green]{', '.join(args.checks)}[/green]\n"
        f"Steps   : [dim]max {args.max_steps}[/dim]",
        border_style="magenta",
    ))

    _agent_llm_timeout = getattr(args, "llm_timeout", None)
    if _agent_llm_timeout is None:
        _agent_llm_timeout = float(_CFG.get("llm_timeout_seconds", 30))
    _agent_llm_kwargs = dict(
        llm_provider=_ag_prov,
        llm_model=_ag_model,
        ollama_url=_ag_oll,
        llm_base_url=_ag_base,
        **_agent_llm_fallback_args(
            _ag_prov, _ag_model, _ag_oll, _ag_base,
            _agent_saved_fallback_state(None, _cli_agent_req, "agent"), _agent_store,
            role="agent", snapshot=_resolved_agent.snapshot if _resolved_agent else None,
        ),
        **_agent_selected_key_args(_resolved_agent),
        llm_timeout_seconds=_saved_limit(
            _cli_agent_req, "llm_timeout_seconds", _agent_llm_timeout,
            _agent_saved.timeout if _agent_saved else None,
        ),
        llm_max_retries=_saved_limit(
            _cli_agent_req, "llm_max_retries", _CFG.get("llm_max_retries", 2),
            _agent_saved.max_retries if _agent_saved else None,
        ),
        saved_connection=_agent_saved,
    )
    from wscan.llm_budget import BudgetConfigError
    try:
        _agent_llm_kwargs["scan_budget_state"] = _agent_scan_budget(None, vars(args))
    except BudgetConfigError as exc:
        from rich.markup import escape
        args._scan_terminal_status = "failed"
        _print_terminal_outcome(console, "failed", escape(str(exc)))
        return AgentScanResult(target_url=args.url, error="llm_budget_invalid", success=False)

    if getattr(args, "no_monitor", False):
        monitor = MonitorServer(port=args.port)
        monitor.bind_phase_owner(None, unavailable_reason="mode_unsupported")
        engine = AgentEngine(
            url=args.url,
            report_lang=getattr(args, "report_lang", _CFG.get("report_lang", "ja")),
            **_agent_llm_kwargs,
            checks=args.checks,
            exclude_urls=list(_CFG.get("exclude_urls", [])),
            exclude_fields=list(_CFG.get("exclude_fields", [])),
            headless=headless,
            auth_user=getattr(args, "auth_user", "") or "",
            auth_pass=getattr(args, "auth_pass", "") or "",
            login_url=getattr(args, "login_url", "") or "",
            max_steps=args.max_steps,
            agent_vision=getattr(args, "agent_vision", _CFG.get("agent_vision", "auto")),
            output_dir=args.output or None,
            open_report=_effective_open_report(args),
            monitor=monitor,
            port=args.port,
            extra_headers=_agent_headers,
            totp_secret=getattr(args, "totp_secret", "") or "",
            storage_state=getattr(args, "storage_state", "") or "",
            resume=getattr(args, "resume", False),
            proxy=getattr(args, "proxy", "") or "",
            agent_jit_context=getattr(args, "agent_jit_context", _CFG.get("agent_jit_context", False)),
            agent_experience_memory=getattr(args, "agent_experience_memory", _CFG.get("agent_experience_memory", False)),
            grounding_tools=getattr(args, "agent_grounding_tools", _CFG.get("agent_grounding_tools", True)),
            runtime_profile=getattr(args, "agent_runtime_profile", _CFG.get("agent_runtime_profile", "standard")),
            execution_profile=getattr(args, "execution_profile", "agent"),
            exploration_only_feature_enabled=bool(
                getattr(args, "exploration_only_profile", _CFG.get("exploration_only_profile", False))
            ),
            test_values=_test_values_for_scan(),
            test_value_profile=getattr(args, "test_value_profile", "") or "",
            test_value=getattr(args, "test_value", None),
            **_llm_policy_kwargs(vars(args)),
        )
        return await engine.run()

    # With monitoring dashboard
    monitor = MonitorServer(port=args.port)
    monitor.bind_phase_owner(None, unavailable_reason="mode_unsupported")
    _apply_ws_origins(monitor)
    config = uvicorn.Config(
        app=monitor.app,
        host="0.0.0.0",
        port=args.port,
        log_level="error",
    )
    server = uvicorn.Server(config)

    async def run_agent_task():
        await asyncio.sleep(1.5)
        completed_result = None

        try:
            engine = AgentEngine(
                url=args.url,
                report_lang=getattr(args, "report_lang", _CFG.get("report_lang", "ja")),
                **_agent_llm_kwargs,
                checks=args.checks,
                exclude_urls=list(_CFG.get("exclude_urls", [])),
                exclude_fields=list(_CFG.get("exclude_fields", [])),
                headless=headless,
                auth_user=getattr(args, "auth_user", "") or "",
                auth_pass=getattr(args, "auth_pass", "") or "",
                login_url=getattr(args, "login_url", "") or "",
                max_steps=args.max_steps,
                agent_vision=getattr(args, "agent_vision", _CFG.get("agent_vision", "auto")),
                output_dir=args.output or None,
                open_report=_effective_open_report(args),
                monitor=monitor,
                port=args.port,
                extra_headers=_agent_headers,
                totp_secret=getattr(args, "totp_secret", "") or "",
                storage_state=getattr(args, "storage_state", "") or "",
                resume=getattr(args, "resume", False),
                proxy=getattr(args, "proxy", "") or "",
                agent_jit_context=getattr(args, "agent_jit_context", _CFG.get("agent_jit_context", False)),
                agent_experience_memory=getattr(args, "agent_experience_memory", _CFG.get("agent_experience_memory", False)),
                grounding_tools=getattr(args, "agent_grounding_tools", _CFG.get("agent_grounding_tools", True)),
                runtime_profile=getattr(args, "agent_runtime_profile", _CFG.get("agent_runtime_profile", "standard")),
                execution_profile=getattr(args, "execution_profile", "agent"),
                exploration_only_feature_enabled=bool(
                    getattr(args, "exploration_only_profile", _CFG.get("exploration_only_profile", False))
                ),
                test_values=_test_values_for_scan(),
                test_value_profile=getattr(args, "test_value_profile", "") or "",
                test_value=getattr(args, "test_value", None),
                **_llm_policy_kwargs(vars(args)),
            )
            dashboard_url = get_dashboard_url(
                args.port,
                monitor=getattr(engine, "monitor", None),
                view="monitor",
            )
            console.print(
                f"\n[cyan]Monitoring dashboard:[/cyan] "
                f"[underline]{dashboard_url}[/underline]"
            )
            from wscan.open_policy import open_in_browser
            open_in_browser(dashboard_url)
            from wscan import llm_budget
            if (_agent_llm_kwargs.get("scan_budget_state") is not None
                    or llm_budget.has_limits(_agent_llm_kwargs.get("saved_connection"))
                    or any(llm_budget.has_limits(conn) for conn in getattr(
                        _agent_llm_kwargs.get("config_snapshot"), "connections", ()))):
                result, aborted = await _run_with_abort_monitor(engine.run, monitor, phase_label="Agent")
                if aborted:
                    return AgentScanResult(target_url=args.url, error="agent_aborted", success=False)
            else:
                result = await engine.run()
            completed_result = result
            from wscan.terminal_outcome import agent_result_outcome
            outcome = agent_result_outcome(result)
            args._scan_terminal_status = outcome["status"]
            # early-return 条件は _agent_exit_code の非0条件と一致させる。
            # incomplete-empty（success=False かつ 0 findings）でも sleep(3600) に入れず
            # result をそのまま返し、非0 exit を確実に届ける。
            if outcome["exit_code"]:
                return result
            console.print("[dim]Dashboard is still running — press Ctrl+C to stop.[/dim]")
            await asyncio.sleep(3600)
            return result
        except asyncio.CancelledError:
            # engine.run() が返った後の Ctrl+C は dashboard 待機を終えるだけ。
            # scan の終了値と結果は既に確定しているため、上書きしない。
            if completed_result is not None:
                return completed_result
            from wscan.terminal_outcome import agent_result_outcome
            result = AgentScanResult(
                target_url=getattr(args, "url", ""),
                success=False,
                harness_status="cancelled",
            )
            outcome = agent_result_outcome(result)
            args._scan_terminal_status = outcome["status"]
            await monitor.emit_status(outcome["label"], outcome["status"])
            return result
        except Exception as exc:
            from wscan.terminal_outcome import terminal_outcome
            args._scan_terminal_status = "failed"
            _print_terminal_outcome(console, "failed", str(exc))
            raise
        finally:
            server.should_exit = True

    _, result = await asyncio.gather(server.serve(), run_agent_task())
    return result


def _collapse_multi_target(
    url_arg: "str | list[str]", target_urls: list,
) -> "tuple[str, list]":
    """位置引数 url（nargs='+'）を (先頭=クロール起点, 残り＋既存 target_urls) へ畳み込む。

    純粋関数。先頭 URL を単一の攻撃起点に、2 つ目以降を追加攻撃スコープの先頭へ前置する
    （既存の --target-url 由来 target_urls はその後ろに温存）。空文字は除外。文字列を
    そのまま渡された場合（後方互換）は (url, target_urls) をそのまま返す。
    """
    if not isinstance(url_arg, list):
        return url_arg, list(target_urls or [])
    urls = [u for u in url_arg if u]
    primary = urls[0] if urls else ""
    extra = urls[1:]
    return primary, list(extra) + list(target_urls or [])


def _load_flow_files(paths) -> list[dict]:
    """`--flows` の JSON ファイルを ScanEngine 用の flow dict へ読み込む。

    record サブコマンドは steps の**リスト**を保存し、ScanFlow.from_dict は
    ``{"name", "steps"}`` を期待する。両形式を受ける：リストは file 名を name として包み、
    dict はそのまま使う（name 欠落は file 名で補完）。壊れた/読めないファイルは警告して
    skip する（他の flow やスキャン自体は止めない）。
    """
    import json
    from pathlib import Path
    from wscan.flow_runner import ScanFlow

    flows: list[dict] = []
    for fp in paths or []:
        p = Path(fp)
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"[warn] --flows: {fp} を読み込めません（skip）: {exc}")
            continue
        if isinstance(raw, list):
            candidate = {"name": p.stem, "steps": raw}
        elif isinstance(raw, dict) and isinstance(raw.get("steps"), list):
            candidate = {"name": raw.get("name") or p.stem, "steps": raw["steps"]}
        else:
            print(f"[warn] --flows: {fp} は steps リスト/｛name,steps｝形式ではありません（skip）")
            continue
        # 構造検証: JSON 妥当でも step が非 dict（`[1]`）や timeout 非数値だと後段の
        # ScanFlow.from_dict/FlowStep.from_dict が AttributeError/ValueError でスキャン全体を
        # 落とす。ここで構築を試し、壊れていれば skip して他 flow・スキャンを止めない。
        try:
            ScanFlow.from_dict(candidate)
        except Exception as exc:
            print(f"[warn] --flows: {fp} の step 構造が不正（skip）: {exc}")
            continue
        # action 名の妥当性を **読み込み時** に検証する。ScanFlow.from_dict は任意の action
        # 文字列を受けるため、`navigat` のような綴り誤りは replay 時まで気づかれず、しかも
        # _match_pre_attack_flow が navigate step を見つけられず flow が黙って選ばれない
        # （前提未適用のまま警告も出ない）＝偽陰性になる。未知 action を含む
        # flow はここで skip し、理由を明示する。
        _VALID_FLOW_ACTIONS = {"navigate", "fill", "submit", "click", "wait"}
        unknown = sorted({
            str(s.get("action", "")) for s in candidate["steps"]
            if isinstance(s, dict) and str(s.get("action", "")) not in _VALID_FLOW_ACTIONS
        })
        if unknown:
            print(
                f"[warn] --flows: {fp} に未知の action {unknown} が含まれます（skip）。"
                f"有効: {sorted(_VALID_FLOW_ACTIONS)}"
            )
            continue
        # action ごとの必須フィールドも読み込み時に検証する。特に navigate は nonempty string
        # url が無いと _match_pre_attack_flows が最終 navigate を実ページに一致させられず、前提が
        # 黙って無視される（未知 action と違い警告も runner の失敗報告も出ない＝偽陰性）。
        # fill/click は selector か field が無いと replay 時に "target not found" で明示失敗するが、
        # ここでも早期に弾いて他 flow・スキャンを止めない。
        def _flow_field_error(s: dict) -> str:
            act = str(s.get("action", ""))
            if act == "navigate":
                u = s.get("url")
                if not (isinstance(u, str) and u.strip()):
                    return "navigate は空でない文字列 url が必須"
            elif act in ("fill", "click"):
                has_sel = isinstance(s.get("selector"), str) and s.get("selector").strip()
                has_field = isinstance(s.get("field"), str) and s.get("field").strip()
                if not has_sel and not has_field:
                    return f"{act} は selector か field が必須"
            return ""
        field_errs = [
            _flow_field_error(s) for s in candidate["steps"] if isinstance(s, dict)
        ]
        field_errs = [e for e in field_errs if e]
        if field_errs:
            print(
                f"[warn] --flows: {fp} の step に必須フィールド欠落（skip）: "
                f"{sorted(set(field_errs))}"
            )
            continue
        # navigate step を1つも持たない flow は _match_pre_attack_flows が最終 navigate で
        # ページに一致させられず、選択・再生されないまま警告も出ない（前提未適用の偽陰性）。
        # 読み込み時に skip して理由を明示する。
        if not any(
            isinstance(s, dict) and str(s.get("action", "")) == "navigate"
            for s in candidate["steps"]
        ):
            print(
                f"[warn] --flows: {fp} は navigate step を含みません（skip）。"
                "前提ページを一致させるため最低1つの navigate が必要です。"
            )
            continue
        # navigate url の前後空白を除いて正規化して格納する。u.strip() は真偽判定にしか使って
        # おらず、untrimmed のままだと _match_pre_attack_flows が空白入り URL を crawl URL と
        # 一致させられず、前提 flow が黙って選ばれない。
        for _s in candidate["steps"]:
            if isinstance(_s, dict) and str(_s.get("action", "")) == "navigate" \
                    and isinstance(_s.get("url"), str):
                _s["url"] = _s["url"].strip()
        flows.append(candidate)

    # 同一遷移先の複数 flow は「統合」せず、ScanEngine 側が一致する flow を **file 順に全て
    # 順次再生**する（_match_pre_attack_flows が matcher の URL 等価で全一致を返す）。以前の
    # 連結統合は (a) 生文字列 group で /checkout と /checkout/ 等の等価先を取りこぼし、
    # (b) 各 flow の最終 navigate 以外を前寄せして順序を壊す、という不具合があった。
    return flows


# setup 提案が出してよい flag の明示許可リスト。すべて値を取らない boolean
# トグルに限定する。setup のコピー可能コマンドへそのまま連結されるため、`--header-refresh-cmd`
# のように値がシェル実行される option（header_manager が create_subprocess_shell で実行）や
# 任意の値付き option を弾く。構文的に正しいだけの long option は許可しない。
# すべて scan サブコマンドに実在する option（scan --help で検証済）。
# `--no-headless` は scan に無く生成コマンドが `unrecognized arguments` で落ちるため除外。
# `--fast` は run_scan が depth==既定を「未指定」とみなし fast preset で depth=1 に変える＝
# 案内した `--depth N` と実行結果が食い違うため除外。
# 提案 checks/depth の要約と**実効設定が食い違う**flag は全て除外する：
#   --all-checks（--checks を全 scanner で置換）/ --dom-xss（dom_xss を checks に追加）/
#   --ctf（ssti 追加＋遅延半減）/ --spa-crawl（クロール範囲拡大）/ --fast（depth を 1 に）/
#   --no-headless（scan 非対応）。
# 残すのは表示・実行時のみで check セットを変えず、要約より広くならない（＝narrow/中立の）flag だけ。
_SAFE_SETUP_FLAGS = frozenset({
    "--headless", "--no-monitor", "--no-sitemap-crawl",
})


def _parse_setup_llm(text, known_checks) -> "Optional[dict]":
    """setup の LLM 応答テキストから {checks, depth, flags, reason} を防御的に抽出。

    壊れた JSON・非 dict・checks 不在/全て未知は None（＝無効応答→呼び出し側が既定へ fallback）。
    checks は実レジストリ（SCANNERS）で検証し未知を落とす。depth は 1-5 の int 以外なら 2。
    純粋関数（ネット非依存）でテスト可能。
    """
    import json
    import re as _re

    if not text or not text.strip():
        return None
    m = _re.search(r"\{.*\}", text, _re.S)  # コードフェンス等を無視して最外 JSON を拾う
    if not m:
        return None
    try:
        data = json.loads(m.group(0))
    except Exception:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("checks"), list):
        return None
    checks = list(dict.fromkeys(
        c for c in data["checks"] if isinstance(c, str) and c in known_checks
    ))
    if not checks:
        return None  # 有効な check が皆無＝無効応答として扱う
    depth = data.get("depth")
    # bool は int のサブクラス（isinstance(True,int)==True）なので type() で厳密判定する。
    # さもないと depth=true が通り `--depth True` を生成し argparse が弾く。
    if type(depth) is not int or not (1 <= depth <= 5):
        depth = 2
    # flags は setup が出すコピー可能コマンドへそのまま連結される。構文検証だけだと
    # `--header-refresh-cmd=id` のような値がシェル実行される option を通してしまうため、
    # 無害な boolean トグルの明示許可リスト（_SAFE_SETUP_FLAGS）だけに限定する。
    flags_raw = data.get("flags") if isinstance(data.get("flags"), list) else []
    # 宣伝例 `--dom-xss` のように「実は check」を指すフラグを check へ正規化してから許可リストで
    # 絞る。さもないと model が例に従い checks=xss + flags=--dom-xss を返したとき、--dom-xss が
    # _SAFE_SETUP_FLAGS に無く黙って落ちて DOM-XSS 検査が抜ける（採用表示と生成コマンドが不一致）。
    # `--x-y` は `x_y` に写して known_checks なら checks へ移す。
    _kept_flags = []
    for f in flags_raw:
        if not isinstance(f, str):
            continue
        as_check = f.lstrip("-").replace("-", "_")
        if as_check in known_checks:
            if as_check not in checks:
                checks.append(as_check)
        else:
            _kept_flags.append(f)
    flags = [f for f in _kept_flags if f in _SAFE_SETUP_FLAGS]
    reason = data.get("reason") if isinstance(data.get("reason"), str) else ""
    return {"checks": checks, "depth": depth, "flags": flags, "reason": reason}


async def run_scan(args):
    from rich.console import Console
    from rich.panel import Panel

    console = Console()

    # 位置引数 url は nargs="+"（複数対象を 1 スキャンで指定可）。先頭をクロール
    # 起点 args.url（以降のコードは文字列前提）に畳み込み、2 つ目以降は追加攻撃
    # スコープ（--target-url と同じ target_urls）へ前置する。同一ログインセッション
    # で全対象を巡回・攻撃する（別ログインのサイトを個別並行するなら batch）。
    if isinstance(getattr(args, "url", None), list):
        args.url, args.target_urls = _collapse_multi_target(
            args.url, getattr(args, "target_urls", []) or []
        )

    # ── Fast mode preset ──────────────────────────────────────────────
    # Apply defaults only for options the user did NOT explicitly set.
    # Explicit CLI flags always win over the preset.
    if getattr(args, "fast", False):
        from wscan.capability_manifest import get_default_checks as _get_default_checks
        _DEPTH_DEFAULT    = 2
        _FORMS_DEFAULT    = 50
        _CONC_DEFAULT     = 1
        _CHECKS_DEFAULT   = list(_CFG.get("checks")) if _CFG.get("checks") is not None else _get_default_checks()
        _LLM_DEFAULT      = "ollama"
        if args.depth       == _DEPTH_DEFAULT:  args.depth       = 1
        if args.max_forms   == _FORMS_DEFAULT:  args.max_forms   = 3
        if args.concurrency == _CONC_DEFAULT:   args.concurrency = 2
        if args.checks      == _CHECKS_DEFAULT: args.checks      = ["sqli", "xss"]
        _llm_explicit = any(
            a == "--llm" or a.startswith("--llm=") for a in sys.argv
        )
        args.llm = _fast_mode_llm(args.llm, explicit=_llm_explicit, default=_LLM_DEFAULT)
        if not args.headless:                   args.headless    = True
        if not getattr(args, "no_planner",        False): args.no_planner        = True
        if not getattr(args, "no_waf_detection",  False): args.no_waf_detection  = True
        if not getattr(args, "no_sitemap_crawl",  False): args.no_sitemap_crawl  = True
        if not getattr(args, "no_ai_analysis",    False): args.no_ai_analysis    = True
        if getattr(args, "max_payloads", 0) == 0:         args.max_payloads      = 12
        args.delay = 0.0  # fast mode forces zero delay
        console.print(
            "[bold yellow]⚡ FAST MODE[/bold yellow] — "
            f"ペイロード上限 {args.max_payloads}、遅延 0、深さ {args.depth}\n"
            "  ↳ " + _fast_mode_deterministic_note(
                llm=args.llm,
                no_planner=getattr(args, "no_planner", False),
                no_ai_analysis=getattr(args, "no_ai_analysis", False),
                no_waf_detection=getattr(args, "no_waf_detection", False),
                no_sitemap_crawl=getattr(args, "no_sitemap_crawl", False),
            )
        )

    # --accounts / --accounts-file が無いときだけ config の accounts.list を使う。
    yaml_accounts: list = []
    if not (getattr(args, "accounts", "") or getattr(args, "accounts_file", "")):
        yaml_accounts = [dict(a) for a in _CFG.get("accounts", [])]

    preflight_enabled = getattr(args, "preflight", False) or getattr(args, "preflight_only", False)
    if preflight_enabled:
        from wscan.oob_email import OOBEmailConfig
        from wscan.preflight import exit_code, run_preflight, write_result
        output_dir = Path(args.output) if args.output else Path("output") / datetime.now().strftime("%Y%m%d_%H%M%S")
        report = await run_preflight(
            args.url, proxy=getattr(args, "proxy", "") or "",
            verify_tls=getattr(args, "tls_verify", False),
            ca_cert=getattr(args, "tls_ca_cert", "") or "", output_dir=output_dir,
            checks=_effective_checks(args), api_spec=getattr(args, "api_spec", "") or "",
            auth_configured=bool(getattr(args, "cookie", "") or getattr(args, "bearer", "")
                                 or getattr(args, "login_url", "")
                                 or getattr(args, "auth_user", "") or getattr(args, "header", [])),
            accounts_configured=bool(getattr(args, "accounts", "") or getattr(args, "accounts_file", "")
                                     or yaml_accounts or getattr(args, "auto_register", False)),
            oob_configured=OOBEmailConfig.from_env().configured,
            agent_mode=False,
            login_url=getattr(args, "login_url", "") or "",
            auth_user=getattr(args, "auth_user", "") or "",
            auth_pass=getattr(args, "auth_pass", "") or "",
            login_user_field=getattr(args, "login_user_field", "username") or "username",
            login_pass_field=getattr(args, "login_pass_field", "password") or "password",
            accounts=getattr(args, "accounts", "") or yaml_accounts or None,
            accounts_file=getattr(args, "accounts_file", "") or "",
            auto_register=getattr(args, "auto_register", False),
            cookie=getattr(args, "cookie", "") or "",
            bearer=getattr(args, "bearer", "") or "",
            headers=getattr(args, "header", None),
            target_urls=getattr(args, "target_urls", None),
            access_urls=getattr(args, "access_urls", None),
            monitor_enabled=not getattr(args, "no_monitor", False),
        )
        try:
            write_result(output_dir, report)
        except OSError as exc:
            print(f"Preflight result could not be saved: {exc}", file=sys.stderr)
            print("Preflight could not be recorded; scan was not started.", file=sys.stderr)
            raise SystemExit(1)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        if exit_code(report):
            print("Preflight failed; scan was not started.", file=sys.stderr)
            raise SystemExit(1)
        if getattr(args, "preflight_only", False):
            return
        args.output = str(output_dir)

    await _resolve_ollama_model(args, console)

    checks_display = _checks_display(args)  # --all-checks/--dom-xss を反映した実効表示
    planner_display = "off" if getattr(args, "no_planner", False) else "on (AI-driven)"
    concurrency_val = getattr(args, "concurrency", 1)
    concurrency_display = (
        f"[bold green]{concurrency_val} workers[/bold green]"
        if concurrency_val > 1
        else "[dim]serial[/dim]"
    )
    console.print(Panel.fit(
        f"[bold cyan]WScan - Web Security Scanner[/bold cyan]\n"
        f"Target   : [yellow]{args.url}[/yellow]\n"
        f"Checks   : [green]{checks_display}[/green]\n"
        f"Planner  : [cyan]{planner_display}[/cyan]\n"
        f"Depth    : [blue]{args.depth}[/blue]   "
        f"LLM: [blue]{args.llm}[/blue]   "
        f"Headless: [blue]{args.headless}[/blue]   "
        f"Workers: {concurrency_display}\n"
        + _llm_model_display(args),
        border_style="cyan",
    ))

    # ── Auto-config wizard (opt-in) ────────────────────────────────
    _run_auto_config = bool(getattr(args, "auto_config", False))
    if _run_auto_config:
        from wscan.payload_gen import PayloadGenerator
        from wscan.auto_config import run_wizard, apply_to_args
        _pg = PayloadGenerator(
            provider=args.llm,
            ollama_model=getattr(args, "ollama_model", "llama3"),
            ollama_url=getattr(args, "ollama_url", "http://localhost:11434"),
            openai_model=getattr(args, "openai_model", "gpt-4o-mini"),
            gemini_model=getattr(args, "gemini_model", "gemini-2.0-flash"),
            claude_model=getattr(args, "claude_model", "claude-haiku-4-5-20251001"),
            openai_base_url=_effective_llm_base_url(args),
            role_models=getattr(args, "role_models", {}),
            llm_connections=_CFG.get("llm_connections"),
            role_connections=_CFG.get("role_connections"),
            llm_fallback=_CFG.get("llm_fallback"),
            llm_timeout_seconds=(getattr(args, "llm_timeout", None) or _CFG.get("llm_timeout_seconds", 30)),
            llm_stream_timeout_seconds=(getattr(args, "llm_stream_timeout", None) or _CFG.get("llm_stream_timeout_seconds", 90)),
            llm_max_retries=_CFG.get("llm_max_retries", 2),
            llm_send_policy=getattr(args, "llm_send_policy", _CFG.get("llm_send_policy", "local_only")),
            allow_external_llm=_llm_privacy.strict_true(getattr(args, "allow_external_llm", _CFG.get("allow_external_llm", False))),
            allowed_llm_endpoints=getattr(args, "allowed_llm_endpoints", _CFG.get("allowed_llm_endpoints", [])),
            saved_llm=_cli_saved_llm(args),
        )
        with _pg.secret_scope():
            _wizard_result = await run_wizard(_pg)
        if _wizard_result is not None:
            apply_to_args(_wizard_result, args)
            # Rebuild checks display after wizard
            checks_display = _checks_display(args)
            console.print(f"[cyan]Auto-config applied:[/cyan] checks=[green]{checks_display}[/green]  "
                          f"depth=[blue]{args.depth}[/blue]")

    # Build exclude list from --exclude and --exclude-file
    exclude_fields = list(args.exclude)
    if args.exclude_file:
        try:
            from wscan.textio import read_text_resilient
            lines = read_text_resilient(args.exclude_file).splitlines()
            exclude_fields += [l.strip() for l in lines if l.strip() and not l.startswith("#")]
        except Exception as ex:
            console.print(f"[yellow]Warning: Could not read exclude file: {ex}[/yellow]")

    exclude_fields = merge_exclusions({"exclude_fields": exclude_fields or None}, _CFG)["exclude_fields"]
    if exclude_fields:
        console.print(f"Excluded params : [yellow]{', '.join(exclude_fields)}[/yellow]")

    # Build cookie list from --cookie-file (JSON export format)
    cookie_list: list = _load_cookie_file(getattr(args, "cookie_file", "") or "", console)
    if cookie_list:
        console.print(f"Auth cookies    : [green]{len(cookie_list)} cookie(s) loaded from file[/green]")

    # Build low-privilege cookie list from --low-priv-cookie-file
    low_priv_cookie_list: list = _load_cookie_file(
        getattr(args, "low_priv_cookie_file", "") or "", console
    )
    low_priv_cookies: str = getattr(args, "low_priv_cookies", "") or ""
    if low_priv_cookie_list:
        console.print(
            f"Low-priv cookies: [cyan]{len(low_priv_cookie_list)} cookie(s) loaded — "
            f"vertical privilege-escalation testing enabled[/cyan]"
        )
    elif low_priv_cookies:
        console.print(
            "[cyan]Low-priv cookies provided — "
            "vertical privilege-escalation testing enabled[/cyan]"
        )

    # Build exclude-urls list from --exclude-urls-file
    exclude_urls: list = []
    excl_urls_file = getattr(args, "exclude_urls_file", None)
    if excl_urls_file:
        try:
            from wscan.textio import read_text_resilient
            lines = read_text_resilient(excl_urls_file).splitlines()
            exclude_urls = [l.strip() for l in lines if l.strip() and not l.startswith("#")]
            console.print(f"Excluded URLs   : [yellow]{len(exclude_urls)} entry/entries from {excl_urls_file}[/yellow]")
        except Exception as ex:
            console.print(f"[yellow]Warning: Could not read exclude-urls file: {ex}[/yellow]")
    exclude_urls = merge_exclusions({"exclude_urls": exclude_urls or None}, _CFG)["exclude_urls"]

    def _read_scope_file(path: str) -> list[str]:
        if not path:
            return []
        try:
            from wscan.textio import read_text_resilient
            lines = read_text_resilient(path).splitlines()
            return [l.strip() for l in lines if l.strip() and not l.lstrip().startswith("#")]
        except Exception as ex:
            console.print(f"[yellow]Warning: Could not read scope file {path}: {ex}[/yellow]")
            return []

    target_urls = [
        *_CFG.get("target_urls", []),
        *(getattr(args, "target_urls", []) or []),
        *_read_scope_file(getattr(args, "target_urls_file", "") or ""),
    ]
    access_urls = [
        *_CFG.get("access_urls", []),
        *(getattr(args, "access_urls", []) or []),
        *_read_scope_file(getattr(args, "access_urls_file", "") or ""),
    ]
    if target_urls or access_urls:
        console.print(
            f"Scope           : [cyan]{len(target_urls)}[/cyan] additional attack, "
            f"[cyan]{len(access_urls)}[/cyan] access-only"
        )

    # Build checks list（表示と同じ _effective_checks で解決＝banner と engine が食い違わない）。
    # --all-checks は --checks を上書き、--dom-xss は dom_xss を追加。wizard 更新後の args を読む。
    checks_list = _effective_checks(args)

    # A: Build accounts list from --accounts or --accounts-file
    import yaml as _yaml
    _accounts_list: list = list(yaml_accounts)
    _accounts_str = getattr(args, "accounts", "") or ""
    if _accounts_str:
        for pair in _accounts_str.split(","):
            pair = pair.strip()
            if ":" in pair:
                user, pw = pair.split(":", 1)
                _accounts_list.append({"username": user.strip(), "password": pw.strip(), "role": "user"})
    _accounts_file = getattr(args, "accounts_file", "") or ""
    if _accounts_file:
        try:
            from wscan.textio import read_text_resilient
            _af_data = _yaml.safe_load(read_text_resilient(_accounts_file)) or {}
            _accounts_list.extend(_af_data.get("accounts", []))
        except Exception as _ex:
            console.print(f"[yellow]Warning: Could not read accounts file: {_yaml_error_summary(_ex)}[/yellow]")
    if _accounts_list:
        console.print(
            f"Accounts        : [cyan]{len(_accounts_list)} account(s) loaded for "
            f"privilege escalation testing[/cyan]"
        )

    # カスタムヘッダは header-file、Bearer、CLI -H の順に重ねる。
    from wscan.header_manager import apply_bearer, load_header_file, parse_header_args
    _resolved_headers: dict = {}
    _hdr_file = getattr(args, "header_file", "") or ""
    if _hdr_file:
        try:
            _resolved_headers.update(load_header_file(_hdr_file))
        except Exception as _hex:
            console.print(f"[yellow]Warning: could not load header file: {_hex}[/yellow]")
    _resolved_headers = apply_bearer(
        _resolved_headers, getattr(args, "bearer", "") or ""
    )
    _cli_headers = parse_header_args(getattr(args, "header", []) or [])
    # CLI で明示した Authorization は大文字小文字にかかわらず最優先にする。
    if any(str(key).lower() == "authorization" for key in _cli_headers):
        _resolved_headers = {
            key: value
            for key, value in _resolved_headers.items()
            if str(key).lower() != "authorization"
        }
    _resolved_headers.update(_cli_headers)
    if _resolved_headers:
        console.print(
            f"Custom headers  : [cyan]{len(_resolved_headers)} header(s) "
            f"({', '.join(_resolved_headers.keys())})[/cyan]"
        )
    if (getattr(args, "header_refresh_cmd", "") or "") and (
        getattr(args, "header_refresh_interval", 0.0) or 0.0
    ) > 0:
        console.print(
            f"Header refresh  : [cyan]every "
            f"{getattr(args, 'header_refresh_interval', 0.0)}s via shell command[/cyan]"
        )

    _cli_saved = _cli_saved_llm(args)

    def _engine_kwargs(monitor_obj):
        mfa_totp_uri, mfa_totp_secret, mfa_totp_qr = _effective_totp_sources(args)
        # 引数をそのまま渡す値は宣言（settings_schema.WIRING）から作り、合成する値で上書きする。
        return engine_args_from_args(args, _CFG) | dict(
            test_values=_test_values_for_scan(),
            url=args.url,
            monitor=monitor_obj,
            checks=checks_list,
            openai_base_url=_effective_llm_base_url(args),
            llm_timeout_seconds=(getattr(args, "llm_timeout", None) or _CFG.get("llm_timeout_seconds", 30)),
            llm_stream_timeout_seconds=(getattr(args, "llm_stream_timeout", None) or _CFG.get("llm_stream_timeout_seconds", 90)),
            allow_external_llm=_llm_privacy.strict_true(getattr(args, "allow_external_llm", _CFG.get("allow_external_llm", False))),
            exclude_fields=exclude_fields,
            exclude_urls=exclude_urls,
            target_urls=target_urls,
            access_urls=access_urls,
            cookie_list=cookie_list,
            low_priv_cookies=low_priv_cookies,
            low_priv_cookie_list=low_priv_cookie_list,
            open_report=_effective_open_report(args),
            # None=未指定(config/env に委ねる) / "totp"|"email"=明示有効。
            # --mfa-type 未指定でも config mfa_type を既定に使うが、per-scan の
            # --mfa-totp-* を明示した場合は config type を無視し TOTP 自動昇格に委ねる。
            mfa_type=_effective_mfa_type(args),
            mfa_totp_secret=mfa_totp_secret,
            mfa_totp_uri=mfa_totp_uri,
            mfa_totp_qr=mfa_totp_qr,
            mfa_email_imap={
                "address": getattr(args, "mfa_email_address", "") or "",
                "host": getattr(args, "mfa_email_imap_host", "") or "",
                "port": getattr(args, "mfa_email_imap_port", "") or "",
                "user": getattr(args, "mfa_email_imap_user", "") or "",
                "password": getattr(args, "mfa_email_imap_password", "") or "",
                "ssl": {"true": True, "false": False}.get(
                    getattr(args, "mfa_email_imap_ssl", None)
                ),
            },
            # outdated_components/tls_scan は opt-in。--checks/--all-checks で明示されたら有効化（未指定は config）。
            enable_component_intel=True if "outdated_components" in checks_list else None,
            enable_tls_scan=True if "tls_scan" in checks_list else None,
            flows=_load_flow_files(getattr(args, "flows", None)),
            accounts=_accounts_list,
            headers=_resolved_headers,
            **({"saved_llm": _cli_saved} if _cli_saved is not None else {}),
        )

    from rich.markup import escape
    from wscan.llm_budget import BudgetConfigError

    def _budget_setup_failed(exc: BudgetConfigError) -> str:
        # 設定の不足なので、内部の traceback は出さず理由だけを伝えて失敗で終える。
        args._scan_terminal_status = "failed"
        _print_terminal_outcome(console, "failed", escape(str(exc)))
        return "failed"

    if args.no_monitor:
        # Simple mode - no web dashboard
        from wscan.engine import ScanEngine
        from wscan.phase_gate import PhaseUnsupported

        try:
            engine = ScanEngine(**_engine_kwargs(None))
            engine.record_phase_execution = True
        except BudgetConfigError as exc:
            return _budget_setup_failed(exc)
        try:
            await engine.run()
        except asyncio.CancelledError:
            args._scan_terminal_status = "aborted"
            _print_terminal_outcome(console, "aborted", "Scan interrupted before completion")
            raise
        except PhaseUnsupported as exc:  # 何も送る前の拒否。内部の traceback は出さない
            args._scan_terminal_status = "failed"
            _print_terminal_outcome(console, "failed", escape(str(exc)))
            return "failed"
        status = engine._terminal_status() if hasattr(engine, "_terminal_status") else "done"
        args._scan_terminal_status = status
        _print_terminal_outcome(
            console, status, "; ".join(getattr(engine, "wave_errors", []) or []),
            str(Path(engine.output_dir) / "report.html") if getattr(engine, "output_dir", None) else "",
        )
        return status

    # ── With monitoring dashboard ──────────────────────────────────
    import uvicorn
    from wscan.monitor import MonitorServer
    from wscan.engine import ScanEngine
    from wscan.phase_gate import PhaseUnsupported

    monitor = MonitorServer(port=args.port)
    _apply_ws_origins(monitor)
    config = uvicorn.Config(
        app=monitor.app,
        host="0.0.0.0",
        port=args.port,
        log_level="error",
    )
    server = uvicorn.Server(config)

    async def run_scanner_task():
        # Wait for uvicorn to be ready
        await asyncio.sleep(1.5)

        try:
            engine = ScanEngine(**_engine_kwargs(monitor))
            engine.record_phase_execution = True
            dashboard_url = get_dashboard_url(
                args.port,
                monitor=getattr(engine, "monitor", None),
                view="monitor",
            )
            console.print(
                f"\n[cyan]Monitoring dashboard:[/cyan] "
                f"[underline]{dashboard_url}[/underline]"
            )
            from wscan.open_policy import open_in_browser
            open_in_browser(dashboard_url)
            await engine.run()
            status = engine._terminal_status()
            args._scan_terminal_status = status
            _print_terminal_outcome(
                console, status, "; ".join(engine.wave_errors),
                str(engine.output_dir / "report.html"),
            )
            console.print(
                "[dim]Dashboard is still running — press Ctrl+C to stop.[/dim]"
            )
            # Keep dashboard alive so the user can review findings
            await asyncio.sleep(3600)
            return status
        except asyncio.CancelledError:
            if not getattr(args, "_scan_terminal_status", None):
                args._scan_terminal_status = "aborted"
                _print_terminal_outcome(console, "aborted", "Scan interrupted before completion")
        except BudgetConfigError as exc:
            return _budget_setup_failed(exc)
        except PhaseUnsupported as exc:  # 何も送る前の拒否。内部の traceback は出さない
            args._scan_terminal_status = "failed"
            _print_terminal_outcome(console, "failed", escape(str(exc)))
            return "failed"
        except Exception as exc:
            args._scan_terminal_status = "failed"
            _print_terminal_outcome(console, "failed", str(exc))
            raise
        finally:
            server.should_exit = True

    _, terminal_status = await asyncio.gather(
        server.serve(),
        run_scanner_task(),
    )
    return terminal_status


def _bind_is_intranet(host: str) -> bool:
    """bind 先がイントラネット（ループバック / プライベートIP）かを判定する。

    0.0.0.0 / :: は全インタフェース待受なので、実際の LAN IP を解決して判定する。
    判定できない／グローバルIPの場合は False（＝無認証公開は要 --insecure）。
    """
    import ipaddress
    import socket
    h = (host or "").strip()
    if h in ("127.0.0.1", "localhost", "::1"):
        return True
    candidates = []
    if h in ("0.0.0.0", "::", ""):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            candidates.append(s.getsockname()[0])
            s.close()
        except Exception:
            return False
    else:
        candidates.append(h)
    for c in candidates:
        try:
            ip = ipaddress.ip_address(c)
        except ValueError:
            return False
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return True
    return False


def _configure_serve_llm(monitor, cfg: dict) -> None:
    """serve の monitor へ設定ファイル由来の生 llm 節と auto-config 用 llm_cfg を設定する。"""
    from copy import deepcopy as _deepcopy

    raw_llm = cfg.get("llm_raw")
    monitor.llm_yaml_cfg = _deepcopy(raw_llm) if isinstance(raw_llm, dict) else {}
    _llm_section = cfg.get("llm", {}) if isinstance(cfg.get("llm"), dict) else {}
    monitor.llm_cfg = {
        "provider":     cfg.get("llm_provider", _llm_section.get("provider", "none")),
        "ollama_model": cfg.get("ollama_model", _llm_section.get("ollama_model", "llama3")),
        "ollama_url":   cfg.get("ollama_url",   _llm_section.get("ollama_url", "http://localhost:11434")),
        "openai_model": cfg.get("openai_model", _llm_section.get("openai_model", "gpt-4o-mini")),
        "gemini_model": cfg.get("gemini_model", _llm_section.get("gemini_model", "gemini-2.0-flash")),
        "claude_model": cfg.get("claude_model", _llm_section.get("claude_model", "claude-haiku-4-5-20251001")),
        "openai_base_url": cfg.get("openai_base_url", _llm_section.get("openai_base_url", "")),
        "role_models":  cfg.get("role_models", _llm_section.get("models", {}) or {}),
        "connections": cfg.get("llm_connections", _llm_section.get("connections")),
        "role_connections": cfg.get("role_connections", _llm_section.get("role_connections")),
        "llm_fallback": cfg.get("llm_fallback", {}),
        "llm_timeout_seconds": cfg.get("llm_timeout_seconds", 30),
        "llm_runtime": cfg.get("llm_runtime", {}),
        **_llm_policy_kwargs({}),
    }


async def run_serve(args):
    """
    GUI-first mode: start the dashboard server, show configuration form in
    the browser, then launch the scan engine once the user submits settings.
    """
    import uvicorn
    from rich.console import Console
    from rich.panel import Panel
    from wscan.monitor import MonitorServer
    from wscan.engine import ScanEngine
    from wscan.header_manager import apply_bearer as _apply_bearer_to

    console = Console()
    port = args.port
    host = getattr(args, "host", "0.0.0.0") or "0.0.0.0"
    auth_token = (getattr(args, "auth_token", "") or "").strip()

    # Decide whether to pop a browser on the host. Default: only when bound to
    # loopback (a local developer). On a real server (0.0.0.0 / a LAN IP) we
    # stay headless unless --open-browser was passed explicitly.
    is_loopback = host in ("127.0.0.1", "localhost", "::1")
    is_intranet = _bind_is_intranet(host)

    # 安全策: 認証無しで起動してよいのはイントラネット（ループバック / プライベートIP）まで。
    # 社内イントラネット利用を想定し、プライベート網への無認証起動は許可する（警告のみ）。
    # グローバルIPへ無認証で晒そうとした場合のみ既定で拒否する（--insecure で明示許容）。
    if not is_intranet and not auth_token and not getattr(args, "insecure", False):
        console.print(Panel.fit(
            "[bold red]起動を中止しました — 無認証でグローバル公開しようとしています[/bold red]\n"
            f"  Bind: [underline]{host}:{port}[/underline]（プライベートIPではありません）\n"
            "  この状態ではインターネット上の誰でもスキャナを操作できてしまいます。\n\n"
            "  対処のいずれか:\n"
            "   • トークンを設定: [cyan]--auth-token <TOKEN>[/cyan] または環境変数 WSCAN_AUTH_TOKEN\n"
            "   • イントラネット限定にする: [cyan]--host 127.0.0.1[/cyan] やプライベートIPへ bind\n"
            "   • どうしても無認証公開する: [cyan]--insecure[/cyan]（非推奨）",
            border_style="red",
        ))
        return

    # イントラネットへ無認証で起動するケースは警告を出す（社内利用の既定動作）。
    if is_intranet and not is_loopback and not auth_token:
        console.print(Panel.fit(
            "[bold yellow]無認証でイントラネットに公開します[/bold yellow]\n"
            f"  Bind: [underline]{host}:{port}[/underline]（プライベート網）\n"
            "  同一ネットワークの誰でもスキャナを操作できます。社内限定での利用に留めてください。\n"
            "  認証を有効化するには [cyan]--auth-token <TOKEN>[/cyan] / 環境変数 WSCAN_AUTH_TOKEN。",
            border_style="yellow",
        ))

    if getattr(args, "open_browser", None) is None:
        open_browser = is_loopback
    else:
        open_browser = bool(args.open_browser)

    # Best-effort LAN address hint so the operator knows the intranet URL.
    lan_hint = ""
    if not is_loopback:
        try:
            import socket
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            lan_ip = s.getsockname()[0]
            s.close()
            lan_hint = f"\n  Intranet : [underline]http://{lan_ip}:{port}/app[/underline]"
        except Exception:
            lan_hint = ""

    auth_line = (
        "  Auth     : [green]token required[/green] (login page enabled)"
        if auth_token else
        "  Auth     : [yellow]DISABLED[/yellow] — anyone on the network can use this scanner!"
    )
    console.print(Panel.fit(
        f"[bold cyan]WScan — Server Mode[/bold cyan]\n"
        f"  Bind     : [underline]http://{host}:{port}/app[/underline]"
        f"{lan_hint}\n"
        f"  Local    : [underline]http://localhost:{port}/app[/underline]\n"
        f"{auth_line}\n"
        "  The dashboard stays up — run as many scans as you like.\n"
        "  Press Ctrl+C to stop.",
        border_style="cyan",
    ))

    monitor = MonitorServer(port=port, auth_token=auth_token,
                            assessment_memory_config=_CFG.get("assessment_memory", {}))
    monitor._sasori_operator_cfg = {"sasori_dir": _CFG.get("sasori_dir", "")}
    monitor.bind_host = host
    monitor.operator_paths = _operator_paths(_CFG)
    monitor.risk_baseline = _CFG
    from wscan import llm_endpoint
    monitor.secret_binder = lambda request: bind_server_secrets(
        request, _CFG, os.environ, monitor.saved_mail())
    # ポータルで未保存の通知設定は config の notifications を使う。
    monitor.notify_defaults = {
        "webhook_url": _CFG.get("notify_webhook", ""),
        "min_severity": _CFG.get("notify_severity", "high"),
    }
    _apply_ws_origins(monitor)
    # 出力の保持ポリシー・配信バッファ上限（env > 保存済み設定 > config/wscan.yaml）。
    saved_retention = monitor._load_settings().get("retention")
    saved_retention = saved_retention if isinstance(saved_retention, dict) else {}
    monitor.configure_retention({
        "retention_days": os.environ.get("WSCAN_RETENTION_DAYS", saved_retention.get("retention_days", _CFG.get("retention_days", 0))),
        "retention_max_scans": os.environ.get("WSCAN_RETENTION_MAX_SCANS", saved_retention.get("retention_max_scans", _CFG.get("retention_max_scans", 0))),
        "retention_max_bytes": os.environ.get("WSCAN_RETENTION_MAX_BYTES", saved_retention.get("retention_max_bytes", _CFG.get("retention_max_bytes", 0))),
        "ws_queue_limit": os.environ.get("WSCAN_WS_QUEUE_LIMIT", saved_retention.get("ws_queue_limit", _CFG.get("ws_queue_limit", 256))),
        "event_history_limit": os.environ.get("WSCAN_EVENT_HISTORY_LIMIT", saved_retention.get("event_history_limit", _CFG.get("event_history_limit", 1000))),
        "ws_send_timeout_seconds": saved_retention.get("ws_send_timeout_seconds", _CFG.get("ws_send_timeout_seconds", 2.0)),
    })

    # 対象と接続の制限など（env > config/wscan.yaml > 画面の保存）。
    from wscan.engine import _component_intel_config
    from wscan import server_settings
    monitor.server_configured = server_settings.file_values(_CFG, _component_intel_config())
    monitor.apply_server_settings()
    # 名前だけを出し、値は出さない。
    if used := server_settings.saved_in_effect(monitor.server_configured, os.environ, monitor.saved_server()):
        console.print(f"[dim]画面の保存値が効いている項目: {'、'.join(used)}[/dim]")
    if broken := server_settings.unreadable(monitor.stored_server()):
        console.print("[yellow]保存値を読めない項目: "
                      f"{'、'.join(server_settings.SETTINGS[k].label for k in broken)}[/yellow]")
    if blocked := monitor.saved_settings_error():
        console.print(f"[yellow]{blocked}[/yellow]")
    if monitor.allowed_target_hosts:
        console.print(f"[dim]対象スコープ(許可): {', '.join(monitor.allowed_target_hosts)}[/dim]")
    if monitor.denied_target_hosts:
        console.print(f"[dim]対象スコープ(拒否): {', '.join(monitor.denied_target_hosts)}[/dim]")

    from wscan.capability_manifest import get_default_checks as _get_default_checks
    monitor.default_scan_cfg = form_defaults(_CFG)
    monitor.yaml_test_values = _CFG.get("test_values")
    monitor.default_scan_cfg["popup_header_intercept"] = _popup_header_intercept_default()
    # /api/config/defaults はフォーム初期値として dashboard へ返るが、未認証 serve では
    # 誰でも読める。config(wscan.yaml)に置かれた秘匿値（TOTP secret/URI・Bearer・
    # ログインPW・Cookie 等）を空にして配信し、エンドポイント経由の漏洩を防ぐ
    # （digits/period/algorithm 等の非秘匿フィールドは保持）。
    # 入れ子（accounts[]/flows[]）も同じ基準で空にする。ここで空にしても画面の往復で
    # 設定が失われないのは、この既定値に accounts/flows を含めておらず、dashboard も
    # flows が存在するときだけ復元するため（config 由来の account/flow は serve の
    # 送信設定に載らない）。将来ここへ account/flow を載せる場合は空欄のフォールバックが要る。
    monitor.default_scan_cfg = _redact_secrets(monitor.default_scan_cfg, placeholder="")
    # 秘匿値の代わりに「設定あり」の名前だけを画面へ伝える（空欄で戻れば serve が補う）。
    monitor.default_scan_cfg["configured_secrets"] = [
        key for key in _SERVE_SECRET_FALLBACK_KEYS
        if _CFG.get(_SERVE_SECRET_CONFIG_KEYS.get(key, key))
    ]
    # 設定ファイルの除外は画面から外せないので、入力欄とは別に見せる。
    from wscan.url_scope import redact_config_lines
    monitor.default_scan_cfg["setting_sources"] = _CFG.get("setting_sources", {})
    monitor.default_scan_cfg["locked_exclusions"] = {
        key: redact_config_lines(list(_CFG.get(key) or []))
        for key in ("exclude_fields", "exclude_urls")
    }
    # report と同じ宣言 matrix を表示するだけで、実行カバレッジは再計算しない。
    from wscan.scanners import SCANNERS
    from wscan.scanner_contract import build_capability_matrix, render_capability_matrix_html
    monitor.default_scan_cfg["capability_matrix_html"] = render_capability_matrix_html(
        build_capability_matrix({name: cls.CONTRACT for name, cls in SCANNERS.items()}),
        lang=monitor.default_scan_cfg["report_lang"],
    )
    from wscan.llm_profiles import build_config_snapshot as _build_llm_snapshot
    _llm_snapshot = _build_llm_snapshot(
        provider=_CFG.get("llm_provider", "ollama"),
        ollama_url=_CFG.get("ollama_url", "http://localhost:11434"),
        openai_base_url=_CFG.get("openai_base_url", ""),
        ollama_model=_CFG.get("ollama_model", "llama3"),
        openai_model=_CFG.get("openai_model", "gpt-4o-mini"),
        gemini_model=_CFG.get("gemini_model", "gemini-2.0-flash"),
        claude_model=_CFG.get("claude_model", "claude-haiku-4-5-20251001"),
        role_models=_CFG.get("role_models", {}),
        connections=_CFG.get("llm_connections"),
        role_connections=_CFG.get("role_connections"),
        fallback=_CFG.get("llm_fallback") or {},
    )
    _llm_public = _llm_snapshot.to_public_dict(policy=_llm_privacy.build_policy(
        _CFG.get("llm_send_policy", "local_only"),
        _CFG.get("allow_external_llm", False),
        _CFG.get("allowed_llm_endpoints", []),
    ))
    monitor.default_scan_cfg["llm_effective_roles"] = _llm_public["roles"]
    if _llm_public["warnings"]:
        monitor.default_scan_cfg["llm_profile_warnings"] = _llm_public["warnings"]
    # /api/auto-config と /api/v1/settings/llm 用に LLM 設定を初期化する
    from wscan.workspace_model import load_workspace_config as _load_ws_cfg
    monitor.workspace_cfg = _load_ws_cfg(_CFG)
    _configure_serve_llm(monitor, _CFG)
    config = uvicorn.Config(app=monitor.app, host=host, port=port, log_level="error")
    server = uvicorn.Server(config)

    async def run_masked_scan(cfg):
        """1 件のスキャンを、設定 URL の秘密を console と成果物から伏せて実行する。"""
        from wscan.url_scope import restore_config_urls

        # YAML から足す除外も、伏せ字の対象にするため先に合わせる。
        resolved = merge_exclusions(restore_config_urls(cfg, monitor.default_scan_cfg), _CFG)
        with output_masks.scope(_mask_urls_from(resolved),
                                restored=output_masks.restored_urls(cfg, resolved)):
            try:
                return await run_one_scan(cfg)
            except RequestConnectionError as exc:  # 開始の検査の後で接続が消えた・無効になった
                args._scan_terminal_status = "failed"
                _print_terminal_outcome(console, "failed", exc.message)
                await monitor.emit("scan_rejected", {"message": exc.message, "reason_code": exc.reason_code})
                await monitor.emit_status(exc.message, "error")

    from wscan import server_settings
    from wscan.llm_profiles import RequestConnectionError

    async def run_one_scan(cfg):
        """Run a single scan for one submitted config and return when done.

        Unlike the legacy one-shot flow, this never shuts the server down —
        the dashboard stays up so the operator can launch the next scan.
        """
        # header_refresh_cmd はシェル実行なのでオペレーター専用（scan CLI のみ）。
        # serve では REST・WS・定期実行のどの要求からも受け付けない。
        if cfg.pop("header_refresh_cmd", None):
            console.print("[yellow]要求の header_refresh_cmd は無視しました[/yellow]")
        from wscan.url_scope import restore_config_urls, restored_url_masks
        url = cfg.get("url", "").strip()
        # 画面が伏せて送り返した URL はここで実値に戻す。配信・保存には submitted を使う。
        submitted, cfg = cfg, merge_exclusions(restore_config_urls(cfg, monitor.default_scan_cfg), _CFG)
        if cfg.get("agent_mode") or cfg.get("hybrid_mode"):
            monitor.bind_phase_owner(None, unavailable_reason="mode_unsupported")
        monitor.url_masks = restored_url_masks(submitted, cfg)
        args._scan_terminal_status = None
        from wscan.engine import env_overridden_settings
        for item in env_overridden_settings(cfg):
            message = (f"{item['key']} は環境変数 {item['env']} の指定（{str(item['value']).lower()}）を使います。"
                       "画面・要求の値は使いません。")
            console.print(f"[yellow]{message}[/yellow]")
            await monitor.emit_status(message, "warning")
        if not url:
            args._scan_terminal_status = "failed"
            outcome = _print_terminal_outcome(console, "failed", "No target URL provided")
            await monitor.emit_status(
                "ターゲットURLが空のため、リクエストを無視しました。", "error"
            )
            return

        if (
            "checks" in cfg
            and isinstance(cfg.get("checks"), list)
            and [c for c in cfg["checks"] if isinstance(c, str) and c.strip()] == []
        ):
            args._scan_terminal_status = "failed"
            outcome = _print_terminal_outcome(console, "failed", "No scan checks selected")
            if monitor is not None:
                await monitor.emit_status(
                    "検査項目が1つも選択されていないためスキャンを開始できません。", "error"
                )
            return

        # 保存済み・定期実行を含め、使う時点でもパスと URL を検査する。
        _conn_error = None
        try:
            _paths = monitor.request_paths(cfg)
            _conn_error = monitor._llm_connection_error(cfg)
            _rejected = (monitor.saved_settings_error() or monitor._config_scope_error(cfg)
                         or monitor._llm_policy_error(cfg) or (_conn_error[0] if _conn_error else "")
                         or (monitor.resume_error(cfg) or (0, ""))[1]
                         or monitor.test_values_error(cfg))
        except RequestPathError as exc:
            _rejected = str(exc)
        if _rejected:
            args._scan_terminal_status = "failed"
            _print_terminal_outcome(console, "failed", _rejected)
            rejection = {"message": _rejected}
            if _conn_error and _rejected == _conn_error[0]:
                rejection["reason_code"] = _conn_error[1]
            if isinstance(cfg.get("_client_nonce"), str):
                rejection["_client_nonce"] = cfg["_client_nonce"]
            await monitor.emit("scan_rejected", rejection)
            await monitor.emit_status(_rejected, "error")
            return

        checks = cfg.get("checks") or _get_default_checks()
        # ダッシュボードで選択された LLM 設定を auto-config エンドポイント用にも反映
        if cfg.get("llm"):
            monitor.llm_provider_explicit = True
            monitor.llm_cfg.update({
                "provider":     cfg.get("llm", "none"),
                "ollama_model": cfg.get("ollama_model", "llama3"),
                "ollama_url":   cfg.get("ollama_url", "http://localhost:11434"),
                "openai_model": cfg.get("openai_model", "gpt-4o-mini"),
                "gemini_model": cfg.get("gemini_model", "gemini-2.0-flash"),
                "claude_model": cfg.get("claude_model", "claude-haiku-4-5-20251001"),
                "openai_base_url": cfg.get("openai_base_url", "") or "",
                "role_models":  cfg.get("role_models", {}) or {},
                **_llm_policy_kwargs(cfg),
            })
        from wscan.permission_boundary import scan_config_launch_denial
        _prelaunch_denial = scan_config_launch_denial(
            cfg,
            default_feature_enabled=bool(_CFG.get("exploration_only_profile", False)),
        )
        if _prelaunch_denial is not None:
            args._scan_terminal_status = "failed"
            _print_terminal_outcome(
                console, "failed", f"Execution profile rejected: {_prelaunch_denial.reason_code}"
            )
            if monitor is not None:
                rej_payload = {
                    "message": _prelaunch_denial.message,
                    "reason_code": _prelaunch_denial.reason_code,
                }
                if isinstance(cfg.get("_client_nonce"), str):
                    rej_payload["_client_nonce"] = cfg["_client_nonce"]
                await monitor.emit("scan_rejected", rej_payload)
                await monitor.emit_status(
                    f"実行プロファイルを拒否しました（{_prelaunch_denial.reason_code}）: "
                    f"{_prelaunch_denial.message}",
                    "error",
                )
            return

        # scan_started は WebSocket で配信され state snapshot にも保持されるため、
        # Bearer/TOTP/ヘッダ等の秘匿値を伏字化する（エンジンへはフルの cfg を
        # 別経路で渡すので機能には影響しない）。資格情報の値はエンジン構築前に
        # 値ベース redaction へ登録し、他のイベントと同じ経路で伏せる。
        await emit_scan_started(monitor, submitted)
        # 以降と保存する設定は、検査で得た解決済みのパスを使う。
        cfg = {**cfg, **_paths}
        submitted = {**submitted, **_paths}

        from wscan.timeout_validation import validate_scan_timeouts
        try:
            _timeouts = validate_scan_timeouts(
                timeout=cfg.get("timeout", _CFG.get("timeout", 30)),
                llm_timeout=cfg.get("llm_timeout_seconds", _CFG.get("llm_timeout_seconds", 30)),
                llm_stream_timeout=cfg.get("llm_stream_timeout_seconds", _CFG.get("llm_stream_timeout_seconds", 90)),
                default_timeout=float(_CFG.get("timeout", 30)),
                default_llm_timeout=float(_CFG.get("llm_timeout_seconds", 30)),
                default_llm_stream_timeout=float(_CFG.get("llm_stream_timeout_seconds", 90)),
            )
        except ValueError as exc:
            args._scan_terminal_status = "failed"
            err_msg = f"タイムアウト設定が無効なためスキャンを開始できません: {exc}"
            outcome = _print_terminal_outcome(console, "failed", err_msg)
            if monitor is not None:
                await monitor.emit_status(err_msg, "error")
            return

        _int_cfg = dict(cfg)
        _int_cfg.setdefault(
            "llm_max_retries", _CFG.get("llm_max_retries", 2)
        )
        _serve_ints, _invalid_ints = _coerce_serve_ints(_int_cfg)
        if _invalid_ints:
            details = ", ".join(
                f"{key}={value!r}" for key, value in _invalid_ints.items()
            )
            warning = (
                f"数値設定が不正なため既定値で続行します: {details}"
            )
            if monitor is not None:
                await monitor.emit_status(warning, "warning")
            else:
                console.print(f"[yellow]Warning: {warning}[/yellow]")

        # 外部 OpenAI 互換（tsuzumi2 等）のベース URL は各エンジン/PayloadGenerator に
        # 明示的に渡す。グローバル env は書き換えない（serve での operator 設定
        # WSCAN_LLM_BASE_URL を、公式 openai を使う別スキャンが消してしまうのを防ぐ）。
        # 公式 openai へ互換 URL を誤適用しないよう、openai_compatible のときだけ渡す。
        _scan_base = (cfg.get("openai_base_url", "") or "") if cfg.get("llm") == "openai_compatible" else ""
        _hdrs = _coerce_headers(cfg.get("headers"))
        _hdrs = _apply_bearer_to(_hdrs, cfg.get("bearer", "") or "")

        # ── Agent Browser mode ─────────────────────────────────────
        if cfg.get("agent_mode"):
            from wscan.agent_engine import AgentEngine
            if not await _wait_for_scan_window(
                monitor,
                cfg.get("allowed_hours") or None,
                cfg.get("forbidden_hours") or None,
                phase_label="Agent Browser スキャン",
            ):
                return
            from wscan.permission_boundary import browser_run_launch_denial
            _profile_denial = browser_run_launch_denial(
                cfg.get("execution_profile") or "agent",
                feature_enabled=bool(
                    cfg.get("exploration_only_profile", _CFG.get("exploration_only_profile", False))
                ),
                target_urls=cfg.get("target_urls") or [url],
                access_urls=cfg.get("access_urls") or [],
                auth_user=cfg.get("auth_user", "") or "",
                auth_pass=cfg.get("auth_pass", "") or "",
                totp_secret=cfg.get("mfa_totp_secret", "") or cfg.get("totp_secret", "") or "",
            )
            if _profile_denial is not None:
                # 境界が効かないまま Agent を走らせないよう、起動前に理由コード付きで止める。
                args._scan_terminal_status = "failed"
                _print_terminal_outcome(
                    console, "failed", f"Execution profile rejected: {_profile_denial.reason_code}"
                )
                await monitor.emit_status(
                    f"実行プロファイルを拒否しました（{_profile_denial.reason_code}）: "
                    f"{_profile_denial.message}",
                    "error",
                )
                await monitor.emit("scan_complete", {
                    "status": "failed",
                    "total_findings": 0,
                    "total_findings_count": 0,
                    "findings": [],
                    "completion_reasons": [_profile_denial.reason_code],
                })
                return
            await monitor.emit_status(f"Agent Browser: {url} をスキャン中", "running")
            try:
                (
                    _agent_block, _ag_prov, _ag_model, _ag_oll, _ag_base,
                    _agent_saved, _agent_store, _resolved_agent,
                ) = _resolve_agent_mode_llm(
                    cfg, monitor, mode="agent",
                    default_provider=(cfg.get("llm", "claude") or "claude"),
                    default_model=(cfg.get("agent_model", "") or ""),
                    default_ollama=(cfg.get("agent_ollama_url", "http://localhost:11434") or "http://localhost:11434"),
                    default_base=_scan_base,
                )
                if _agent_block:
                    args._scan_terminal_status = "failed"
                    _print_terminal_outcome(console, "failed", _agent_block)
                    await monitor.emit_status(f"Agent を開始できません: {_agent_block}", "error")
                    await monitor.emit("scan_complete", {
                        "status": "failed", "total_findings": 0, "total_findings_count": 0,
                        "findings": [], "completion_reasons": [_agent_block],
                    })
                    return
                _agent_output_dir = monitor.reserved_output_dir()
                _agent_tv_runtime = _build_shared_test_values_runtime(
                    cfg, monitor, output_dir=_agent_output_dir,
                )
                agent_engine = AgentEngine(
                    url=url,
                    output_dir=_agent_output_dir,
                    report_lang=cfg.get("report_lang", _CFG.get("report_lang", "ja")),
                    llm_provider=_ag_prov,
                    llm_model=_ag_model,
                    ollama_url=_ag_oll,
                    llm_base_url=_ag_base,
                    **_agent_llm_fallback_args(_ag_prov, _ag_model, _ag_oll, _ag_base,
                                               _agent_saved_fallback_state(monitor, cfg, "agent"), _agent_store,
                                               role="agent", snapshot=_resolved_agent.snapshot if _resolved_agent else None),
                    **_agent_selected_key_args(_resolved_agent),
                    llm_timeout_seconds=_saved_limit(cfg, "llm_timeout_seconds", _timeouts["llm_timeout"],
                                                     _agent_saved.timeout if _agent_saved else None),
                    llm_max_retries=_saved_limit(cfg, "llm_max_retries", _serve_ints["llm_max_retries"],
                                                 _agent_saved.max_retries if _agent_saved else None),
                    saved_connection=_agent_saved,
                    scan_budget_state=_agent_scan_budget(monitor, cfg),
                    checks=checks,
                    headless=bool(cfg.get("headless", True)),
                    auth_user=cfg.get("auth_user", "") or "",
                    auth_pass=cfg.get("auth_pass", "") or "",
                    login_url=cfg.get("login_url", "") or "",
                    target_urls=cfg.get("target_urls", []) or [],
                    access_urls=cfg.get("access_urls", []) or [],
                    exclude_urls=cfg.get("exclude_urls", []) or [],
                    exclude_fields=cfg.get("exclude_fields", []) or [],
                    max_steps=_serve_ints["agent_max_steps"],
                    agent_vision=cfg.get("agent_vision", "auto"),
                    # --no-open-browser（または非ローカルバインド）時は serve 経由のスキャンでも開かない
                    open_report=_effective_serve_open_report(open_browser, cfg.get("open_report", True)),
                    monitor=monitor,
                    port=port,
                    extra_headers=_hdrs,
                    totp_secret=cfg.get("mfa_totp_secret", "") or cfg.get("totp_secret", "") or "",
                    storage_state=cfg.get("storage_state", "") or "",
                    proxy=cfg.get("proxy", "") or "",
                    agent_jit_context=bool(cfg.get("agent_jit_context", _CFG.get("agent_jit_context", False))),
                    agent_experience_memory=bool(cfg.get("agent_experience_memory", _CFG.get("agent_experience_memory", False))),
                    grounding_tools=bool(cfg.get("agent_grounding_tools", _CFG.get("agent_grounding_tools", True))),
                    runtime_profile=cfg.get("agent_runtime_profile") or _CFG.get("agent_runtime_profile", "standard"),
                    execution_profile=cfg.get("execution_profile") or "agent",
                    exploration_only_feature_enabled=bool(
                        cfg.get("exploration_only_profile", _CFG.get("exploration_only_profile", False))
                    ),
                    test_value_runtime=_agent_tv_runtime,
                    **({"phase_owner": monitor.phase_owner} if getattr(monitor, "phase_owner", None) is not None else {}),
                    **_llm_policy_kwargs(cfg),
                )
                _record_withheld(agent_engine, monitor)
                agent_run_result, scan_aborted = await _run_with_abort_monitor(
                    lambda: _run_with_time_window_monitor(
                        agent_engine.run,
                        monitor,
                        cfg.get("allowed_hours") or None,
                        cfg.get("forbidden_hours") or None,
                        phase_label="Agent Browser スキャン",
                        terminal_on_interrupt=True,
                    ),
                    monitor,
                    phase_label="Agent Browser スキャン",
                )
                async def _publish_agent_completion(status, result=None, report_path=""):
                    from wscan.terminal_outcome import agent_result_outcome, terminal_outcome
                    findings = [
                        finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)
                        for finding in (getattr(result, "findings", []) or [])
                    ]
                    monitor.api_findings = findings
                    outcome = (
                        agent_result_outcome(result)
                        if result is not None else terminal_outcome(status)
                    )
                    await monitor.emit("scan_complete", {
                        "status": outcome["status"],
                        "aborted": outcome["status"] == "aborted",
                        "total_findings": len(findings),
                        "total_findings_count": len(findings),
                        "findings": findings,
                        "report_path": report_path,
                        "completion_reasons": [outcome["reason"]] if outcome["reason"] else [],
                    })
                if scan_aborted:
                    args._scan_terminal_status = "aborted"
                    await _publish_agent_completion("aborted")
                    return
                _agent_result, agent_interrupted = agent_run_result
                if agent_interrupted:
                    args._scan_terminal_status = "aborted"
                    await _publish_agent_completion("aborted", _agent_result)
                    return
                from wscan.terminal_outcome import agent_result_outcome
                agent_outcome = agent_result_outcome(_agent_result)
                args._scan_terminal_status = agent_outcome["status"]
                console.print(
                    f"[{agent_outcome['console_style']}]"
                    f"{agent_outcome['label']} — dashboard ready for the next scan."
                    f"[/{agent_outcome['console_style']}]"
                )
                await _publish_agent_completion(
                    agent_outcome["status"], _agent_result,
                    str(getattr(agent_engine, "output_dir", "") / "report.html")
                    if getattr(agent_engine, "output_dir", None) else "",
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                console.print(f"\n[red]Agent Error: {exc}[/red]")
                await monitor.emit_status(f"Agent エラー: {exc}", "error")
                args._scan_terminal_status = "failed"
                findings = list(monitor.api_findings)  # 失敗の前に見つかった結果は残す
                await monitor.emit("scan_complete", {
                    "status": "failed", "total_findings": len(findings),
                    "total_findings_count": len(findings), "findings": findings,
                })
            return

        # ── Hybrid Mode: Agent偵察 (Phase 1) → 通常スキャン (Phase 2) ────
        seed_urls: list = []
        agent_findings: list = []
        handoff = None
        hybrid_recon_errors: list = []
        hybrid_recon_incomplete = False
        shared_llm_budget = _agent_scan_budget(monitor, cfg) if cfg.get("hybrid_mode") else None
        shared_test_value_runtime = None
        shared_phase_owner = getattr(monitor, "phase_owner", None) if monitor is not None else None
        hybrid_output_dir = None
        if cfg.get("hybrid_mode"):
            from wscan.agent_engine import AgentEngine
            from wscan.permission_boundary import scan_config_launch_denial
            _hybrid_denial = scan_config_launch_denial(
                cfg,
                default_feature_enabled=bool(_CFG.get("exploration_only_profile", False)),
            )
            if _hybrid_denial is not None:
                # Hybrid で実行プロファイルが拒否された場合は Phase 2 へ落とさず終了する。
                args._scan_terminal_status = "failed"
                _print_terminal_outcome(
                    console, "failed", f"Execution profile rejected: {_hybrid_denial.reason_code}"
                )
                await monitor.emit_status(
                    f"実行プロファイルを拒否しました（{_hybrid_denial.reason_code}）: "
                    f"{_hybrid_denial.message}",
                    "error",
                )
                await monitor.emit("scan_complete", {
                    "status": "failed",
                    "total_findings": 0,
                    "total_findings_count": 0,
                    "findings": [],
                    "completion_reasons": [_hybrid_denial.reason_code],
                })
                return
            # 偵察側の base URL は、偵察(hybrid_llm)が openai_compatible のときだけ渡す。
            # Phase2 が互換・偵察が公式 openai の場合に Phase2 用 URL を偵察へ誤適用しない。
            # 明示的に AgentEngine へ渡し、グローバル env は書き換えない。
            _recon_base = (cfg.get("openai_base_url", "") or "") if cfg.get("hybrid_llm") == "openai_compatible" else ""
            if not await _wait_for_hybrid_recon_window(
                monitor,
                cfg.get("allowed_hours") or None,
                cfg.get("forbidden_hours") or None,
            ):
                handoff = _mark_hybrid_handoff_incomplete(
                    None, "phase1_window_aborted"
                )
                hybrid_recon_incomplete = True
                hybrid_recon_errors = _hybrid_handoff_wave_errors(handoff)
                if not _scan_abort_requested(monitor):
                    await _emit_hybrid_incomplete_terminal(monitor, handoff)
                return
            # Hybrid 実行開始時に一度だけ正常入力値スナップショットを確定・保存し、Phase 1/Phase 2 間で共有する。
            hybrid_output_dir = str(cfg.get("output_dir") or "").strip() or monitor.reserved_output_dir()
            _hybrid_resume_dir = monitor.resume_dir(cfg)
            try:
                shared_test_value_runtime = _build_shared_test_values_runtime(
                    cfg,
                    monitor,
                    output_dir=hybrid_output_dir,
                    resume_dir=_hybrid_resume_dir,
                    target_url=url,
                    checks=checks,
                )
            except ValueError as exc:
                args._scan_terminal_status = "failed"
                _print_terminal_outcome(
                    console, "failed", f"Hybrid test values rejected: {exc}"
                )
                await monitor.emit_status(
                    f"正常入力値の設定または保存に失敗したためハイブリッドスキャンを中止しました: {exc}",
                    "error",
                )
                findings = list(monitor.api_findings)
                await monitor.emit("scan_complete", {
                    "status": "failed",
                    "total_findings": len(findings),
                    "total_findings_count": len(findings),
                    "findings": findings,
                })
                return
            await monitor.emit_status("🔀 ハイブリッド Phase 1: Agent偵察中...", "running")
            (
                _recon_skip_reason, _rc_prov, _rc_model, _rc_oll, _rc_base,
                _recon_saved, _recon_store, _resolved_recon,
            ) = _resolve_agent_mode_llm(
                cfg, monitor, mode="hybrid",
                default_provider=(cfg.get("hybrid_llm", "claude") or "claude"),
                default_model=(cfg.get("hybrid_model", "") or ""),
                default_ollama=(cfg.get("hybrid_ollama_url", "http://localhost:11434") or "http://localhost:11434"),
                default_base=_recon_base,
            )
            if _recon_skip_reason:
                console.print(f"[yellow]⚠ ハイブリッド Phase 1 偵察をスキップします: {_recon_skip_reason}[/yellow]")
                await monitor.emit_status(f"⚠ ハイブリッド偵察をスキップしました: {_recon_skip_reason}", "warning")
                handoff = _mark_hybrid_handoff_incomplete(None, _recon_skip_reason)
                seed_urls, agent_findings = [], []
                hybrid_recon_incomplete = True
                hybrid_recon_errors = _hybrid_handoff_wave_errors(handoff)
                continue_to_phase2 = True
            try:
                if _recon_skip_reason:
                    raise _SkipHybridRecon()
                recon_engine = AgentEngine(
                    url=url,
                    output_dir=hybrid_output_dir,
                    llm_provider=_rc_prov,
                    llm_model=_rc_model,
                    ollama_url=_rc_oll,
                    llm_base_url=_rc_base,
                    **_agent_llm_fallback_args(_rc_prov, _rc_model, _rc_oll, _rc_base,
                                               _agent_saved_fallback_state(monitor, cfg, "recon", _rc_base), _recon_store,
                                               role="recon", snapshot=_resolved_recon.snapshot if _resolved_recon else None),
                    **_agent_selected_key_args(_resolved_recon),
                    llm_timeout_seconds=_saved_limit(cfg, "llm_timeout_seconds", _timeouts["llm_timeout"],
                                                     _recon_saved.timeout if _recon_saved else None),
                    llm_max_retries=_saved_limit(cfg, "llm_max_retries", _serve_ints["llm_max_retries"],
                                                 _recon_saved.max_retries if _recon_saved else None),
                    saved_connection=_recon_saved,
                    scan_budget_state=shared_llm_budget,
                    checks=checks,
                    headless=bool(cfg.get("headless", True)),
                    auth_user=cfg.get("auth_user", "") or "",
                    auth_pass=cfg.get("auth_pass", "") or "",
                    login_url=cfg.get("login_url", "") or "",
                    target_urls=cfg.get("target_urls", []) or [],
                    access_urls=cfg.get("access_urls", []) or [],
                    exclude_urls=cfg.get("exclude_urls", []) or [],
                    exclude_fields=cfg.get("exclude_fields", []) or [],
                    max_steps=_serve_ints["hybrid_max_steps"],
                    agent_vision=cfg.get("agent_vision", "auto"),
                    open_report=False,
                    monitor=monitor,
                    port=port,
                    extra_headers=_hdrs,
                    totp_secret=cfg.get("mfa_totp_secret", "") or cfg.get("totp_secret", "") or "",
                    storage_state=cfg.get("storage_state", "") or "",
                    proxy=cfg.get("proxy", "") or "",
                    agent_jit_context=bool(cfg.get("agent_jit_context", _CFG.get("agent_jit_context", False))),
                    agent_experience_memory=bool(cfg.get("agent_experience_memory", _CFG.get("agent_experience_memory", False))),
                    grounding_tools=bool(cfg.get("agent_grounding_tools", _CFG.get("agent_grounding_tools", True))),
                    runtime_profile=cfg.get("agent_runtime_profile") or _CFG.get("agent_runtime_profile", "standard"),
                    execution_profile=cfg.get("execution_profile") or "hybrid",
                    exploration_only_feature_enabled=bool(
                        cfg.get("exploration_only_profile", _CFG.get("exploration_only_profile", False))
                    ),
                    test_value_runtime=shared_test_value_runtime,
                    **({"phase_owner": shared_phase_owner} if shared_phase_owner is not None else {}),
                    **_llm_policy_kwargs(cfg),
                )
                _record_withheld(recon_engine, monitor)
                handoff, continue_to_phase2 = (
                    await _run_hybrid_recon_with_retries(
                        recon_engine.run_recon,
                        monitor,
                        cfg.get("allowed_hours") or None,
                        cfg.get("forbidden_hours") or None,
                        on_retry=lambda: setattr(recon_engine, "resume", True),
                    )
                )
                if handoff is None:
                    handoff = _mark_hybrid_handoff_incomplete(
                        None, "empty_handoff"
                    )
                continue_to_phase2 = continue_to_phase2 and not getattr(handoff, "llm_stop", False)
                seed_urls = getattr(handoff, "discovered_urls", []) or []
                agent_findings = getattr(handoff, "findings", []) or []
                hybrid_recon_errors = _hybrid_handoff_wave_errors(handoff)
                hybrid_recon_incomplete = any(
                    error.startswith("hybrid_agent_recon_incomplete:")
                    for error in hybrid_recon_errors
                )
                if hybrid_recon_incomplete and not _scan_abort_requested(monitor):
                    await monitor.emit_status(
                        "⚠ Agent偵察は不完全です。Phase 2 の結果が 0 件でも安全・完了を意味しません。",
                        "warning",
                    )
            except _SkipHybridRecon:
                pass
            except ValueError as exc:
                # プロファイルや設定値の検証失敗時は Phase 2 へ落とさず fail-closed で停止する。
                args._scan_terminal_status = "failed"
                _print_terminal_outcome(
                    console, "failed", f"Hybrid configuration rejected: {exc}"
                )
                await monitor.emit_status(
                    f"ハイブリッド設定エラーのためスキャンを中止しました: {exc}",
                    "error",
                )
                findings = list(monitor.api_findings)  # 失敗の前に見つかった結果は残す
                await monitor.emit("scan_complete", {
                    "status": "failed",
                    "total_findings": len(findings),
                    "total_findings_count": len(findings),
                    "findings": findings,
                })
                return
            except Exception as exc:
                if _scan_abort_requested(monitor):
                    await monitor.emit_status("ハイブリッド Phase 1 を中断しました。", "aborted")
                    return
                console.print(
                    f"[yellow]⚠ 偵察フェーズ失敗 ({exc})。"
                    f"URL シードなしで通常スキャンを続行します。[/yellow]"
                )
                handoff = _mark_hybrid_handoff_incomplete(
                    None, "phase1_failed"
                )
                seed_urls = []
                agent_findings = []
                hybrid_recon_incomplete = True
                hybrid_recon_errors = _hybrid_handoff_wave_errors(handoff)
                continue_to_phase2 = True

            if not continue_to_phase2:
                if not _scan_abort_requested(monitor):
                    await _emit_hybrid_incomplete_terminal(monitor, handoff)
                return

            # Phase 1 完了と時間枠終了が競合した場合も、Phase 2 を枠外で
            # 開始しないよう必ず直前に同じゲートを再確認する。
            if not await _wait_for_scan_window(
                monitor,
                cfg.get("allowed_hours") or None,
                cfg.get("forbidden_hours") or None,
                phase_label="ハイブリッド Phase 2",
            ):
                handoff = _mark_hybrid_handoff_incomplete(
                    handoff, "phase2_window_aborted"
                )
                hybrid_recon_incomplete = True
                hybrid_recon_errors = _hybrid_handoff_wave_errors(handoff)
                if not _scan_abort_requested(monitor):
                    await _emit_hybrid_incomplete_terminal(monitor, handoff)
                return
            if _scan_abort_requested(monitor) or (
                shared_phase_owner is not None
                and callable(getattr(shared_phase_owner, "fence_active", None))
                and shared_phase_owner.fence_active()
            ):
                await monitor.emit_status("ハイブリッド Phase 2 を中断しました。", "aborted")
                return
            if shared_test_value_runtime is not None:
                # Phase 1 終了時の解除〜Phase 2 開始の境目で環境変数の秘密が平文にならないよう即座に再登録する。
                shared_test_value_runtime.register_secrets()
            await monitor.emit_status(
                f"🔀 Phase 2: {len(seed_urls)} URL / "
                f"{len(agent_findings)} Agent Finding 発見済み。"
                f"{'Phase 1 不完全（0 件でも安全を意味しません）。' if hybrid_recon_incomplete else ''}"
                "通常スキャン開始...",
                "running",
            )

        # 「Starting scan of <url>」は ScanEngine.run が送る（構築時に資格情報の登録が済んでいる）。
        # ここで URL 付きの status を送ると Phase 1 解除後〜Phase 2 登録前の境目で平文になる。
        try:
            # 文字列形式(headers_text)にも対応させ、Bearer を合成してから engine へ渡す
            # （Agent/Hybrid 経路と同じ流儀。--header の Authorization が bearer より優先）。
            _hdrs = _apply_bearer_to(
                _coerce_headers(cfg.get("headers")), cfg.get("bearer", "") or ""
            )
            _engine_args = engine_args_from_request(cfg, _CFG)
            if shared_test_value_runtime is not None:
                _engine_args["test_values"] = shared_test_value_runtime.state["config"]
                _engine_args["test_value_runtime"] = shared_test_value_runtime
            else:
                _engine_args["test_values"] = _test_values_for_scan(cfg, monitor)
            if shared_phase_owner is not None:
                _engine_args["phase_owner"] = shared_phase_owner
            # 再開は検査 ID から解決した元の出力先だけを渡す（要求のパスは受けない）。
            if _resume_dir := monitor.resume_dir(cfg):
                _engine_args["resume_dir"] = _resume_dir
            # 出力先は受付で決めた ID と同じ名前にする（指定があればそのまま）。
            _engine_args["output_dir"] = hybrid_output_dir or _engine_args["output_dir"] or monitor.reserved_output_dir()
            # 画面で保存したサーバー設定のうち、次の検査から効くもの。
            _server_args, _server_notices = server_settings.engine_overrides(
                monitor.server_configured, os.environ, monitor.saved_server())
            _engine_args.update(_server_args)
            for notice in _server_notices:
                monitor.withheld.append(notice)
                await monitor.emit_status(f"認証情報を使わずに検査します: {notice['key']}。{notice['reason']}",
                                          "warning")
            if (_scan_saved := _serve_saved_llm(cfg, monitor)) is not None:
                _engine_args["saved_llm"] = _scan_saved
            if _req_conn_id := str(cfg.get("llm_connection") or "").strip():
                _engine_args["llm_connection"] = _req_conn_id
            engine = ScanEngine(
                # 要求と設定ファイルから決まる値は宣言（settings_schema.WIRING）から作る。
                # 下は、この場で検証・合成する値。
                **_engine_args,
                url=url,
                monitor=monitor,
                checks=checks,
                depth=_serve_ints["depth"],
                timeout=int(_timeouts["timeout"]) if float(_timeouts["timeout"]).is_integer() else _timeouts["timeout"],
                max_forms=_serve_ints["max_forms"],
                concurrency=_serve_ints["concurrency"],
                openai_base_url=_scan_base,
                llm_timeout_seconds=_timeouts["llm_timeout"],
                llm_stream_timeout_seconds=_timeouts["llm_stream_timeout"],
                llm_max_retries=_serve_ints["llm_max_retries"],
                llm_concurrency=int(cfg.get("llm_concurrency", _CFG.get("llm_concurrency", 0)) or 0),
                allow_external_llm=_llm_privacy.strict_true(cfg.get("allow_external_llm", _CFG.get("allow_external_llm", False))),
                mfa_email_imap={
                    "address": cfg.get("mfa_email_address", "") or "",
                    "host": cfg.get("mfa_email_imap_host", "") or "",
                    "port": cfg.get("mfa_email_imap_port", "") or "",
                    "user": cfg.get("mfa_email_imap_user", "") or "",
                    "password": cfg.get("mfa_email_imap_password", "") or "",
                    "ssl": cfg.get("mfa_email_imap_ssl")
                    if isinstance(cfg.get("mfa_email_imap_ssl"), bool)
                    else {"true": True, "false": False}.get(
                        str(cfg.get("mfa_email_imap_ssl") or "").lower()
                    ),
                    **({"own": True} if cfg.get("mfa_own_mailbox") is True else {}),
                },
                mfa_totp_digits=_serve_ints["mfa_totp_digits"],
                mfa_totp_period=_serve_ints["mfa_totp_period"],
                cookie_list=[],
                low_priv_cookie_list=[],
                # --no-open-browser（または非ローカルバインド）時は serve 経由のスキャンでも開かない
                open_report=_effective_serve_open_report(open_browser, cfg.get("open_report", True)),
                max_payloads=_serve_ints["max_payloads"],
                request_delay=float(cfg.get("request_delay", 0.5) or 0.0),
                navigation_retries=_serve_ints["navigation_retries"],
                auto_register_count=_serve_ints["auto_register_count"],
                seed_urls=seed_urls or None,
                handoff_cookies=(handoff.cookies if handoff is not None else None) or [],
                additional_report_findings=agent_findings or None,
                proxy_export_path=cfg.get("proxy_export_file", "") or cfg.get("proxy_export", "") or "",
                headers=_hdrs,
                header_refresh_interval=float(cfg.get("header_refresh_interval", 0.0) or 0.0),
                popup_header_intercept=_coerce_popup_header_intercept(
                    cfg.get(
                        "popup_header_intercept",
                        _popup_header_intercept_default(),
                    )
                ),
            )
            engine.record_phase_execution = not bool(cfg.get("hybrid_mode"))
            if shared_llm_budget is not None:
                engine.payload_gen.scan_budget_state = shared_llm_budget
                shared_llm_budget.on_change = engine._persist_llm_usage
            _record_withheld(engine, monitor)
            if _scan_saved is not None and engine.payload_gen.config_snapshot.corrupt_blocked:
                await monitor.emit_status(f"⚠ {engine.payload_gen.config_snapshot.unusable_reasons[-1]}", "warning")
            monitor.open_phase_resume(engine)
            if hybrid_recon_errors:
                engine.wave_errors.extend(hybrid_recon_errors)
            # アウトプットフォルダに送信された設定スナップショットを保存しておく
            # (ブラウザの自動ダウンロードに頼らず、レポートと同じ場所に残す)
            try:
                import json as _json, datetime as _dt
                snapshot_path = engine.output_dir / "scan_config.json"
                # 開始時に書くので、強制終了しても残らないよう書く時点で伏せる。
                snapshot_path.write_text(
                    output_masks.mask(_json.dumps(
                        scan_config_snapshot(
                            submitted,
                            _dt.datetime.now().isoformat(timespec="seconds"),
                        ),
                        ensure_ascii=False,
                        indent=2,
                    )),
                    encoding="utf-8",
                )
            except Exception as _exc:
                console.print(f"[yellow]設定スナップショット保存に失敗: {_exc}[/yellow]")
            await engine.run()
            status = engine._terminal_status()
            args._scan_terminal_status = status
            # 完了時に手動巡回JSONがあればアウトプットフォルダにコピー
            try:
                manual_src = cfg.get("manual_crawl_file", "") or ""
                if manual_src:
                    src_path = Path(manual_src)
                    if src_path.exists() and src_path.is_file():
                        import shutil as _shutil
                        _shutil.copy2(src_path, engine.output_dir / src_path.name)
            except Exception as _exc:
                console.print(f"[yellow]手動巡回JSONのコピーに失敗: {_exc}[/yellow]")
            outcome = _print_terminal_outcome(
                console, status, "; ".join(engine.wave_errors),
                str(engine.output_dir / "report.html"),
            )
            console.print("[dim]Dashboard ready for the next scan.[/dim]")
            return status
        except asyncio.CancelledError:
            if not getattr(args, "_scan_terminal_status", None):
                args._scan_terminal_status = "aborted"
                _print_terminal_outcome(console, "aborted", "Scan interrupted before completion")
            raise
        except Exception as exc:
            args._scan_terminal_status = "failed"
            outcome = _print_terminal_outcome(console, "failed", str(exc))
            await monitor.emit_status(str(exc), "error")
        return

    async def serve_task():
        # Open a browser on the host only when explicitly requested or when the
        # server is bound to localhost (i.e. a developer running it locally).
        await asyncio.sleep(1.2)
        if open_browser:
            try:
                from wscan.open_policy import open_in_browser
                open_in_browser(f"http://localhost:{port}/app")
            except Exception:
                pass

        # 起動時に保持ポリシーを一度適用（前回までの古い成果物を整理）。
        try:
            pruned = await asyncio.to_thread(monitor.prune_old_scans)
            if pruned:
                console.print(f"[dim]保持ポリシー: 古いスキャン {len(pruned)} 件を削除しました。[/dim]")
        except Exception:
            pass

        # Persistent loop: accept and run one scan at a time, indefinitely.
        while not server.should_exit:
            # While idle, KEEP the previous scan's results/status/report so
            # CI/API clients can still poll /api/v1/scan/results and fetch the
            # report after completion. The per-scan reset happens only when a new
            # scan is accepted (the request handlers set status=scanning and clear
            # findings), not the moment the previous result was published.
            monitor.scan_in_progress = False
            # NOTE: ここで event をクリアしない。直前の完了処理(await 通知送信)中に
            # スケジューラ/API が立てた要求を取りこぼし、しかも next_run は前進済みで
            # 1 周期スキップされるのを防ぐため、消費は「要求検出後」に行う。
            # Tell the dashboard it is ready for a new scan config.
            await monitor.emit_awaiting_config()
            # Wait until a config is submitted from the GUI / API / WebSocket,
            # but wake periodically so a shutdown (Ctrl+C) is honoured even when
            # the loop is otherwise idle and blocked on the event.
            while not server.should_exit and not monitor.scan_request_event.is_set():
                try:
                    await asyncio.wait_for(monitor.scan_request_event.wait(), timeout=0.5)
                except asyncio.TimeoutError:
                    pass
            if server.should_exit:
                break
            # 要求を消費（検出直後に同期的にクリア＋busy 化。間に await を挟まないので
            # 並行する別要求は scan_in_progress / event により確実に弾かれる）。
            monitor.scan_request_event.clear()
            monitor.scan_in_progress = True
            monitor.mark_scan_started()  # watchdog 計測開始
            # New scan accepted: discard the previous run's retained events and
            # pending modal; reconnecting dashboards receive this run's snapshot.
            monitor.event_history.clear()
            monitor.pending_interactive = None
            monitor.url_masks = ()
            cfg = monitor.scan_request_data or {}
            cfg, monitor.withheld = bind_server_secrets(
                cfg, _CFG, os.environ, monitor.saved_mail())
            for notice in monitor.withheld:
                message = f"認証情報を使わずに検査します: {notice['key']}。{notice['reason']}"
                console.print(f"[yellow]{message}[/yellow]", highlight=False)
                await monitor.emit_status(message, "warning")
            # 受理境界: 直前の開始失敗（検証エラー・例外）で残った登録値を捨てる。
            # 409（実行中）はここへ来ないため、走行中スキャンの登録は壊さない。
            # 今回の値は run_one_scan が scan_started 配信前に再登録する。
            _clear_scan_secret_values()
            try:
                if monitor.scan_max_seconds:
                    # watchdog はまず graceful な abort を要求する(scheduler_task)。
                    # それでも戻らないハングに備え、上限＋猶予(60s)で強制 cancel し、
                    # 「次のスキャンへ進む」を必ず保証する。
                    hard_timeout = monitor.scan_max_seconds + 60
                    try:
                        await asyncio.wait_for(run_masked_scan(cfg), timeout=hard_timeout)
                    except asyncio.TimeoutError:
                        timeout_reason = (
                            f"watchdog: スキャンが上限＋猶予({hard_timeout:.0f}秒)を"
                            "超えたため強制終了しました。"
                        )
                        outcome = _print_terminal_outcome(console, "failed", timeout_reason)
                        args._scan_terminal_status = "failed"
                        # status を error にし、ポータル/CI が「終わらないスキャン」を
                        # ポーリングし続けないよう可視化する。
                        monitor.api_scan_status = "error"
                        try:
                            await monitor.emit_status(
                                timeout_reason, "error"
                            )
                        except Exception:
                            pass
                else:
                    await run_masked_scan(cfg)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                args._scan_terminal_status = "failed"
                findings = list(monitor.api_findings)  # 失敗の前に見つかった結果は残す
                await monitor.emit("scan_complete", {
                    "status": "failed", "findings": findings, "total_findings": len(findings),
                    "completion_reasons": ["scan_configuration_or_execution_failed"],
                })
                # ここは伏せる範囲の外なので、例外が持ち出した規則で伏せる。
                from wscan.url_scope import apply_url_masks
                _print_terminal_outcome(
                    console, "failed", apply_url_masks(str(exc), getattr(exc, "_wscan_mask_rules", ()))
                )
            finally:
                monitor.release_phase_start()
                monitor.scan_in_progress = False
                # 終端結果通知（ポータルで設定された Webhook へ）。
                try:
                    await monitor.send_scan_complete_notification()
                except Exception:
                    pass
                # 各 run 終了時に保持ポリシーを適用（実行中スキャンは保護）。
                try:
                    await asyncio.to_thread(monitor.prune_old_scans)
                except Exception:
                    pass
                # 通知等の伏字が必要な後処理が済んだ後に登録値を捨てる。エンジンを
                # 構築できなかった開始（検証エラー・コンストラクタ例外・中断）もここを通る。
                _clear_scan_secret_values()

    async def scheduler_task():
        # 定期スキャンの期限を監視し、アイドル時に1件ずつ起動する。
        await asyncio.sleep(3.0)
        while not server.should_exit:
            try:
                # ハングしたスキャンの自動停止（watchdog）。
                if monitor.watchdog_check():
                    console.print(
                        f"[yellow]watchdog: スキャンが上限時間({monitor._scan_limit:.0f}秒)を"
                        f"超えたため中断を要求しました。[/yellow]"
                    )
                sid = monitor.trigger_due_schedules()
                if sid:
                    console.print(f"[dim]スケジュール {sid}: 定期スキャンを起動しました。[/dim]")
            except Exception:
                pass
            # 10 秒ごとにチェック（watchdog の粒度。shutdown も小刻みに確認）。
            for _ in range(10):
                if server.should_exit:
                    break
                await asyncio.sleep(1.0)

    # Run the server and the scan loop side by side. When the server shuts down
    # (Ctrl+C / SIGTERM), cancel the idle scan loop so the process exits promptly
    # instead of hanging on a pending scan-request wait.
    server_coro = asyncio.ensure_future(server.serve())
    worker_coro = asyncio.ensure_future(serve_task())
    scheduler_coro = asyncio.ensure_future(scheduler_task())
    try:
        # 鍵の宛先制限は、finally で戻す範囲の中で設定する（起動の途中で抜けても残さない）。
        # 上の task は次の await まで動かないので、要求より先に効く。
        llm_endpoint.serve_base_url = str(_CFG.get("openai_base_url") or "")
        await server_coro
    finally:
        worker_coro.cancel()
        scheduler_coro.cancel()
        for _c in (worker_coro, scheduler_coro):
            try:
                await _c
            except asyncio.CancelledError:
                pass
        from wscan.sasori_provider import cleanup_active_providers_sync
        cleanup_active_providers_sync()
        llm_endpoint.serve_base_url = None


async def run_triage(args):
    """Triage mode — fast structural analysis without payload injection."""
    from rich.console import Console
    from rich.panel import Panel
    console = Console()

    console.print(Panel.fit(
        f"[bold cyan]WScan Triage Mode[/bold cyan]\n"
        f"Target  : [yellow]{args.url}[/yellow]\n"
        f"Depth   : [blue]{args.depth}[/blue]   "
        f"LLM: [blue]{args.llm}[/blue]\n"
        "[dim]No payloads will be sent — structural and header analysis only[/dim]",
        border_style="cyan",
    ))

    from wscan.triage import TriageEngine, render_triage_report

    engine = TriageEngine(
        url=args.url,
        depth=args.depth,
        headless=getattr(args, "headless", True),
        proxy=getattr(args, "proxy", "") or "",
        timeout=getattr(args, "timeout", 20),
        llm_provider=getattr(args, "llm", "none"),
        ollama_model=getattr(args, "ollama_model", "llama3"),
        ollama_url=getattr(args, "ollama_url", "http://localhost:11434"),
        openai_model=getattr(args, "openai_model", "gpt-4o-mini"),
        gemini_model=getattr(args, "gemini_model", "gemini-2.0-flash"),
        claude_model=getattr(args, "claude_model", "claude-haiku-4-5-20251001"),
        openai_base_url=_effective_llm_base_url(args),
        role_models=getattr(args, "role_models", {}),
        llm_connections=_CFG.get("llm_connections"),
        role_connections=_CFG.get("role_connections"),
        llm_fallback=_CFG.get("llm_fallback"),
        llm_timeout_seconds=(getattr(args, "llm_timeout", None) or _CFG.get("llm_timeout_seconds", 30)),
        **_llm_policy_kwargs(vars(args)),
    )
    engine.saved_llm = _cli_saved_llm(args)

    report = await engine.run()
    render_triage_report(report, console)

    # Optional JSON output
    output_file = getattr(args, "output", None)
    if output_file:
        Path(output_file).write_text(
            output_masks.mask(__import__("json").dumps(report.to_dict(), ensure_ascii=False, indent=2)),
            encoding="utf-8",
        )
        console.print(f"\n[green]Triage report saved:[/green] {output_file}")


async def run_setup(args):
    """A-4: Natural language scan configuration assistant."""
    from rich.console import Console
    from rich.panel import Panel
    console = Console()

    console.print(Panel.fit(
        "[bold cyan]WScan Setup Assistant[/bold cyan]\n"
        "Describe your target and I'll suggest optimal scan options.",
        border_style="cyan",
    ))

    description = args.description
    if not description:
        try:
            description = input("Describe your target (e.g. 'EC site with login, admin panel, REST API'): ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nAborted.")
            sys.exit(0)

    if not description:
        print("No description provided.")
        sys.exit(1)

    # 提案候補の check 一覧は SCANNERS レジストリから導出する。ハードコードだと新規 scanner
    # （cors/stored_xss/security_headers/request_smuggling/cache_poisoning 等）がモデルへ提示されず
    # 「利用不可」と誤誘導して不完全な設定を生む。
    from wscan.scanners import SCANNERS as _SCANNERS_FOR_PROMPT
    _available_checks = ", ".join(sorted(_SCANNERS_FOR_PROMPT))
    from wscan import auto_config as _auto_config
    wrapped_description, secrets_redacted = _auto_config._wrap_user_context(description)
    prompt = (
        f"You are a web security scanner configuration assistant.\n"
        f"The user wants to scan this target: {wrapped_description}\n\n"
        f"Available checks: {_available_checks}\n\n"
        f"Based on the description, suggest the optimal scan command. "
        f"Return a JSON object with these fields:\n"
        f"  checks: list of check names to enable\n"
        f"  depth: crawl depth (1-5)\n"
        f"  reason: brief explanation\n"
        f"  flags: additional CLI flags as a list of strings (e.g. ['--dom-xss', '--depth 3'])\n\n"
        f"Return ONLY valid JSON."
    )

    from wscan.payload_gen import PayloadGenerator
    pg = PayloadGenerator(
        provider=args.llm,
        ollama_model=args.ollama_model,
        ollama_url=getattr(args, "ollama_url", "http://localhost:11434"),
        openai_model=getattr(args, "openai_model", "gpt-4o-mini"),
        gemini_model=getattr(args, "gemini_model", "gemini-2.0-flash"),
        claude_model=getattr(args, "claude_model", "claude-haiku-4-5-20251001"),
        openai_base_url=_effective_llm_base_url(args),
        role_models=getattr(args, "role_models", {}),
        saved_llm=_cli_saved_llm(args),
        **_llm_policy_kwargs(vars(args)),
    )

    # LLM 応答を検証して提案へ反映する。妥当な JSON が得られなければ（無効応答・
    # LLM 障害・provider=none）明示的にヒューリスティックへ fallback する。両経路とも
    # 最終的に checks/depth/flags を確定させ、後段のコマンド生成へ渡す。
    from wscan.scanners import SCANNERS
    # ウィザード既定の system プロンプト（_SYSTEM_PROMPT）は checks/depth のみの別スキーマを
    # 要求し flags/reason を含まないため、その system のままだとモデルが setup 用の追加項目を
    # 落とす。setup のスキーマに一致する system を渡す。
    setup_system = (
        "You are a web security scanner configuration assistant. "
        "Follow the user's message exactly and return only the JSON object it specifies "
        "(fields: checks, depth, reason, flags). Do not add or omit fields."
    )
    if secrets_redacted:
        console.print(f"[cyan]{_auto_config._PRIVACY_NOTICE}[/cyan]")
    # 保存接続の秘密は、応答を表示し終えるまで伏せ込みの対象にする。
    with getattr(pg, "secret_scope", contextlib.nullcontext)():
        suggestion = None
        if await pg._check_llm_available():
            try:
                text = await _auto_config._call_llm(pg, prompt, system=setup_system)
                suggestion = _parse_setup_llm(text, set(SCANNERS))
            except Exception:
                suggestion = None

        if suggestion:
            checks = suggestion["checks"]
            depth = suggestion["depth"]
            flags = list(suggestion["flags"])
            console.print("\n[dim]LLM の提案を採用しました。[/dim]")
            if suggestion["reason"]:
                # reason は LLM 由来の任意文字列。Rich マークアップ（例: `[/admin]` の未対応閉じタグ）が
                # 含まれると console.print が MarkupError を投げ、生成コマンドの表示前に setup が落ちる。
                # escape してプレーン文字として描画する。
                from rich.markup import escape as _rich_escape
                console.print(f"[dim]理由: {_rich_escape(str(suggestion['reason']))}[/dim]")
        else:
            # Simple heuristic fallback（LLM 無効/無応答時の明示的な既定）
            console.print("\n[dim]LLM 応答が無効/利用不可のため既定ヒューリスティックを使用します。[/dim]")
            from wscan.capability_manifest import get_default_checks as _get_default_checks
            checks = _get_default_checks()
            depth = 2
            flags = []
            desc_lower = description.lower()
            if "api" in desc_lower or "rest" in desc_lower or "graphql" in desc_lower:
                checks += ["header_injection"]
            if "admin" in desc_lower or "dashboard" in desc_lower:
                checks += ["privesc"]
                depth = 3
            if "login" in desc_lower or "auth" in desc_lower:
                checks += ["session", "csrf"]
            if "redirect" in desc_lower or "link" in desc_lower:
                checks += ["open_redirect"]
            if "template" in desc_lower or "render" in desc_lower:
                checks += ["ssti"]
            if "dom" in desc_lower or "spa" in desc_lower or "react" in desc_lower or "vue" in desc_lower:
                flags.append("--dom-xss")
            checks = list(dict.fromkeys(checks))  # dedup

        cmd = f"python main.py scan <URL> --checks {' '.join(checks)} --depth {depth}"
        if flags:
            cmd += " " + " ".join(flags)

        console.print(f"\n[bold]Suggested scan command:[/bold]")
        console.print(f"  [green]{cmd}[/green]")
        console.print(f"\n[dim]Checks selected: {', '.join(checks)}[/dim]")
        console.print(f"[dim]Crawl depth: {depth}[/dim]")


async def run_batch(args):
    """M: 複数ターゲットを YAML バッチ定義ファイルでスキャンする。"""
    from rich.console import Console
    from pathlib import Path
    from wscan.batch_runner import BatchRunner

    console = Console()
    console.print(f"\n[bold cyan][Batch] バッチスキャン開始[/bold cyan]")
    console.print(f"  定義ファイル: [cyan]{args.targets_file}[/cyan]")

    try:
        runner = BatchRunner.load_from_yaml(args.targets_file)
    except ValueError as exc:  # 対応していない指定は、何も送る前に理由を出して失敗終了にする
        from rich.markup import escape
        console.print(f"[red]{escape(str(exc))}[/red]")
        sys.exit(1)
    # 送信ポリシーは batch の global 指定 > config 既定（未指定でも fail closed の local_only）
    for _k, _v in _llm_policy_kwargs(runner.global_kwargs).items():
        runner.global_kwargs.setdefault(_k, _v)
    # batch は接続プロファイル未対応のため、候補尽き時の動作だけを引き継ぐ（画面が無いので pause は stop）。
    _on_exhausted = (_CFG.get("llm_fallback") or {}).get("on_llm_exhausted")
    if _on_exhausted:
        runner.global_kwargs["llm_fallback"] = {"on_llm_exhausted": _on_exhausted}
    if _CFG.get("llm_budget"):  # 上限は対象ごとに数える
        runner.global_kwargs.setdefault("llm_budget_yaml", _CFG["llm_budget"])
    runner.global_kwargs["report_lang"] = getattr(args, "report_lang", _CFG.get("report_lang", "ja"))
    if getattr(args, "output", ""):
        runner.output_base = Path(args.output)


    urls = output_masks.config_urls(targets=[t.url for t in runner.targets],
                                    proxy=runner.global_kwargs.get("proxy", ""))
    urls["login_url"] = [t.login_url for t in runner.targets if t.login_url]
    with output_masks.scope(urls):
        output_masks.add_output_dir(runner.output_base)
        await runner.run()

        console.print(runner.summary_text())
        summary_path = runner.save_batch_summary_json()
        console.print(f"\n  [dim]Batch summary:[/dim] {summary_path}")
    return runner.results


async def run_record(args):
    """H: ブラウザ操作を記録して JSON フロー ファイルに保存する。"""
    from rich.console import Console
    from wscan.flow_recorder import FlowRecorder

    console = Console()
    proxy = getattr(args, "proxy", "") or ""
    recorder = FlowRecorder(proxy=proxy)
    console.print(f"\n[bold cyan][FlowRecorder] 記録モード開始[/bold cyan]")
    console.print(f"  対象 URL: [cyan]{args.url}[/cyan]")
    console.print(f"  出力先:   [cyan]{args.output}[/cyan]")
    if proxy:
        console.print(f"  Proxy:    [cyan]{proxy}[/cyan]")
    console.print(f"  ブラウザ操作後、Ctrl+C で記録を終了してください。\n")
    try:
        steps = await recorder.record_interactive(
            start_url=args.url,
            output_path=args.output,
            headless=getattr(args, "headless", False),
            proxy=proxy,
        )
        console.print(f"\n[bold green]✓ {len(steps)} ステップを保存しました:[/bold green] {args.output}")
        # 出力パスに空白（例: "checkout flow.json"）があると、そのまま貼れるコマンドとして
        # 表示したとき --flows が2引数に割れて _load_flow_files が両方欠落 skip し、前提 flow
        # 無しで別状態をスキャンしてしまう。shlex.quote でシェル安全に引用する。
        import shlex
        console.print(
            f"\n[dim]このフロー ファイルをスキャンで使用するには:[/dim]\n"
            f"  python main.py scan <URL> --flows {shlex.quote(str(args.output))}"
        )
    except Exception as exc:
        console.print(f"[red]記録中にエラーが発生しました: {exc}[/red]")


async def run_manual_crawl(args):
    """Visible-browser manual crawl recording for scan seeding."""
    from rich.console import Console
    from wscan.manual_crawl import ManualCrawlSession

    console = Console()
    session = ManualCrawlSession()
    console.print(f"\n[bold cyan][Manual Crawl] 手動巡回を開始します[/bold cyan]")
    console.print(f"  対象 URL: [cyan]{args.url}[/cyan]")
    console.print(f"  出力先:   [cyan]{args.output}[/cyan]")
    console.print("  ブラウザで対象サイトを操作し、終了したら Ctrl+C を押してください。\n")
    try:
        await session.start(
            start_url=args.url,
            output_path=args.output,
            headless=getattr(args, "headless", False),
            proxy=getattr(args, "proxy", "") or "",
        )
        while True:
            await asyncio.sleep(1)
    except (KeyboardInterrupt, asyncio.CancelledError):
        status = await session.stop()
        console.print(
            f"\n[bold green]✓ 手動巡回を保存しました:[/bold green] {args.output}\n"
            f"  URL: [cyan]{status.get('url_count', 0)}[/cyan]  "
            f"Steps: [cyan]{status.get('step_count', 0)}[/cyan]"
        )
        console.print(
            f"\n[dim]この巡回結果をスキャンで使用するには:[/dim]\n"
            f"  python main.py scan {args.url} --manual-crawl {args.output}"
        )
    except Exception as exc:
        await session.stop()
        console.print(f"[red]手動巡回中にエラーが発生しました: {exc}[/red]")


def run_capability_matrix(args):
    """全 scanner の carrier 別 capability matrix を Markdown / JSON で出力する。"""
    import json as _json

    from wscan.scanners import SCANNERS
    from wscan.scanner_contract import (
        build_capability_matrix,
        render_capability_matrix_markdown,
    )

    matrix = build_capability_matrix({c: cls.CONTRACT for c, cls in SCANNERS.items()})
    if getattr(args, "json", False):
        text = _json.dumps(matrix, ensure_ascii=False, indent=2)
    else:
        text = render_capability_matrix_markdown(matrix)

    output = (getattr(args, "output", "") or "").strip()
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")
        print(f"capability matrix を書き出しました: {output}")
    else:
        print(text)


def run_check_catalog(args):
    """Print catalog and static scanner-contract declarations without running a scan."""
    from wscan.capability_manifest import build_capability_manifest
    from wscan.check_catalog import (
        catalog_version, get_check_category, get_check_description,
        get_check_references, list_checks,
    )

    lang = args.lang
    manifest = build_capability_manifest()
    scanners = manifest["scanners"]

    def support_summary(scanner):
        states = {}
        for carrier, declaration in scanner["declared_carriers"].items():
            state = declaration["state"]
            states.setdefault(state, []).append(carrier)
        return "; ".join(
            f"{state}: {','.join(sorted(carriers))}"
            for state, carriers in sorted(states.items())
        ) or "unclassified"

    if args.command == "checks":
        headings = {
            "ja": "検査ID | 名前 | 説明 | 分類 | 宣言された入力経路 (静的)",
            "en": "ID | Name | Description | Category | Declared support (static)",
        }
        print(headings[lang])
        for check_id, description in list_checks(lang):
            scanner = scanners.get(check_id)
            print(f"{check_id} | {description.title} | {description.short_description} | "
                  f"{get_check_category(check_id)} | {support_summary(scanner) if scanner else 'unclassified'}")
        return

    description = get_check_description(args.check_id, lang)
    scanner = scanners.get(args.check_id)
    if description is None or scanner is None:
        print(f"Unknown check ID: {args.check_id}. Use 'checks' to list catalog checks.", file=sys.stderr)
        raise SystemExit(2)

    labels = {
        "ja": {"version": "カタログ版", "category": "分類", "tested": "検査対象", "risk": "脆弱な場合のリスク",
               "verification": "確認方法", "remediation": "修正概要", "limitations": "制約",
               "carriers": "入力経路の宣言", "prerequisites": "前提条件", "references": "参考資料",
               "declaration": "静的宣言のみ。実行カバレッジを示しません"},
        "en": {"version": "Catalog version", "category": "Category", "tested": "What is tested", "risk": "Risk if vulnerable",
               "verification": "Verification", "remediation": "Remediation", "limitations": "Limitations",
               "carriers": "Declared carriers", "prerequisites": "Prerequisites", "references": "References",
               "declaration": "Static declaration only; does not indicate execution coverage"},
    }[lang]
    print(f"{description.title} ({args.check_id})")
    print(f"{labels['version']}: {catalog_version()}")
    print(f"{labels['category']}: {get_check_category(args.check_id)}")
    print(description.short_description)
    for label, value in ((labels["tested"], description.what_is_tested),
                         (labels["risk"], description.risk_if_vulnerable),
                         (labels["verification"], description.verification_overview),
                         (labels["remediation"], description.remediation_overview),
                         (labels["limitations"], description.limitations)):
        print(f"{label}: {value}")
    print(f"{labels['declaration']}.")
    print(f"{labels['prerequisites']}: {', '.join(scanner['prerequisites']) or 'none'}")
    print(f"{labels['carriers']}:")
    for carrier, declaration in scanner["declared_carriers"].items():
        fields = [f"state={declaration['state']}"]
        for key in ("value_kinds", "transports", "payload_shapes"):
            if declaration[key]:
                fields.append(f"{key}={','.join(declaration[key])}")
        if declaration["browser_required"]:
            fields.append("browser_required=true")
        if declaration["structured_payload"]:
            fields.append("structured_payload=true")
        if declaration["reason"]:
            fields.append(f"reason={declaration['reason']}")
        print(f"  {carrier}: {'; '.join(fields)}")
    print(f"{labels['references']}:")
    for reference in get_check_references(args.check_id):
        print(f"  {reference.kind} {reference.id}" + (f" — {reference.url}" if reference.url else ""))


def run_import_payloads(args):
    """公開ペイロード集を取得して community_payloads.yaml を生成する。"""
    from rich.console import Console
    from wscan.payload_importer import SOURCES, build_corpus, write_yaml

    console = Console()
    sources = SOURCES
    checks_arg = (getattr(args, "check", "") or "").strip()
    if checks_arg:
        requested = [c.strip() for c in checks_arg.split(",") if c.strip()]
        unknown = [c for c in requested if c not in SOURCES]
        if unknown:
            console.print(
                "[red]Unknown check_type:[/red] "
                + ", ".join(unknown)
                + f"\n[dim]Available: {', '.join(SOURCES)}[/dim]"
            )
            raise SystemExit(2)
        sources = {check_type: SOURCES[check_type] for check_type in requested}

    per_type_cap = getattr(args, "per_type_cap", None)
    if per_type_cap is not None and per_type_cap <= 0:
        console.print("[red]--per-type-cap must be a positive integer.[/red]")
        raise SystemExit(2)

    corpus = build_corpus(
        sources,
        allow_destructive=bool(getattr(args, "allow_destructive", False)),
        per_type_cap=per_type_cap,
    )
    from wscan.state_paths import state_file
    output = args.output or str(state_file("community_payloads.yaml"))
    try:
        write_yaml(output, corpus, sources=sources)
    except OSError as e:
        console.print(f"[red]書込不可: {output} ({e})[/red] --output か WSCAN_STATE_DIR で書込可能な場所を指定してください。")
        raise SystemExit(1)

    console.print(f"[bold green]Community payloads written:[/bold green] {output}")
    for check_type, payloads in corpus.items():
        console.print(f"  {check_type}: [cyan]{len(payloads)}[/cyan]")


def _install_sigterm_sasori_cleanup() -> None:
    """SIGTERM 受信時に起動中の Sasori 子プロセス・作業ディレクトリを回収する（既存ハンドラは維持）。

    前のハンドラが SIG_IGN の場合は無視設定を尊重して上書きしない。
    SystemExit はイベントループ内の Playwright 受信タスクを壊してハングさせるため使わず、
    同期回収後に SIG_DFL へ戻して再送出する。
    """
    import signal
    if not hasattr(signal, "SIGTERM"):
        return
    try:
        prev = signal.getsignal(signal.SIGTERM)
    except Exception:
        return
    if prev == signal.SIG_IGN:
        return

    def _handle_sigterm(signum, frame):
        try:
            from wscan.sasori_provider import cleanup_active_providers_sync
            cleanup_active_providers_sync()
        except Exception:
            pass
        if callable(prev):
            prev(signum, frame)
            return
        signal.signal(signum, signal.SIG_DFL)
        signal.raise_signal(signum)

    try:
        signal.signal(signal.SIGTERM, _handle_sigterm)
    except Exception:
        pass


def main():
    # Make stdout/stderr tolerant of non-ASCII output (streaming LLM text,
    # payload snippets) on consoles whose native codec can't encode it.
    from wscan.textio import configure_console
    configure_console()
    _install_sigterm_sasori_cleanup()
    args = parse_args()
    fixed = os.environ.get(_llm_privacy.SEND_POLICY_ENV, "").strip()
    if fixed and fixed not in _llm_privacy.VALID_SEND_POLICIES:
        print(f"警告: {_llm_privacy.SEND_POLICY_ENV} の値が不正なため、LLM へ送りません（disabled）。"
              f"指定できる値: {' / '.join(_llm_privacy.VALID_SEND_POLICIES)}", file=sys.stderr)
    try:
        # スキャン後の表示（終了理由など）も含め、コマンド全体で設定 URL の秘密を伏せる。
        with _cli_mask_scope(args):
            _dispatch(args)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        status = getattr(args, "_scan_terminal_status", None)
        if status:
            from wscan.terminal_outcome import terminal_outcome
            code = terminal_outcome(status)["exit_code"]
            if code:
                sys.exit(code)
        sys.exit(0)


def _cli_mask_scope(args):
    """成果物か console に URL を出すコマンドの間だけ有効な、伏せ字の範囲。"""
    if args.command not in {"scan", "replay", "agent", "triage", "batch"}:
        return contextlib.nullcontext()

    return output_masks.scope(_mask_urls_from(merge_exclusions(vars(args), _CFG)))


def _mask_urls_from(cfg: dict) -> dict:
    """CLI の引数・画面からの送信設定から、伏せ字の対象になる URL を集める。"""

    return output_masks.config_urls(
        targets=[cfg.get("url"), cfg.get("target_urls")],
        access=cfg.get("access_urls"),
        exclude=cfg.get("exclude_urls"),
        flows=cfg.get("flows"),  # CLI の --flows はファイル名なので読み飛ばされる
        proxy=cfg.get("proxy") or "",
        login_url=cfg.get("login_url") or "",
        llm_base_urls=[str(cfg.get(key) or "") for key in (
            "llm_base_url", "openai_base_url", "ollama_url",
            "agent_ollama_url", "hybrid_ollama_url")],
        llm_connections=cfg.get("llm_connections"),
        allowed_llm_endpoints=cfg.get("allowed_llm_endpoints"),
        webhook_url=cfg.get("notify_webhook") or cfg.get("webhook_url") or "",
    )


def _dispatch(args):
    if args.command == "setup":
        asyncio.run(run_setup(args))
    elif args.command == "triage":
        asyncio.run(run_triage(args))
    elif args.command == "serve":
        asyncio.run(run_serve(args))
    elif args.command == "manual-crawl":
        asyncio.run(run_manual_crawl(args))
    elif args.command == "agent":
        agent_result = asyncio.run(run_agent(args))
        agent_exit_code = _agent_exit_code(agent_result)
        if agent_exit_code:
            sys.exit(agent_exit_code)
    elif args.command == "record":
        asyncio.run(run_record(args))
    elif args.command == "batch":
        batch_results = asyncio.run(run_batch(args))
        batch_exit = _batch_exit_code(batch_results)
        if batch_exit:
            sys.exit(batch_exit)
    elif args.command == "import-payloads":
        run_import_payloads(args)
    elif args.command == "capability-matrix":
        run_capability_matrix(args)
    elif args.command in {"checks", "check"}:
        run_check_catalog(args)
    else:
        scan_status = asyncio.run(run_scan(args))
        scan_exit = _scan_exit_code(scan_status) if scan_status else 0
        if scan_exit:
            sys.exit(scan_exit)


if __name__ == "__main__":
    main()
