"""Setup の版付き設定宣言。実行結果・実行時環境の解決は主張しない。"""
from __future__ import annotations

from copy import deepcopy
import json
import math
from typing import Any, Mapping, NamedTuple

from wscan.capability_manifest import DEFAULT_CHECKS
from wscan.state_profile import VALID_PROFILES

SCHEMA_VERSION = "1.0.0"
ALL_MODES = ("normal", "agent", "hybrid")
SCAN_MODES = ("normal", "hybrid")

# 既存 applyScanProfile の宣言と完全一致を実行テストで固定する。
PROFILES = {'triage': {'label': '高速トリアージ',
            'applicable_modes': ['normal', 'hybrid'],
            'overrides': {'checks': ['sqli', 'xss', 'os', 'security_headers', 'info_disclosure'],
                          'depth': 1,
                          'concurrency': 1,
                          'llm': 'none',
                          'max_payloads': 8,
                          'toggles.fast_mode': True,
                          'toggles.headless': True,
                          'toggles.use_planner': False,
                          'toggles.interactive_plan': False,
                          'toggles.enable_ai_analysis': False,
                          'toggles.enable_waf_detection': False,
                          'toggles.enable_payload_learning': False,
                          'toggles.spa_crawl': False,
                          'toggles.auto_spa_crawl': True,
                          'toggles.ctf_mode': False,
                          'toggles.allow_state_changing_probes': False}},
 'standard': {'label': '標準Web診断',
              'applicable_modes': ['normal', 'hybrid'],
              'overrides': {'checks': ['sqli',
                                       'xss',
                                       'os',
                                       'path_traversal',
                                       'csrf',
                                       'open_redirect',
                                       'clickjacking',
                                       'session',
                                       'cors',
                                       'security_headers',
                                       'info_disclosure'],
                            'depth': 2,
                            'concurrency': 1,
                            'llm': 'ollama',
                            'max_payloads': 0,
                            'toggles.fast_mode': False,
                            'toggles.headless': True,
                            'toggles.use_planner': True,
                            'toggles.interactive_plan': False,
                            'toggles.enable_ai_analysis': True,
                            'toggles.enable_waf_detection': True,
                            'toggles.enable_payload_learning': True,
                            'toggles.enable_sitemap_crawl': True,
                            'toggles.spa_crawl': False,
                            'toggles.auto_spa_crawl': True,
                            'toggles.ctf_mode': False,
                            'toggles.allow_state_changing_probes': False}},
 'auth': {'label': '認証あり診断',
          'applicable_modes': ['normal', 'hybrid'],
          'overrides': {'checks': ['sqli',
                                   'xss',
                                   'csrf',
                                   'session',
                                   'privesc',
                                   'open_redirect',
                                   'cors',
                                   'security_headers',
                                   'jwt'],
                        'depth': 2,
                        'concurrency': 1,
                        'llm': 'ollama',
                        'max_payloads': 0,
                        'toggles.fast_mode': False,
                        'toggles.headless': True,
                        'toggles.use_planner': True,
                        'toggles.interactive_plan': True,
                        'toggles.enable_ai_analysis': True,
                        'toggles.enable_waf_detection': True,
                        'toggles.enable_payload_learning': True,
                        'toggles.enable_sitemap_crawl': True,
                        'toggles.spa_crawl': False,
                        'toggles.auto_spa_crawl': True,
                        'toggles.ctf_mode': False,
                        'toggles.allow_state_changing_probes': False}},
 'precision': {'label': '精度重視診断',
               'applicable_modes': ['normal', 'hybrid'],
               'overrides': {'checks': ['sqli',
                                        'xss',
                                        'dom_xss',
                                        'stored_xss',
                                        'os',
                                        'ssti',
                                        'path_traversal',
                                        'csrf',
                                        'header_injection',
                                        'open_redirect',
                                        'session',
                                        'privesc',
                                        'cors',
                                        'security_headers',
                                        'info_disclosure',
                                        'ssrf',
                                        'graphql',
                                        'jwt'],
                             'depth': 3,
                             'concurrency': 1,
                             'llm': 'ollama',
                             'max_payloads': 0,
                             'toggles.fast_mode': False,
                             'toggles.headless': True,
                             'toggles.use_planner': True,
                             'toggles.interactive_plan': True,
                             'toggles.enable_ai_analysis': True,
                             'toggles.enable_waf_detection': True,
                             'toggles.enable_payload_learning': True,
                             'toggles.enable_sitemap_crawl': True,
                             'toggles.spa_crawl': True,
                             'toggles.auto_spa_crawl': True,
                             'toggles.ctf_mode': False,
                             'toggles.allow_state_changing_probes': False}},
 'ctf': {'label': 'CTF/演習',
         'applicable_modes': ['normal', 'hybrid'],
         'overrides': {'checks': ['xss',
                                  'sqli',
                                  'ssti',
                                  'os',
                                  'path_traversal',
                                  'ssrf',
                                  'open_redirect'],
                       'depth': 1,
                       'concurrency': 1,
                       'llm': 'none',
                       'max_payloads': 12,
                       'toggles.fast_mode': True,
                       'toggles.headless': True,
                       'toggles.use_planner': False,
                       'toggles.interactive_plan': False,
                       'toggles.enable_ai_analysis': False,
                       'toggles.enable_waf_detection': False,
                       'toggles.enable_payload_learning': False,
                       'toggles.enable_sitemap_crawl': True,
                       'toggles.spa_crawl': False,
                       'toggles.auto_spa_crawl': True,
                       'toggles.ctf_mode': True,
                       'toggles.allow_state_changing_probes': False}}}


# 宣言上の内蔵の既定値。秘匿項目は公開する宣言では None になるので、ここに残す。
_BUILTIN: dict[str, Any] = {}


def _field(key, label, default, *, modes=SCAN_MODES, redacted=False, constraints=None):
    _BUILTIN[key] = default
    # 自由入力には URL 埋込資格情報も入るため、許可した列挙値以外は全体を伏せる。
    kind = {bool: "boolean", int: "integer", float: "number", str: "string",
            list: "array", dict: "object"}[type(default)]
    return {"key": key, "type": kind, "label": label,
            "applicable_modes": list(modes),
            "profiles": list(PROFILES) if set(modes) & set(SCAN_MODES) else [],
            "default": None if redacted else default, "redacted": redacted,
            "constraints": constraints or {},
            "category": "general", "description": label,
            "ui_exposed": True, "editable": True, "sensitive": redacted,
            "dangerous": False, "choices": tuple((constraints or {}).get("enum", ())),
            "validation": constraints or {}, "restart_required": False,
            "scope": "scan"}


# serve のフォーム初期値と同じキー。toggles はドット区切りで宣言する。
FIELDS = (
    _field('report_lang', 'レポート言語', 'ja', modes=ALL_MODES, constraints={"enum": ['ja', 'en']}),
    _field('checks', '検査項目', list(DEFAULT_CHECKS), modes=ALL_MODES, constraints={"items": "scanner_id"}),
    _field('depth', 'クロール深度', 2, constraints={'minimum': 0}),
    _field('timeout', 'HTTP タイムアウト秒', 30.0, constraints={'exclusiveMinimum': 0}),  # Agent は HTTP タイムアウトを使わない
    _field('max_forms', '最大フォーム数', 50, constraints={'minimum': 0}),
    _field('request_delay', 'リクエスト待機秒', 0.5, constraints={'minimum': 0}),
    _field('navigation_retries', 'ページ遷移再試行回数', 2, constraints={'minimum': 0}),
    _field('allowed_hours', 'allowed_hours', [], redacted=True, modes=ALL_MODES),
    _field('forbidden_hours', 'forbidden_hours', [], redacted=True, modes=ALL_MODES),
    _field('proxy', 'proxy', '', redacted=True, modes=ALL_MODES),
    _field('tls_client_cert', 'tls_client_cert', '', redacted=True),
    _field('tls_client_key', 'tls_client_key', '', redacted=True),
    _field('tls_client_pfx', 'tls_client_pfx', '', redacted=True),
    _field('tls_client_cert_password', 'tls_client_cert_password', '', redacted=True),
    _field('tls_ca_cert', 'tls_ca_cert', '', redacted=True),
    _field('tls_verify', 'tls_verify', False),
    _field('header_scope_enforce', 'header_scope_enforce', True),
    _field('popup_header_intercept', 'popup_header_intercept', False),
    _field('llm', 'LLM プロバイダー', 'ollama', modes=ALL_MODES, constraints={"enum": ['ollama', 'claude', 'openai', 'openai_compatible', 'gemini', 'none']}),
    _field('ollama_model', 'ollama_model', 'llama3', redacted=True),
    _field('openai_model', 'openai_model', 'gpt-4o-mini', redacted=True),
    _field('gemini_model', 'gemini_model', 'gemini-2.0-flash', redacted=True),
    _field('claude_model', 'claude_model', 'claude-haiku-4-5-20251001', redacted=True),
    _field('openai_base_url', 'openai_base_url', '', redacted=True, modes=ALL_MODES),
    _field('role_models', 'role_models', {}, redacted=True),
    _field('llm_timeout_seconds', 'llm_timeout_seconds', 30.0, modes=ALL_MODES, constraints={'exclusiveMinimum': 0}),
    _field('llm_stream_timeout_seconds', 'llm_stream_timeout_seconds', 90.0, constraints={'exclusiveMinimum': 0}),
    _field('llm_max_retries', 'llm_max_retries', 2, constraints={'minimum': 0}),
    _field('llm_send_policy', 'LLM 送信ポリシー', 'local_only', modes=ALL_MODES, constraints={'enum': ['disabled', 'local_only', 'external_explicit']}),
    _field('allow_external_llm', '外部 LLM を明示許可', False, modes=ALL_MODES),
    _field('allowed_llm_endpoints', '許可 LLM エンドポイント', [], redacted=True, modes=ALL_MODES),
    _field('auth_user', 'auth_user', '', redacted=True, modes=ALL_MODES),
    _field('auth_pass', 'auth_pass', '', redacted=True, modes=ALL_MODES),
    _field('login_url', 'login_url', '', redacted=True, modes=ALL_MODES),
    _field('login_user_field', 'login_user_field', 'username', redacted=True),
    _field('login_pass_field', 'login_pass_field', 'password', redacted=True),
    _field('login_success_indicator', 'login_success_indicator', '', redacted=True),
    _field('mfa_type', 'mfa_type', '', redacted=True),
    _field('mfa_field', 'mfa_field', '', redacted=True),
    _field('mfa_selector', 'mfa_selector', '', redacted=True),
    _field('mfa_email_account', 'mfa_email_account', '', redacted=True),
    _field('mfa_email_address', 'mfa_email_address', '', redacted=True),
    _field('mfa_email_imap_host', 'mfa_email_imap_host', '', redacted=True),
    _field('mfa_email_imap_port', 'mfa_email_imap_port', '', redacted=True),
    _field('mfa_email_imap_user', 'mfa_email_imap_user', '', redacted=True),
    _field('mfa_email_imap_ssl', 'mfa_email_imap_ssl', '', redacted=True),
    _field('mfa_totp_uri', 'mfa_totp_uri', '', redacted=True),
    _field('mfa_totp_secret', 'mfa_totp_secret', '', redacted=True),
    _field('mfa_totp_qr', 'mfa_totp_qr', '', redacted=True),
    _field('mfa_totp_digits', 'mfa_totp_digits', '', redacted=True),
    _field('mfa_totp_period', 'mfa_totp_period', '', redacted=True),
    _field('mfa_totp_algorithm', 'mfa_totp_algorithm', '', redacted=True),
    _field('bearer', 'bearer', '', redacted=True, modes=ALL_MODES),
    _field('headers', 'headers', '', redacted=True, modes=ALL_MODES),
    _field('exclude_fields', 'exclude_fields', '', redacted=True),
    _field('exclude_urls', 'exclude_urls', '', redacted=True),
    _field('target_urls', 'target_urls', '', redacted=True),
    _field('access_urls', 'access_urls', '', redacted=True),
    _field('manual_crawl_file', 'manual_crawl_file', '', redacted=True),
    _field('proxy_export_file', 'Proxy エクスポートファイル', '', redacted=True),
    _field('state_profile', '状態変更プロファイル', 'unrestricted', constraints={"enum": list(VALID_PROFILES)}),
    _field('toggles.headless', 'toggles.headless', False, modes=ALL_MODES),
    _field('toggles.skip_registration', 'toggles.skip_registration', True),
    _field('toggles.open_report', 'toggles.open_report', True, modes=ALL_MODES),
    _field('toggles.use_planner', 'toggles.use_planner', True),
    _field('toggles.interactive_plan', 'toggles.interactive_plan', False),
    _field('toggles.enable_ai_analysis', 'toggles.enable_ai_analysis', True),
    _field('toggles.enable_waf_detection', 'toggles.enable_waf_detection', True),
    _field('toggles.enable_payload_learning', 'toggles.enable_payload_learning', True),
    _field('toggles.community_payloads', 'toggles.community_payloads', True),
    _field('toggles.component_intel', 'toggles.component_intel', False),
    _field('toggles.tls_scan', 'toggles.tls_scan', False),
    _field('toggles.enable_sitemap_crawl', 'toggles.enable_sitemap_crawl', True),
    _field('toggles.spa_crawl', 'toggles.spa_crawl', False),
    _field('toggles.auto_spa_crawl', 'toggles.auto_spa_crawl', True),
    _field('toggles.sasori_crawl', 'Sasori ブラウザクロール', False),
    _field('toggles.sasori_required', 'Sasori 必須（失敗時フォールバックしない）', False),
    _field('toggles.interactive_crawl_review', 'toggles.interactive_crawl_review', False),
    _field('toggles.passive_observation', '常時受動観測', False),
    _field('toggles.ctf_mode', 'toggles.ctf_mode', False),
    _field('toggles.tls_verify', 'toggles.tls_verify', False),
    _field('toggles.allow_state_changing_probes', 'toggles.allow_state_changing_probes', False),
    _field('toggles.agent_jit_context', 'Agent JIT コンテキスト', False, modes=('agent', 'hybrid')),
    _field('toggles.agent_experience_memory', 'Agent 経験記憶', False, modes=('agent', 'hybrid')),
    _field('toggles.agent_grounding_tools', 'Agent 決定論確認ツール', True, modes=('agent', 'hybrid')),
    _field('toggles.exploration_only_profile', '探索専用/Advisor 権限境界', False, modes=('agent', 'hybrid')),
    _field("concurrency", "ブラウザ並列数", 1, constraints={"minimum": 0}),
    _field("max_payloads", "最大ペイロード数", 0, constraints={"minimum": 0}),
    _field("toggles.fast_mode", "高速モード", False),
    _field("toggles.auto_register", "自動アカウント登録", False),
    _field("auto_register_count", "登録アカウント数", 2, constraints={"minimum": 0}),
    _field("toggles.enable_llm_web_browsing", "LLM Web 閲覧", False),
    _field("ctf_flag_pattern", "CTF フラグ形式", "", redacted=True),
    _field("output_dir", "出力先", "", redacted=True),
    _field("payloads_file", "ペイロードファイル", "", redacted=True),
    _field("flows", "複数ステップフロー", [], redacted=True),
    _field("agent_mode", "Agent モード選択", True, modes=("agent",)),
    _field("hybrid_mode", "Hybrid モード選択", True, modes=("hybrid",)),
    _field("url", "対象 URL", "", modes=ALL_MODES, redacted=True),
    _field("agent_vision", "画像入力", "auto", modes=("agent", "hybrid"),
           constraints={"enum": ["auto", "on", "off"]}),
    _field("agent_runtime_profile", "Agent Runtime Profile", "standard", modes=("agent", "hybrid"),
           constraints={"enum": ["minimal", "standard", "experimental"]}),
    _field("execution_profile", "実行プロファイル", "agent", modes=("agent",),
           constraints={"enum": ["agent", "exploration_only", "advisor"]}),
    _field("agent_model", "Agent モデル", "", modes=("agent",), redacted=True),
    _field("agent_ollama_url", "Agent Ollama URL", "", modes=("agent",), redacted=True),
    _field("agent_max_steps", "Agent 最大ステップ", 50, modes=("agent",), constraints={"minimum": 0}),
    _field("hybrid_llm", "Hybrid 偵察 LLM", "claude", modes=("hybrid",),
           constraints={"enum": ["ollama", "claude", "openai", "openai_compatible", "gemini", "none"]}),
    _field("hybrid_model", "Hybrid 偵察モデル", "", modes=("hybrid",), redacted=True),
    _field("hybrid_ollama_url", "Hybrid Ollama URL", "", modes=("hybrid",), redacted=True),
    _field("hybrid_max_steps", "Hybrid 最大ステップ", 30, modes=("hybrid",), constraints={"minimum": 0}),
    _field("cookies", "Cookie", "", redacted=True),
    _field("low_priv_cookies", "低権限 Cookie", "", redacted=True),
    _field("mfa_email_imap_password", "IMAP パスワード", "", redacted=True),
    _field("accounts", "アカウント", [], redacted=True),
)

# Metadata extends the existing form declarations while preserving their legacy shape.
_NORMALIZED = {
    "depth": {"category": "scan", "description": "Maximum crawl depth", "type": "integer",
              "default": 2, "validation": {"minimum": 0}, "scope": "scan"},
    "auth_pass": {"category": "profile", "description": "Login password", "type": "secret",
                  "default": "", "sensitive": True, "scope": "profile"},
    "toggles.allow_state_changing_probes": {
        "key": "allow_state_changing_probes", "category": "safety",
        "description": "Permit state-changing probes", "type": "boolean",
        "default": False, "dangerous": True, "scope": "scan"},
    "llm": {"category": "analysis", "description": "LLM provider", "type": "choice",
            "default": "ollama", "choices": ("ollama", "claude", "openai", "openai_compatible", "gemini", "none"),
            "validation": {"enum": ["ollama", "claude", "openai", "openai_compatible", "gemini", "none"]},
            "scope": "instance"},
}
for _decl in FIELDS:
    _meta = {**{k: _decl[k] for k in (
        "key", "type", "default", "category", "description", "ui_exposed", "editable",
        "sensitive", "dangerous", "choices", "validation", "restart_required", "scope")},
        **_NORMALIZED.get(_decl["key"], {})}
    # Keep the legacy default/type consumed by existing form validation unchanged.
    _decl["metadata"] = {k: _meta[k] for k in (
        "key", "type", "default", "category", "description", "ui_exposed", "editable",
        "sensitive", "dangerous", "choices", "validation", "restart_required", "scope")}


class Wire(NamedTuple):
    """設定 1 件と各入口の対応。空文字は「その入口では受け取らない」。"""
    engine: str    # ScanEngine の引数
    cli: str       # argparse の dest（先頭の ! は真偽の反転）
    request: str   # serve の要求で読むキー
    cfg: str       # _load_config の平たいキー
    form: bool     # serve のフォーム初期値に含める


WIRING: dict[str, Wire] = {}


def _wire(key, engine="", cli="", *, request=None, cfg=None, form=True, default=None):
    leaf = key.removeprefix("toggles.")
    WIRING[key] = Wire(engine, cli, (leaf if engine else "") if request is None else request,
                       leaf if cfg is None else cfg, form)
    _BUILTIN.setdefault(key, default)


# 画面の項目。engine を持たないものはフォーム初期値だけ。
_wire("report_lang", "report_lang", "report_lang")
_wire("agent_vision")
_wire("agent_runtime_profile")
_wire("execution_profile")
_wire("checks", "checks", "checks")
_wire("depth", "depth", "depth")
_wire("timeout", "timeout", "timeout")
_wire("max_forms", "max_forms", "max_forms")
_wire("request_delay", "request_delay", "delay")
_wire("navigation_retries", "navigation_retries", "navigation_retries")
_wire("allowed_hours", "allowed_hours", "allowed_hours")
_wire("forbidden_hours", "forbidden_hours", "forbidden_hours")
_wire("proxy", "proxy", "proxy")
for _name in ("tls_client_cert", "tls_client_key", "tls_client_pfx", "tls_client_cert_password",
              "tls_ca_cert", "tls_verify"):
    _wire(_name, _name, _name)
_wire("header_scope_enforce", "header_scope_enforce")
_wire("popup_header_intercept", "popup_header_intercept", "popup_header_intercept")
_wire("llm", "llm_provider", "llm", cfg="llm_provider")
for _name in ("ollama_model", "openai_model", "gemini_model", "claude_model", "role_models",
              "llm_send_policy", "allow_external_llm", "allowed_llm_endpoints"):
    _wire(_name, _name, _name)
_wire("openai_base_url", "openai_base_url", "llm_base_url")
_wire("llm_timeout_seconds", "llm_timeout_seconds", "llm_timeout")
_wire("llm_stream_timeout_seconds", "llm_stream_timeout_seconds", "llm_stream_timeout")
_wire("llm_max_retries", "llm_max_retries")
for _name in ("auth_user", "auth_pass", "login_url", "login_user_field", "login_pass_field"):
    _wire(_name, _name, _name)
_wire("login_success_indicator", "login_success_indicator", "login_success")
for _name in ("mfa_type", "mfa_field", "mfa_selector", "mfa_email_account", "mfa_totp_uri",
              "mfa_totp_secret", "mfa_totp_qr", "mfa_totp_digits", "mfa_totp_period",
              "mfa_totp_algorithm"):
    _wire(_name, _name, _name)
for _name in ("mfa_email_address", "mfa_email_imap_host", "mfa_email_imap_port",
              "mfa_email_imap_user", "mfa_email_imap_ssl"):
    _wire(_name, cli=_name)  # engine へは mfa_email_imap にまとめて渡す
_wire("bearer", cli="bearer", cfg="bearer_token")
_wire("headers", "headers", "header", cfg="headers_text")
_wire("exclude_fields", "exclude_fields", "exclude")
_wire("exclude_urls", "exclude_urls", "exclude_urls_file")
_wire("target_urls", "target_urls", "target_urls")
_wire("access_urls", "access_urls", "access_urls")
_wire("manual_crawl_file", "manual_crawl_path", "manual_crawl", request="manual_crawl_file")
_wire("proxy_export_file", "proxy_export_path", "proxy_export", request="proxy_export_file")
_wire("state_profile", "state_profile", "state_profile")
_wire("auto_register_count", "auto_register_count", "auto_register_count")
_wire("toggles.headless", "headless", "headless")
_wire("toggles.auto_register", "auto_register", "auto_register")
_wire("toggles.skip_registration", "skip_registration", "!include_registration")
_wire("toggles.open_report", "open_report", "open_report")
_wire("toggles.use_planner", "use_planner", "!no_planner")
_wire("toggles.interactive_plan", "interactive_plan", "interactive_plan")
_wire("toggles.enable_ai_analysis", "enable_ai_analysis", "!no_ai_analysis", cfg="ai_analysis")
_wire("toggles.enable_waf_detection", "enable_waf_detection", "!no_waf_detection", cfg="waf_detection")
_wire("toggles.enable_payload_learning", "enable_payload_learning", "!no_payload_learning",
      cfg="payload_learning")
_wire("toggles.community_payloads", "enable_community_payloads", "community_payloads",
      request="enable_community_payloads")
_wire("toggles.component_intel", "enable_component_intel", request="enable_component_intel")
_wire("toggles.tls_scan", "enable_tls_scan", request="enable_tls_scan")
_wire("toggles.enable_sitemap_crawl", "enable_sitemap_crawl", "!no_sitemap_crawl", cfg="sitemap_crawl")
for _name in ("spa_crawl", "auto_spa_crawl", "passive_observation", "ctf_mode",
              "allow_state_changing_probes", "sasori_crawl", "sasori_required"):
    _wire(f"toggles.{_name}", _name, "ctf" if _name == "ctf_mode" else _name)
_wire("toggles.interactive_crawl_review", "interactive_crawl_review")
_wire("toggles.tls_verify")
for _name in ("agent_jit_context", "agent_experience_memory", "agent_grounding_tools",
              "exploration_only_profile"):
    _wire(f"toggles.{_name}")
# 画面の項目だが、フォーム初期値に含めないもの。
_wire("concurrency", "concurrency", "concurrency", form=False)
_wire("max_payloads", "max_payloads", "max_payloads", form=False)
_wire("toggles.fast_mode", "fast_mode", "fast", form=False)
_wire("toggles.enable_llm_web_browsing", "enable_llm_web_browsing", "llm_web_browsing", form=False)
_wire("ctf_flag_pattern", "ctf_flag_pattern", "ctf_flag_format", form=False)
_wire("output_dir", "output_dir", "output", form=False)
_wire("payloads_file", "payloads_file", "payloads", form=False)
_wire("flows", "flows", "flows", form=False)
_wire("cookies", "cookies", "cookie", form=False)
_wire("low_priv_cookies", "low_priv_cookies", "low_priv_cookies", form=False)
_wire("accounts", "accounts", "accounts", form=False)
_wire("mfa_email_imap_password", cli="mfa_email_imap_password", form=False)
# 画面の項目がまだ無い engine の設定。
_wire("adaptive_payloads", "enable_adaptive_payloads", "!no_adaptive_payloads", request="", cfg="",
      form=False, default=True)
_wire("checkpoint", "enable_checkpoint", "!no_checkpoint", request="", cfg="", form=False, default=True)
_wire("relogin_on_expiry", "relogin_on_expiry", "!no_relogin", request="", cfg="", form=False, default=True)
_wire("sarif", "sarif", "!no_sarif", request="", cfg="", form=False, default=True)
for _name, _dest, _default in (
    ("logged_in_marker", "logged_in_marker", ""), ("har_path", "har", ""),
    ("api_spec_path", "api_spec", ""), ("previous_scan_dir", "previous_scan", None),
    ("resume_dir", "resume", ""), ("header_refresh_cmd", "header_refresh_cmd", ""),
):
    _wire(_name, _name, _dest, request="", cfg="", form=False, default=_default)
_wire("webhook_url", "webhook_url", "notify_webhook", request="", cfg="notify_webhook", form=False, default="")
_wire("notify_min_severity", "notify_min_severity", "notify_severity", request="", cfg="notify_severity",
      form=False, default="high")
_wire("header_refresh_interval", "header_refresh_interval", "header_refresh_interval", cfg="",
      form=False, default=0.0)
_wire("learning_file", "learning_file", "learning_file", form=False, default="")
_wire("llm_concurrency", "llm_concurrency", "llm_concurrency", form=False, default=0)
for _name in ("llm_connections", "role_connections", "llm_fallback"):
    _wire(_name, _name, request="", form=False)
_wire("sasori_dir", "sasori_dir", request="", form=False, default="")

# ── 値の解決 ──
# 要求で省略したときの値が、内蔵の既定値と違うもの（互換のため固定）。
_API_OMITTED = {
    "llm": "none", "toggles.headless": True, "mfa_type": None, "payloads_file": None,
    "learning_file": None, "output_dir": None, "allowed_hours": None, "forbidden_hours": None,
    "exclude_fields": [], "exclude_urls": [], "target_urls": [], "access_urls": [],
}
# 要求で省略したとき、設定ファイルの値を使うもの。
_API_FROM_YAML = frozenset({
    "report_lang", "llm_send_policy", "allow_external_llm", "allowed_llm_endpoints", "state_profile",
    "header_scope_enforce", "llm_concurrency", "toggles.auto_spa_crawl", "toggles.passive_observation",
    "toggles.sasori_crawl", "toggles.sasori_required", "toggles.allow_state_changing_probes",
})
# 要求の値を変換せずに渡すもの。mfa_type は "" が「画面で無効を選んだ」で、省略(None)だけ env に任せる。
_API_AS_SENT = frozenset({
    "report_lang", "llm_send_policy", "allowed_llm_endpoints", "state_profile", "header_scope_enforce",
    "mfa_type",
})
_API_BOOL_OR_NONE = frozenset({"toggles.component_intel", "toggles.tls_scan"})
# 要求の値を使わず、設定ファイルだけから決めるもの（オペレーター専用）。
_API_YAML_ONLY = frozenset({"llm_connections", "role_connections", "llm_fallback", "sasori_dir"})
# serve の呼び出し側が検証・合成して渡す engine の引数。
API_COMPUTED = frozenset({
    "allow_external_llm", "auto_register_count", "checks", "concurrency", "depth", "headers",
    "header_refresh_interval", "llm_concurrency", "llm_max_retries", "llm_stream_timeout_seconds",
    "llm_timeout_seconds", "max_forms", "max_payloads", "mfa_totp_digits", "mfa_totp_period",
    "navigation_retries", "open_report", "openai_base_url", "popup_header_intercept",
    "proxy_export_path", "request_delay", "timeout",
})
# CLI は引数を持たず、設定ファイルの値だけを渡すもの。
_CLI_FROM_YAML = frozenset({
    "llm_connections", "role_connections", "llm_fallback", "sasori_dir", "llm_max_retries",
    "header_scope_enforce",
})
# CLI の内蔵の既定値が、画面の宣言と違うもの。
_CLI_DEFAULT = {
    "allowed_hours": None, "forbidden_hours": None, "output_dir": None, "payloads_file": None,
    "mfa_totp_digits": 0, "mfa_totp_period": 0,
}
# CLI で空文字を指定しても内蔵の欄名を使うもの。
_CLI_EMPTY_IS_DEFAULT = frozenset({"login_user_field", "login_pass_field"})
_FORM_JOIN = {"exclude_fields": ", ", "exclude_urls": "\n", "target_urls": "\n", "access_urls": "\n"}
_FORM_NONE_IS_DEFAULT = frozenset({"checks", "allowed_hours", "forbidden_hours"})
_MISSING = object()


def resolve(layers, default) -> tuple[Any, str]:
    """強い順に並べた (出所, 値の辞書, キー) から、最初に指定のある値と出所を返す。"""
    for source, values, key in layers:
        if key and key in values:
            return values[key], source
    return default, "default"


def form_defaults(cfg: Mapping) -> dict:
    """設定ファイルの値から serve のフォーム初期値を作る。"""
    values: dict = {}
    toggles: dict = {}
    for key, wire in WIRING.items():
        if not wire.form:
            continue
        value = cfg.get(wire.cfg, _BUILTIN[key]) if wire.cfg else _BUILTIN[key]
        if key in _FORM_JOIN and isinstance(value, (list, tuple, type(None))):
            value = _FORM_JOIN[key].join(value or [])
        elif key in _FORM_NONE_IS_DEFAULT and value is None:
            value = _BUILTIN[key]
        group, dot, leaf = key.partition(".")
        (toggles if dot else values)[leaf if dot else group] = deepcopy(value)
    return {**values, "toggles": toggles}


def request_keys() -> set[str]:
    """宣言を通じて serve の要求から読むキー。"""
    return {wire.request for wire in WIRING.values() if wire.request and wire.engine not in API_COMPUTED}


def engine_args_from_request(request: Mapping, cfg: Mapping) -> dict:
    """serve の 1 要求ぶんの engine 引数（API_COMPUTED を除く）。"""
    args: dict = {}
    for key, wire in WIRING.items():
        if not wire.engine or wire.engine in API_COMPUTED:
            continue
        if key in _API_YAML_ONLY:
            args[wire.engine] = cfg.get(wire.cfg, _BUILTIN[key])
            continue
        if not wire.request:
            continue
        default = _API_OMITTED.get(key, _BUILTIN[key])
        layers = [("request", request, wire.request)]
        if key in _API_FROM_YAML:
            layers.append(("yaml", cfg, wire.cfg))
        value, _source = resolve(layers, default)
        if key in _API_BOOL_OR_NONE:
            # 省略は None のまま渡し、checks にあれば有効にする engine の推論に任せる。
            value = request.get(wire.request)
            value = None if value is None else bool(value)
        elif key not in _API_AS_SENT:
            value = bool(value) if isinstance(_BUILTIN[key], bool) else value or default
        args[wire.engine] = deepcopy(value) if value is default else value
    return args


def engine_args_from_args(args: Any, cfg: Mapping) -> dict:
    """CLI ``scan`` の engine 引数（呼び出し側が組み立てる値は後から上書きする）。"""
    result: dict = {}
    for key, wire in WIRING.items():
        if not wire.engine:
            continue
        builtin = _CLI_DEFAULT.get(key, _BUILTIN[key])
        if not wire.cli:
            if key in _CLI_FROM_YAML:
                result[wire.engine] = cfg.get(wire.cfg, builtin)
            continue
        negated = wire.cli.startswith("!")
        value = getattr(args, wire.cli.lstrip("!"), _MISSING)
        if value is _MISSING:
            value = builtin if negated or not wire.cfg else cfg.get(wire.cfg, builtin)
        elif negated:
            value = not value
        elif (builtin is not None and not value
              and (not builtin or key in _CLI_EMPTY_IS_DEFAULT)):
            value = deepcopy(builtin)
        result[wire.engine] = value
    return result


def _envelope(kind: str) -> dict:
    return {"schema_version": SCHEMA_VERSION, "manifest_kind": kind,
            "declaration_only": True, "execution_coverage_claimed": False}


def build_settings_schema() -> dict:
    """個別 config や環境変数を読まず宣言から生成する。"""
    return {**_envelope("settings_schema"), "modes": list(ALL_MODES),
            "profiles": deepcopy(PROFILES),
            "fields": deepcopy(list(FIELDS))}


def validate_settings_schema(schema: Any, *, expected_schema_version=SCHEMA_VERSION) -> list[str]:
    """未知版・欠落・宣言の改変を拒否し、入力値はエラーへ反射しない。"""
    if not isinstance(schema, dict):
        return ["Schema must be an object"]
    if "schema_version" not in schema:
        return ["Missing schema_version"]
    if schema["schema_version"] != expected_schema_version:
        return ["Schema version mismatch"]
    # Python の等値比較では False == 0 になるため、JSON の型も照合する。
    try:
        valid = json.dumps(schema, sort_keys=True, allow_nan=False) == json.dumps(
            build_settings_schema(), sort_keys=True, allow_nan=False)
    except (TypeError, ValueError):
        valid = False
    return [] if valid else ["Missing or invalid settings declarations"]


def validate_ui_exposure(fields) -> list[str]:
    """Unexposed declarations must explain why the UI omits them."""
    return [field.get("key", "<unknown>") for field in fields
            if field.get("metadata", {}).get("ui_exposed") is False
            and not field.get("metadata", {}).get("ui_exposure_reason", "").strip()]


def _valid(value: Any, field: dict) -> bool:
    kind = field["type"]
    types = {"boolean": (bool,), "integer": (int,), "number": (int, float),
             "string": (str,), "array": (list,), "object": (dict,)}
    if type(value) not in types[kind]:
        return False
    constraints = field["constraints"]
    if "enum" in constraints and value not in constraints["enum"]:
        return False
    if kind in ("integer", "number"):
        if isinstance(value, float) and not math.isfinite(value):
            return False
        if "minimum" in constraints and value < constraints["minimum"]:
            return False
        if "exclusiveMinimum" in constraints and value <= constraints["exclusiveMinimum"]:
            return False
    if field["key"] == "checks":
        from wscan.scanners import SCANNERS
        return all(isinstance(v, str) and v in SCANNERS for v in value)
    return True


def build_effective_config(defaults: Mapping | None = None, *, mode="normal", profile=None) -> dict:
    """フォーム初期値→profile の宣言解決。起動引数・環境変数の最終値ではない。"""
    if mode not in ALL_MODES:
        raise ValueError("Unknown mode")
    if profile is not None and profile not in PROFILES:
        raise ValueError("Unknown profile")
    if mode == "agent" and profile is not None:
        raise ValueError("Scan profile is unavailable in agent mode")
    source = defaults if isinstance(defaults, Mapping) else {}
    values, redacted, invalid = {}, [], []
    for field in FIELDS:
        if mode not in field["applicable_modes"]:
            continue
        key = field["key"]
        if field["redacted"]:
            values[key] = None
            redacted.append(key)
            continue
        section, dot, leaf = key.partition(".")
        parent = source.get(section, {}) if dot else source
        value = parent.get(leaf if dot else key, field["default"]) if isinstance(parent, Mapping) else field["default"]
        if not _valid(value, field):
            invalid.append(key)
            value = field["default"]
        values[key] = deepcopy(value)
    diff = {}
    if profile is not None:
        for key, value in PROFILES[profile]["overrides"].items():
            if key in values and key not in redacted and values[key] != value:
                diff[key] = {"before": deepcopy(values[key]), "after": deepcopy(value)}
                values[key] = deepcopy(value)
    return {**_envelope("effective_config"), "mode": mode,
            "profile": profile, "values": values, "diff": diff,
            "redacted_keys": redacted, "invalid_keys": invalid,
            "resolution_scope": "serve_form_defaults_then_scan_profile"}


def preview_workspace_migration(
    raw_config: Mapping | None,
    *,
    original_source_ref: str = "",
) -> dict:
    """旧 Normal/Agent/Hybrid 設定を破壊せず共通ワークスペース移行をプレビューする。"""
    from wscan.workspace_model import preview_legacy_migration
    return preview_legacy_migration(raw_config, original_source_ref=original_source_ref)
