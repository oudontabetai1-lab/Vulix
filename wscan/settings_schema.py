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
    _field('har_path', 'HAR ファイル', '', redacted=True),
    _field('api_spec_path', 'API 仕様ファイル (OpenAPI/Postman)', '', redacted=True),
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
    _field("toggles.adaptive_payloads", "適応ペイロード（LLM）", True),
    _field("toggles.payload_evolution", "文脈適応ペイロード", True),
    _field("toggles.payload_mutation", "ペイロード変異", True),
    _field("toggles.token_lifecycle_manager", "フォームトークンの追随", False),
    _field("toggles.checkpoint", "途中保存（再開用）", True),
    _field("toggles.relogin_on_expiry", "セッション失効時の再ログイン", True),
    _field("toggles.sarif", "SARIF 出力", True),
    _field("logged_in_marker", "ログイン中を示す文字列", "", redacted=True),
    _field("ollama_url", "Ollama URL", "http://localhost:11434", redacted=True),
    _field("learning_file", "学習データのファイル", "", redacted=True),
    _field("storage_state", "ブラウザ状態ファイル", "", modes=("agent", "hybrid"), redacted=True),
    _field("test_values", "正常入力値", {}, redacted=True, modes=("scan", "hybrid")),
    _field("test_value_profile", "正常入力値プロファイル", "", redacted=True, modes=("scan", "hybrid")),
    _field("test_value", "正常入力値の個別指定", [], redacted=True, modes=("scan", "hybrid")),
)

# Metadata extends the existing form declarations while preserving their legacy shape.
for _value_field in FIELDS:
    if _value_field["key"] in {"test_values", "test_value_profile", "test_value"}:
        _value_field.update(ui_exposed=False, ui_exposure_reason="正常入力値の編集画面は次の段階で提供予定")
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
    if not _decl["ui_exposed"]:
        _decl["metadata"]["ui_exposure_reason"] = _decl.get("ui_exposure_reason", "")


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
_wire("test_values", "test_values", form=False)
_wire("test_value_profile", "test_value_profile", "test_value_profile", form=False)
_wire("test_value", "test_value", "test_value", form=False)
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
_wire("ollama_url", "ollama_url", "ollama_url")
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
_wire("toggles.enable_llm_web_browsing", "enable_llm_web_browsing", form=False)  # CLI の引数は無い
_wire("ctf_flag_pattern", "ctf_flag_pattern", "ctf_flag_format")
_wire("output_dir", "output_dir", "output")
_wire("payloads_file", "payloads_file", "payloads")
_wire("flows", "flows", "flows", form=False)
_wire("cookies", "cookies", "cookie", form=False)
_wire("low_priv_cookies", "low_priv_cookies", "low_priv_cookies", form=False)
_wire("accounts", "accounts", "accounts", form=False)
_wire("mfa_email_imap_password", cli="mfa_email_imap_password", form=False)
for _name, _engine, _dest in (
    ("adaptive_payloads", "enable_adaptive_payloads", "!no_adaptive_payloads"),
    ("checkpoint", "enable_checkpoint", "!no_checkpoint"),
    ("relogin_on_expiry", "relogin_on_expiry", "!no_relogin"),
    ("sarif", "sarif", "!no_sarif"),
):
    _wire(f"toggles.{_name}", _engine, _dest, cfg="")
# CLI の引数が無いもの。初期値は設定ファイルの features.*。
for _name, _engine in (("payload_evolution", "enable_payload_evolution"),
                       ("payload_mutation", "enable_payload_mutation"),
                       ("token_lifecycle_manager", "token_lifecycle_manager")):
    _wire(f"toggles.{_name}", _engine)
_wire("logged_in_marker", "logged_in_marker", "logged_in_marker", cfg="")
_wire("har_path", "har_path", "har", cfg="")
_wire("api_spec_path", "api_spec_path", "api_spec", cfg="")
_wire("storage_state", cli="storage_state", cfg="")  # Agent / Hybrid の呼び出し側が直接読む
# 画面の項目を持たない engine の設定。
for _name, _dest, _default in (
    ("previous_scan_dir", "previous_scan", None),
    ("resume_dir", "resume", ""), ("header_refresh_cmd", "header_refresh_cmd", ""),
):
    _wire(_name, _name, _dest, request="", cfg="", form=False, default=_default)
_wire("webhook_url", "webhook_url", "notify_webhook", request="", cfg="notify_webhook", form=False, default="")
_wire("notify_min_severity", "notify_min_severity", "notify_severity", request="", cfg="notify_severity",
      form=False, default="high")
_wire("header_refresh_interval", "header_refresh_interval", "header_refresh_interval", cfg="",
      form=False, default=0.0)
_wire("learning_file", "learning_file", "learning_file")
_wire("llm_concurrency", "llm_concurrency", "llm_concurrency", form=False, default=0)
for _name in ("llm_budget_tokens", "llm_budget_cost_usd"):
    _wire(_name, _name, _name, cfg="", form=False)
_wire("llm_budget_yaml", "llm_budget_yaml", request="", cfg="llm_budget", form=False)
_wire("llm_connection", "llm_connection", "", request="llm_connection", cfg="", form=False, default="")
for _name in ("llm_connections", "role_connections", "llm_fallback"):
    _wire(_name, _name, request="", form=False)
_wire("sasori_dir", "sasori_dir", request="", form=False, default="")
# ── 設定ごとの入口 ──
# 1 行 = 設定名 | 設定ファイルのパス | 環境変数 | WIRING の dest 以外の CLI 引数。複数は空白区切り、
# パス末尾の .* は配下すべて。scripts/check_settings_parity.py が実際の入口と照合する。
_SOURCE_TABLE = """
url | | | url
checks | scan.checks features.dom_xss | | all_checks dom_xss
depth | scan.depth | |
max_forms | scan.max_forms | |
timeout | scan.timeout | |
request_delay | scan.request_delay | |
navigation_retries | scan.navigation_retries | |
exclude_fields | scan.exclude_fields | | exclude_file
exclude_urls | scan.exclude_urls | |
target_urls | scan.target_urls | | target_urls_file
access_urls | scan.access_urls | | access_urls_file
manual_crawl_file | scan.manual_crawl_file | |
proxy_export_file | scan.proxy_export_file scan.proxy_export | |
state_profile | scan.state_profile | |
toggles.allow_state_changing_probes | scan.allow_state_changing_probes | |
toggles.headless | browser.headless | | no_headless
proxy | browser.proxy | |
tls_client_cert | browser.tls_client_cert | |
tls_client_key | browser.tls_client_key | |
tls_client_pfx | browser.tls_client_pfx | |
tls_client_cert_password | browser.tls_client_cert_password | |
tls_ca_cert | browser.tls_ca_cert | |
tls_verify | browser.tls_verify | |
header_scope_enforce | browser.header_scope_enforce | WSCAN_HEADER_SCOPE_ENFORCE |
popup_header_intercept | browser.popup_header_intercept | WSCAN_POPUP_HEADER_INTERCEPT |
toggles.sasori_required | browser.sasori_required | |
sasori_dir | browser.sasori_dir | WSCAN_SASORI_DIR |
llm | llm.provider | |
llm_concurrency | llm.concurrency | |
llm_budget_tokens | | WSCAN_LLM_BUDGET_TOKENS |
llm_budget_cost_usd | | WSCAN_LLM_BUDGET_COST_USD |
llm_budget_yaml | llm.budget | |
llm_timeout_seconds | llm.timeout_seconds | |
llm_stream_timeout_seconds | llm.stream_timeout_seconds | |
llm_max_retries | llm.max_retries | |
ollama_model | llm.ollama_model | |
ollama_url | llm.ollama_url | | ollama_url
openai_model | llm.openai_model | |
openai_base_url | llm.openai_base_url | WSCAN_LLM_BASE_URL OPENAI_BASE_URL |
gemini_model | llm.gemini_model | |
claude_model | llm.claude_model | |
llm_send_policy | llm.send_policy | WSCAN_LLM_SEND_POLICY |
allow_external_llm | llm.allow_external_llm | |
allowed_llm_endpoints | llm.allowed_endpoints | |
role_models | llm.models | | planner_model payload_model adaptive_model triage_model report_model
llm_connections | llm.connections | |
role_connections | llm.role_connections | |
llm_fallback | llm.fallback_connections llm.role_fallbacks llm.on_llm_exhausted | |
llm_runtime | llm.runtime.* | |
llm_env_model | | WSCAN_LLM_MODEL |
llm_api_keys | | ANTHROPIC_API_KEY GEMINI_API_KEY OPENAI_API_KEY WSCAN_LLM_API_KEY |
monitor_enabled | monitor.enabled | | no_monitor
port | monitor.port | | port
host | monitor.host | WSCAN_HOST | host
auth_token | monitor.auth_token | WSCAN_AUTH_TOKEN | auth_token
insecure | | | insecure
open_browser | | | open_browser
retention_days | monitor.retention_days | WSCAN_RETENTION_DAYS |
retention_max_scans | monitor.retention_max_scans | WSCAN_RETENTION_MAX_SCANS |
retention_max_bytes | monitor.retention_max_bytes | WSCAN_RETENTION_MAX_BYTES |
ws_queue_limit | monitor.ws_queue_limit | WSCAN_WS_QUEUE_LIMIT |
event_history_limit | monitor.event_history_limit | WSCAN_EVENT_HISTORY_LIMIT |
ws_send_timeout_seconds | monitor.ws_send_timeout_seconds | |
allowed_target_hosts | monitor.allowed_target_hosts | WSCAN_ALLOWED_HOSTS |
denied_target_hosts | monitor.denied_target_hosts | WSCAN_DENIED_HOSTS |
scan_timeout_minutes | monitor.scan_timeout_minutes | WSCAN_SCAN_TIMEOUT_MIN |
trust_proxy | monitor.trust_proxy | WSCAN_TRUST_PROXY |
allowed_ws_origins | monitor.allowed_ws_origins | WSCAN_ALLOWED_WS_ORIGINS |
toggles.use_planner | planner.enabled | |
toggles.interactive_plan | planner.interactive | |
login_url | auth.login_url | |
login_user_field | auth.login_user_field | |
login_pass_field | auth.login_pass_field | |
login_success_indicator | auth.login_success_indicator | |
auth_user | auth.auth_user | |
auth_pass | auth.auth_pass | |
bearer | auth.bearer_token | WSCAN_BEARER |
headers | auth.headers_text | | header_file
cookies | | | cookie_file
low_priv_cookies | | | low_priv_cookie_file
mfa_type | auth.mfa_type | WSCAN_MFA_TYPE |
mfa_field | auth.mfa_field | WSCAN_MFA_FIELD |
mfa_selector | auth.mfa_selector | WSCAN_MFA_SELECTOR |
mfa_email_account | auth.mfa_email_account | WSCAN_MFA_EMAIL_ACCOUNT |
mfa_email_address | auth.mfa_email_address | WSCAN_MFA_EMAIL_ADDRESS |
mfa_email_imap_host | auth.mfa_email_imap_host | WSCAN_MFA_EMAIL_IMAP_HOST |
mfa_email_imap_port | auth.mfa_email_imap_port | WSCAN_MFA_EMAIL_IMAP_PORT |
mfa_email_imap_user | auth.mfa_email_imap_user | WSCAN_MFA_EMAIL_USER |
mfa_email_imap_password | auth.mfa_email_imap_password | WSCAN_MFA_EMAIL_IMAP_PASSWORD WSCAN_MFA_EMAIL_PASSWORD |
mfa_email_imap_ssl | auth.mfa_email_imap_ssl | WSCAN_MFA_EMAIL_IMAP_SSL |
mfa_totp_uri | auth.mfa_totp_uri | WSCAN_MFA_TOTP_URI |
mfa_totp_secret | auth.mfa_totp_secret | WSCAN_MFA_TOTP_SECRET WSCAN_TOTP_SECRET | totp_secret
mfa_totp_qr | auth.mfa_totp_qr | WSCAN_MFA_TOTP_QR |
mfa_totp_digits | auth.mfa_totp_digits | WSCAN_MFA_TOTP_DIGITS |
mfa_totp_period | auth.mfa_totp_period | WSCAN_MFA_TOTP_PERIOD |
mfa_totp_algorithm | auth.mfa_totp_algorithm | WSCAN_MFA_TOTP_ALGORITHM |
mfa_code_length | | WSCAN_MFA_CODE_LENGTH |
mfa_code_regex | | WSCAN_MFA_CODE_REGEX |
mfa_email_timeout | | WSCAN_MFA_EMAIL_TIMEOUT |
mfa_email_interval | | WSCAN_MFA_EMAIL_INTERVAL |
mfa_email_page_size | | WSCAN_MFA_EMAIL_PAGE_SIZE |
mfa_totp_command | | WSCAN_MFA_TOTP_COMMAND |
mfa_totp_args | | WSCAN_MFA_TOTP_ARGS |
mfa_totp_tool | | WSCAN_MFA_TOTP_TOOL |
mfa_totp_label | | WSCAN_MFA_TOTP_LABEL |
mfa_totp_label_arg | | WSCAN_MFA_TOTP_LABEL_ARG |
mfa_email_command | | WSCAN_MFA_EMAIL_COMMAND |
mfa_email_args | | WSCAN_MFA_EMAIL_ARGS |
mfa_email_server_env | | WSCAN_MFA_EMAIL_SERVER_ENV |
mfa_email_list_tool | | WSCAN_MFA_EMAIL_LIST_TOOL |
mfa_email_content_tool | | WSCAN_MFA_EMAIL_CONTENT_TOOL |
mfa_email_list_args | | WSCAN_MFA_EMAIL_LIST_ARGS |
mfa_email_content_args | | WSCAN_MFA_EMAIL_CONTENT_ARGS |
oob_domain | | WSCAN_OOB_DOMAIN |
oob_host | | WSCAN_OOB_HOST |
oob_mailbox | | WSCAN_OOB_MAILBOX |
oob_password | | WSCAN_OOB_PASSWORD |
oob_port | | WSCAN_OOB_PORT |
oob_protocol | | WSCAN_OOB_PROTOCOL |
oob_use_ssl | | WSCAN_OOB_SSL |
oob_username | | WSCAN_OOB_USERNAME |
assessment_memory | assessment_memory.* | |
toggles.enable_ai_analysis | features.ai_analysis | |
toggles.enable_waf_detection | features.waf_detection | |
toggles.enable_payload_learning | features.payload_learning | |
toggles.payload_evolution | features.payload_evolution | |
toggles.payload_mutation | features.payload_mutation | |
toggles.token_lifecycle_manager | features.token_lifecycle_manager | |
toggles.community_payloads | features.community_payloads | |
toggles.enable_sitemap_crawl | features.sitemap_crawl | |
cvss_scores | features.cvss_scores | |
toggles.skip_registration | features.skip_registration | |
toggles.open_report | features.open_report | | no_open_report
auto_config | features.auto_config | | auto_config description
toggles.spa_crawl | features.spa_crawl | |
toggles.auto_spa_crawl | features.auto_spa_crawl | |
toggles.interactive_crawl_review | features.interactive_crawl_review | |
toggles.passive_observation | features.passive_observation | |
toggles.component_intel | features.component_intel | |
toggles.tls_scan | features.tls_scan | |
toggles.agent_jit_context | features.agent_jit_context | | agent_jit_context
toggles.agent_experience_memory | features.agent_experience_memory | | agent_experience_memory
toggles.agent_grounding_tools | features.agent_grounding_tools | | agent_grounding_tools
toggles.exploration_only_profile | features.exploration_only_profile | | exploration_only_profile
toggles.sasori_crawl | features.sasori_crawl | |
toggles.auto_register | accounts.auto_register | |
auto_register_count | accounts.auto_register_count | |
accounts | accounts.list | | accounts_file
learning_file | learning.file | |
toggles.ctf_mode | ctf.enabled | |
ctf_flag_pattern | ctf.flag_pattern | |
webhook_url | notifications.webhook_url | |
notify_min_severity | notifications.min_severity | |
component_intel.eol_base_url | component_intel.eol_base_url | |
component_intel.osv_base_url | component_intel.osv_base_url | |
component_intel.nvd_base_url | component_intel.nvd_base_url | |
component_intel.nvd_enabled | component_intel.nvd_enabled | |
component_intel.timeout | component_intel.timeout | |
nvd_api_key | | WSCAN_NVD_API_KEY |
laya | | WSCAN_LAYA |
report_lang | output.language | |
output_dir | output.dir | |
payloads_file | output.payloads_file | |
agent_vision | agent_vision | | agent_vision
agent_runtime_profile | agent_runtime_profile | | agent_runtime_profile
execution_profile | | | execution_profile
agent_max_steps | | | max_steps
agent_model | | | model
storage_state | | | storage_state
workspace | workspace.* | |
preflight | | | preflight preflight_only
state_dir | | WSCAN_STATE_DIR |
field_budget | | WSCAN_FIELD_BUDGET |
profile_output | | WSCAN_PROFILE |
"""
SOURCES: dict[str, tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = {}
for _line in _SOURCE_TABLE.strip().splitlines():
    _key, _yaml, _env, _cli = (part.strip() for part in _line.split("|"))
    SOURCES[_key] = (tuple(_yaml.split()), tuple(_env.split()), tuple(_cli.split()))
SOURCES.update(test_values=(("test_values",), (), ()),
               test_value_profile=((), (), ("test_value_profile",)),
               test_value=((), (), ("test_value",)))

# Settings ページのカードで編集する設定（検査フォームの項目ではない）。
SETTINGS_PAGE = frozenset({
    "webhook_url", "notify_min_severity", "retention_days", "retention_max_scans", "retention_max_bytes",
    "ws_queue_limit", "event_history_limit", "oob_domain", "oob_host", "oob_mailbox", "oob_password",
    "oob_port", "oob_protocol", "oob_use_ssl", "oob_username",
    # サーバー設定のカード（wscan/server_settings.py の宣言から描く）。
    "allowed_target_hosts", "denied_target_hosts", "allowed_ws_origins", "trust_proxy",
    "scan_timeout_minutes", "assessment_memory", "component_intel.eol_base_url",
    "component_intel.osv_base_url", "component_intel.nvd_base_url", "component_intel.nvd_enabled",
    "component_intel.timeout", "nvd_api_key", "mfa_code_length", "mfa_code_regex", "mfa_email_timeout",
    "mfa_email_interval", "mfa_email_page_size",
})
# 値の欄ではなく操作として画面にある設定（Setup の文章からの自動設定と、中断した検査の再開）。
OPERATION_SCREENS = frozenset({"auto_config", "resume_dir"})


def _not_on_screen(reason, names):
    return dict.fromkeys(names.split(), reason)


# 画面に置かない設定と、その理由。
NOT_ON_SCREEN: dict[str, str] = {
    **_not_on_screen("正常入力値の編集画面は次の段階で提供予定", "test_values test_value_profile test_value"),
    **_not_on_screen("配信の内部調整。設定ファイルで指定する", "ws_send_timeout_seconds"),
    **_not_on_screen("CLI の triage だけが使う。serve の検査は呼び出さない", "laya"),
    **_not_on_screen("環境変数で管理する資格情報であり、値や環境変数名を画面に保存しない",
                     "llm_env_model llm_api_keys"),
    **_not_on_screen("検査の接続・役割・予算は /app Settings の LLM 画面で管理する。CLI/YAML の直接指定は画面に複製しない",
                     "llm_connection llm_connections role_connections llm_fallback llm_budget_tokens llm_budget_cost_usd"),
    **_not_on_screen("対話/助言 runtime の内部設定であり、検査画面からは変更しない",
                     "llm_runtime llm_concurrency llm_budget_yaml"),
    **_not_on_screen("対応する操作の画面で提供予定", "previous_scan_dir"),
    **_not_on_screen("起動時の設定。画面から変えると到達できなくなるか、公開範囲が変わる",
                     "host port auth_token insecure open_browser monitor_enabled"),
    **_not_on_screen("任意のコマンドや子プロセスの環境を指定できるため、運用者だけが設定する",
                     "header_refresh_cmd header_refresh_interval mfa_totp_command mfa_totp_args "
                     "mfa_email_command mfa_email_args mfa_email_server_env"),
    **_not_on_screen("外部 MCP の配線。運用者が起動前に決める",
                     "mfa_totp_tool mfa_totp_label mfa_totp_label_arg mfa_email_list_tool "
                     "mfa_email_content_tool mfa_email_list_args mfa_email_content_args"),
    **_not_on_screen("実行ファイルや保存先のパス。運用者が起動前に決める", "sasori_dir state_dir"),
    **_not_on_screen("開発・内部調整用", "field_budget profile_output"),
    **_not_on_screen("画面内で切り替える初期表示と内部の互換指定", "workspace"),
    **_not_on_screen("設定ファイルにあるが、どこからも読まれない", "cvss_scores"),
    **_not_on_screen("準備チェックは画面の操作として提供している", "preflight"),
}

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
    "ollama_url",
})
# 要求の値を変換せずに渡すもの。mfa_type は "" が「画面で無効を選んだ」で、省略(None)だけ env に任せる。
_API_AS_SENT = frozenset({
    "test_values", "test_value_profile", "test_value",
    "report_lang", "llm_send_policy", "allowed_llm_endpoints", "state_profile", "header_scope_enforce",
    "mfa_type", "llm_budget_tokens", "llm_budget_cost_usd",
})
_API_BOOL_OR_NONE = frozenset({"toggles.component_intel", "toggles.tls_scan"})
# 要求で指定したときだけ engine へ渡すもの（省略時は engine の既定のまま）。
_API_ONLY_IF_SENT = frozenset({
    "toggles.adaptive_payloads", "toggles.payload_evolution", "toggles.payload_mutation",
    "toggles.token_lifecycle_manager", "toggles.checkpoint", "toggles.relogin_on_expiry",
    "toggles.sarif", "logged_in_marker", "har_path", "api_spec_path",
    "llm_budget_tokens", "llm_budget_cost_usd",
})
# 要求の値を使わず、設定ファイルだけから決めるもの（オペレーター専用）。
_API_YAML_ONLY = frozenset({
    "llm_connections", "role_connections", "llm_fallback", "llm_budget_yaml", "sasori_dir"})
# serve の呼び出し側が検証・合成して渡す engine の引数。
API_COMPUTED = frozenset({
    "allow_external_llm", "auto_register_count", "checks", "concurrency", "depth", "headers",
    "header_refresh_interval", "llm_concurrency", "llm_connection", "llm_max_retries", "llm_stream_timeout_seconds",
    "llm_timeout_seconds", "max_forms", "max_payloads", "mfa_totp_digits", "mfa_totp_period",
    "navigation_retries", "open_report", "openai_base_url", "popup_header_intercept",
    "proxy_export_path", "request_delay", "timeout",
})
# CLI は引数を持たず、設定ファイルの値だけを渡すもの。
_CLI_FROM_YAML = frozenset({
    "llm_connections", "role_connections", "llm_fallback", "sasori_dir", "llm_max_retries",
    "header_scope_enforce", "toggles.enable_llm_web_browsing", "llm_budget_yaml",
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


def setting_sources(raw: Mapping, environ: Mapping) -> dict:
    """serve のフォーム初期値の出所（"yaml" / "env"。内蔵の既定値は含めない）。"""
    def configured(path):
        node = raw
        for part in path.split("."):
            node = node.get(part) if isinstance(node, Mapping) else None
        return node not in (None, "", [])

    found: dict = {}
    for key, wire in WIRING.items():
        paths, env_names, _cli = SOURCES.get(key, ((), (), ()))
        if wire.form and wire.cfg and any(configured(p) for p in paths):
            found[key] = "yaml"
        # 環境変数は、欄を空にしたときに使われる値（真偽値は画面の値が常に送られる）。
        elif not isinstance(_BUILTIN[key], bool) and any(environ.get(name) for name in env_names):
            found[key] = "env"
    return found


def request_keys() -> set[str]:
    """宣言を通じて serve の要求から読むキー。"""
    return {wire.request for wire in WIRING.values() if wire.request and wire.engine not in API_COMPUTED}


def merge_exclusions(request: Mapping, cfg: Mapping) -> dict:
    """設定ファイルの除外を要求の除外へ足す。

    設定ファイルの分は要求では外せない（省略・空の指定でも残る）。外すには設定ファイルを編集する。
    """
    merged = dict(request)
    for key in ("exclude_fields", "exclude_urls"):
        configured = list(cfg.get(key) or [])
        value = merged.get(key) or []
        if isinstance(value, str):
            value = [v.strip() for v in value.replace(",", "\n").splitlines() if v.strip()]
        elif not isinstance(value, (list, tuple)):
            value = []  # 型の違う指定で設定ファイルの除外が消えないようにする
        merged[key] = [*value, *(v for v in configured if v not in value)]
    return merged


def engine_args_from_request(request: Mapping, cfg: Mapping) -> dict:
    """serve の 1 要求ぶんの engine 引数（API_COMPUTED を除く）。"""
    args: dict = {}
    for key, wire in WIRING.items():
        if not wire.engine or wire.engine in API_COMPUTED:
            continue
        if key in _API_YAML_ONLY:
            args[wire.engine] = cfg.get(wire.cfg, _BUILTIN[key])
            continue
        if not wire.request or (key in _API_ONLY_IF_SENT and request.get(wire.request) is None):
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


# ── 危険な設定の確認 ──
# 画面・REST・WS・通知と保持の保存が共有する。サーバーの基準値より危険な側へ変える場合だけ返す。
_SEND_RANK = {"disabled": 0, "local_only": 1, "external_explicit": 2}


def _turned_on(new, old):
    return bool(new) and not old


def _turned_off(new, old):
    return not new and bool(old)


def _policy_widened(new, old):
    # 不明な値は engine が全送信を止めるので、一番狭い扱い。
    return _SEND_RANK.get(str(new).strip(), 0) > _SEND_RANK.get(str(old).strip(), 0)


def _endpoints_widened(new, old):
    from wscan import llm_privacy

    new, old = (llm_privacy.normalize_allowed_endpoints(v) for v in (new, old))
    if not old:  # 元が制限なしなら、指定は狭めるだけ
        return False
    return not new or any(not llm_privacy._endpoint_matches_allowlist(e, old) for e in new)


def _external_url_changed(new, old):
    from wscan import llm_privacy

    new, old = (str(v or "").strip().rstrip("/") for v in (new, old))
    return bool(new) and new != old and not llm_privacy.is_local_endpoint(new)


def _destination_changed(new, old):
    return bool(new) and new != old


def _reduced(new, old):
    return (new or 0) > 0 and ((old or 0) <= 0 or new < old)


def _scope_widened(new, old):
    from wscan.server_settings import hosts_outside

    return bool(old) and (not new or bool(hosts_outside(new, old)))


def _denial_removed(new, old):
    return bool({str(v).lower() for v in old or []} - {str(v).lower() for v in new or []})


def _origins_added(new, old):
    from wscan.server_settings import origins_outside

    return bool(origins_outside(new or [], old or []))


def _limit_loosened(new, old):
    return (old or 0) > 0 and ((new or 0) <= 0 or new > old)


def _budget_raised(new, old):
    """指定のある上限が、無くなるか大きくなる。"""
    return any((new or {}).get(key) is None or new[key] > value
               for key, value in (old or {}).items() if value is not None)


def _ops_added(new, old):
    return bool(set(new or ()) - set(old or ()))


def _intel_url_changed(new, old):
    from wscan.server_settings import SETTINGS

    builtin = {v.builtin for v in SETTINGS.values() if v.kind == "url"}
    # 内部の宛先も確認する（検査の対象を制限していても、ここで指定した先へは照会が出る）。
    return new not in builtin and str(new).rstrip("/") != str(old).rstrip("/")


# キー -> (基準値より危険な側へ変わるかの判定, 理由)。理由に設定値は入れない。
RISKY: dict[str, tuple] = {
    "allow_state_changing_probes": (_turned_on, "対象のデータを書き換える可能性がある検査を有効にします"),
    "auto_register": (_turned_on, "対象にアカウントを自動で作成します"),
    "skip_registration": (_turned_off, "登録フォームも検査し、対象にアカウントが作られる可能性があります"),
    "header_scope_enforce": (_turned_off, "認証ヘッダーが対象スコープの外へも送られます"),
    "tls_verify": (_turned_off, "TLS 証明書の検証を無効にします"),
    "allow_external_llm": (_turned_on, "対象から得た情報を外部の LLM へ送ることを許可します"),
    "llm_send_policy": (_policy_widened, "LLM の送信ポリシーを広げます"),
    "allowed_llm_endpoints": (_endpoints_widened, "LLM の許可送信先を広げます"),
    **{key: (_external_url_changed, "LLM の送信先を外部の URL に変えます")
       for key in ("openai_base_url", "ollama_url", "agent_ollama_url", "hybrid_ollama_url")},
    "webhook_url": (_destination_changed, "通知（検査対象と結果の要約）の送信先を変えます"),
    **{key: (_reduced, "保持の上限を減らします。超えた古い検査結果は削除されます")
       for key in ("retention_days", "retention_max_scans", "retention_max_bytes")},
    "allowed_target_hosts": (_scope_widened, "検査してよい対象ホストを広げます"),
    "denied_target_hosts": (_denial_removed, "検査を拒否する対象ホストを外します"),
    "allowed_ws_origins": (_origins_added, "この画面の操作を許す接続元を増やします"),
    "trust_proxy": (_turned_on, "X-Forwarded-For を信頼します。プロキシを置かずに有効にすると接続元を偽れます"),
    "scan_timeout_minutes": (_limit_loosened, "検査の時間制限を緩めます"),
    "assessment_memory": (_turned_on, "レビュー済みの情報を他の評価でも使える候補にします"),
    **{f"component_intel.{name}_base_url": (_intel_url_changed, "対象の製品とバージョンの照会先を変えます")
       for name in ("eol", "osv", "nvd")},
    "component_intel.nvd_enabled": (_turned_on, "対象の製品とバージョンを NVD へ照会します"),
    "llm_connection_destination": (_external_url_changed, "LLM 接続の送信先を外部の URL に追加・変更します"),
    "llm_connection_allow": (_ops_added, "LLM 接続で許可する操作を追加します"),
    "llm_connection_allow_private": (_turned_on, "プライベート IP やループバック宛ての LLM 接続を許可します"),
    "llm_connection_copy_secret": (_turned_on, "保存済みの API キーとヘッダを別の接続へ複製します"),
    "llm_connection_in_use": (_turned_on, "使用中の LLM 接続を削除または無効化します"),
    "llm_unreadable_cleanup": (_turned_on, "ID 不正・重複・破損形式の読めない LLM 設定を削除します"),
    "llm_external_fallback": (_ops_added, "外部の LLM 接続を切り替え先として追加します"),
    "llm_budget": (_budget_raised, "LLM の予算やレートの上限を解除または引き上げます"),
}


def missing_confirmations(requested: Mapping, baseline: Mapping, confirm: Any = ()) -> list[dict]:
    """確認が済んでいない危険な変更を [{key, reason}] で返す。

    *requested* は指定のある項目だけの実効値。*confirm* は確認済みのキー一覧（型が違えば無いとみなす）。
    """
    confirmed = {k for k in confirm if isinstance(k, str)} if isinstance(confirm, (list, tuple)) else set()
    return [
        {"key": key, "reason": reason}
        for key, (widened, reason) in RISKY.items()
        if key in requested and key not in confirmed and widened(requested[key], baseline.get(key))
    ]


# 検査の要求で指定できる危険な項目と、指定が無いときの基準値。
_SCAN_BASELINE = {
    "allow_state_changing_probes": False, "auto_register": False, "skip_registration": True,
    "header_scope_enforce": True, "tls_verify": False, "allow_external_llm": False,
    "llm_send_policy": "local_only", "allowed_llm_endpoints": [], "openai_base_url": "",
    "ollama_url": "http://localhost:11434",
}
_AGENT_URLS = ("agent_ollama_url", "hybrid_ollama_url")


def scan_risk_baseline(cfg: Mapping) -> dict:
    """設定ファイルを解決した値から、検査の要求の基準値を作る。"""
    from wscan import llm_endpoint

    base = {key: cfg.get(key, default) for key, default in _SCAN_BASELINE.items()}
    # 省略時に環境変数の URL を使うので、同じ URL の指定は変更ではない。
    base["openai_base_url"] = llm_endpoint.resolve_instance_base("openai_compatible", base["openai_base_url"])
    base.update(dict.fromkeys(_AGENT_URLS, base["ollama_url"]))
    return base


def scan_risk_values(request: Mapping) -> dict:
    """検査の要求が指定した危険な項目を、engine が実際に受け取る値にする（指定の無い項目は含めない）。"""
    from wscan import llm_privacy
    from wscan.engine import _coerce_header_scope_enforce, env_locked_settings

    given = {key: request.get(key) for key in (*_SCAN_BASELINE, *_AGENT_URLS)}
    values = {key: value for key, value in given.items() if value is not None}
    for key in ("allow_state_changing_probes", "auto_register", "skip_registration", "tls_verify"):
        if key in values:
            values[key] = bool(values[key])
    if "header_scope_enforce" in values:
        values["header_scope_enforce"] = _coerce_header_scope_enforce(values["header_scope_enforce"])
    if "allow_external_llm" in values:
        values["allow_external_llm"] = llm_privacy.strict_true(values["allow_external_llm"])
    # 互換の base URL は openai_compatible の検査でだけ使う。
    if request.get("llm") != "openai_compatible" and request.get("hybrid_llm") != "openai_compatible":
        values.pop("openai_base_url", None)
    # 環境変数で固定された項目は要求の値を使わないので、確認の対象ではない。
    return {k: v for k, v in values.items() if k not in env_locked_settings()}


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
