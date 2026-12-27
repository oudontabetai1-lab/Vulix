"""文書の優先順位の表を、実際の入口の動作から作って照合する。

設定ファイルの値をすべて変え、CLI・/app の開始・URL だけの API 要求が engine へ渡す引数を比べる。
表を作り直すときは UPDATE_SNAPSHOT=1 を付けて実行する。
"""
import asyncio
import os
import sys
from pathlib import Path

import yaml

import main
from tests.test_scan_engine_arguments import (
    NOT_PASSED, PATHS, TARGET, _isolate, _plain, _post_scan, _serve, _start_from_app,
)
from tests.ui_harness import require_browser
from wscan.settings_schema import SOURCES, WIRING

DOC = Path(__file__).parent.parent / "docs" / "ui_architecture_ja.md"
BEGIN, END = "<!-- precedence:begin -->", "<!-- precedence:end -->"
# engine が自分で設定ファイルを読むもの。渡さない(None)なら設定ファイルの値になる。
_ENGINE_READS = frozenset({
    "toggles.payload_evolution", "toggles.payload_mutation", "toggles.token_lifecycle_manager",
    "toggles.component_intel", "toggles.tls_scan",
})
# この試験の環境では自動表示が常に無効で比べられないもの（文書の本文で説明する）。
_NOT_COMPARABLE = frozenset({"toggles.open_report"})


def _altered_values(tmp_path):
    """同梱の設定と違う値。設定ファイルのパス → 値。"""
    def file(name, text="{}"):
        path = tmp_path / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    values = {
        "scan.checks": ["xss"], "scan.depth": 5, "scan.max_forms": 7, "scan.timeout": 11,
        "scan.request_delay": 2.5, "scan.navigation_retries": 4, "scan.state_profile": "read-only",
        "scan.exclude_fields": ["zz_field"], "scan.exclude_urls": ["/zz"],
        "scan.target_urls": [TARGET + "zz-target"], "scan.access_urls": [TARGET + "zz-access"],
        "scan.manual_crawl_file": file("crawl.json"), "scan.proxy_export_file": file("export.har"),
        "scan.allow_state_changing_probes": True,
        "browser.headless": True, "browser.proxy": "http://127.0.0.1:1",
        "browser.tls_client_cert": file("cert.pem"), "browser.tls_client_key": file("key.pem"),
        "browser.tls_client_pfx": file("client.pfx"), "browser.tls_client_cert_password": "dummy-pfx",
        "browser.tls_ca_cert": file("ca.pem"), "browser.tls_verify": True,
        "browser.header_scope_enforce": False, "browser.popup_header_intercept": True,
        "browser.sasori_required": True,
        "llm.provider": "openai_compatible", "llm.timeout_seconds": 41, "llm.stream_timeout_seconds": 91,
        "llm.max_retries": 5, "llm.concurrency": 3, "llm.ollama_model": "zz-ollama",
        "llm.ollama_url": "http://127.0.0.1:2", "llm.openai_model": "zz-openai",
        "llm.openai_base_url": "http://127.0.0.1:3/v1", "llm.gemini_model": "zz-gemini",
        "llm.claude_model": "zz-claude", "llm.send_policy": "external_explicit",
        "llm.allow_external_llm": True, "llm.allowed_endpoints": ["http://127.0.0.1:4"],
        "llm.models": {"planner": "zz-planner"},
        "planner.enabled": False, "planner.interactive": True,
        "auth.login_url": TARGET + "login", "auth.login_user_field": "zz_user",
        "auth.login_pass_field": "zz_pass", "auth.login_success_indicator": "zz-ok",
        "auth.auth_user": "dummy-user", "auth.auth_pass": "dummy-pass",
        "auth.bearer_token": "dummy-bearer", "auth.headers_text": "X-Dummy: 1",
        "auth.mfa_type": "totp", "auth.mfa_field": "zz_code", "auth.mfa_selector": "#zz",
        "auth.mfa_email_account": "zz-account", "auth.mfa_email_address": "dummy@example.invalid",
        "auth.mfa_email_imap_host": "127.0.0.1", "auth.mfa_email_imap_port": 993,
        "auth.mfa_email_imap_user": "dummy-imap", "auth.mfa_email_imap_password": "dummy-imap-pass",
        "auth.mfa_email_imap_ssl": False, "auth.mfa_totp_secret": "JBSWY3DPEHPK3PXP",
        "auth.mfa_totp_uri": "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
        "auth.mfa_totp_qr": file("qr.png"), "auth.mfa_totp_digits": 8, "auth.mfa_totp_period": 60,
        "auth.mfa_totp_algorithm": "SHA256",
        "features.ai_analysis": False, "features.waf_detection": False,
        "features.payload_learning": False, "features.payload_evolution": False,
        "features.payload_mutation": False, "features.token_lifecycle_manager": True,
        "features.community_payloads": False, "features.sitemap_crawl": False,
        "features.skip_registration": False, "features.open_report": False,
        "features.spa_crawl": True, "features.auto_spa_crawl": False,
        "features.interactive_crawl_review": True, "features.passive_observation": True,
        "features.component_intel": True, "features.tls_scan": True, "features.sasori_crawl": True,
        "accounts.auto_register": True, "accounts.auto_register_count": 3,
        "accounts.list": [{"username": "dummy-account", "password": "dummy-account-pass"}],
        "learning.file": file("learning.json"), "ctf.enabled": True, "ctf.flag_pattern": "ZZ[0-9]+",
        "notifications.webhook_url": "http://127.0.0.1:5/hook", "notifications.min_severity": "low",
        "output.language": "en", "output.dir": str(tmp_path / "reports"),
        "output.payloads_file": file("payloads.yaml"),
        "test_values": {"defaults": {"hint.email": "altered@example.invalid"}},
    }
    return values


def _rows():
    """表の行: engine へ渡り、設定ファイルにも書ける設定。"""
    for key, (paths, env_names, _cli) in SOURCES.items():
        wire = WIRING.get(key)
        in_imap = key.startswith("mfa_email_") and key != "mfa_email_account"
        if paths and wire and (wire.engine or in_imap) and not key.startswith("llm_") \
                and key not in ("role_connections", "sasori_dir") and key not in _NOT_COMPARABLE:
            yield key, wire, paths[0], env_names, in_imap


def _run_entries(tmp_path, monkeypatch, config_file):
    captured = _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(main, "_CFG", main._load_config(config_file))

    async def scenario():
        from playwright.async_api import async_playwright

        monkeypatch.setattr(sys, "argv", ["main.py", "scan", TARGET, "--no-monitor"])
        await main.run_scan(main.parse_args())
        async with _serve(monkeypatch) as client, async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            await _start_from_app(await browser.new_page(), client, captured)
            await browser.close()
            await _post_scan(client, captured)

    asyncio.run(scenario())
    return [_plain(kwargs, tmp_path) for kwargs in captured[:3]]


def test_precedence_table_matches_the_three_entry_points(tmp_path, monkeypatch):
    require_browser()
    shipped = yaml.safe_load(main._CONFIG_PATH.read_text(encoding="utf-8"))
    base_file, altered_file = tmp_path / "base.yaml", tmp_path / "altered.yaml"
    base_file.write_text(yaml.safe_dump(shipped), encoding="utf-8")
    values = _altered_values(tmp_path)
    altered = yaml.safe_load(base_file.read_text(encoding="utf-8"))
    for path, value in values.items():
        if "." in path:
            section, name = path.split(".", 1)
            altered.setdefault(section, {})[name] = value
        else:
            altered[path] = value
    altered_file.write_text(yaml.safe_dump(altered), encoding="utf-8")

    before = _run_entries(tmp_path, monkeypatch, base_file)
    after = _run_entries(tmp_path, monkeypatch, altered_file)

    lines = ["| 設定 | 設定ファイル | 環境変数 | CLI で省略 | `/app` でそのまま開始 | API で url だけ |",
             "|---|---|---|---|---|---|"]
    for key, wire, path, env_names, in_imap in _rows():
        assert path in values, f"add an altered value for {path}"
        cells = []
        for index, _entry in enumerate(PATHS):
            def arg(run):
                if in_imap:
                    return (run[index].get("mfa_email_imap") or {}).get(key.removeprefix("mfa_email_").removeprefix("imap_"))
                return run[index].get(wire.engine, NOT_PASSED)
            reads = key in _ENGINE_READS and arg(after) in (NOT_PASSED, None)
            cells.append("設定ファイル" if reads or arg(before) != arg(after) else "内蔵")
        env = " ".join(f"`{name}`" for name in env_names) or "-"
        lines.append(f"| `{key}` | `{path}` | {env} | {' | '.join(cells)} |")

    text = DOC.read_text(encoding="utf-8")
    head, rest = text.split(BEGIN)
    documented, tail = rest.split(END)
    table = "\n" + "\n".join(lines) + "\n"
    if os.environ.get("UPDATE_SNAPSHOT"):
        DOC.write_text(head + BEGIN + table + END + tail, encoding="utf-8")
        return
    assert documented == table, "run with UPDATE_SNAPSHOT=1 and review the table"
