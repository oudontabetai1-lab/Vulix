"""Headless E2E tests for Setup LLM connection test and model discovery UI.

Verifies:
- Connection test status distinction (200 ok, 403 policy protection with guidance,
  400 missing_api_key, 502 upstream/unreachable)
- Double-click in-flight deduplication (only 1 request sent)
- Model discovery -> search filter -> selection + manual entry always preserved
- Memory-only (provider, base_url) cache isolation and candidate invalidation on change
- Non-destructive missing-model warning (never overwrites configured model)
- Unsupported providers (claude/gemini/none) disable discovery with visible reason
- Request payloads contain no API key fields/values; localStorage stores no models/keys
- i18n (ja/en), aria-live="polite", and narrow-viewport (768/390) layout integrity
"""
from __future__ import annotations

import json
import threading
from typing import Any

import pytest

from tests.ui_harness import STANDARD_VIEWPORTS, UIHarness, require_browser, ui_harness


def _open_setup_ai_tab(page: Any, server_url: str, lang: str = "ja") -> None:
    page.add_init_script(
        f"document.addEventListener('DOMContentLoaded', () => {{ document.documentElement.lang = '{lang}'; }})"
    )
    page.goto(f"{server_url}/app#/setup", wait_until="domcontentloaded")
    page.wait_for_selector("#setupSurface", state="visible")
    page.locator("#setupTab-ai").click()
    page.wait_for_selector("#setupPanel-ai", state="visible")
    page.wait_for_selector("#cfgLlm", state="visible")
    page.evaluate("() => document.querySelectorAll('#setupPanel-ai details').forEach(d => { d.open = true; })")


def _assert_no_unexpected_errors(ui_harness: UIHarness, page: Any) -> None:
    errors = [
        err for err in ui_harness.get_errors(page)
        if "Failed to load resource: the server responded with a status of" not in err
    ]
    assert not errors, f"Unexpected page errors: {errors}"


def test_setup_llm_connection_test_statuses_and_no_secret_in_payload(ui_harness: UIHarness):
    """Connection test distinguishes 200/403/400/502, guides policy settings on 403, and never sends API keys."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    page.route_web_socket("**/ws", lambda ws: None)

    recorded_payloads: list[dict[str, Any]] = []
    next_response: dict[str, Any] = {
        "status": 200,
        "body": {"ok": True, "provider": "ollama", "destination": "http://localhost:11434/api/tags", "status_code": 200},
    }

    def handle_test(route):
        body = route.request.post_data_json or {}
        recorded_payloads.append(body)
        route.fulfill(
            status=next_response["status"],
            content_type="application/json",
            body=json.dumps(next_response["body"]),
        )

    page.route("**/api/v1/settings/llm/test", handle_test)
    try:
        _open_setup_ai_tab(page, ui_harness.server_url, lang="ja")
        test_btn = page.locator("#setupLlmTestBtn")
        status_el = page.locator("#setupLlmTestStatus")
        test_btn.wait_for(state="visible")
        assert status_el.get_attribute("aria-live") == "polite"

        # 1. 200 OK
        page.locator("#cfgLlm").select_option("ollama")
        test_btn.click()
        page.wait_for_function("() => document.querySelector('#setupLlmTestStatus')?.dataset.state === 'ok'")
        assert "接続成功" in status_el.inner_text()

        # 2. 403 Policy blocked (protection, not failure + server-side config guidance)
        next_response["status"] = 403
        next_response["body"] = {
            "ok": False,
            "provider": "openai_compatible",
            "destination": "https://example.test/v1/models",
            "reason": "external_blocked_local_only",
        }
        page.locator("#cfgLlm").select_option("openai_compatible")
        page.locator("#cfgLlmBaseUrl").fill("https://example.test/v1")
        test_btn.click()
        page.wait_for_function("() => document.querySelector('#setupLlmTestStatus')?.dataset.state === 'policy'")
        policy_text = status_el.inner_text()
        assert "失敗ではありません" in policy_text
        assert "config/wscan.yaml" in policy_text and "再起動" in policy_text and "広げられません" in policy_text

        # 2b. 403 invalid_endpoint_scheme has specific URL/scheme guidance
        next_response["status"] = 403
        next_response["body"] = {
            "ok": False,
            "provider": "openai_compatible",
            "destination": "",
            "reason": "invalid_endpoint_scheme",
        }
        test_btn.click()
        page.wait_for_function("() => document.querySelector('#setupLlmTestStatus')?.textContent.includes('スキーム')")
        assert "スキーム" in status_el.inner_text()

        # 3. 400 missing_api_key
        next_response["status"] = 400
        next_response["body"] = {
            "ok": False,
            "provider": "openai_compatible",
            "destination": "https://example.test/v1/models",
            "reason": "missing_api_key",
        }
        test_btn.click()
        page.wait_for_function("() => document.querySelector('#setupLlmTestStatus')?.dataset.state === 'missing_key'")
        assert "API キー" in status_el.inner_text()

        # 4. 502 upstream error includes upstream status_code (e.g., 401)
        next_response["status"] = 502
        next_response["body"] = {
            "ok": False,
            "provider": "openai_compatible",
            "destination": "https://example.test/v1/models",
            "status_code": 401,
        }
        test_btn.click()
        page.wait_for_function("() => document.querySelector('#setupLlmTestStatus')?.dataset.state === 'error'")
        assert "HTTP 401" in status_el.inner_text()

        # 5. Claude 200 api_key_configured reports key configured without claiming live connectivity
        next_response["status"] = 200
        next_response["body"] = {
            "ok": True,
            "provider": "claude",
            "destination": "https://api.anthropic.com/v1/messages",
            "reason": "api_key_configured",
        }
        page.locator("#cfgLlm").select_option("claude")
        test_btn.click()
        page.wait_for_function("() => document.querySelector('#setupLlmTestStatus')?.dataset.state === 'ok'")
        assert "実通信は未確認" in status_el.inner_text()

        # Verify no secret / key fields or dummy secret values ever appeared in payloads, DOM, console, or storage
        dummy_secret = "sk-dummy-secret-9999"
        assert len(recorded_payloads) == 6
        for payload in recorded_payloads:
            serialized = json.dumps(payload)
            assert dummy_secret not in serialized
            for k in payload.keys():
                assert not any(tok in k.lower() for tok in ("key", "secret", "token", "password", "auth")), (
                    f"Secret-like key sent in payload: {payload}"
                )
        assert dummy_secret not in page.locator("#setupPanel-ai").inner_text()
        assert dummy_secret not in page.evaluate("() => JSON.stringify(localStorage) + JSON.stringify(sessionStorage)")
        assert all(dummy_secret not in err for err in ui_harness.get_errors(page))
        _assert_no_unexpected_errors(ui_harness, page)
    finally:
        page.close()


def test_setup_llm_double_click_sends_single_request(ui_harness: UIHarness):
    """Low4: Two synchronous click dispatches while in-flight send only 1 POST (tests in-flight guard directly)."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        _open_setup_ai_tab(page, ui_harness.server_url, lang="ja")
        page.locator("#cfgLlm").select_option("ollama")
        sent_count = page.evaluate("""async () => {
            let count = 0;
            let resolveFetch;
            const origFetch = window.fetch.bind(window);
            window.fetch = (url, opts) => {
                if (typeof url === 'string' && url.includes('/api/v1/settings/llm/test')) {
                    count++;
                    return new Promise((resolve) => { resolveFetch = resolve; });
                }
                return origFetch(url, opts);
            };
            const btn = document.getElementById('setupLlmTestBtn');
            // Dispatch two synchronous click events bypassing disabled attribute to verify llmTestInFlight guard
            btn.dispatchEvent(new MouseEvent('click', { bubbles: true }));
            btn.disabled = false;
            btn.dispatchEvent(new MouseEvent('click', { bubbles: true }));
            resolveFetch({
                status: 200,
                json: async () => ({ ok: true, provider: 'ollama', destination: 'http://localhost:11434/api/tags', status_code: 200 }),
            });
            await new Promise((r) => setTimeout(r, 20));
            return count;
        }""")
        assert sent_count == 1, f"Expected 1 in-flight request on synchronous double dispatch, got {sent_count}"
        page.wait_for_function("() => document.querySelector('#setupLlmTestStatus')?.dataset.state === 'ok'")
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_setup_llm_model_discovery_filter_cache_isolation_warning_and_unsupported(ui_harness: UIHarness):
    """Verify model discovery, search filter, manual input, cache isolation, missing-model warning, unsupported providers, and no localStorage persistence."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    page.route_web_socket("**/ws", lambda ws: None)

    models_by_base = {
        "https://alpha.example.test/v1": ["alpha-fast", "alpha-smart", "shared-model"],
        "https://beta.example.test/v1": ["beta-mini", "beta-pro"],
    }
    fetch_calls: list[dict[str, Any]] = []

    def handle_models(route):
        body = route.request.post_data_json or {}
        fetch_calls.append(body)
        base = body.get("openai_base_url") or ""
        models = models_by_base.get(base, ["llama3", "qwen2.5"])
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps({"ok": True, "models": models, "destination": f"{base or 'http://localhost:11434'}/models"}),
        )

    page.route("**/api/v1/settings/llm/models", handle_models)
    try:
        _open_setup_ai_tab(page, ui_harness.server_url, lang="ja")
        fetch_btn = page.locator("#setupLlmFetchModelsBtn")
        model_input = page.locator("#cfgOpenaiModel")
        warning_el = page.locator("#setupLlmModelWarning")
        unsupported_el = page.locator("#setupLlmModelsUnsupportedNote")

        # 1. Unsupported providers disable fetch button and display reason
        for prov in ("claude", "gemini", "none"):
            page.locator("#cfgLlm").select_option(prov)
            assert fetch_btn.is_disabled(), f"Fetch models must be disabled for {prov}"
            assert unsupported_el.is_visible(), f"Unsupported reason must be visible for {prov}"
            assert len(unsupported_el.inner_text().strip()) > 5

        # 2. Switch to openai_compatible + alpha base_url with a model not in alpha's list -> non-destructive warning
        page.locator("#cfgLlm").select_option("openai_compatible")
        assert not fetch_btn.is_disabled()
        page.locator("#cfgLlmBaseUrl").fill("https://alpha.example.test/v1")
        model_input.fill("custom-manual-model")

        fetch_btn.click()
        page.wait_for_selector("#setupLlmModelCandidates .setup-llm-model-chip", state="visible")
        # Manual model value was NOT overwritten; non-destructive warning shown
        assert model_input.input_value() == "custom-manual-model"
        assert warning_el.is_visible()
        assert "custom-manual-model" in warning_el.inner_text()

        # Verify datalist is wired to the existing model input
        assert model_input.get_attribute("list") == "setupLlmModelsDatalist"
        datalist_values = page.evaluate(
            "() => Array.from(document.querySelectorAll('#setupLlmModelsDatalist option')).map(o => o.value)"
        )
        assert datalist_values == ["alpha-fast", "alpha-smart", "shared-model"]

        # 3. Search filter -> select candidate -> warning clears
        page.locator("#setupLlmModelFilter").fill("smart")
        visible_chips = page.locator("#setupLlmModelCandidates .setup-llm-model-chip:visible")
        assert visible_chips.count() == 1
        assert visible_chips.first.inner_text().strip() == "alpha-smart"
        visible_chips.first.click()
        assert model_input.input_value() == "alpha-smart"
        assert not warning_el.is_visible()

        # 4. Manual input remains possible at any time
        model_input.fill("typed-by-hand-v2")
        assert model_input.input_value() == "typed-by-hand-v2"

        # 5. Change base_url to beta -> previous alpha candidates invalidated (no cross-contamination)
        page.locator("#cfgLlmBaseUrl").fill("https://beta.example.test/v1")
        assert page.locator("#setupLlmModelCandidates .setup-llm-model-chip:visible").count() == 0
        assert page.evaluate("() => document.querySelectorAll('#setupLlmModelsDatalist option').length") == 0

        # Fetch beta models -> only beta models appear
        fetch_btn.click()
        page.wait_for_selector("#setupLlmModelCandidates .setup-llm-model-chip", state="visible")
        beta_chips = page.locator("#setupLlmModelCandidates .setup-llm-model-chip").all_inner_texts()
        assert beta_chips == ["beta-mini", "beta-pro"]

        # 5b. Low1: Switching back to alpha restores alpha's memory-cached models WITHOUT re-fetching
        calls_before_switch_back = len(fetch_calls)
        page.locator("#cfgLlmBaseUrl").fill("https://alpha.example.test/v1")
        restored_chips = page.locator("#setupLlmModelCandidates .setup-llm-model-chip").all_inner_texts()
        assert restored_chips == ["alpha-fast", "alpha-smart", "shared-model"]
        assert len(fetch_calls) == calls_before_switch_back

        # 5c. Low4: /models 403 policy and 400 missing_api_key status handling
        page.unroute("**/api/v1/settings/llm/models")
        page.route(
            "**/api/v1/settings/llm/models",
            lambda route: route.fulfill(
                status=403,
                content_type="application/json",
                body=json.dumps({"ok": False, "models": [], "reason": "endpoint_not_allowed"}),
            ),
        )
        fetch_btn.click()
        page.wait_for_function("() => document.querySelector('#setupLlmModelsStatus')?.dataset.state === 'policy'")
        assert "config/wscan.yaml" in page.locator("#setupLlmModelsStatus").inner_text()

        page.unroute("**/api/v1/settings/llm/models")
        page.route(
            "**/api/v1/settings/llm/models",
            lambda route: route.fulfill(
                status=400,
                content_type="application/json",
                body=json.dumps({"ok": False, "models": [], "reason": "missing_api_key"}),
            ),
        )
        fetch_btn.click()
        page.wait_for_function("() => document.querySelector('#setupLlmModelsStatus')?.dataset.state === 'missing_key'")
        assert "API キー" in page.locator("#setupLlmModelsStatus").inner_text()

        # 6. localStorage must NOT contain fetched model lists or secret keys
        storage_dump = page.evaluate("() => JSON.stringify(localStorage)")
        for forbidden in ("alpha-fast", "alpha-smart", "beta-mini", "beta-pro"):
            assert forbidden not in storage_dump, f"Fetched model leaked into localStorage: {forbidden}"

        _assert_no_unexpected_errors(ui_harness, page)
    finally:
        page.close()


@pytest.mark.parametrize("lang", ["ja", "en"])
@pytest.mark.parametrize("width", [768, 390])
def test_setup_llm_probe_i18n_and_narrow_viewports(ui_harness: UIHarness, lang: str, width: int):
    """Setup LLM probe controls localize in ja/en and do not overflow at 768px or 390px."""
    require_browser()
    page = ui_harness.new_page(width=width, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    page.route(
        "**/api/v1/settings/llm/test",
        lambda route: route.fulfill(
            status=403,
            content_type="application/json",
            body=json.dumps({"ok": False, "provider": "openai_compatible", "reason": "external_blocked_local_only"}),
        ),
    )
    try:
        _open_setup_ai_tab(page, ui_harness.server_url, lang=lang)
        page.locator("#cfgLlm").select_option("openai_compatible")
        page.locator("#cfgLlmBaseUrl").fill("https://example.test/v1")
        page.locator("#setupLlmTestBtn").click()
        page.wait_for_function("() => document.querySelector('#setupLlmTestStatus')?.dataset.state === 'policy'")
        status_text = page.locator("#setupLlmTestStatus").inner_text()
        if lang == "ja":
            assert "ポリシー" in status_text
        else:
            assert "policy" in status_text.lower()
        ui_harness.assert_no_horizontal_overflow(page)
        _assert_no_unexpected_errors(ui_harness, page)
    finally:
        page.close()


def test_setup_llm_stale_response_discarded_when_connection_changes(ui_harness: UIHarness):
    """Med1: Delayed /models and /test responses for alpha must be discarded if base URL changes to beta before arrival."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        _open_setup_ai_tab(page, ui_harness.server_url, lang="ja")
        page.evaluate("""() => {
            window.__pendingProbes = {};
            const origFetch = window.fetch.bind(window);
            window.fetch = (url, opts) => {
                if (typeof url === 'string' && (url.includes('/api/v1/settings/llm/models') || url.includes('/api/v1/settings/llm/test'))) {
                    return new Promise((resolve) => {
                        window.__pendingProbes[url] = resolve;
                    });
                }
                return origFetch(url, opts);
            };
        }""")
        page.locator("#cfgLlm").select_option("openai_compatible")
        page.locator("#cfgLlmBaseUrl").fill("https://alpha.example.test/v1")

        # Start both delayed probes for alpha
        page.locator("#setupLlmFetchModelsBtn").click()
        page.locator("#setupLlmTestBtn").click()
        page.wait_for_function(
            "() => Boolean(window.__pendingProbes['/api/v1/settings/llm/models'] && window.__pendingProbes['/api/v1/settings/llm/test'])"
        )

        # User switches base URL to beta while alpha responses are still in flight
        page.locator("#cfgLlmBaseUrl").fill("https://beta.example.test/v1")

        # Resolve stale alpha responses now that the form points to beta
        page.evaluate("""() => {
            window.__pendingProbes['/api/v1/settings/llm/models']({
                status: 200,
                json: async () => ({ ok: true, models: ['alpha-stale-1', 'alpha-stale-2'], destination: 'https://alpha.example.test/v1/models' }),
            });
            window.__pendingProbes['/api/v1/settings/llm/test']({
                status: 200,
                json: async () => ({ ok: true, provider: 'openai_compatible', destination: 'https://alpha.example.test/v1/models', status_code: 200 }),
            });
        }""")
        page.wait_for_function("() => !document.getElementById('setupLlmFetchModelsBtn').disabled && !document.getElementById('setupLlmTestBtn').disabled")

        # Stale alpha models and test result must NOT be rendered for beta
        assert page.locator("#setupLlmModelCandidates .setup-llm-model-chip:visible").count() == 0
        assert page.evaluate("() => document.querySelectorAll('#setupLlmModelsDatalist option').length") == 0
        assert not page.locator("#setupLlmTestStatus").is_visible()
        assert not page.locator("#setupLlmModelsStatus").is_visible()
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_setup_llm_policy_guidance_references_only_real_serve_config():
    """Static check: 403 guidance in setup-module.js references config/wscan.yaml keys and no nonexistent serve CLI flags."""
    from pathlib import Path

    src = (Path(__file__).resolve().parents[1] / "templates/ui/setup-module.js").read_text(encoding="utf-8")
    start = src.index("const formatPolicyGuidance =")
    end = src.index("const formatUpstreamError =", start)
    block = src[start:end]

    for expected in ("config/wscan.yaml", "llm.send_policy", "llm.allow_external_llm", "llm.allowed_endpoints"):
        assert expected in block, f"Missing expected config key {expected!r} in formatPolicyGuidance"
    for nonexistent in ("--llm-send-policy", "--allow-external-llm", "--allowed-llm-endpoints"):
        assert nonexistent not in block, f"Nonexistent serve CLI flag {nonexistent!r} found in formatPolicyGuidance"


def test_setup_llm_effective_roles_readonly_table(ui_harness: UIHarness):
    """Setup AI tab renders the read-only role-effective LLM table with 6 columns and no secret values."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    page.route_web_socket("**/ws", lambda ws: None)

    mock_roles = [
        {"role": "planner", "connection_id": "fast", "provider": "openai", "model": "fast-1", "source": "role",
         "fallbacks": [
             {"connection_id": "local", "provider": "ollama", "model": "llama3", "external": False, "allowed": True},
             {"connection_id": "cloud", "provider": "openai", "model": "big-1", "external": True, "allowed": False},
         ]},
        {"role": "payload", "connection_id": "default", "provider": "ollama", "model": "llama3", "source": "legacy"},
        {"role": "adaptive", "connection_id": "default", "provider": "ollama", "model": "llama3", "source": "legacy"},
        {"role": "triage", "connection_id": "default", "provider": "ollama", "model": "llama3", "source": "legacy"},
        {"role": "report", "connection_id": "default", "provider": "ollama", "model": "llama3", "source": "legacy"},
    ]

    def handle_defaults(route):
        resp = route.fetch()
        data = resp.json() if resp.ok else {}
        data["llm_effective_roles"] = mock_roles
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps(data),
        )

    page.route("**/api/config/defaults", handle_defaults)
    try:
        _open_setup_ai_tab(page, ui_harness.server_url, lang="ja")
        table = page.locator("#setupLlmEffectiveTable")
        table.wait_for(state="visible")
        headers = [h.inner_text().strip() for h in table.locator("thead th").all()]
        assert headers == ["役割", "接続 ID", "プロバイダ", "モデル", "出所", "フォールバック候補（順）"]
        page.wait_for_function("() => document.querySelectorAll('#setupLlmEffectiveTbody tr[data-role]').length === 5")
        planner_cells = [
            td.inner_text().strip()
            for td in table.locator("tbody tr[data-role='planner'] td").all()
        ]
        assert planner_cells[:5] == ["planner", "fast", "openai", "fast-1", "role"]
        assert planner_cells[5].splitlines() == [
            "1. local (ollama / llama3, ローカル, 許可)",
            "2. cloud (openai / big-1, 外部, 送信ポリシーで拒否)",
        ]
        # Read-only: no input/select controls inside the effective table
        assert table.locator("input, select, textarea").count() == 0
        _assert_no_unexpected_errors(ui_harness, page)
    finally:
        page.close()


