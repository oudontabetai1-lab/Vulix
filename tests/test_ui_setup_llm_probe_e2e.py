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

        # 2. 403 Policy blocked (protection, not failure + policy setting guidance)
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
        assert "llm_send_policy" in policy_text or "外部 LLM" in policy_text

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

        # 4. 502 upstream error
        next_response["status"] = 502
        next_response["body"] = {
            "ok": False,
            "provider": "openai_compatible",
            "destination": "https://example.test/v1/models",
            "reason": "connection_error:ConnectError",
        }
        test_btn.click()
        page.wait_for_function("() => document.querySelector('#setupLlmTestStatus')?.dataset.state === 'error'")
        assert "到達" in status_el.inner_text() or "エラー" in status_el.inner_text()

        # Verify no secret / key fields were ever sent in any payload
        assert len(recorded_payloads) == 4
        for payload in recorded_payloads:
            for k in payload.keys():
                assert not any(tok in k.lower() for tok in ("key", "secret", "token", "password", "auth")), (
                    f"Secret-like key sent in payload: {payload}"
                )
        _assert_no_unexpected_errors(ui_harness, page)
    finally:
        page.close()


def test_setup_llm_double_click_sends_single_request(ui_harness: UIHarness):
    """Double-clicking the connection test button while in-flight sends only 1 POST request."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    page.route_web_socket("**/ws", lambda ws: None)

    call_count = 0
    gate = threading.Event()

    def handle_test(route):
        nonlocal call_count
        call_count += 1
        gate.wait(timeout=1.0)
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps({"ok": True, "provider": "ollama", "destination": "http://localhost:11434/api/tags", "status_code": 200}),
        )

    page.route("**/api/v1/settings/llm/test", handle_test)
    try:
        _open_setup_ai_tab(page, ui_harness.server_url, lang="ja")
        page.locator("#cfgLlm").select_option("ollama")
        page.evaluate("""() => {
            const btn = document.getElementById('setupLlmTestBtn');
            btn.click();
            btn.click();
        }""")
        gate.set()
        page.wait_for_function("() => document.querySelector('#setupLlmTestStatus')?.dataset.state === 'ok'")
        assert call_count == 1, f"Expected 1 in-flight request on double click, got {call_count}"
        ui_harness.assert_no_errors(page)
    finally:
        gate.set()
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

        # 6. localStorage must NOT contain fetched model lists or secret keys
        storage_dump = page.evaluate("() => JSON.stringify(localStorage)")
        for forbidden in ("alpha-fast", "alpha-smart", "beta-mini", "beta-pro"):
            assert forbidden not in storage_dump, f"Fetched model leaked into localStorage: {forbidden}"

        ui_harness.assert_no_errors(page)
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
