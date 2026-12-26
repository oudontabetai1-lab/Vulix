"""Implicit dashboard LLM defaults preserve omission and explicit selection."""
from wscan.serve_llm_defaults import legacy_form_defaults
from wscan.settings_schema import form_defaults, engine_args_from_request


def test_implicit_normal_keeps_form_provider_models_and_policy():
    for cfg in ({}, {'llm_provider': 'openai_compatible', 'openai_model': 'local-model',
                      'openai_base_url': 'http://127.0.0.1:19887', 'llm_send_policy': 'disabled'}):
        defaults = form_defaults(cfg)
        before = engine_args_from_request(defaults, cfg)
        after = engine_args_from_request(legacy_form_defaults({}, defaults, configured=False), cfg)
        for key in ('llm_provider', 'ollama_model', 'openai_model', 'role_models', 'llm_send_policy', 'allowed_llm_endpoints'):
            assert after[key] == before[key]


def test_saved_selected_and_explicit_requests_keep_resolution():
    defaults = form_defaults({})
    for request, configured in (({}, True), ({'llm_connection': 'demo'}, False), ({'llm': 'none'}, False)):
        assert legacy_form_defaults(request, defaults, configured=configured) == request
