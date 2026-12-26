"""Compatibility defaults for the dashboard's implicit LLM selection."""
from __future__ import annotations

from collections.abc import Mapping


LLM_FORM_KEYS = (
    "llm", "ollama_model", "openai_model", "gemini_model", "claude_model", "role_models",
    "openai_base_url", "ollama_url", "agent_model", "agent_ollama_url", "hybrid_llm",
    "hybrid_model", "hybrid_ollama_url", "llm_send_policy", "allow_external_llm", "allowed_llm_endpoints",
)


def legacy_form_defaults(request: Mapping, defaults: Mapping, *, configured: bool) -> dict:
    """Omission keeps the old form behavior until a saved/structured assignment exists.

    Only server-owned defaults are used. Explicit requests and selected connections
    retain their existing resolution and egress validation paths.
    """
    if configured or request.get("llm_connection") or "llm" in request:
        return dict(request)
    result = {key: defaults[key] for key in LLM_FORM_KEYS if key in defaults}
    # These two controls historically use localhost when their form value is empty.
    for key in ("agent_ollama_url", "hybrid_ollama_url"):
        result[key] = result.get(key) or "http://localhost:11434"
    result.update(request)
    return result
