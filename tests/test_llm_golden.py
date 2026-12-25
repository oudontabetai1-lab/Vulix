"""LLM への送信内容が変わっていないことと、保存の無い利用者の互換を固定する。

golden は scripts/record_llm_golden.py で採取する。browser-use / openai が要る経路は
tests/test_llm_sdk_boundary.py（オプトイン）で比べる。
"""
import asyncio
import importlib.util
import json
from pathlib import Path

import pytest

from wscan import llm_client
from wscan.payload_gen import PayloadGenerator
from wscan.request_logger import RequestLogger

pytestmark = pytest.mark.usefixtures("loopback_only")

_path = Path(__file__).parents[1] / "scripts" / "record_llm_golden.py"
_spec = importlib.util.spec_from_file_location("record_llm_golden", _path)
recorder = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(recorder)

CASES = [case for case, (_run, _provider, needs) in recorder.CASES.items() if not needs]


@pytest.mark.parametrize("case", CASES)
def test_sent_requests_match_golden(case):
    with open(recorder.golden_path(case), encoding="utf-8") as expected:
        assert recorder.capture(case) == json.load(expected)


def _summary(roles):
    return {"default_connection_id": "default", "warnings": [], "roles": [
        dict(zip(("role", "connection_id", "provider", "model", "source"), row)) for row in roles]}


_ROLES = ("planner", "payload", "adaptive", "triage", "report")


def test_public_summary_is_unchanged_without_saved_settings(monkeypatch):
    # env のみ
    monkeypatch.setenv("WSCAN_LLM_BASE_URL", "http://127.0.0.1:1/v1")
    monkeypatch.setenv("WSCAN_LLM_API_KEY", "sk-dummy")
    env = PayloadGenerator(provider="openai_compatible", openai_model="m")
    assert env.config_snapshot.to_public_dict() == _summary(
        [(r, "default", "openai", "m", "env") for r in _ROLES])
    monkeypatch.delenv("WSCAN_LLM_BASE_URL")
    monkeypatch.delenv("WSCAN_LLM_API_KEY")
    # YAML の接続定義
    yaml = PayloadGenerator(
        provider="openai_compatible",
        llm_connections=[
            {"id": "default", "provider": "openai_compatible", "base_url": "http://127.0.0.1:1/v1", "model": "m"},
            {"id": "sub", "provider": "ollama", "base_url": "http://127.0.0.1:1", "model": "s"},
        ],
        role_connections={"planner": "sub"})
    assert yaml.config_snapshot.to_public_dict() == _summary(
        [("planner", "sub", "ollama", "s", "role")]
        + [(r, "default", "openai", "m", "default") for r in _ROLES[1:]])
    # CLI 指定
    cli = PayloadGenerator(provider="claude", claude_model="m", role_models={"report": "r"})
    assert cli.config_snapshot.to_public_dict() == _summary(
        [(r, "default", "claude", "m", "legacy") for r in _ROLES[:-1]]
        + [("report", "default", "claude", "r", "role")])


# 2a より前からの llm_calls.jsonl の項目。
AUDIT_FIELDS = set("""
    caller connection_id correlation_id destination elapsed_seconds episode_id exception_type
    injection_signals input_evidence_sha256 input_tokens model output_sha256 output_tokens
    privacy_decision prompt_chars prompt_template_version provider response_chars retries role
    run_id sent_categories status timeout_seconds ts
""".split())


def test_a_call_writes_only_the_existing_audit_fields(tmp_path):
    with recorder.recording() as sent:
        pg = PayloadGenerator(provider="openai_compatible", openai_base_url=recorder.OPENAI_BASE)
        pg.request_logger = RequestLogger(tmp_path)
        before = {p.name for p in tmp_path.iterdir()}
        asyncio.run(llm_client.complete_text(pg, "hello", caller="golden"))
    assert len(sent) == 1
    assert {p.name for p in tmp_path.iterdir()} - before <= {"llm_calls.jsonl"}
    record = json.loads((tmp_path / "llm_calls.jsonl").read_text(encoding="utf-8"))
    assert set(record) == AUDIT_FIELDS
