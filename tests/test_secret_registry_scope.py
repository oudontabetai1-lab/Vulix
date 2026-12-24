"""内側で ScanEngine を作っても、実行中の検査が登録した伏せ字の値が消えないこと。"""
from types import SimpleNamespace

import pytest

from wscan import url_scope
from wscan.agent_engine import AgentEngine
from wscan.agent_scanner_tools import AgentScannerTools

TOTP, COOKIE = "DUMMYTOTPSECRETAAAA", "sid=dummycookievalue"
PLAIN = f"echoed {TOTP} {COOKIE}"


def _masked() -> bool:
    text = url_scope.redact_secret_values(PLAIN)
    return TOTP not in text and COOKIE not in text


def test_scanner_tool_engine_keeps_agent_secrets_masked_in_events_and_logs(tmp_path):
    agent = AgentEngine(
        "http://127.0.0.1:9/", checks=["xss"], output_dir=str(tmp_path),
        totp_secret=TOTP, extra_headers={"Cookie": COOKIE},
    )
    tools = SimpleNamespace(
        scanner=SimpleNamespace(
            target_url=agent.url, target_urls=[], access_urls=[], exclude_urls=[], exclude_fields=[],
            proxy="", auth_user="", auth_pass="", login_url="", extra_headers={"Cookie": COOKIE},
        ),
        harness=SimpleNamespace(output_dir=tmp_path),
    )
    with agent._registered_secret_values():
        engine = AgentScannerTools._new_engine(tools, "xss", SimpleNamespace(cookies=[]))
        assert _masked()
        assert TOTP not in str(url_scope.redact_event_data({"message": PLAIN}))
        engine.request_logger.log_payload("q", PLAIN, "xss", url=agent.url)
        written = "".join(p.read_text(encoding="utf-8") for p in engine.output_dir.rglob("*.jsonl"))
        assert written and TOTP not in written and "dummycookievalue" not in written
    assert not _masked()


def test_outer_registration_survives_errors_and_crossed_exit_order():
    with url_scope.secret_scope():
        url_scope.register_secret_values([("totp_secret", TOTP), ("header:Cookie", COOKIE)])
        with pytest.raises(RuntimeError), url_scope.secret_scope():
            url_scope.clear_secret_values()
            raise RuntimeError("inner failure")
        assert _masked()
    assert not _masked()

    first, second = url_scope.secret_scope(), url_scope.secret_scope()
    first.__enter__()
    second.__enter__()
    url_scope.register_secret_values([("totp_secret", TOTP), ("header:Cookie", COOKIE)])
    first.__exit__(None, None, None)
    assert _masked()
    second.__exit__(None, None, None)
    assert not _masked()


def test_next_scan_starts_without_previous_registrations():
    url_scope.register_secret_values([("totp_secret", TOTP), ("header:Cookie", COOKIE)])
    url_scope.clear_secret_values()
    assert not _masked()
