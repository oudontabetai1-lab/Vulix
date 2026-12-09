"""Agent の経験記憶を Agent 実行（episode 終了・文脈・resume）へ配線したことのテスト。

実モデルは使わない。harness と scanner を直接組み、episode 終了を記録して次の task 文脈を検査する。
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from wscan.agent_experience_memory import (
    AGENT_CONTEXT_TOKEN_BUDGET,
    MEMORY_FILENAME,
    AgentExperienceMemory,
    estimate_tokens,
    target_scope_for,
)
from wscan.agent_harness import AgentHarness, AgentRole, AgentRunSpec
from wscan.llm_agent_browser import AgentBrowserScanner

TARGET = "http://target.test/"
HEADER = "## Past attempts on this target"
SECRET = "hunter2-SECRET-value"


def _spec() -> AgentRunSpec:
    return AgentRunSpec(
        mode="agent", target_url=TARGET, target_urls=(TARGET,), access_urls=(), exclude_urls=(),
        exclude_fields=(), checks=("xss", "sqli"), provider="replay", model="recorded", max_steps=30,
    )


def _scanner(out: Path, *, resume: bool = False, **kwargs) -> AgentBrowserScanner:
    kwargs.setdefault("experience_memory", True)
    scanner = AgentBrowserScanner(
        target_url=TARGET, harness_output_dir=out, checks=["xss", "sqli"], **kwargs,
    )
    scanner._harness = AgentHarness(out, _spec(), resume=resume, secret_values=(SECRET,))
    scanner._open_experience_memory()
    return scanner


def _finish_probe(scanner, check="xss", *, error="", tool_status="partial"):
    harness = scanner._harness
    work = harness.enqueue(AgentRole.PROBE_SPECIALIST, TARGET + "search?q=1", check_type=check)
    scanner._active_episode_id = f"{work.work_id}:1"
    scanner._episode_offset = harness.session_consumed_steps
    invocation = harness.record_tool_invocation("confirm_injection", {}, episode_id=scanner._active_episode_id)
    harness.record_tool_result(invocation, tool_status)
    scanner._record_episode_outcome(work, 10, history_success=not error,
                                    completion_claimed=not error, error=error)
    return work


def test_episode_is_written_read_and_put_into_next_task(tmp_path):
    scanner = _scanner(tmp_path)
    _finish_probe(scanner, "xss", error="timeout")
    rows = [json.loads(x) for x in (tmp_path / MEMORY_FILENAME).read_text().splitlines()]
    assert len(rows) == 1
    assert rows[0]["check"] == "xss" and rows[0]["negative"] is True
    assert list(rows[0]["metadata"]["tools"]) == ["confirm_injection:partial"]

    next_work = scanner._harness.enqueue(AgentRole.PROBE_SPECIALIST, TARGET + "item", check_type="xss")
    task = scanner._build_work_task(next_work, [])
    assert HEADER in task
    assert "untrusted" in task.lower()
    # 別 check の episode には載せない
    other = scanner._harness.enqueue(AgentRole.PROBE_SPECIALIST, TARGET + "item", check_type="sqli")
    assert HEADER not in scanner._build_work_task(other, [])


def test_resume_carries_experience_over(tmp_path):
    first = _scanner(tmp_path)
    _finish_probe(first, "sqli", error="blocked by waf")
    first._harness.checkpoint()

    resumed = _scanner(tmp_path, resume=True)
    work = resumed._harness.enqueue(AgentRole.PROBE_SPECIALIST, TARGET + "x", check_type="sqli")
    assert HEADER in resumed._build_work_task(work, [])


def test_secrets_are_not_persisted_or_shown(tmp_path):
    scanner = _scanner(tmp_path, auth_pass=SECRET)
    _finish_probe(scanner, "xss", error=f"login failed password={SECRET} token=abc123def456")
    raw = (tmp_path / MEMORY_FILENAME).read_text()
    assert SECRET not in raw and "abc123def456" not in raw
    work = scanner._harness.enqueue(AgentRole.PROBE_SPECIALIST, TARGET + "x", check_type="xss")
    assert SECRET not in scanner._build_work_task(work, [])


def test_budget_shared_with_skills_and_trim_is_traced(tmp_path):
    scanner = _scanner(tmp_path)
    for _ in range(30):
        _finish_probe(scanner, "xss", error="x" * 150)
    work = scanner._harness.enqueue(AgentRole.PROBE_SPECIALIST, TARGET + "x", check_type="xss")
    skills = scanner._skill_context_for("xss")
    memory = scanner._experience_context(work, skills)
    assert memory
    assert estimate_tokens(skills) + estimate_tokens(memory) <= AGENT_CONTEXT_TOKEN_BUDGET
    assert any(n.startswith("agent_memory_trimmed:") for n in scanner._observability_notes)

    # skill が予算を使い切ると記憶は載せず、痕跡を残す
    scanner._observability_notes.clear()
    assert scanner._experience_context(work, "s" * AGENT_CONTEXT_TOKEN_BUDGET * 4) == ""
    assert any(n.startswith("agent_memory_trimmed:") for n in scanner._observability_notes)


def test_old_experience_is_excluded(tmp_path):
    memory = AgentExperienceMemory(tmp_path, target_scope_id=target_scope_for(TARGET))
    scanner = _scanner(tmp_path)
    scanner._harness.checkpoint()
    memory.record(
        run_id="r", work_id="w", state_identity="s", agent_version="", tool_version="",
        skill_version="", action="probe_specialist:xss", attempt_id="old",
        timestamp=time.time() - 30 * 24 * 3600, role="probe_specialist", check="xss",
        state=scanner._auth_context_hash(),
    )
    reopened = _scanner(tmp_path, resume=True)
    work = reopened._harness.enqueue(AgentRole.PROBE_SPECIALIST, TARGET + "x", check_type="xss")
    assert HEADER not in reopened._build_work_task(work, [])


def test_unverified_auth_marks_memory_stale(tmp_path):
    scanner = _scanner(tmp_path, login_url=TARGET + "login", auth_user="u", auth_pass=SECRET)
    _finish_probe(scanner, "xss")
    work = scanner._harness.enqueue(AgentRole.PROBE_SPECIALIST, TARGET + "x", check_type="xss")
    assert HEADER not in scanner._build_work_task(work, [])
    assert any(n.startswith("agent_memory_stale:") for n in scanner._observability_notes)


def test_corrupt_file_and_unwritable_dir_do_not_stop_agent(tmp_path):
    (tmp_path / MEMORY_FILENAME).write_bytes(b"\xff\xfe not json\n{broken")
    scanner = _scanner(tmp_path)
    work = scanner._harness.enqueue(AgentRole.PROBE_SPECIALIST, TARGET + "x", check_type="xss")
    assert HEADER not in scanner._build_work_task(work, [])
    _finish_probe(scanner, "xss")  # 壊れたファイルの後ろへ追記でき、例外を出さない

    broken = _scanner(tmp_path / "b")
    broken._experience.path = tmp_path / "missing-dir" / "x.jsonl"
    _finish_probe(broken, "xss")
    assert any(n.startswith("agent_memory_error:write:") for n in broken._observability_notes)
    # episode の記録自体は残る（記憶の失敗で harness の結果を消さない）
    assert broken._harness.state.episode_outcomes


def test_flag_off_and_minimal_profile_write_nothing(tmp_path):
    off = _scanner(tmp_path / "off", experience_memory=False)
    _finish_probe(off, "xss")
    assert not (tmp_path / "off" / MEMORY_FILENAME).exists()

    minimal = _scanner(tmp_path / "min", runtime_profile="minimal")
    assert minimal.experience_memory is False
    _finish_probe(minimal, "xss")
    assert not (tmp_path / "min" / MEMORY_FILENAME).exists()


# ── レビュー指摘の回帰 ──────────────────────────────────────────────────────

def test_secret_straddling_truncation_boundary_is_redacted(tmp_path):
    """200 字の切れ目をまたぐ設定済み秘密も、先頭を残さない（伏せてから切る）。"""
    scanner = _scanner(tmp_path)
    _finish_probe(scanner, "xss", error="x" * 190 + SECRET)
    raw = (tmp_path / MEMORY_FILENAME).read_text()
    assert SECRET[:6] not in raw
    work = scanner._harness.enqueue(AgentRole.PROBE_SPECIALIST, TARGET + "x", check_type="xss")
    assert SECRET[:6] not in scanner._build_work_task(work, [])

    from wscan.agent_experience_memory import episode_experience
    fields = episode_experience(
        {"status": "failed", "detail": "y" * 195 + SECRET}, run_id="r", check="xss",
        target="http://t.test/" + "a" * 180 + SECRET, state="s",
        redact=lambda v: v.replace(SECRET, "<redacted>") if isinstance(v, str) else v,
    )
    assert SECRET[:6] not in json.dumps(fields)


def test_record_cap_and_ttl_apply_to_file_and_keep_other_scopes(tmp_path):
    other = AgentExperienceMemory(tmp_path, target_scope_id="other")
    other.record(run_id="r", work_id="w", state_identity="", agent_version="", tool_version="",
                 skill_version="", action="a", attempt_id="foreign")
    memory = AgentExperienceMemory(tmp_path, target_scope_id="mine", max_records=5,
                                   retention_ttl_seconds=3600)
    common = dict(run_id="r", work_id="w", state_identity="", agent_version="", tool_version="",
                  skill_version="", action="a")
    memory.record(**common, attempt_id="expired", timestamp=time.time() - 7200)
    for i in range(20):
        memory.record(**common, attempt_id=f"a{i}")
    lines = (tmp_path / MEMORY_FILENAME).read_text().splitlines()
    ids = [json.loads(x)["attempt_id"] for x in lines]
    assert "expired" not in ids and "a0" not in ids and "a19" in ids
    assert "foreign" in ids
    assert len(lines) == 6  # 自 scope 5 件＋別 scope 1 件
    assert not list(tmp_path.glob("*.tmp"))


def test_oversized_file_is_read_from_tail_with_trace(tmp_path, monkeypatch):
    import wscan.agent_experience_memory as mem
    scope = target_scope_for(TARGET)
    seed = AgentExperienceMemory(tmp_path / "seed", target_scope_id=scope)
    seed.record(run_id="r", work_id="w", state_identity="", agent_version="", tool_version="",
                skill_version="", action="a", attempt_id="last")
    row = (tmp_path / "seed" / MEMORY_FILENAME).read_text()
    (tmp_path / MEMORY_FILENAME).write_text("x" * 5000 + "\n" + "junk\n" * 50 + row)

    monkeypatch.setattr(mem, "MAX_LOAD_BYTES", len(row) + 60)
    loaded = AgentExperienceMemory(tmp_path, target_scope_id=scope)
    assert any(n.startswith("bytes_truncated:") for n in loaded.load_notes)
    assert [r.attempt_id for r in loaded.records] == ["last"]

    monkeypatch.setattr(mem, "MAX_LOAD_BYTES", 10_000_000)
    monkeypatch.setattr(mem, "MAX_LOAD_LINES", 3)
    scanner = _scanner(tmp_path)
    assert any(n.startswith("agent_memory_truncated:lines_truncated:")
               for n in scanner._observability_notes)
    assert [r.attempt_id for r in scanner._experience.records] == ["last"]


def test_without_skills_at_least_one_row_fits(tmp_path):
    scanner = _scanner(tmp_path)
    # 行の大きさによっては、見出しの見積もり不足で描画後に上限を超え、全行が落ちていた
    for _ in range(15):
        _finish_probe(scanner, "xss", error="x" * 60)
    work = scanner._harness.enqueue(AgentRole.PROBE_SPECIALIST, TARGET + "x", check_type="xss")
    text = scanner._experience_context(work, "")
    assert HEADER in text and '"attempt_id"' in text
    assert estimate_tokens(text) <= AGENT_CONTEXT_TOKEN_BUDGET


LOCAL_PATH = "/Users/alice/Library/Caches/ms-playwright/chromium-1/chrome"


def test_exception_message_with_local_path_reaches_neither_file_nor_prompt(tmp_path, monkeypatch):
    """例外の生メッセージ（ローカルパス）は detail・記憶ファイル・次の prompt に出さない。"""
    import asyncio
    import sys
    import types
    from unittest.mock import patch

    from tests.fixtures.agent_eval_fake import FakeController

    class _FailingAgent:
        def __init__(self, **_kwargs):
            pass

        async def run(self, **_kwargs):
            raise RuntimeError(f"BrowserType.launch: Executable doesn't exist at {LOCAL_PATH}")

    class _FakeBrowser:
        def __init__(self, **_kwargs):
            pass

        async def stop(self):
            return None

    browser_use = types.ModuleType("browser_use")
    browser_use.Controller = FakeController
    browser_use.Agent = _FailingAgent
    browser_use.Browser = _FakeBrowser
    browser_use.BrowserSession = _FakeBrowser
    profile = types.ModuleType("browser_use.browser.profile")
    profile.BrowserProfile = type("FakeBrowserProfile", (), {"__init__": lambda self, **_kw: None})
    monkeypatch.setitem(sys.modules, "browser_use", browser_use)
    monkeypatch.setitem(sys.modules, "browser_use.browser.profile", profile)

    scanner = AgentBrowserScanner(
        target_url=TARGET, harness_output_dir=tmp_path, checks=["xss"],
        experience_memory=True, llm_provider="ollama", llm_model="m", agent_vision="off",
    )

    async def ready(_session):
        return True

    monkeypatch.setattr(scanner, "_enable_request_scoped_headers", ready)
    monkeypatch.setattr(scanner, "_enable_agent_network_guard", ready)
    with patch("wscan.llm_agent_browser.check_agent_config_directory", return_value=(True, "")), \
            patch("wscan.llm_agent_browser._build_llm", return_value=object()):
        asyncio.run(scanner.run())

    outcomes = scanner._harness.state.episode_outcomes
    assert outcomes and outcomes[-1]["detail"] == "RuntimeError"
    state = json.loads((tmp_path / "agent_state.json").read_text())
    assert "/Users/alice" not in json.dumps(state["episode_outcomes"])
    assert "/Users/alice" not in (tmp_path / MEMORY_FILENAME).read_text()
    work = scanner._harness.enqueue(AgentRole.EXPLORER, TARGET)
    assert "/Users/alice" not in scanner._build_work_task(work, [])


def test_memory_keeps_only_code_like_detail():
    from wscan.agent_experience_memory import episode_experience
    raw = episode_experience({"status": "failed", "detail": f"open failed at {LOCAL_PATH}"},
                             run_id="r", check="", target=TARGET, state="s")
    code = episode_experience({"status": "failed", "detail": "TimeoutError"},
                              run_id="r", check="", target=TARGET, state="s")
    assert raw["metadata"]["detail"] == "other"
    assert code["metadata"]["detail"] == "TimeoutError"


def test_two_writers_on_same_output_keep_each_others_rows(tmp_path):
    """別プロセス相当の 2 インスタンスが交互に書いても、相手の行を消さない。"""
    common = dict(run_id="r", work_id="w", state_identity="", agent_version="", tool_version="",
                  skill_version="", action="a")
    first = AgentExperienceMemory(tmp_path, target_scope_id="A")
    second = AgentExperienceMemory(tmp_path, target_scope_id="B")
    same_scope = AgentExperienceMemory(tmp_path, target_scope_id="A")
    for i in range(3):
        first.record(**common, attempt_id=f"a{i}")
        second.record(**common, attempt_id=f"b{i}")
        same_scope.record(**common, attempt_id=f"c{i}")
    ids = {json.loads(x)["attempt_id"] for x in (tmp_path / MEMORY_FILENAME).read_text().splitlines()}
    assert ids == {f"{p}{i}" for p in "abc" for i in range(3)}
    assert not list(tmp_path.glob("*.tmp"))
