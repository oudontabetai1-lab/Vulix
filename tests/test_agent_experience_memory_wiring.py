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
