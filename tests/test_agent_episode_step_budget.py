"""Synthetic callback-to-harness accounting; no browser, LLM or network."""
from types import SimpleNamespace

import pytest

from tests.test_agent_harness import spec
from wscan.agent_harness import AgentHarness
from wscan.llm_agent_browser import AgentBrowserScanner


@pytest.mark.asyncio
async def test_five_single_step_episodes_charge_five_steps(tmp_path):
    harness = AgentHarness(tmp_path, spec(max_steps=10))
    scanner = AgentBrowserScanner("http://fixture.test", checks=["xss"], max_steps=10)
    scanner._harness = harness
    for episode in range(5):
        scanner._active_episode_id = f"episode-{episode}"
        scanner._episode_offset = harness.session_consumed_steps
        await scanner._on_step(SimpleNamespace(url="http://fixture.test"), SimpleNamespace(action=[]), 1)
        assert harness.state.consumed_steps == episode + 1
        assert scanner._step_count == episode + 1
        assert harness.state.stop_reason != "budget_exhausted"
    assert harness.state.consumed_steps == 5
    assert harness.remaining_steps == 5
