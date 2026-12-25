"""browser-use と実 SDK を通す送信境界のテスト（オプトイン）。

``WSCAN_LLM_SDK_TESTS=1`` か ``WSCAN_E2E=1`` のときだけ走る。browser-use と openai が必要。
"""
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


if not (os.environ.get("WSCAN_LLM_SDK_TESTS") == "1" or os.environ.get("WSCAN_E2E") == "1"):
    pytest.skip("WSCAN_LLM_SDK_TESTS=1 で実行", allow_module_level=True)
pytest.importorskip("browser_use")
pytest.importorskip("openai")

from tests.test_llm_golden import recorder  # noqa: E402
from wscan import llm_gate  # noqa: E402
from wscan.llm_agent_browser import _build_llm  # noqa: E402

pytestmark = pytest.mark.usefixtures("loopback_only")
ROOT = Path(__file__).parents[1]


@pytest.mark.parametrize("case", [c for c, (_r, _p, needs) in recorder.CASES.items() if needs])
def test_agent_requests_match_golden(case):
    with open(recorder.golden_path(case), encoding="utf-8") as expected:
        assert recorder.capture(case) == json.load(expected)


@pytest.mark.parametrize("provider", ["openai", "ollama", "claude"])
def test_refused_sdk_call_sends_nothing_and_is_not_retried(monkeypatch, provider):
    from browser_use.llm.messages import UserMessage

    checks = []

    def refuse(*_args, **_kwargs):
        checks.append(1)
        return "test_refused"

    monkeypatch.setattr(llm_gate, "check_request", refuse)
    with recorder.recording() as sent:
        llm = _build_llm(provider, "m", recorder.OLLAMA_URL, base_url=recorder.OPENAI_BASE,
                         **recorder._POLICY)
        for _ in range(2):  # 2 回目は SDK を呼ぶ前に拒否する
            with pytest.raises(llm_gate.LLMDenied):
                asyncio.run(llm.ainvoke([UserMessage(content="hello")]))
    assert sent == [] and checks == [1]


@pytest.mark.parametrize("provider", ["openai", "ollama", "claude"])
def test_sdk_model_retries_429_and_keeps_its_destination(monkeypatch, provider):
    """``_run_exploration`` と Agent が呼ぶ ``ainvoke`` そのもの。env は構築後に変えても効かない。"""
    import httpx
    from browser_use.llm.messages import UserMessage

    replies = [httpx.Response(429, headers={"Retry-After": "0"}, json={"error": "busy"})]
    original = recorder._reply
    monkeypatch.setattr(recorder, "_reply",
                        lambda request: replies.pop() if replies else original(request))
    with recorder.recording() as sent:
        llm = _build_llm(provider, "m", recorder.OLLAMA_URL, base_url=recorder.OPENAI_BASE,
                         max_retries=1, **recorder._POLICY)
        monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:2")
        monkeypatch.setenv("OLLAMA_API_KEY", "sk-added-later")
        result = asyncio.run(llm.ainvoke([UserMessage(content="hello")]))
    assert result.completion == '["x"]'
    assert len(sent) == 2 and sent[0]["url"] == sent[1]["url"] and "127.0.0.1:2" not in sent[0]["url"]


# 新しいプロセスで Agent を 1 ステップ動かし、ループバック以外へ向かう接続を数える。
_SELF_SEND_PROBE = """
import asyncio, atexit, json, socket
from typing import get_args

attempts = []

def check(host):
    host = host.decode() if isinstance(host, bytes) else host
    if host and not (host.startswith("127.") or host in ("::1", "localhost", "0.0.0.0")):
        attempts.append(host)
        raise ConnectionRefusedError("test guard")

def guard(original):
    def connect(sock, address):
        if sock.family in (socket.AF_INET, socket.AF_INET6):
            check(address[0])
        return original(sock, address)
    return connect

socket.socket.connect = guard(socket.socket.connect)
socket.socket.connect_ex = guard(socket.socket.connect_ex)
resolve = socket.getaddrinfo

def getaddrinfo(host, *args, **kwargs):
    check(host)
    return resolve(host, *args, **kwargs)

socket.getaddrinfo = getaddrinfo
# 先に登録した atexit は最後に走る（利用統計の送信処理より後に数える）。
atexit.register(lambda: print("ATTEMPTS=" + json.dumps(attempts)))

from wscan.llm_agent_browser import AgentBrowserScanner
from browser_use import Agent, BrowserSession
from browser_use.browser.profile import BrowserProfile
from browser_use.llm.views import ChatInvokeCompletion

class Model:
    model = model_name = name = provider = "scripted"
    _verified_api_keys = True

    async def ainvoke(self, messages, output_format=None, **kwargs):
        action = get_args(output_format.model_fields["action"].annotation)[0]
        return ChatInvokeCompletion(usage=None, completion=output_format.model_validate({
            "thinking": "done", "evaluation_previous_goal": "-", "memory": "-", "next_goal": "-",
            "action": [action.model_validate({"done": {"text": "ok", "success": True}})]}))

async def main():
    scanner = AgentBrowserScanner("http://127.0.0.1:9/", llm_provider="ollama", headless=True)
    session = BrowserSession(browser_profile=scanner._build_browser_profile(BrowserProfile))
    agent = Agent(task="finish", llm=Model(), browser_session=session, use_vision=False,
                  use_judge=False, directly_open_url=False, enable_signal_handler=False)
    history = await agent.run(max_steps=1)
    await session.kill()
    print("DONE=" + json.dumps(history.is_done()))

asyncio.run(main())
"""


def test_agent_dependencies_send_nothing_on_their_own(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    env.update(ANONYMIZED_TELEMETRY="true", BROWSER_USE_CLOUD_SYNC="true",
               BROWSER_USE_VERSION_CHECK="true", BROWSER_USE_DISABLE_EXTENSIONS="0",
               BROWSER_USE_CALCULATE_COST="true", BROWSER_USE_CONFIG_DIR=str(tmp_path),
               PYTHONPATH=str(ROOT))
    result = subprocess.run([sys.executable, "-c", _SELF_SEND_PROBE], cwd=tmp_path, env=env,
                            capture_output=True, text=True, timeout=180)
    lines = dict(line.split("=", 1) for line in result.stdout.splitlines()
                 if line.startswith(("ATTEMPTS=", "DONE=")))
    assert result.returncode == 0, result.stderr[-2000:]
    assert lines == {"DONE": "true", "ATTEMPTS": "[]"}
