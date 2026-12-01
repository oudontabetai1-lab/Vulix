"""Shared browser-use fakes for deterministic Agent execution tests."""
from __future__ import annotations

import types


class FakeController:
    """登録と除外だけを模擬し、ブラウザやファイルを操作しない。"""

    def __init__(self, *, exclude_actions=()):
        names = {"navigate", "click", "input", "extract", "done",
                 "write_file", "read_file", "replace_file", "search", "upload_file", "save_as_pdf"}
        self.registry = types.SimpleNamespace(registry=types.SimpleNamespace(
            actions={name: (lambda name=name: name) for name in names - set(exclude_actions)}))

    def action(self, _description, **_kwargs):
        def register(function):
            self.registry.registry.actions[function.__name__] = function
            return function
        return register


class FakeHistory:
    def __init__(self, text: str, *, successful: bool = True):
        self.text = text
        self.successful = successful

    def is_successful(self) -> bool:
        return self.successful

    def final_result(self) -> str:
        return self.text

    def extracted_content(self) -> list[str]:
        return []

    def errors(self) -> list[str]:
        return []


class FakeBrowser:
    """Implements only the Browser methods used by AgentBrowserScanner tests."""

    def __init__(self, **_kwargs):
        pass

    async def stop(self) -> None:
        pass


def fake_browser_use(agent_class) -> types.ModuleType:
    module = types.ModuleType("browser_use")
    module.Controller = FakeController
    module.Agent = agent_class
    module.Browser = FakeBrowser
    return module
