"""Browser auto-open policy shared by the CLI and scan engines."""

from __future__ import annotations

import os
from typing import Mapping
import webbrowser

_TRUTHY_VALUES = frozenset({"1", "true", "yes", "on"})
# テスト・CI でサブプロセスへ必ず伝播させる自動起動抑止フラグ。
NO_AUTO_OPEN_ENV: Mapping[str, str] = {
    "WSCAN_NO_AUTO_OPEN": "1",
    "PLAYWRIGHT_HTML_OPEN": "never",
}
_AUTO_OPEN_DISABLE_KEYS = (
    "WSCAN_NO_AUTO_OPEN",
    "CI",
    "WSCAN_TEST_MODE",
    "WSCAN_UI_TEST",
)


def _is_truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in _TRUTHY_VALUES


def auto_open_disabled(env: Mapping[str, str] | None = None) -> bool:
    """Return whether browser auto-opening is disabled for tests or CI."""
    source = os.environ if env is None else env
    return any(_is_truthy(source.get(key)) for key in _AUTO_OPEN_DISABLE_KEYS)


def open_in_browser(url: str) -> bool:
    """Open a URL unless the current environment disables automatic opening."""
    if auto_open_disabled():
        return False
    return bool(webbrowser.open(url))
