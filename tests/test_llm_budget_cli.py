"""LLM の費用上限の設定不足を、CLI が理由だけで伝えること（CLI を子プロセスで起動する）。"""
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("extra", [["--no-monitor"], []], ids=["no-monitor", "monitor"])
def test_cli_explains_a_missing_price_without_a_traceback(tmp_path, extra):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = {**os.environ, "WSCAN_NO_AUTO_OPEN": "1", "WSCAN_STATE_DIR": str(tmp_path / "state"),
           "WSCAN_LLM_API_KEY": "dummy", "COLUMNS": "400"}
    root = Path(__file__).resolve().parents[1]
    done = subprocess.run(
        [sys.executable, str(root / "main.py"), "scan", "http://127.0.0.1:9/", "--checks", "xss",
         "--llm", "openai_compatible", "--llm-base-url", "http://127.0.0.1:9/v1",
         "--llm-budget-cost-usd", "1", "--output", str(tmp_path / "out"), "--port", str(port), *extra],
        cwd=root, env=env, capture_output=True, text=True, timeout=90)
    text = done.stdout + done.stderr
    assert done.returncode == 1, text
    assert text.count("単価（price）が設定されていない") == 1
    assert "Traceback" not in text and str(root / "wscan") not in text
