"""Reusable isolated serve/browser test harness for UI v3 verification.

Provides:
- An isolated environment for running `main.py serve --no-open-browser`
- Clean teardown and process management (graceful SIGTERM with timeout and SIGKILL fallback)
- Chromium gating with explicit pytest.skip on missing browser or failed probe
- Deterministic non-secret baseline fixtures for Portal, Monitor, and Setup
- Responsive screenshot capture at 1440/1280/768 with PIL-free PNG IHDR dimension parsing
- Robust layout and console error assertion helpers
"""
from __future__ import annotations

import contextlib
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import warnings
from pathlib import Path
from typing import Any, Generator

import pytest

logger = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[1]

# Viewport presets required by UI v3 specifications
VIEWPORT_1440 = {"width": 1440, "height": 900}
VIEWPORT_1280 = {"width": 1280, "height": 800}
VIEWPORT_768 = {"width": 768, "height": 1024}
STANDARD_VIEWPORTS = {
    1440: VIEWPORT_1440,
    1280: VIEWPORT_1280,
    768: VIEWPORT_768,
}



@contextmanager
def _mock_llm_server():
    """127.0.0.1:0 で 4 provider 応答 + 307 転送を返す実 HTTP 模擬サーバー。"""
    hits: list[dict] = []
    fail_once, lock = {"left": 0}, threading.Lock()
    routes = {
        "/models": {"data": [{"id": "saved-m1"}]},
        "/api/tags": {"models": [{"name": "saved-ollama"}]},
        "/chat/completions": {"id": "c1", "object": "chat.completion", "created": 1, "model": "m-oai",
                              "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok-openai"}, "finish_reason": "stop"}],
                              "usage": {"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3}},
        "/api/chat": {"model": "m-oll", "created_at": "2026-01-01T00:00:00Z", "message": {"role": "assistant", "content": "ok-chat"}, "done": True},
        "/v1/messages": {"id": "m1", "type": "message", "role": "assistant", "model": "claude-saved",
                         "content": [{"type": "text", "text": "ok-claude"}], "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 2}},
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_a): pass
        def _send(self, code: int, data: bytes, ctype: str = "application/json"):
            self.send_response(code); self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
        def _handle(self, method: str):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
            with lock:
                hits.append({"method": method, "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": raw})
                if fail_once["left"] > 0:
                    fail_once["left"] -= 1
                    if fail_once.get("delay"):
                        import time
                        time.sleep(fail_once["delay"])
                    self.send_response(fail_once.get("status", 503)); self.end_headers(); return
            if self.path.startswith("/redir/"):
                self.send_response(307); self.send_header("Location", f"http://127.0.0.1:{srv.server_address[1]}/redirected-target"); self.end_headers(); return
            if self.path.endswith("/api/generate"):
                if json.loads(raw or "{}").get("stream"):
                    self._send(200, (json.dumps({"response": '{"fields":[{"name":"q","priority":1}],"page_purpose":"t"}', "done": True}) + "\n").encode(), "application/x-ndjson"); return
                payload = {"response": "ok-ollama"}
            elif ":generateContent" in self.path:
                payload = {"candidates": [{"content": {"parts": [{"text": "ok-gemini"}]}}]}
            else:
                payload = next((v for k, v in routes.items() if self.path.endswith(k)), None)
                if payload is None:
                    self.send_response(404); self.end_headers(); return
            self._send(200, json.dumps(payload).encode())
        do_GET = lambda self: self._handle("GET")
        do_POST = lambda self: self._handle("POST")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}", hits, fail_once
    finally:
        srv.shutdown(); srv.server_close(); t.join(timeout=2)



def find_free_port() -> int:
    """Find and return an available TCP port on localhost."""
    with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
        s.bind(("127.0.0.1", 0))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        return int(s.getsockname()[1])


_CHROMIUM_AVAILABLE_CACHE: tuple[bool, str] | None = None


def reset_chromium_cache() -> None:
    """Clear cached Chromium availability result (primarily for testing)."""
    global _CHROMIUM_AVAILABLE_CACHE
    _CHROMIUM_AVAILABLE_CACHE = None


def is_chromium_available(force_refresh: bool = False) -> tuple[bool, str]:
    """Check if Chromium is launchable via Playwright.

    Returns:
        (True, "") if Chromium can be launched.
        (False, reason) if Playwright is missing or Chromium fails to launch.
    """
    global _CHROMIUM_AVAILABLE_CACHE

    if os.environ.get("WSCAN_SKIP_BROWSER", "").strip().lower() in ("1", "true", "yes"):
        return False, "Browser tests explicitly disabled via WSCAN_SKIP_BROWSER"
    if os.environ.get("WSCAN_NO_BROWSER", "").strip().lower() in ("1", "true", "yes"):
        return False, "Browser tests explicitly disabled via WSCAN_NO_BROWSER"
    if os.environ.get("WSCAN_E2E", "").strip().lower() in ("0", "false", "no", "off"):
        return False, "E2E disabled via WSCAN_E2E=0"

    if not force_refresh and _CHROMIUM_AVAILABLE_CACHE is not None:
        return _CHROMIUM_AVAILABLE_CACHE

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        res = (False, "playwright package is not installed")
        _CHROMIUM_AVAILABLE_CACHE = res
        return res
    except Exception as exc:
        res = (False, f"playwright import error: {exc}")
        _CHROMIUM_AVAILABLE_CACHE = res
        return res

    result: dict[str, Any] = {}

    def _probe():
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                browser.close()
            result["ok"] = True
        except BaseException as exc:
            result["ok"] = False
            result["reason"] = f"Chromium launch failed: {exc}"

    thread = threading.Thread(target=_probe, daemon=True)
    thread.start()
    thread.join(timeout=10.0)

    if thread.is_alive():
        res = (False, "Chromium launch probe timed out after 10s")
    elif result.get("ok"):
        res = (True, "")
    else:
        res = (False, result.get("reason", "Chromium launch failed"))

    _CHROMIUM_AVAILABLE_CACHE = res
    return res


def require_browser(allow_skip_in_ci: bool = False) -> None:
    """Skip the test if Chromium browser is not available, or fail in CI environment."""
    available, reason = is_chromium_available()
    if not available:
        if os.environ.get("CI") and not os.environ.get("WSCAN_SKIP_BROWSER") and not allow_skip_in_ci:
            pytest.fail(f"Chromium browser is required in CI but failed to launch: {reason}")
        pytest.skip(reason)


SAFE_PASSTHROUGH_KEYS = frozenset({
    # Execution & paths
    "PATH",
    # Playwright browser cache & home
    "HOME",
    "PLAYWRIGHT_BROWSERS_PATH",
    "PLAYWRIGHT_HTML_OPEN",
    # Auto-open suppression
    "WSCAN_NO_AUTO_OPEN",
    # Windows system paths
    "SYSTEMROOT",
    "WINDIR",
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
    "HOMEPATH",
    "HOMEDRIVE",
    "COMSPEC",
    "PATHEXT",
    # Temporary directories
    "TMPDIR",
    "TEMP",
    "TMP",
    # Locale & encoding
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    # Terminal
    "TERM",
    # Python / Conda environment markers
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    "CONDA_DEFAULT_ENV",
    "PYTHONHOME",
    # TLS / CA certificates if configured
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
})

SAFE_EXTRA_ENV_KEYS = frozenset(
    SAFE_PASSTHROUGH_KEYS
    | {
        # Deterministic Python test runtime settings
        "PYTHONPATH",
        "PYTHONUNBUFFERED",
        "PYTHONIOENCODING",
        "PYTHONHASHSEED",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONDEBUG",
        "PYTHONUTF8",
        # Non-secret test flags & runner markers
        "WSCAN_TEST_MODE",
        "WSCAN_UI_TEST",
        "WSCAN_LOG_LEVEL",
        "WSCAN_ENV",
        "TESTING",
        "CI",
        "PYTEST_CURRENT_TEST",
    }
)


def sanitize_path_output(
    text: str,
    repo_root: Path | None = None,
    temp_dir: Path | None = None,
) -> str:
    """Sanitize absolute filesystem paths from command output and error messages.

    Replaces real absolute paths with safe relative representations or placeholders
    to avoid leaking local environment filesystem paths (e.g., /Users/..., /home/...).
    """
    if not text:
        return text

    sanitized = text

    # 1. Replace temporary working directory path
    if temp_dir is not None:
        t_str = str(temp_dir).rstrip("/\\")
        if t_str:
            sanitized = sanitized.replace(t_str, "<isolated_cwd>")
            if t_str.startswith("/private/var"):
                sanitized = sanitized.replace(t_str[len("/private"):], "<isolated_cwd>")

    # 2. Replace repository root with relative "."
    root = repo_root or REPO_ROOT
    r_str = str(root).rstrip("/\\")
    if r_str:
        sanitized = sanitized.replace(r_str, ".")
        if r_str.startswith("/private/var"):
            sanitized = sanitized.replace(r_str[len("/private"):], ".")

    # 3. Replace user home directory
    try:
        home_str = str(Path.home()).rstrip("/\\")
        if home_str and home_str != "/":
            sanitized = sanitized.replace(home_str, "~")
            if home_str.startswith("/private/var"):
                sanitized = sanitized.replace(home_str[len("/private"):], "~")
    except Exception:
        pass

    # 4. Replace Python virtualenv / conda prefix
    for prefix in (getattr(sys, "prefix", None), getattr(sys, "base_prefix", None)):
        if prefix:
            p_str = str(prefix).rstrip("/\\")
            if len(p_str) > 1 and p_str != "/":
                sanitized = sanitized.replace(p_str, "<python_env>")

    # 5. Regex replacement for any remaining user home absolute paths
    # macOS: /Users/<user>[/...] or /private/Users/...
    sanitized = re.sub(r"/(?:private/)?Users/[^\s/\"':\\()]+", "~", sanitized)
    # Linux: /home/<user>[/...]
    sanitized = re.sub(r"/home/[^\s/\"':\\()]+", "~", sanitized)
    # Windows: [A-Za-z]:\Users\<user>[\...]
    sanitized = re.sub(r"[A-Za-z]:\\+Users\\[^\s/\\\"':()]+", "~", sanitized)

    return sanitized


def build_sanitized_env(
    repo_root: Path | None = None,
    extra_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Create a minimal sanitized environment for isolated serve subprocess.

    Excludes parent credentials, API keys, tokens, and secrets while retaining
    essential system and runtime variables. Enforces allowlist on extra_env
    so unexpected or sensitive keys cannot bypass isolation.
    """
    env: dict[str, str] = {}
    for key in SAFE_PASSTHROUGH_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    # Deterministic test settings
    root = repo_root or REPO_ROOT
    env["PYTHONPATH"] = str(root)
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    # Enforce safe allowlist for extra_env
    if extra_env:
        for key, val in extra_env.items():
            if key in SAFE_EXTRA_ENV_KEYS and val is not None:
                env[key] = str(val)

    # 隔離サブプロセス内でのブラウザ・HTML レポート自動起動を常に抑止する。
    # 親環境や extra_env で弱められないよう allowlist 適用後に固定値で強制する。
    env["WSCAN_NO_AUTO_OPEN"] = "1"
    env["PLAYWRIGHT_HTML_OPEN"] = "never"

    return env


def parse_png_dimensions(data: bytes) -> tuple[int, int]:
    """Extract (width, height) from PNG IHDR chunk without PIL dependency.

    Format:
    - 8 bytes: PNG signature (\\x89PNG\\r\\n\\x1a\\n)
    - 4 bytes: Chunk length (0x0000000D = 13 bytes)
    - 4 bytes: Chunk type (b"IHDR")
    - 4 bytes: Width (big-endian uint32)
    - 4 bytes: Height (big-endian uint32)
    """
    if len(data) < 24:
        raise ValueError(f"Data too short for PNG header: {len(data)} bytes")
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("Invalid PNG signature")
    if data[12:16] != b"IHDR":
        raise ValueError("Missing IHDR chunk at expected offset")
    width, height = struct.unpack(">II", data[16:24])
    return int(width), int(height)


# -----------------------------------------------------------------------------
# Deterministic Baseline Fixtures
# -----------------------------------------------------------------------------

def seed_baseline_scans(output_dir: Path) -> list[str]:
    """Create deterministic non-secret scan fixtures in the isolated output directory."""
    output_dir.mkdir(parents=True, exist_ok=True)
    scan_ids = []

    # 1. Done scan with multiple findings of diverse severities
    id1 = "20261026_100000"
    scan_ids.append(id1)
    dir1 = output_dir / id1
    dir1.mkdir(parents=True, exist_ok=True)
    (dir1 / "report.html").write_text(
        "<!DOCTYPE html><html><head><title>Report 20261026_100000</title></head><body><h1>Scan Report</h1></body></html>",
        encoding="utf-8",
    )
    (dir1 / "evidence.json").write_text(
        json.dumps({
            "target": "http://store.internal.local",
            "scan_date": "2026-10-26T10:00:00",
            "status": "done",
            "coverage": {"pages_crawled": 12, "forms_tested": 8},
            "findings": [
                {
                    "id": "f_xss_01",
                    "check_type": "xss",
                    "severity": "critical",
                    "url": "http://store.internal.local/search?q=test",
                    "evidence": "Reflected parameter in HTML without sanitization",
                },
                {
                    "id": "f_sqli_01",
                    "check_type": "sqli",
                    "severity": "high",
                    "url": "http://store.internal.local/products?id=1",
                    "evidence": "Boolean equivalence difference observed",
                },
                {
                    "id": "f_cors_01",
                    "check_type": "cors",
                    "severity": "medium",
                    "url": "http://store.internal.local/api/profile",
                    "evidence": "Access-Control-Allow-Origin: * with credentials",
                },
            ],
        }, indent=2),
        encoding="utf-8",
    )

    # 2. Done scan with low severity
    id2 = "20261026_110000"
    scan_ids.append(id2)
    dir2 = output_dir / id2
    dir2.mkdir(parents=True, exist_ok=True)
    (dir2 / "report.html").write_text(
        "<!DOCTYPE html><html><body>Report 20261026_110000</body></html>",
        encoding="utf-8",
    )
    (dir2 / "evidence.json").write_text(
        json.dumps({
            "target": "http://api.internal.local",
            "scan_date": "2026-10-26T11:00:00",
            "status": "done",
            "coverage": {"pages_crawled": 5, "forms_tested": 0},
            "findings": [
                {
                    "id": "f_sec_01",
                    "check_type": "security_headers",
                    "severity": "low",
                    "url": "http://api.internal.local/health",
                    "evidence": "Missing Strict-Transport-Security header",
                },
            ],
        }, indent=2),
        encoding="utf-8",
    )

    # 3. Aborted scan with no findings
    id3 = "20261026_120000"
    scan_ids.append(id3)
    dir3 = output_dir / id3
    dir3.mkdir(parents=True, exist_ok=True)
    (dir3 / "evidence.json").write_text(
        json.dumps({
            "target": "http://admin.internal.local",
            "scan_date": "2026-10-26T12:00:00",
            "status": "aborted",
            "coverage": {"pages_crawled": 1, "forms_tested": 0},
            "findings": [],
        }, indent=2),
        encoding="utf-8",
    )

    return scan_ids


def seed_representative_scans(output_dir: Path) -> dict[str, str]:
    """Create comprehensive deterministic non-secret fixtures for normal, agent, and hybrid scans."""
    output_dir.mkdir(parents=True, exist_ok=True)
    scans: dict[str, str] = {}

    # 1. Normal Scan (Completed with multiple findings)
    id_normal_done = "20261026_100000"
    scans["normal_done"] = id_normal_done
    d_norm = output_dir / id_normal_done
    d_norm.mkdir(parents=True, exist_ok=True)
    (d_norm / "report.html").write_text("<!DOCTYPE html><html><body>Report 20261026_100000</body></html>", encoding="utf-8")
    (d_norm / "scan_config.json").write_text(json.dumps({"config": {"url": "http://store.internal.local", "mode": "normal"}}), encoding="utf-8")
    (d_norm / "evidence.json").write_text(
        json.dumps({
            "target": "http://store.internal.local",
            "scan_date": "2026-10-26T10:00:00",
            "status": "done",
            "mode": "normal",
            "coverage": {"pages_crawled": 12, "forms_tested": 8},
            "visited_urls": [
                "http://store.internal.local",
                "http://store.internal.local/products",
                "http://store.internal.local/search?q=test",
                "http://store.internal.local/api/profile",
            ],
            "pages": [
                {
                    "url": "http://store.internal.local/search?q=test",
                    "depth": 1,
                    "forms": 1,
                    "form_details": [
                        {
                            "action": "http://store.internal.local/search",
                            "method": "post",
                            "fields": [{"name": "q", "type": "text"}],
                        }
                    ],
                }
            ],
            "findings": [
                {
                    "id": "f_xss_01",
                    "check_type": "xss",
                    "severity": "critical",
                    "url": "http://store.internal.local/search?q=test",
                    "field_name": "q",
                    "evidence": "Reflected parameter in HTML without sanitization",
                    "verified": True,
                    "verification_state": "reproduced",
                    "source": "scanner",
                },
                {
                    "id": "f_sqli_01",
                    "check_type": "sqli",
                    "severity": "high",
                    "url": "http://store.internal.local/products?id=1",
                    "field_name": "id",
                    "evidence": "Boolean equivalence difference observed",
                    "verified": True,
                    "verification_state": "reproduced",
                    "source": "scanner",
                },
                {
                    "id": "f_cors_01",
                    "check_type": "cors",
                    "severity": "medium",
                    "url": "http://store.internal.local/api/profile",
                    "field_name": "",
                    "evidence": "Access-Control-Allow-Origin: * with credentials",
                    "verified": True,
                    "verification_state": "reproduced",
                    "source": "scanner",
                },
            ],
        }, indent=2),
        encoding="utf-8",
    )

    # 2. Normal Scan (Empty - completed with 0 findings and 0 crawl nodes)
    id_normal_empty = "20261026_101000"
    scans["normal_empty"] = id_normal_empty
    d_empty = output_dir / id_normal_empty
    d_empty.mkdir(parents=True, exist_ok=True)
    (d_empty / "report.html").write_text("<!DOCTYPE html><html><body>Report Empty</body></html>", encoding="utf-8")
    (d_empty / "scan_config.json").write_text(json.dumps({"config": {"url": "http://empty.internal.local", "mode": "normal"}}), encoding="utf-8")
    (d_empty / "evidence.json").write_text(
        json.dumps({
            "target": "http://empty.internal.local",
            "scan_date": "2026-10-26T10:10:00",
            "status": "done",
            "mode": "normal",
            "coverage": {"pages_crawled": 0, "forms_tested": 0},
            "visited_urls": [],
            "findings": [],
        }, indent=2),
        encoding="utf-8",
    )

    # 3. Agent Scan (Completed with verified finding and unverified hypothesis finding)
    id_agent = "20261026_102000"
    scans["agent_done"] = id_agent
    d_agent = output_dir / id_agent
    d_agent.mkdir(parents=True, exist_ok=True)
    (d_agent / "report.html").write_text("<!DOCTYPE html><html><body>Agent Scan Report</body></html>", encoding="utf-8")
    (d_agent / "agent_summary.md").write_text("# Agent Autonomous Summary\n\nDiscovered 4 routes and 1 suspected SQL injection hypothesis.", encoding="utf-8")
    (d_agent / "scan_config.json").write_text(json.dumps({"config": {"url": "http://agent.internal.local", "mode": "agent"}}), encoding="utf-8")
    (d_agent / "evidence.json").write_text(
        json.dumps({
            "target": "http://agent.internal.local",
            "scan_date": "2026-10-26T10:20:00",
            "status": "done",
            "mode": "agent",
            "harness_status": "ok",
            "coverage_gaps": ["untested_admin_section"],
            "coverage": {"pages_crawled": 4, "forms_tested": 2},
            "visited_urls": [
                "http://agent.internal.local",
                "http://agent.internal.local/login",
                "http://agent.internal.local/dashboard",
            ],
            "findings": [
                {
                    "id": "f_agent_hyp_01",
                    "check_type": "sqli",
                    "severity": "high",
                    "url": "http://agent.internal.local/login",
                    "field_name": "username",
                    "evidence": "LLM hypothesis from login anomaly analysis (unconfirmed)",
                    "verified": False,
                    "verification_state": "assumed",
                    "source": "agent",
                    "agent_verified": False,
                },
                {
                    "id": "f_agent_ver_01",
                    "check_type": "xss",
                    "severity": "critical",
                    "url": "http://agent.internal.local/feedback",
                    "field_name": "comment",
                    "evidence": "Agent detected reflected parameter, confirmed by deterministic verifier",
                    "verified": True,
                    "verification_state": "reproduced",
                    "source": "agent",
                    "agent_verified": True,
                },
            ],
        }, indent=2),
        encoding="utf-8",
    )

    # 4. Hybrid Scan (Partial / Aborted with truncation and mixed findings)
    id_hybrid = "20261026_103000"
    scans["hybrid_partial"] = id_hybrid
    d_hybrid = output_dir / id_hybrid
    d_hybrid.mkdir(parents=True, exist_ok=True)
    (d_hybrid / "report.html").write_text("<!DOCTYPE html><html><body>Hybrid Partial Report</body></html>", encoding="utf-8")
    (d_hybrid / "scan_config.json").write_text(json.dumps({"config": {"url": "http://hybrid.internal.local", "mode": "hybrid"}}), encoding="utf-8")
    (d_hybrid / "checkpoint.json").write_text(
        json.dumps({
            "target_url": "http://hybrid.internal.local",
            "reached_urls": ["http://hybrid.internal.local", "http://hybrid.internal.local/catalog"],
            "truncation_counts": {"urls": 2},
            "exhausted_truncations": ["max_depth_reached"],
        }, indent=2),
        encoding="utf-8",
    )
    (d_hybrid / "evidence.json").write_text(
        json.dumps({
            "target": "http://hybrid.internal.local",
            "scan_date": "2026-10-26T10:30:00",
            "status": "aborted",
            "aborted": True,
            "mode": "hybrid",
            "coverage": {"pages_crawled": 3, "forms_tested": 1},
            "visited_urls": [
                "http://hybrid.internal.local",
                "http://hybrid.internal.local/catalog",
            ],
            "findings": [
                {
                    "id": "f_hybrid_xss_01",
                    "check_type": "xss",
                    "severity": "high",
                    "url": "http://hybrid.internal.local/catalog?item=1",
                    "field_name": "item",
                    "evidence": "Deterministic verifier confirmed reflected XSS",
                    "verified": True,
                    "verification_state": "reproduced",
                    "source": "scanner",
                },
                {
                    "id": "f_hybrid_agent_unrep",
                    "check_type": "os",
                    "severity": "critical",
                    "url": "http://hybrid.internal.local/tools/ping",
                    "field_name": "host",
                    "evidence": "Agent hypothesized command injection, verification attempt failed",
                    "verified": False,
                    "verification_state": "unreproduced",
                    "source": "agent",
                    "agent_verified": False,
                },
            ],
        }, indent=2),
        encoding="utf-8",
    )

    # 5. Scan in Error State (Unreachable target / corrupt evidence)
    id_error = "20261026_104000"
    scans["error_scan"] = id_error
    d_error = output_dir / id_error
    d_error.mkdir(parents=True, exist_ok=True)
    (d_error / "scan_config.json").write_text(json.dumps({"config": {"url": "http://error.internal.local"}}), encoding="utf-8")
    (d_error / "evidence.json").write_text(
        json.dumps({
            "target": "http://error.internal.local",
            "scan_date": "2026-10-26T10:40:00",
            "status": "error",
            "error": "Connection refused: target host offline",
            "findings": None,
        }, indent=2),
        encoding="utf-8",
    )

    # 6. Scan with Untested / Not-Checked / Unavailable Items
    id_unverified = "20261026_105000"
    scans["unverified_items"] = id_unverified
    d_unver = output_dir / id_unverified
    d_unver.mkdir(parents=True, exist_ok=True)
    (d_unver / "report.html").write_text("<!DOCTYPE html><html><body>Unverified Items Report</body></html>", encoding="utf-8")
    (d_unver / "scan_config.json").write_text(json.dumps({"config": {"url": "http://unverified.internal.local"}}), encoding="utf-8")
    (d_unver / "evidence.json").write_text(
        json.dumps({
            "target": "http://unverified.internal.local",
            "scan_date": "2026-10-26T10:50:00",
            "status": "done",
            "coverage": {"pages_crawled": 5, "forms_tested": 2},
            "visited_urls": ["http://unverified.internal.local/check"],
            "nodes": [
                {
                    "id": "node_unavail_01",
                    "kind": "page",
                    "url": "http://unverified.internal.local/unavail",
                    "label": "http://unverified.internal.local/unavail",
                    "findings_available": False,
                }
            ],
            "findings": [
                {
                    "id": "f_untested_01",
                    "check_type": "info_disclosure",
                    "severity": "low",
                    "url": "http://unverified.internal.local/info",
                    "field_name": "",
                    "evidence": "Static check candidate, dynamic test not executed",
                    "verified": None,
                    "verification_state": "untested",
                    "source": "scanner",
                },
                {
                    "id": "f_not_checked_01",
                    "check_type": "security_headers",
                    "severity": "info",
                    "url": "http://unverified.internal.local/headers",
                    "field_name": "",
                    "evidence": "Header validation skipped due to scanner timeout",
                    "verified": None,
                    "verification_state": "not_checked",
                    "source": "scanner",
                },
                {
                    "id": "f_unavailable_01",
                    "check_type": "jwt",
                    "severity": "medium",
                    "url": "http://unverified.internal.local/token",
                    "field_name": "auth",
                    "evidence": "JWT inspection endpoint unreachable",
                    "verified": None,
                    "verification_state": "unavailable",
                    "source": "scanner",
                },
                {
                    "id": "f_skipped_01",
                    "check_type": "csrf",
                    "severity": "medium",
                    "url": "http://unverified.internal.local/transfer",
                    "field_name": "token",
                    "evidence": "CSRF check skipped, manual confirmation required",
                    "verified": None,
                    "verification_state": "skipped",
                    "source": "scanner",
                },
            ],
        }, indent=2),
        encoding="utf-8",
    )

    seed_baseline_audit_log(output_dir)
    seed_baseline_settings(output_dir)

    return scans


def seed_baseline_audit_log(output_dir: Path) -> Path:
    """Create deterministic non-secret management audit log entries."""
    output_dir.mkdir(parents=True, exist_ok=True)
    audit_path = output_dir / "management_audit.jsonl"
    entries = [
        {
            "ts": "2026-10-26T10:00:00",
            "ip": "127.0.0.1",
            "action": "scan_start",
            "detail": "http://store.internal.local",
        },
        {
            "ts": "2026-10-26T10:15:00",
            "ip": "127.0.0.1",
            "action": "settings_update",
            "detail": "webhook_set=False enabled=False",
        },
        {
            "ts": "2026-10-26T10:30:00",
            "ip": "127.0.0.1",
            "action": "scan_complete",
            "detail": "http://store.internal.local",
        },
        {
            "ts": "2026-10-26T12:00:00",
            "ip": "127.0.0.1",
            "action": "scan_abort",
            "detail": "http://admin.internal.local",
        },
    ]
    audit_path.write_text(
        "\n".join(json.dumps(e) for e in entries) + "\n",
        encoding="utf-8",
    )
    return audit_path


def seed_baseline_settings(output_dir: Path) -> Path:
    """Create deterministic notification and general settings."""
    output_dir.mkdir(parents=True, exist_ok=True)
    settings_path = output_dir / "wscan_settings.json"
    data = {
        "notifications": {
            "enabled": False,
            "webhook_url": "",
            "notify_on_complete": False,
            "min_severity": "high",
        },
        "retention_days": 14,
        "retention_max_scans": 50,
    }
    settings_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return settings_path


def get_baseline_monitor_events() -> list[dict[str, Any]]:
    """Return a sequence of deterministic scan events for populating Live Monitor."""
    server_id = "srv_baseline_test"
    run_id = "run_baseline_101"
    scan_id = "20261026_100000"

    return [
        {
            "type": "scan_started",
            "server_id": server_id,
            "run_id": run_id,
            "scan_id": scan_id,
            "sequence": 1,
            "data": {
                "target": "http://store.internal.local",
                "checks": ["xss", "sqli", "os"],
            },
        },
        {
            "type": "status",
            "server_id": server_id,
            "run_id": run_id,
            "scan_id": scan_id,
            "sequence": 2,
            "data": {
                "message": "Phase: crawl (discovering endpoints)",
                "state": "scanning",
            },
        },
        {
            "type": "url_crawled",
            "server_id": server_id,
            "run_id": run_id,
            "scan_id": scan_id,
            "sequence": 3,
            "data": {
                "url": "http://store.internal.local/products",
                "status_code": 200,
            },
        },
        {
            "type": "sitemap",
            "server_id": server_id,
            "run_id": run_id,
            "scan_id": scan_id,
            "sequence": 4,
            "data": {
                "node": "http://store.internal.local/products",
                "parent": "http://store.internal.local",
                "depth": 1,
                "forms_count": 2,
            },
        },
        {
            "type": "finding",
            "server_id": server_id,
            "run_id": run_id,
            "scan_id": scan_id,
            "sequence": 5,
            "data": {
                "id": "f_live_xss_01",
                "check_type": "xss",
                "severity": "critical",
                "url": "http://store.internal.local/search?q=test",
                "evidence": "Payload rendered unescaped in <div> context",
                "status": "confirmed",
                "verified": True,
            },
        },
        {
            "type": "log",
            "server_id": server_id,
            "run_id": run_id,
            "scan_id": scan_id,
            "sequence": 6,
            "data": {
                "message": "[xss] Confirmed reflected XSS on /search?q=test",
                "level": "info",
            },
        },
    ]


# -----------------------------------------------------------------------------
# Isolated UI Test Harness
# -----------------------------------------------------------------------------

class UIHarness:
    """Isolated serve process and browser session context manager."""

    def __init__(
        self,
        port: int | None = None,
        seed_fixtures: bool = True,
        auth_token: str | None = None,
        repo_root: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> None:
        self.port = port or find_free_port()
        self.seed_fixtures = seed_fixtures
        self.auth_token = auth_token
        self.repo_root = repo_root or REPO_ROOT
        self.extra_env = extra_env

        self._temp_dir: tempfile.TemporaryDirectory | None = None
        self.output_dir: Path | None = None
        self.server_proc: subprocess.Popen | None = None
        self.server_url: str = f"http://127.0.0.1:{self.port}"

        self._playwright = None
        self._browser = None
        self._contexts: list[Any] = []
        self._page_errors: dict[Any, list[str]] = {}

    @staticmethod
    def _close_process_pipes(proc: subprocess.Popen) -> None:
        """Safely close standard I/O pipe descriptors of a process."""
        for pipe in (
            getattr(proc, "stdout", None),
            getattr(proc, "stderr", None),
            getattr(proc, "stdin", None),
        ):
            if pipe:
                try:
                    pipe.close()
                except Exception:
                    pass

    def _terminate_serve_process(
        self,
        proc: subprocess.Popen,
        timeout_terminate: float = 5.0,
        timeout_kill: float = 3.0,
    ) -> bool:
        """Terminate serve process with SIGKILL escalation and termination verification."""
        try:
            if proc.poll() is not None:
                return True

            # 1. Attempt graceful SIGTERM
            try:
                proc.terminate()
                try:
                    proc.wait(timeout=timeout_terminate)
                except (subprocess.TimeoutExpired, Exception):
                    pass
            except ProcessLookupError:
                return True
            except Exception as exc:
                logger.debug("Failed to send SIGTERM to serve process pid %s: %s", getattr(proc, "pid", None), exc)

            # 2. Escalate to SIGKILL if still running
            if proc.poll() is None:
                try:
                    proc.kill()
                    try:
                        proc.wait(timeout=timeout_kill)
                    except (subprocess.TimeoutExpired, Exception):
                        pass
                except ProcessLookupError:
                    return True
                except Exception as exc:
                    logger.debug("Failed to send SIGKILL to serve process pid %s: %s", getattr(proc, "pid", None), exc)

            # 3. Final verification of process termination via poll() / returncode
            is_terminated = proc.poll() is not None
            if not is_terminated:
                logger.warning(
                    "Serve process pid=%s could not be confirmed terminated after SIGTERM and SIGKILL escalation (poll=None)",
                    getattr(proc, "pid", None),
                )
            return is_terminated
        finally:
            self._close_process_pipes(proc)

    def cleanup(self) -> None:
        """Safely release all allocated resources (contexts, browser, playwright, server, tempdir)."""
        # 1. Close browser contexts
        try:
            for ctx in list(self._contexts):
                try:
                    ctx.close()
                except Exception:
                    pass
            self._contexts.clear()
        except Exception:
            pass

        # 2. Close browser
        try:
            if self._browser:
                try:
                    self._browser.close()
                except Exception:
                    pass
        finally:
            self._browser = None

        # 3. Stop Playwright
        try:
            if self._playwright:
                try:
                    self._playwright.stop()
                except Exception:
                    pass
        finally:
            self._playwright = None

        # 4. Terminate serve process and verify termination before discarding reference
        proc_terminated = True
        try:
            if self.server_proc:
                proc_terminated = self._terminate_serve_process(self.server_proc)
                if proc_terminated:
                    self.server_proc = None
        except Exception:
            proc_terminated = False

        # 5. Clean up temporary directory only if server process termination was confirmed
        try:
            if proc_terminated and self._temp_dir:
                try:
                    self._temp_dir.cleanup()
                except Exception:
                    pass
                self._temp_dir = None
                self.output_dir = None
        finally:
            if not proc_terminated:
                pid = getattr(self.server_proc, "pid", None)
                msg = f"Teardown incomplete: serve process (pid={pid}) termination could not be confirmed"
                logger.warning(msg)
                warnings.warn(msg, RuntimeWarning, stacklevel=2)
                raise RuntimeError(msg)

    def close(self) -> None:
        """Alias for cleanup to support manual lifecycle management."""
        self.cleanup()

    def __enter__(self) -> "UIHarness":
        require_browser()
        try:
            # 1. Create isolated temporary working directory
            self._temp_dir = tempfile.TemporaryDirectory(prefix="wscan_ui_harness_")
            tmp_path = Path(self._temp_dir.name)
            self.output_dir = tmp_path / "output"
            self.output_dir.mkdir(parents=True, exist_ok=True)

            # 2. Seed baseline fixtures if requested
            if self.seed_fixtures:
                seed_baseline_scans(self.output_dir)
                seed_baseline_audit_log(self.output_dir)
                seed_baseline_settings(self.output_dir)

            # 3. Launch python main.py serve --no-open-browser in isolated cwd with sanitized env
            env = build_sanitized_env(self.repo_root, extra_env=self.extra_env)
            env["WSCAN_STATE_DIR"] = str(tmp_path / "state")

            cmd = [
                sys.executable,
                str(self.repo_root / "main.py"),
                "serve",
                "--host", "127.0.0.1",
                "--port", str(self.port),
                "--no-open-browser",
            ]
            if self.auth_token:
                cmd.extend(["--auth-token", self.auth_token])

            self.server_proc = subprocess.Popen(
                cmd,
                cwd=str(tmp_path),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            # 4. Wait for server to come up and answer /health
            self._wait_for_server(timeout=12.0)

            # 5. Initialize Playwright and launch Chromium
            from playwright.sync_api import sync_playwright
            try:
                self._playwright = sync_playwright().start()
                self._browser = self._playwright.chromium.launch(headless=True)
            except Exception as exc:
                if os.environ.get("CI") and not os.environ.get("WSCAN_SKIP_BROWSER"):
                    pytest.fail(f"Chromium browser is required in CI but failed to launch during UI harness setup: {exc}")
                pytest.skip(f"Chromium launch failed during UI harness setup: {exc}")

            return self
        except BaseException as exc:
            tmp_path = Path(self._temp_dir.name) if self._temp_dir else None
            self.cleanup()
            msg = str(exc)
            sanitized_msg = sanitize_path_output(msg, repo_root=self.repo_root, temp_dir=tmp_path)
            if sanitized_msg != msg:
                try:
                    raise type(exc)(sanitized_msg) from None
                except TypeError:
                    raise RuntimeError(sanitized_msg) from None
            raise

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.cleanup()

    def _wait_for_server(self, timeout: float = 10.0) -> None:
        """Poll /health endpoint until it answers 200 or timeout expires."""
        import urllib.request
        deadline = time.time() + timeout
        health_url = f"{self.server_url}/health"

        while time.time() < deadline:
            if self.server_proc and self.server_proc.poll() is not None:
                stdout_bytes, stderr_bytes = self.server_proc.communicate()
                stdout_str = stdout_bytes.decode("utf-8", errors="replace")
                stderr_str = stderr_bytes.decode("utf-8", errors="replace")
                tmp_path = Path(self._temp_dir.name) if self._temp_dir else None
                s_stdout = sanitize_path_output(stdout_str, repo_root=self.repo_root, temp_dir=tmp_path)
                s_stderr = sanitize_path_output(stderr_str, repo_root=self.repo_root, temp_dir=tmp_path)
                raise RuntimeError(
                    f"Server process exited unexpectedly with code {self.server_proc.returncode}.\n"
                    f"STDOUT: {s_stdout}\n"
                    f"STDERR: {s_stderr}"
                )
            try:
                with urllib.request.urlopen(health_url, timeout=0.5) as resp:
                    if resp.status == 200:
                        return
            except Exception:
                time.sleep(0.1)

        raise TimeoutError(f"Server at {self.server_url} failed to respond to /health within {timeout}s")

    def new_page(self, width: int = 1440, height: int = 900) -> Any:
        """Create a new page with specified viewport and console/pageerror listening."""
        if not self._browser:
            raise RuntimeError("Browser is not initialized")
        viewport = {"width": width, "height": height}
        context = self._browser.new_context(viewport=viewport)
        self._contexts.append(context)

        page = context.new_page()
        errors: list[str] = []
        self._page_errors[page] = errors

        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
        page.on(
            "console",
            lambda msg: errors.append(f"console[{msg.type}]: {msg.text}")
            if msg.type == "error"
            else None,
        )

        return page

    def get_errors(self, page: Any) -> list[str]:
        """Return collected console and unhandled page errors for a page."""
        return list(self._page_errors.get(page, []))

    def clear_errors(self, page: Any) -> None:
        """Clear collected errors for a page."""
        if page in self._page_errors:
            self._page_errors[page].clear()

    def assert_no_errors(self, page: Any) -> None:
        """Assert no console.error or uncaught pageerror occurred."""
        errors = self.get_errors(page)
        assert not errors, f"Unexpected page errors encountered: {errors}"

    def assert_no_horizontal_overflow(self, page: Any, max_allowed: int | None = None) -> None:
        """Assert document layout does not overflow horizontally past the allowed width."""
        overflow_info = page.evaluate("""() => {
            const docWidth = document.documentElement.scrollWidth;
            const winWidth = window.innerWidth;
            const bodyWidth = document.body ? document.body.scrollWidth : 0;
            return {
                docWidth: docWidth,
                winWidth: winWidth,
                bodyWidth: bodyWidth,
            };
        }""")
        limit = max_allowed if max_allowed is not None else (overflow_info["winWidth"] + 1)
        assert overflow_info["docWidth"] <= limit, (
            f"Horizontal overflow detected: scrollWidth {overflow_info['docWidth']}px > limit {limit}px "
            f"(window.innerWidth: {overflow_info['winWidth']}px)"
        )

    def assert_focus_visible(self, page: Any, selector: str) -> None:
        """Assert the target interactive element exhibits a visible focus indicator upon focus."""
        page.focus(selector)
        page.locator(selector).evaluate("""(el) => {
            try { el.focus({ focusVisible: true }); } catch (_) { el.focus(); }
        }""")
        info = page.evaluate("""(sel) => {
            const el = document.querySelector(sel);
            if (!el) return { found: false, visible: false, reason: "Element not found" };
            const cs = window.getComputedStyle(el);
            const outlineStyle = cs.outlineStyle;
            const outlineWidth = parseFloat(cs.outlineWidth) || 0;
            const outlineColor = cs.outlineColor;
            const isOutlineVisible = outlineStyle !== 'none' && outlineWidth > 0 &&
                outlineColor !== 'transparent' && outlineColor !== 'rgba(0, 0, 0, 0)';
            const boxShadow = cs.boxShadow;
            const isBoxShadowVisible = boxShadow && boxShadow !== 'none';
            return {
                found: true,
                visible: isOutlineVisible || Boolean(isBoxShadowVisible),
                outlineStyle: outlineStyle,
                outlineWidth: outlineWidth,
                outlineColor: outlineColor,
                boxShadow: boxShadow,
            };
        }""", selector)
        assert info["found"], f"Element {selector} not found"
        assert info["visible"], f"Element {selector} does not have a visible focus indicator: {info}"

    def check_viewports_and_focus(
        self,
        page: Any,
        focus_selectors: list[str] | None = None,
        widths: tuple[int, ...] = (1440, 1280, 768),
    ) -> None:
        """Assert document layout fits within width limits for standard viewports and verify focus visibility."""
        selectors = focus_selectors or []
        for w in widths:
            preset = STANDARD_VIEWPORTS.get(w, {"width": w, "height": 900})
            page.set_viewport_size({"width": preset["width"], "height": preset["height"]})
            page.wait_for_timeout(100)
            self.assert_no_horizontal_overflow(page, max_allowed=preset["width"] + 1)
            for sel in selectors:
                if page.locator(sel).is_visible():
                    self.assert_focus_visible(page, sel)

    def save_doc_image(self, page: Any, name: str) -> None:
        """Capture documentation screenshot only when WSCAN_REFRESH_DOCS_IMAGES is truthy."""
        val = os.environ.get("WSCAN_REFRESH_DOCS_IMAGES", "").strip().lower()
        if val not in ("1", "true"):
            return
        dest_dir = self.repo_root / "docs" / "images"
        dest_dir.mkdir(parents=True, exist_ok=True)
        out_path = dest_dir / f"{name}.png"
        page.screenshot(path=str(out_path), full_page=False)

    def capture_screenshot(
        self,
        page: Any,
        name: str,
        width: int,
        dest_dir: Path | None = None,
    ) -> tuple[Path, int, int]:
        """Capture screenshot, verify dimensions via IHDR without PIL, and return (path, w, h)."""
        target_dir = dest_dir or (Path(self._temp_dir.name) / "screenshots")
        target_dir.mkdir(parents=True, exist_ok=True)
        out_path = target_dir / f"{name}_{width}.png"

        png_bytes = page.screenshot(path=str(out_path), full_page=False)
        parsed_w, parsed_h = parse_png_dimensions(png_bytes)
        assert parsed_w == width, f"Screenshot width mismatch: expected {width}, got {parsed_w}"

        return out_path, parsed_w, parsed_h

    def populate_live_monitor(self, page: Any) -> None:
        """Feed deterministic events into dashboard's handleEvent to populate all 3 panes."""
        page.evaluate("""() => {
            if (typeof handleEvent !== "function") return;
            handleEvent({
                type: "scan_snapshot",
                sequence: 6,
                data: {
                    status: "scanning",
                    findings: [
                        {
                            id: "f_live_xss_01",
                            check_type: "xss",
                            severity: "critical",
                            url: "http://store.internal.local/search?q=test",
                            confirmed: true,
                            verified: true
                        }
                    ],
                    findings_count: 1,
                    total_findings_count: 1,
                    confirmed_findings_count: 1,
                    page_count: 4,
                    check_counts: {xss: 1, sqli: 0},
                    url_order: ["http://store.internal.local", "http://store.internal.local/products"],
                    phase: "attack"
                }
            });
            if (typeof addEventLog === "function") {
                addEventLog("status", "Scan started on http://store.internal.local");
                addEventLog("finding", "[xss] Critical XSS verified");
            }
            if (typeof addSiteMapNode === "function") {
                addSiteMapNode("http://store.internal.local", null);
                addSiteMapNode("http://store.internal.local/products", "http://store.internal.local");
            }
        }""")
        page.wait_for_timeout(100)

    def seed_representative_scans(self) -> dict[str, str]:
        """Populate isolated output directory with representative scans."""
        if not self.output_dir:
            raise RuntimeError("Harness output directory is not initialized")
        return seed_representative_scans(self.output_dir)


@pytest.fixture
def ui_harness() -> Generator[UIHarness, None, None]:
    """Pytest fixture providing an isolated UIHarness instance."""
    require_browser()
    harness = UIHarness()
    try:
        with harness:
            yield harness
    finally:
        harness.cleanup()
