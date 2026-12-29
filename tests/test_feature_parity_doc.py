"""機能パリティ台帳 (docs/feature_parity_ja.md) が API route と CLI サブコマンドを網羅していることを検証する。"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

import main
from wscan.monitor import MonitorServer

ROOT = Path(__file__).resolve().parent.parent
LEDGER_PATH = ROOT / "docs" / "feature_parity_ja.md"

_BACKTICK_RE = re.compile(r"`([^`]+)`")
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "WS"})


def _collect_app_routes() -> set[tuple[str, str]]:
    """MonitorServer().app の全 route を (method_spec, path) の集合として返す。"""
    server = MonitorServer()
    found: set[tuple[str, str]] = set()
    for route in server.app.routes:
        path = getattr(route, "path", None)
        if not path:
            continue
        methods = sorted(getattr(route, "methods", set()) or set())
        if not methods and type(route).__name__ == "APIWebSocketRoute":
            methods = ["WS"]
        if not methods:
            found.add(("", path))
        elif set(methods) == {"GET", "HEAD"}:
            found.add(("GET,HEAD", path))
        else:
            for m in methods:
                found.add((m, path))
    return found


def _collect_cli_subcommands() -> set[str]:
    """main._build_parser() の全サブコマンド名を返す。"""
    parser = main._build_parser()
    subcommands: set[str] = set()
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            subcommands.update(action.choices.keys())
    return subcommands


def _parse_ledger_tokens(text: str) -> tuple[set[tuple[str, str]], set[str]]:
    """台帳本文（除外一覧を含む）から記載済み (method, path) と CLI サブコマンド名を抽出する。"""
    routes: set[tuple[str, str]] = set()
    cli_tokens: set[str] = set()
    for line in text.splitlines():
        if not line.lstrip().startswith("|"):
            continue
        for token in _BACKTICK_RE.findall(line):
            parts = token.strip().split()
            if not parts:
                continue
            if parts[0].startswith("/"):
                routes.add(("", parts[0]))
                continue
            if len(parts) >= 2 and parts[1].startswith("/"):
                method_part = parts[0]
                if method_part == "GET,HEAD" or method_part in _HTTP_METHODS:
                    routes.add((method_part, parts[1]))
                    continue
            # CLI サブコマンド列の先頭トークン（例: "scan --resume" -> "scan"）
            cmd = parts[0]
            if re.fullmatch(r"[a-z][a-z0-9-]*", cmd):
                cli_tokens.add(cmd)
    return routes, cli_tokens


def find_missing_entries(
    doc_text: str,
    routes: set[tuple[str, str]],
    subcommands: set[str],
) -> tuple[list[str], list[str]]:
    documented_routes, documented_cmds = _parse_ledger_tokens(doc_text)
    missing_routes = sorted(
        f"{m} {p}".strip() for (m, p) in (routes - documented_routes)
    )
    missing_cmds = sorted(subcommands - documented_cmds)
    return missing_routes, missing_cmds


def test_feature_parity_ledger_covers_all_routes_and_cli_subcommands():
    text = LEDGER_PATH.read_text(encoding="utf-8")
    missing_routes, missing_cmds = find_missing_entries(
        text,
        _collect_app_routes(),
        _collect_cli_subcommands(),
    )
    assert missing_routes == [], f"docs/feature_parity_ja.md に未記載の API route があります: {missing_routes}"
    assert missing_cmds == [], f"docs/feature_parity_ja.md に未記載の CLI サブコマンドがあります: {missing_cmds}"


def test_feature_parity_ledger_detects_missing_route_and_subcommand():
    text = LEDGER_PATH.read_text(encoding="utf-8")
    missing_routes, missing_cmds = find_missing_entries(
        text,
        {("POST", "/api/v1/undocumented-route")},
        {"undocumented-cmd"},
    )
    assert missing_routes == ["POST /api/v1/undocumented-route"]
    assert missing_cmds == ["undocumented-cmd"]
