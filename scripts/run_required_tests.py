"""Fail-closed runner for the required CI test allowlist."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

try:
    from . import ci_test_selection
except ImportError:
    import ci_test_selection

MIN_ALLOWLIST_ENTRIES = 1
ALLOWLIST = Path("tests/ci_required_allowlist.txt")
EXCLUSIONS = Path("tests/ci_required_exclusions.txt")


def _read_entries(path: Path) -> list[tuple[str, str]]:
    if not path.is_file():
        raise ValueError(f"missing selection file: {path.as_posix()}")
    entries = ci_test_selection.parse_list(path.read_text(encoding="utf-8"))
    if not entries:
        raise ValueError(f"empty selection file: {path.as_posix()}")
    for entry, _ in entries:
        if any(ch.isspace() for ch in entry):
            raise ValueError(f"malformed selection entry: {entry!r}")
        if "*" in entry or "?" in entry or "[" in entry or "]" in entry:
            raise ValueError(f"pattern is not allowed: {entry!r}")
    if len({entry for entry, _ in entries}) != len(entries):
        raise ValueError(f"duplicate selection entry in {path.as_posix()}")
    return entries


def _pytest_args(allow: list[tuple[str, str]]) -> list[str]:
    return [entry for entry, _ in allow]


def validate(root: Path) -> list[str]:
    try:
        allow = _read_entries(root / ALLOWLIST)
        excluded = _read_entries(root / EXCLUSIONS)
    except (OSError, UnicodeError, ValueError) as exc:
        return [str(exc)]

    if len(allow) < MIN_ALLOWLIST_ENTRIES:
        return [
            f"required allowlist has {len(allow)} entries; "
            f"minimum is {MIN_ALLOWLIST_ENTRIES}"
        ]

    problems = ci_test_selection.classification_problems(root, allow, excluded)
    problems.extend(ci_test_selection.attack_problems(root, allow))
    known_files = {
        path.relative_to(root).as_posix(): path
        for path in ci_test_selection.test_files(root)
    }
    danger = ci_test_selection.dangerous_modules(root)
    for entry, _ in allow:
        if "::" not in entry and entry in known_files:
            if not ci_test_selection.collect_nodes(known_files[entry], root, danger):
                problems.append(f"allowlist file has no test nodes: {entry}")
    return problems


def main(root: Path = Path(__file__).resolve().parents[1]) -> int:
    problems = validate(root)
    if problems:
        for problem in problems:
            print(f"required test selection: {problem}", file=sys.stderr)
        return 2

    allow = _read_entries(root / ALLOWLIST)
    command = [sys.executable, "-m", "pytest", "-q", *_pytest_args(allow)]
    env = os.environ.copy()
    env["WSCAN_NO_AUTO_OPEN"] = "1"
    env["PLAYWRIGHT_HTML_OPEN"] = "never"
    completed = subprocess.run(command, cwd=root, env=env)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
