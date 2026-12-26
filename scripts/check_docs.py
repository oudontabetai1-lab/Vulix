"""Validate local Markdown references, documented CLI options, and configuration examples offline."""
from __future__ import annotations

import argparse
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
import difflib
import html
import io
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time
from urllib.parse import unquote, urlsplit

import httpx
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; VulixDocsLinkChecker/1.0)"
DEFAULT_SKIP_FILE = ROOT / "config" / "docs_link_skip.txt"
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_REFERENCE = re.compile(r"^ {0,3}\[([^]]+)\]:\s*(?:<([^>]+)>|(\S+))", re.M)
_INLINE = re.compile(r"(!?)\[([^]\n]+)\]\(\s*(<[^>\n]*>|(?:\\.|[^()\s]|\([^()\n]*\))*)(?:\s+['\"][^\n]*?['\"])?\s*\)")
_AUTOLINK = re.compile(r"<(https?://[^<>\s]+)>", re.I)
_REF_USE = re.compile(r"(!?)\[([^]\n]+)\](?:\[([^]\n]*)\])?")
_ANCHOR = re.compile(r"<a\s+[^>]*(?:id|name)\s*=\s*(['\"])(.*?)\1", re.I)
_OPTION_TOKEN = re.compile(r"^--?[A-Za-z][A-Za-z0-9-]*(?:=.*)?$")
_CLI_COMMAND = re.compile(r"^(?:python(?:3(?:\.\d+)?)?\s+(?:main\.py|-m\s+vulix)|vulix)\b")

KNOWN_CONFIG_SECTIONS = {
    "accounts",
    "auth",
    "browser",
    "component_intel",
    "ctf",
    "features",
    "learning",
    "llm",
    "monitor",
    "notifications",
    "output",
    "planner",
    "scan",
    "workspace",
}

OPTIONAL_CONFIG_KEYS: dict[str, str] = {
    "scan.allow_state_changing_probes": "commented safety toggle in config/wscan.yaml",
    "features.tls_scan": "engine-supported optional TLS scan feature flag",
    "features.token_lifecycle_manager": "engine-supported optional token lifecycle manager flag",
    "llm.models.planner": "documented planner role model override subkey under llm.models",
    "llm.models.payload": "documented payload role model override subkey under llm.models",
    "llm.models.adaptive": "documented adaptive role model override subkey under llm.models",
    "llm.models.triage": "documented triage role model override subkey under llm.models",
    "llm.models.report": "documented report role model override subkey under llm.models",
    "llm.connections.id": "documented LLM connection profile id field",
    "llm.connections.provider": "documented LLM connection profile provider field",
    "llm.connections.base_url": "documented LLM connection profile base_url field",
    "llm.connections.model": "documented LLM connection profile model field",
    "llm.connections.api_key_env": "documented LLM connection profile api_key_env field",
    "llm.connections.enabled": "documented LLM connection profile enabled field",
    "llm.budget": "documented LLM budget/rate key",
    "llm.budget.tokens": "documented LLM budget/rate key",
    "llm.budget.cost_usd": "documented LLM budget/rate key",
    "llm.connections.rpm": "documented LLM budget/rate key",
    "llm.connections.tpm": "documented LLM budget/rate key",
    "llm.connections.price": "documented LLM budget/rate key",
    "llm.connections.price.input": "documented LLM budget/rate key",
    "llm.connections.price.output": "documented LLM budget/rate key",
    "llm.connections.budget": "documented LLM budget/rate key",
    "llm.connections.budget.tokens": "documented LLM budget/rate key",
    "llm.connections.budget.cost_usd": "documented LLM budget/rate key",
    "llm.role_connections.planner": "documented planner role connection mapping under llm.role_connections",
    "llm.role_connections.payload": "documented payload role connection mapping under llm.role_connections",
    "llm.role_connections.adaptive": "documented adaptive role connection mapping under llm.role_connections",
    "llm.role_connections.triage": "documented triage role connection mapping under llm.role_connections",
    "llm.role_connections.report": "documented report role connection mapping under llm.role_connections",
    "llm.role_fallbacks.planner": "documented planner role fallback list under llm.role_fallbacks",
    "llm.role_fallbacks.payload": "documented payload role fallback list under llm.role_fallbacks",
    "llm.role_fallbacks.adaptive": "documented adaptive role fallback list under llm.role_fallbacks",
    "llm.role_fallbacks.triage": "documented triage role fallback list under llm.role_fallbacks",
    "llm.role_fallbacks.report": "documented report role fallback list under llm.role_fallbacks",
    "accounts.list.username": "documented account item field in config/wscan.yaml",
    "accounts.list.password": "documented account item field in config/wscan.yaml",
    "accounts.list.role": "documented account item field in config/wscan.yaml",
}


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    target: str
    reason: str
    # 生成元の検査カテゴリ（markdown/cli/config/external）。レポート JSON の "check" 値。
    check: str = "markdown"

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.target}: {self.reason}"


def _mask_code(text: str, path: str, findings: list[Finding], *, inline: bool = True) -> str:
    """Blank fenced/indented blocks and inline code while preserving line numbers."""
    lines = text.splitlines(keepends=True)
    out = []
    fence = None
    for number, line in enumerate(lines, 1):
        marker = _FENCE.match(line)
        if fence:
            if marker and marker.group(1)[0] == fence[0] and len(marker.group(1)) >= len(fence):
                fence = None
            out.append("\n" if line.endswith("\n") else "")
            continue
        if marker:
            fence = marker.group(1)
            out.append("\n" if line.endswith("\n") else "")
            continue
        if line.startswith(("    ", "\t")):
            out.append("\n" if line.endswith("\n") else "")
            continue
        # A backtick span must close on the same line; otherwise Markdown's
        # syntax is ambiguous and we fail explicitly rather than guess.
        clean = re.sub(r"(`+)(.*?)\1", lambda m: " " * len(m.group(0)), line) if inline else line
        if inline and "`" in clean:
            findings.append(Finding(path, number, "inline code", "unclosed code span; cannot validate line"))
            clean = re.sub(r"`+.*$", lambda m: " " * len(m.group(0)), clean)
        out.append(clean)
    if fence:
        findings.append(Finding(path, max(1, len(lines)), "fenced code block", "unclosed fence"))
    return "".join(out)


def _heading_slug(text: str) -> str:
    text = re.sub(r"<[^>]*>", "", text)
    text = re.sub(r"!?(\[([^]]*)\])\([^)]*\)", r"\2", text)
    text = re.sub(r"[`*_~]", "", text)
    text = html.unescape(text).strip().lower()
    text = re.sub(r"[^\w\-\s]", "", text, flags=re.UNICODE)
    return re.sub(r"\s", "-", text)


def _anchors(text: str) -> set[str]:
    anchors = {html.unescape(value) for _, value in _ANCHOR.findall(text)}
    counts: dict[str, int] = {}
    for line in text.splitlines():
        match = re.match(r"^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$", line)
        if not match:
            continue
        slug = _heading_slug(match.group(1))
        count = counts.get(slug, 0)
        anchors.add(slug if count == 0 else f"{slug}-{count}")
        counts[slug] = count + 1
    return anchors


def _definitions(text: str) -> tuple[dict[str, str], str]:
    definitions = {}

    def replace(match):
        target = match.group(2) or match.group(3)
        definitions[" ".join(match.group(1).lower().split())] = target
        return "\n" * match.group(0).count("\n")

    return definitions, _REFERENCE.sub(replace, text)


def _markdown_targets(text: str, path: str, findings: list[Finding]):
    masked = _mask_code(text, path, findings)
    refs, body = _definitions(masked)
    targets = []
    consumed = [False] * len(body)
    for match in _INLINE.finditer(body):
        raw = match.group(3).strip()
        target = raw[1:-1] if raw.startswith("<") and raw.endswith(">") else raw
        targets.append((match.start(), target))
        for pos in range(match.start(), match.end()):
            consumed[pos] = True
    for match in _REF_USE.finditer(body):
        if any(consumed[match.start():match.end()]):
            continue
        label = match.group(3) if match.group(3) else match.group(2)
        key = " ".join(label.lower().split())
        if key in refs:
            targets.append((match.start(), refs[key]))
            continue
        # Ordinary bracketed prose is not a link; explicit reference syntax is.
        if match.group(3) is not None:
            findings.append(Finding(path, body.count("\n", 0, match.start()) + 1,
                                    f"[{match.group(2)}][{label}]", "undefined Markdown reference"))
    malformed = re.finditer(r"!?\[[^]\n]+\]\s*\(", body)
    for match in malformed:
        if not any(consumed[match.start():match.end()]):
            findings.append(Finding(path, body.count("\n", 0, match.start()) + 1,
                                    "Markdown link", "malformed or unsupported link syntax"))
    for match in re.finditer(r"!\[[^]\n]+\](?![ \t]*[([])", body):
        findings.append(Finding(path, body.count("\n", 0, match.start()) + 1,
                                match.group(0), "image is missing a Markdown destination"))
    # Autolinks (<https://…>) outside code and outside consumed link syntax
    # are external targets too; malformed non-http autolinks are left alone
    # so offline validation behavior stays unchanged.
    for match in _AUTOLINK.finditer(body):
        if any(consumed[match.start():match.end()]):
            continue
        url = match.group(1)
        try:
            parsed = urlsplit(url)
        except ValueError:
            continue
        if parsed.scheme.lower() in ("http", "https") and parsed.netloc:
            targets.append((match.start(), url))
            for pos in range(match.start(), match.end()):
                consumed[pos] = True
    return [(body.count("\n", 0, pos) + 1, target) for pos, target in targets]


def _check_target(root: Path, source: Path, target: str, line: int,
                  anchors_by_path: dict[Path, set[str]]) -> Finding | None:
    try:
        parsed = urlsplit(target)
    except ValueError as exc:
        return Finding(source.relative_to(root).as_posix(), line, target,
                       f"malformed link target: {exc}")
    if parsed.scheme.lower() in {"http", "https", "mailto", "tel"} or target.startswith("//"):
        return None
    if parsed.scheme or parsed.netloc:
        return Finding(source.relative_to(root).as_posix(), line, target, "unsupported link scheme")
    decoded = unquote(parsed.path)
    dest = source if not decoded else source.parent / decoded
    root_real = root.resolve()
    try:
        resolved = dest.resolve(strict=False)
    except (OSError, RuntimeError, ValueError) as exc:
        return Finding(source.relative_to(root).as_posix(), line, target,
                       f"cannot safely resolve local target: {exc}")
    if not resolved.is_relative_to(root_real):
        return Finding(source.relative_to(root).as_posix(), line, target, "target escapes repository root (including symlinks)")
    if not dest.is_file():
        return Finding(source.relative_to(root).as_posix(), line, target, "local target does not exist")
    if parsed.fragment and resolved.suffix.lower() in {".md", ".markdown"}:
        anchors = anchors_by_path.get(resolved)
        if anchors is None:
            try:
                linked = resolved.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                return Finding(source.relative_to(root).as_posix(), line, target, "linked Markdown cannot be read as UTF-8")
            anchors = _anchors(_mask_code(linked, resolved.relative_to(root_real).as_posix(), [], inline=False))
            anchors_by_path[resolved] = anchors
        fragment = unquote(parsed.fragment)
        if fragment not in anchors:
            return Finding(source.relative_to(root).as_posix(), line, target, f"anchor #{fragment} does not exist")
    return None


def _markdown_files(root: Path) -> list[Path]:
    try:
        result = subprocess.run(["git", "ls-files", "-z", "--", "README.md", "docs"],
                                cwd=root, capture_output=True, check=True)
        return [root / name for name in result.stdout.decode("utf-8").split("\0")
                if name and Path(name).suffix.lower() in {".md", ".markdown"}]
    except (subprocess.CalledProcessError, FileNotFoundError):
        candidates = []
        readme = root / "README.md"
        if readme.is_file():
            candidates.append(readme)
        docs_dir = root / "docs"
        if docs_dir.is_dir():
            for p in sorted(docs_dir.rglob("*")):
                if p.is_file() and p.suffix.lower() in {".md", ".markdown"}:
                    candidates.append(p)
        return candidates


def _parser_options(parser) -> set[str]:
    options = set()
    for action in parser._actions:
        options.update(action.option_strings)
        if isinstance(action, argparse._SubParsersAction):
            for child in action.choices.values():
                options.update(_parser_options(child))
    return options


def _cli_examples(text: str):
    lines = text.splitlines()
    i = 0
    fence = None
    while i < len(lines):
        marker = _FENCE.match(lines[i])
        if marker and fence is None:
            fence = marker.group(1)
            i += 1
            continue
        if fence and marker and marker.group(1)[0] == fence[0] and len(marker.group(1)) >= len(fence):
            fence = None
            i += 1
            continue
        if not fence:
            for span in re.finditer(r"(`+)(.*?)\1", lines[i]):
                command = span.group(2).strip()
                if _CLI_COMMAND.match(command):
                    yield i + 1, command
            i += 1
            continue
        start = i + 1
        command = lines[i].strip()
        while command.endswith("\\") and i + 1 < len(lines):
            command = command[:-1] + " " + lines[i + 1].strip()
            i += 1
        if _CLI_COMMAND.match(command):
            yield start, command
        i += 1


def _check_cli(root: Path, path: Path, text: str, parser, findings: list[Finding]) -> None:
    options = _parser_options(parser)
    for line, command in _cli_examples(text):
        try:
            tokens = shlex.split(command, comments=True)
        except ValueError as exc:
            findings.append(Finding(path.relative_to(root).as_posix(), line, command,
                                    f"malformed CLI example: {exc}"))
            continue
        if tokens[0].startswith("python"):
            option_tokens = tokens[3:] if len(tokens) > 1 and tokens[1] == "-m" else tokens[2:]
        else:
            option_tokens = tokens[1:]
        for token in option_tokens:
            candidate = token.strip("[](),")
            if _OPTION_TOKEN.fullmatch(candidate):
                name = candidate.split("=", 1)[0]
                if name not in options:
                    findings.append(Finding(path.relative_to(root).as_posix(), line, name,
                                            "option is not defined by the Vulix CLI parser", "cli"))
        # CLI examples are parsed only: no shell interpolation or command execution.
        args = shlex.split(re.sub(r"\[[^]]*\]", "", command), comments=True)
        module_entry = args[0] == "vulix" or (len(args) > 2 and args[0].startswith("python")
                                               and args[1:3] == ["-m", "vulix"])
        if args and args[0].startswith("python"):
            args = args[3:] if len(args) > 1 and args[1] == "-m" else args[2:]
        else:
            args = args[1:]
        if not args or args[0].startswith("<") or "…" in args or "..." in args:
            continue
        if module_entry and args and args[0] == "explore":
            args[0] = "scan"  # vulix.__main__ maps this product alias before main.parse_args.
        try:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                parser.parse_args(args)
        except SystemExit as exc:
            if exc.code:
                findings.append(Finding(path.relative_to(root).as_posix(), line, command,
                                        "arguments are rejected by the Vulix CLI parser", "cli"))


def collect_config_key_paths(config_data: dict | None = None, config_path: Path | None = None) -> set[str]:
    """Recursively collect all valid dot-delimited key paths from config data or file."""
    if config_data is None:
        if config_path and config_path.is_file():
            try:
                config_data = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
            except (OSError, yaml.YAMLError):
                config_data = {}
        else:
            config_data = {}

    paths: set[str] = set()

    def _walk(node, prefix: str = "") -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                path = f"{prefix}.{k}" if prefix else str(k)
                paths.add(path)
                _walk(v, path)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, dict):
                    _walk(item, prefix)

    _walk(config_data)
    return paths


def extract_yaml_blocks(text: str) -> list[tuple[int, str, str]]:
    """Extract fenced ```yaml or ```yml code blocks as (start_line, info, content)."""
    lines = text.splitlines(keepends=True)
    i = 0
    fence = None
    fence_info = ""
    start_line = 0
    block_lines: list[str] = []
    blocks: list[tuple[int, str, str]] = []
    while i < len(lines):
        line = lines[i]
        marker = _FENCE.match(line)
        if fence is None and marker:
            info = line[marker.end():].strip()
            first_word = info.split()[0].lower() if info.split() else ""
            if first_word in ("yaml", "yml") or "wscan.yaml" in info.lower() or "vulix-config" in info.lower():
                fence = marker.group(1)
                fence_info = info
                start_line = i + 2  # 1-indexed first line inside block
                block_lines = []
            i += 1
            continue
        if fence is not None and marker and marker.group(1)[0] == fence[0] and len(marker.group(1)) >= len(fence):
            blocks.append((start_line, fence_info, "".join(block_lines)))
            fence = None
            fence_info = ""
            block_lines = []
            i += 1
            continue
        if fence is not None:
            block_lines.append(line)
        i += 1
    return blocks


def is_vulix_config_example(content: str, info: str = "", known_sections: set[str] | None = None) -> bool:
    """Decide if a YAML block represents a Vulix configuration example."""
    marker_patterns = ("config/wscan.yaml", "wscan.yaml", "vulix-config")
    combined_header = f"{info}\n{content[:200]}".lower()
    if any(marker in combined_header for marker in marker_patterns):
        return True

    sections = known_sections if known_sections is not None else KNOWN_CONFIG_SECTIONS
    try:
        data = yaml.safe_load(content)
    except yaml.YAMLError:
        return any(marker in content.lower() for marker in marker_patterns)

    if isinstance(data, dict):
        return bool(set(data.keys()) & sections)
    return False


def find_nearest_key(unknown_path: str, valid_paths: set[str]) -> str:
    """Find the closest valid key path using prefix locality and string similarity."""
    if not valid_paths:
        return ""
    if "." in unknown_path:
        prefix = unknown_path.rsplit(".", 1)[0]
        same_prefix = [p for p in valid_paths if p.startswith(prefix + ".") or p == prefix]
        matches = difflib.get_close_matches(unknown_path, same_prefix, n=1, cutoff=0.1)
        if matches:
            return matches[0]
    matches = difflib.get_close_matches(unknown_path, list(valid_paths), n=1, cutoff=0.1)
    if matches:
        return matches[0]
    return min(valid_paths, key=lambda p: difflib.SequenceMatcher(None, unknown_path, p).ratio())


def compare_config_example_keys(block_text: str, start_line: int, file_path: str,
                                valid_paths: set[str]) -> list[Finding]:
    """Verify that every key path in a configuration block exists in valid_paths."""
    findings: list[Finding] = []
    try:
        nodes = list(yaml.compose_all(block_text))
    except yaml.YAMLError as exc:
        return [Finding(file_path, start_line, "YAML syntax",
                        f"malformed YAML configuration example: {exc}", "config")]

    def _check_node(node, prefix: str = "") -> None:
        if isinstance(node, yaml.MappingNode):
            for k_node, v_node in node.value:
                key = str(k_node.value)
                path = f"{prefix}.{key}" if prefix else key
                line = start_line + k_node.start_mark.line
                if path not in valid_paths:
                    nearest = find_nearest_key(path, valid_paths)
                    findings.append(Finding(
                        file_path, line, path,
                        f"unknown configuration key path (nearest valid key: '{nearest}')",
                        "config"
                    ))
                _check_node(v_node, path)
        elif isinstance(node, yaml.SequenceNode):
            for item in node.value:
                if isinstance(item, yaml.MappingNode):
                    _check_node(item, prefix)

    for doc in nodes:
        if doc is not None:
            _check_node(doc)

    return findings


def check_config_examples(root: Path, path: Path, text: str, valid_paths: set[str],
                          findings: list[Finding]) -> None:
    """Find and validate all Vulix configuration examples within a Markdown document."""
    rel_path = path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
    for start_line, info, content in extract_yaml_blocks(text):
        if is_vulix_config_example(content, info):
            findings.extend(compare_config_example_keys(content, start_line, rel_path, valid_paths))


def load_skip_hosts(skip_file: Path | None = None) -> set[str]:
    """Load hostnames that should be skipped during external link validation."""
    target = skip_file or DEFAULT_SKIP_FILE
    if not target.is_file():
        return set()
    hosts = set()
    for line in target.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        hosts.add(line.lower())
    return hosts


def is_host_skipped(host: str, skip_hosts: set[str]) -> bool:
    """Check if host matches the skip list directly or as a subdomain."""
    host = host.lower()
    if ":" in host:
        host = host.split(":", 1)[0]
    for pattern in skip_hosts:
        entry = pattern[2:] if pattern.startswith("*.") else pattern
        if host == entry or host.endswith("." + entry):
            return True
    return False


def classify_http_status(status_code: int | None, exc: Exception | None = None) -> str:
    """Classify external check result into 'ok', 'broken', or 'inconclusive'."""
    if status_code in (404, 410):
        return "broken"
    if status_code is not None and 200 <= status_code < 400:
        return "ok"
    # 401, 403, 429, 5xx, or network/DNS/timeout errors are inconclusive
    return "inconclusive"


def check_url(url: str, client: httpx.Client, max_retries: int = 2,
              backoff_factor: float = 0.5) -> tuple[int | None, str]:
    """Check an external URL using HEAD with GET fallback, retries, and backoff."""
    status_code: int | None = None
    exc: Exception | None = None

    for attempt in range(max_retries + 1):
        if attempt > 0 and backoff_factor > 0:
            time.sleep(backoff_factor * (2 ** (attempt - 1)))

        status_code = None
        exc = None

        # 1. Try HEAD first
        try:
            resp = client.head(url)
            status_code = resp.status_code
            if 200 <= status_code < 400:
                return status_code, "ok"
            # Fallback to GET on non-2xx/3xx
            try:
                get_resp = client.get(url)
                status_code = get_resp.status_code
                if 200 <= status_code < 400:
                    return status_code, "ok"
                if status_code in (404, 410):
                    if attempt == max_retries:
                        return status_code, "broken"
                    continue
                if attempt == max_retries:
                    return status_code, "inconclusive"
                continue
            except httpx.RequestError as get_exc:
                exc = get_exc
                if attempt == max_retries:
                    return None, "inconclusive"
                continue
        except httpx.RequestError as head_exc:
            # HEAD failed; try GET fallback
            try:
                get_resp = client.get(url)
                status_code = get_resp.status_code
                if 200 <= status_code < 400:
                    return status_code, "ok"
                if status_code in (404, 410):
                    if attempt == max_retries:
                        return status_code, "broken"
                    continue
                if attempt == max_retries:
                    return status_code, "inconclusive"
                continue
            except httpx.RequestError as get_exc:
                exc = get_exc
                if attempt == max_retries:
                    return None, "inconclusive"
                continue

    return status_code, classify_http_status(status_code, exc)


def extract_external_links(documents: list[Path], root: Path = ROOT) -> list[tuple[str, int, str]]:
    """Extract all (file_rel_path, line, url) external http(s) references from documents."""
    links: list[tuple[str, int, str]] = []
    for path in documents:
        path = path if path.is_absolute() else root / path
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        rel_path = path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
        for line, target in _markdown_targets(text, rel_path, []):
            try:
                parsed = urlsplit(target)
            except ValueError:
                continue
            if parsed.scheme.lower() in ("http", "https") and parsed.netloc:
                links.append((rel_path, line, target))
    return links


_CATALOG_RELPATH = "wscan/check_catalog.json"


def collect_catalog_reference_urls(root: Path = ROOT) -> list[tuple[str, str]]:
    """Collect reference URLs from the check catalog (the source of truth the
    generated check reference pages render), as (source label, url) pairs."""
    path = root / _CATALOG_RELPATH
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return []
    checks = data.get("checks") if isinstance(data, dict) else None
    if not isinstance(checks, dict):
        return []
    refs: list[tuple[str, str]] = []
    for check_id in sorted(checks):
        entry = checks[check_id]
        raw_refs = entry.get("references") if isinstance(entry, dict) else None
        if not isinstance(raw_refs, list):
            continue
        for ref in raw_refs:
            url = ref.get("url") if isinstance(ref, dict) else None
            if not isinstance(url, str):
                continue
            try:
                parsed = urlsplit(url)
            except ValueError:
                continue
            if parsed.scheme.lower() in ("http", "https") and parsed.netloc:
                refs.append((f"{_CATALOG_RELPATH}#{check_id}", url))
    return refs


def collect_external_links(documents: list[Path], root: Path = ROOT) -> list[tuple[str, str]]:
    """Collect every external target as (source label, url) pairs.

    Sources are Markdown links and autolinks in the documents plus the check
    catalog reference URLs. Identical (source, url) occurrences are collapsed,
    while the same URL found at several source locations stays listed once per
    location; each URL is still requested at most one time.
    """
    pairs: list[tuple[str, str]] = []
    for rel_path, line, url in extract_external_links(documents, root):
        pairs.append((f"{rel_path}:{line}", url))
    pairs.extend(collect_catalog_reference_urls(root))
    seen: set[tuple[str, str]] = set()
    deduped: list[tuple[str, str]] = []
    for source, url in pairs:
        if (url, source) in seen:
            continue
        seen.add((url, source))
        deduped.append((source, url))
    return deduped


def check_external_links(
    links: list[tuple[str, str]],
    *,
    client: httpx.Client | None = None,
    skip_hosts: set[str] | None = None,
    host_delay: float = 0.5,
    timeout: float = 10.0,
    max_retries: int = 2,
    backoff_factor: float = 0.5,
    user_agent: str = DEFAULT_USER_AGENT,
) -> list[dict]:
    """Validate external links honoring host delays, skip lists, and retries.

    ``links`` holds (source label, url) pairs; the source label is a Markdown
    location like ``README.md:12`` or a catalog reference like
    ``wscan/check_catalog.json#sqli``. Each URL is requested at most once and
    every source location gets its own result row.
    """
    if skip_hosts is None:
        skip_hosts = load_skip_hosts()

    close_client = False
    if client is None:
        client = httpx.Client(
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": user_agent},
        )
        close_client = True

    results: list[dict] = []
    cache: dict[str, tuple[int | None, str]] = {}
    last_host_time: dict[str, float] = {}

    try:
        for source, url in links:
            parsed = urlsplit(url)
            host = parsed.netloc.lower()

            if is_host_skipped(host, skip_hosts):
                results.append({
                    "url": url,
                    "source": source,
                    "status": None,
                    "classification": "inconclusive",
                })
                continue

            # Strip fragment for network request
            request_url = parsed._replace(fragment="").geturl()

            if request_url in cache:
                status, classification = cache[request_url]
            else:
                # Per-host delay
                if host_delay > 0:
                    now = time.time()
                    elapsed = now - last_host_time.get(host, 0.0)
                    if elapsed < host_delay:
                        time.sleep(host_delay - elapsed)

                status, classification = check_url(
                    request_url, client,
                    max_retries=max_retries,
                    backoff_factor=backoff_factor,
                )
                last_host_time[host] = time.time()
                cache[request_url] = (status, classification)

            results.append({
                "url": url,
                "source": source,
                "status": status,
                "classification": classification,
            })
    finally:
        if close_client:
            client.close()

    return results


def findings_to_report(findings: list[Finding]) -> list[dict]:
    """Finding の一覧をレポート JSON 用の辞書列へ変換する（純粋関数）。

    1 失敗につき 1 エントリ: check / file / line / message。
    message は ``str(Finding)`` の path:line 部を除いた ``target: reason``。
    """
    return [
        {
            "check": finding.check,
            "file": finding.path,
            "line": finding.line,
            "message": f"{finding.target}: {finding.reason}",
        }
        for finding in findings
    ]


def write_report(path: Path, entries: list[dict], root: Path = ROOT) -> None:
    """レポート JSON を書き出す。外部リンク報告と失敗一覧の共通 writer。"""
    path = path if path.is_absolute() else root / path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(entries, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def validate_external_links(
    root: Path = ROOT,
    documents: list[Path] | None = None,
    report_path: Path | None = None,
    skip_file: Path | None = None,
    client: httpx.Client | None = None,
    host_delay: float = 0.5,
    timeout: float = 10.0,
    max_retries: int = 2,
    backoff_factor: float = 0.5,
) -> tuple[list[dict], list[Finding]]:
    """Validate external links in documents, returning (results, broken_findings)."""
    root = root.resolve()
    documents = _markdown_files(root) if documents is None else documents
    links = collect_external_links(documents, root)
    skip_hosts = load_skip_hosts(skip_file)

    results = check_external_links(
        links,
        client=client,
        skip_hosts=skip_hosts,
        host_delay=host_delay,
        timeout=timeout,
        max_retries=max_retries,
        backoff_factor=backoff_factor,
    )

    findings: list[Finding] = []
    for item in results:
        if item["classification"] == "broken":
            path_str, _, line_str = item["source"].rpartition(":")
            if path_str and line_str.isdigit():
                line_num = int(line_str)
            else:
                path_str, line_num = item["source"], 1
            findings.append(Finding(
                path_str,
                line_num,
                item["url"],
                f"broken external link (HTTP {item['status']})",
                "external",
            ))

    if report_path:
        write_report(report_path, results, root)

    return results, findings


def validate(
    root: Path = ROOT,
    documents: list[Path] | None = None,
    *,
    external: bool = False,
    external_report: Path | None = None,
    skip_file: Path | None = None,
) -> list[Finding]:
    if external:
        _, findings = validate_external_links(
            root=root,
            documents=documents,
            report_path=external_report,
            skip_file=skip_file,
        )
        return findings

    root = root.resolve()
    documents = _markdown_files(root) if documents is None else documents
    findings: list[Finding] = []
    contents = {}
    anchors = {}
    parser = None
    config_file = root / "config" / "wscan.yaml"
    if not config_file.is_file() and (ROOT / "config" / "wscan.yaml").is_file():
        config_file = ROOT / "config" / "wscan.yaml"
    valid_config_keys = collect_config_key_paths(config_path=config_file) | set(OPTIONAL_CONFIG_KEYS.keys())
    for path in documents:
        path = path if path.is_absolute() else root / path
        try:
            resolved = path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            findings.append(Finding(str(path), 1, str(path), f"cannot safely resolve Markdown document: {exc}"))
            continue
        if not resolved.is_relative_to(root):
            findings.append(Finding(str(path), 1, str(path), "Markdown document escapes repository root"))
            continue
        try:
            text = resolved.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            findings.append(Finding(path.relative_to(root).as_posix(), 1, str(path), f"cannot read Markdown: {exc}"))
            continue
        contents[resolved] = text
        anchors[resolved] = _anchors(_mask_code(text, resolved.relative_to(root).as_posix(), findings, inline=False))
    for source, text in contents.items():
        for line, target in _markdown_targets(text, source.relative_to(root).as_posix(), findings):
            problem = _check_target(root, source, target, line, anchors)
            if problem:
                findings.append(problem)
        check_config_examples(root, source, text, valid_config_keys, findings)
        if source.name == "README.md" or "docs" in source.relative_to(root).parts:
            if parser is None:
                import main
                parser = main._build_parser()
            _check_cli(root, source, text, parser, findings)
    return findings


def main(argv: list[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(description=__doc__)
    arg_parser.add_argument("--root", type=Path, default=ROOT)
    arg_parser.add_argument("--external", action="store_true",
                            help="Check external http(s) links instead of offline validation")
    arg_parser.add_argument("--external-report", type=Path, default=None,
                            help="Path to write external link validation JSON artifact")
    arg_parser.add_argument("--report", type=Path, default=None,
                            help="Path to write per-failure JSON report (check/file/line/message)")
    arg_parser.add_argument("--skip-file", type=Path, default=None,
                            help="Path to custom skip list for external link checking")
    args = arg_parser.parse_args(argv)

    if args.external:
        results, findings = validate_external_links(
            root=args.root,
            report_path=args.external_report,
            skip_file=args.skip_file,
        )
        if args.report:
            write_report(args.report, findings_to_report(findings), args.root)
        for finding in findings:
            print(finding, file=sys.stderr)
        summary_counts: dict[str, int] = {}
        for r in results:
            cls = r["classification"]
            summary_counts[cls] = summary_counts.get(cls, 0) + 1
        summary_str = ", ".join(f"{count} {cls}" for cls, count in sorted(summary_counts.items()))
        if findings:
            print(f"external link validation: {len(findings)} broken link(s) found ({summary_str})", file=sys.stderr)
            return 1
        print(f"external link validation: 0 broken links ({summary_str or '0 links checked'})")
        return 0

    findings = validate(args.root)
    if args.report:
        write_report(args.report, findings_to_report(findings), args.root)
    for finding in findings:
        print(finding, file=sys.stderr)
    if findings:
        print(f"documentation validation: {len(findings)} finding(s)", file=sys.stderr)
        return 1
    print("documentation validation: local Markdown references, CLI examples, and configuration examples are valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
