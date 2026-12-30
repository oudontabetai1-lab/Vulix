"""設定の入口(CLI / 設定ファイル / 環境変数 / engine / serve の要求)と宣言の一致を検査する。

宣言は ``wscan/settings_schema.py`` の ``WIRING`` / ``SOURCES`` / ``NOT_ON_SCREEN``。
入口に宣言の無い設定がある、宣言だけが残っている、画面に置かない理由が無い場合は exit 1。

使い方: ``python scripts/check_settings_parity.py``
"""
from __future__ import annotations

import argparse
import ast
import inspect
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCAN_SUBMITTERS = ("submitScanConfig", "submitAgentScan", "submitHybridScan")

# ── 設定ではないもの(理由付き) ──
# 検査や起動の設定を持たない操作だけのサブコマンド。
OPERATION_COMMANDS = frozenset({
    "checks", "check", "import-payloads", "batch", "record", "manual-crawl", "capability-matrix",
})
# argparse に無く、解析後に組み立てる属性。
COMPOSED_CLI = frozenset({"role_models"})
INTERNAL_ENV = frozenset({
    "PATH", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "BROWSER_USE_CONFIG_DIR",  # OS・外部ライブラリの規約
    "WSCAN_AUTH_USER", "WSCAN_AUTH_PASS",  # Agent のプロンプト内の置換名
    "WSCAN_TEST_MODE", "WSCAN_UI_TEST", "WSCAN_NO_AUTO_OPEN",  # テスト用
    # SDK が自分で読む値。送信境界は SDK の送る宛先と認証を照合するために読むだけ。
    "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "OLLAMA_API_KEY",
})
INTERNAL_ENGINE = frozenset({
    "url", "monitor",  # 呼び出し側が必ず渡す
    "seed_urls", "handoff_cookies", "additional_report_findings",  # Hybrid の内部引き渡し
    "cookie_list", "low_priv_cookie_list",  # cookies / low_priv_cookies のファイル入力
    "mfa_email_imap",  # mfa_email_address などをまとめた値
    "component_intel_server", "mfa_defaults",  # サーバー設定の画面の保存値（serve が渡す）
    "saved_llm",  # 保存した LLM 接続の状態（呼び出し側が渡す）
    "test_value_runtime",  # Hybrid の開始時確定済み ValueRuntime の内部引き渡し
    "phase_owner",  # 共通 PhaseRunOwner の内部引き渡し
    "record_phase_execution",  # 入口が決めるフェーズ記録の有効化
    "payload_catalog",  # 検査値カタログの選択の内部引き渡し（利用者の入口はまだ無い）
})
INTERNAL_REQUEST = frozenset({
    "_client_nonce",  # 画面が開始要求を突き合わせる値
    "header_refresh_cmd",  # 任意コマンドになるため、受け取って捨てる
    "mfa_own_mailbox",  # 利用者のメールかどうかの判定結果（serve が付ける。要求の値は捨てる）
})
REQUEST_ALIASES = frozenset({"proxy_export", "totp_secret"})  # 旧名


def argparse_dests(parser: argparse.ArgumentParser) -> tuple[set[str], set[str]]:
    """(設定を持つサブコマンドの dest, サブコマンド名)。"""
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    dests = {a.dest for name, p in sub.choices.items() if name not in OPERATION_COMMANDS
             for a in p._actions if a.dest != "help"}
    return dests, set(sub.choices)


def loader_paths(source: str, names: tuple[str, ...]) -> set[str]:
    """``raw.get("section").get("key")`` の形で読む設定ファイルのパス。*names* の関数だけを見る。"""
    paths: set[str] = set()
    sections_used: set[str] = set()
    for func in ast.walk(ast.parse(source)):
        if not isinstance(func, ast.FunctionDef) or func.name not in names:
            continue
        variables = {"raw": ""}

        def section(node):
            if isinstance(node, ast.Name):
                return variables.get(node.id)
            if isinstance(node, ast.BoolOp):
                return section(node.values[0])
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get"
                    and node.args and isinstance(node.args[0], ast.Constant)):
                base = section(node.func.value)
                return None if base is None else f"{base}.{node.args[0].value}".lstrip(".")
            return None

        for node in ast.walk(func):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                found = section(node.value)
                if found is not None:
                    variables.setdefault(node.targets[0].id, found)
        for node in ast.walk(func):
            found = section(node) if isinstance(node, ast.Call) else None
            if found:
                paths.add(found)
                sections_used.add(found.rpartition(".")[0])
    return paths - sections_used


def file_paths(value, prefix: str = "") -> set[str]:
    if isinstance(value, dict) and value:
        return set().union(*(file_paths(v, f"{prefix}.{k}" if prefix else str(k)) for k, v in value.items()))
    return {prefix}


def env_names(sources: list[str]) -> set[str]:
    pattern = re.compile(r"WSCAN_[A-Z0-9_]*[A-Z0-9]|(?:OPENAI|ANTHROPIC|GEMINI)_(?:API_KEY|BASE_URL)")
    calls = {"os.environ.get", "os.getenv", "environ.get", "os.environ.pop", "os.environ.setdefault"}
    found: set[str] = set()
    for source in sources:
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and pattern.fullmatch(node.value):
                found.add(node.value)
            elif (isinstance(node, ast.Call) and ast.unparse(node.func) in calls and node.args
                  and isinstance(node.args[0], ast.Constant)):
                found.add(node.args[0].value)
            elif (isinstance(node, ast.Subscript) and ast.unparse(node.value) in ("os.environ", "environ")
                  and isinstance(node.slice, ast.Constant)):
                found.add(node.slice.value)
    return found


def request_reads(source: str) -> set[str]:
    """``run_one_scan`` が要求(cfg)から直接読むキー。"""
    scan = next(n for n in ast.walk(ast.parse(source))
                if isinstance(n, ast.AsyncFunctionDef) and n.name == "run_one_scan")
    keys = set()
    for node in ast.walk(scan):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("get", "pop") and node.args):
            holder, key = node.func.value, node.args[0]
        elif isinstance(node, ast.Subscript):
            holder, key = node.value, node.slice
        else:
            continue
        if isinstance(holder, ast.Name) and holder.id == "cfg" and isinstance(key, ast.Constant):
            keys.add(key.value)
    return keys


def _balanced_end(source: str, opening: int) -> int:
    """Return the matching brace, ignoring JS strings and comments."""
    depth = 0
    quote = None
    escaped = False
    line_comment = block_comment = False
    i = opening
    while i < len(source):
        char, following = source[i], source[i + 1] if i + 1 < len(source) else ""
        if line_comment:
            if char == "\n":
                line_comment = False
        elif block_comment:
            if char == "*" and following == "/":
                block_comment = False
                i += 1
        elif quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char in "'\"`":
            quote = char
        elif char == "/" and following == "/":
            line_comment = True
            i += 1
        elif char == "/" and following == "*":
            block_comment = True
            i += 1
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("unclosed JavaScript object")


def _object_keys(object_source: str) -> list[str]:
    keys = []
    depth = 1
    for line in object_source.splitlines():
        match = re.match(r"^(\s*)([A-Za-z_$][\w$]*)\s*:", line)
        if depth == 1 and match:
            keys.append(match.group(2))
        # Payload properties are one per line; counting braces on the line
        # keeps nested objects from becoming top-level settings.
        code = re.sub(r"(['\"`]).*?\1", "", line)
        code = code.split("//", 1)[0]
        depth += code.count("{") - code.count("}")
    return keys


def scan_payloads(source: str) -> dict[str, list[str]]:
    """旧 /monitor の送信関数が組み立てる要求のキー。"""
    payloads = {}
    for name in SCAN_SUBMITTERS:
        function = re.search(r"\bfunction\s+" + re.escape(name) + r"\s*\([^)]*\)\s*\{", source)
        if not function:
            payloads[name] = ["<missing-submit-function>"]
            continue
        function_open = source.find("{", function.start())
        function_end = _balanced_end(source, function_open)
        body = source[function_open + 1:function_end]
        declaration = re.search(r"\bconst\s+config\s*=\s*\{", body)
        if not declaration:
            payloads[name] = ["<missing-config-object>"]
            continue
        object_open = function_open + 1 + body.find("{", declaration.start())
        object_end = _balanced_end(source, object_open)
        payloads[name] = _object_keys(source[object_open + 1:object_end])
    return payloads


def surfaces(root: Path = ROOT) -> dict[str, set[str]]:
    """実際の入口を集める。"""
    sys.path.insert(0, str(root))
    import main
    from wscan.engine import ScanEngine
    from wscan.settings_schema import SOURCES

    main_source = (root / "main.py").read_text(encoding="utf-8")
    engine_source = (root / "wscan/engine.py").read_text(encoding="utf-8")
    config = yaml.safe_load((root / "config/wscan.yaml").read_text(encoding="utf-8")) or {}
    # 宣言そのものは「使っている箇所」に数えない。
    sources = [main_source] + [path.read_text(encoding="utf-8") for path in sorted((root / "wscan").rglob("*.py"))
                               if path.name != "settings_schema.py"]
    cli, commands = argparse_dests(main._build_parser())
    screen = scan_payloads((root / "templates/dashboard.html").read_text(encoding="utf-8"))
    from wscan.server_settings import SETTINGS  # 名前を宣言から引いて読むので、定数としては現れない
    server_env = {name for key in SETTINGS for name in SOURCES[key][1][:1]}
    by_config = tuple(n.name for n in ast.walk(ast.parse(engine_source)) if isinstance(n, ast.FunctionDef)
                      and n.name.endswith(("_by_config", "_intel_config")))
    return {
        "cli": cli,
        "command": commands,
        "yaml": (file_paths(config) | loader_paths(main_source, ("_load_config",))
                 | loader_paths(engine_source, by_config)),
        "env": env_names(sources) | server_env,
        "engine": set(inspect.signature(ScanEngine.__init__).parameters) - {"self"},
        "request": request_reads(main_source) | {key for keys in screen.values() for key in keys},
    }


def problems(found: dict[str, set[str]]) -> list[str]:
    """入口と宣言の食い違いを返す。"""
    from wscan.settings_schema import (FIELDS, NOT_ON_SCREEN, OPERATION_SCREENS, SETTINGS_PAGE,
                                        SOURCES, WIRING)

    out: list[str] = []
    form = {field["key"] for field in FIELDS if field.get("ui_exposed", True)}

    def compare(kind: str, actual: set[str], declared: set[str], ignored=frozenset()):
        out.extend(f"{kind}: {name} が宣言にありません" for name in sorted(actual - declared - ignored))
        out.extend(f"{kind}: 宣言の {name} が実際の入口にありません" for name in sorted(declared - actual - ignored))

    compare("CLI 引数", found["cli"],
            {w.cli.lstrip("!") for w in WIRING.values() if w.cli} | {d for s in SOURCES.values() for d in s[2]},
            ignored=COMPOSED_CLI)
    out.extend(f"サブコマンド: {name} を分類してください" for name in sorted(OPERATION_COMMANDS - found["command"]))

    declared_yaml = {path for s in SOURCES.values() for path in s[0]}
    prefixes = {path[:-2] for path in declared_yaml if path.endswith(".*")}

    def covered(path: str) -> str | None:
        if path in declared_yaml:
            return path
        return next((f"{p}.*" for p in prefixes if path == p or path.startswith(p + ".")), None)

    compare("設定ファイル", {covered(path) or path for path in found["yaml"]}, declared_yaml)
    compare("環境変数", found["env"] - INTERNAL_ENV, {env for s in SOURCES.values() for env in s[1]})
    compare("engine 引数", found["engine"] - INTERNAL_ENGINE, {w.engine for w in WIRING.values() if w.engine})

    accepted = ({w.request for w in WIRING.values() if w.request} | set(SOURCES) | form
                | {key.removeprefix("toggles.") for key in form}
                | {"enable_" + key.removeprefix("toggles.") for key in form if key.startswith("toggles.")})
    out.extend(f"要求のキー: {name} が宣言にありません"
               for name in sorted(found["request"] - accepted - INTERNAL_REQUEST - REQUEST_ALIASES))

    declared = set(WIRING) | set(SOURCES)
    on_screen = form | SETTINGS_PAGE | OPERATION_SCREENS
    out.extend(f"画面: {key} が画面に無いのに理由がありません"
               for key in sorted(declared - on_screen) if not NOT_ON_SCREEN.get(key, "").strip())
    out.extend(f"画面: {key} は画面にあるのに「置かない理由」が残っています"
               for key in sorted(on_screen & set(NOT_ON_SCREEN)))
    out.extend(f"画面: 理由の {key} に対応する設定がありません" for key in sorted(set(NOT_ON_SCREEN) - declared))
    return out


def main(root: Path = ROOT) -> int:
    found = problems(surfaces(root))
    for problem in found:
        print(problem)
    if found:
        print(f"settings parity: {len(found)} problem(s)", file=sys.stderr)
        return 1
    print("settings parity: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
