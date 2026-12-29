"""必須 CI で実行するテストの選別（許可リスト方式）を静的に検査する純粋関数群。

``tests/ci_required_allowlist.txt`` に載ったテストだけを必須の ``test`` job で実行する。
本モジュールは AST だけでテストを読み（実行しない）、次を提供する:
- ``collect_nodes``: test file ごとのテスト関数（node）と、そこから参照される「攻撃用」要素の有無
- ``parse_list``: 許可/除外リストの解析
- ``classification_problems``: 未分類・二重分類・実在しない項目の検出

「攻撃用」とは、脆弱なフィクスチャアプリ（``tests/fixtures`` 下で FastAPI/HTTP サーバーを
定義するもの。それを import する module も推移的に含む）、ローカルサーバーの起動、
自前の FastAPI アプリ定義、他の test module のサーバー補助の再利用を指す。
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

# テスト側で自前のサーバーやアプリを立てる記述。コード（AST から再構成した文字列）に現れたら攻撃用とみなす。
SERVER_PATTERN = re.compile(
    r"uvicorn\.(?:Server|run)\b|HTTPServer|socketserver|serve_forever|start_server|websockets\.serve|"
    r"http\.server|FastAPI\(|Starlette\(|ASGITransport|scope, receive, send|"
    r"socket\.socket|\.listen\(|aiohttp\.web"
)
# 非 test の補助 module で、サーバーを持たないと確認済みのもの。
SAFE_HELPER_MODULES = frozenset({"tests.ui_harness", "tests._module_stubs"})


@dataclass
class Node:
    """1 つのテスト関数（クラスのメソッドは ``Class::name``）。"""

    name: str
    lineno: int
    attack: list[str] = field(default_factory=list)  # 攻撃用と判定した理由


def _module_name(path: Path, root: Path) -> str:
    return ".".join(path.relative_to(root).with_suffix("").parts)


def _imports(tree: ast.Module) -> dict[str, str]:
    """module レベルで import された名前 -> import 元 module（相対 import は対象外）。"""
    found: dict[str, str] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            for a in n.names:
                found[a.asname or a.name] = f"{n.module}.{a.name}"
                found.setdefault("::" + n.module, n.module)
        elif isinstance(n, ast.Import):
            for a in n.names:
                found[(a.asname or a.name).split(".")[0]] = a.name
    return found


def dangerous_modules(root: Path) -> set[str]:
    """サーバー/アプリを定義する module（tests.fixtures 下と test 同士の再利用先）を推移的に求める。"""
    sources: dict[str, tuple[ast.Module, str]] = {}
    for path in sorted((root / "tests").rglob("*.py")):
        if path.name == "conftest.py":
            continue
        text = path.read_text(encoding="utf-8")
        try:
            sources[_module_name(path, root)] = (ast.parse(text), text)
        except SyntaxError:
            continue
    # 初期集合: tests/fixtures 下で SERVER_PATTERN を含むもの、および test file 側のサーバー補助は
    # 関数単位で判定するのでここでは fixtures だけを対象にする。
    danger = {
        m for m, (_, text) in sources.items()
        if m.startswith("tests.fixtures.") and SERVER_PATTERN.search(text)
    }
    # test module 側は、サーバー記述を含むか攻撃用 module を import するものを「補助として再利用できない」に加える。
    danger |= {
        m for m, (_, text) in sources.items()
        if m.startswith("tests.") and not m.startswith("tests.fixtures.") and SERVER_PATTERN.search(text)
    }
    danger -= SAFE_HELPER_MODULES
    changed = True
    while changed:
        changed = False
        for m, (tree, _) in sources.items():
            if m in danger or m in SAFE_HELPER_MODULES:
                continue
            mods = {v.rsplit(".", 1)[0] for v in _imports(tree).values() if "." in v} | {
                v for v in _imports(tree).values()
            }
            if mods & danger:
                danger.add(m)
                changed = True
    return danger


def _names_used(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} | {
        n.value.id for n in ast.walk(node)
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
    }


def collect_nodes(path: Path, root: Path, danger: set[str]) -> list[Node]:
    """test file のテスト関数と、各関数が（推移的に）使う攻撃用要素を返す。"""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imports = _imports(tree)

    def bad_import(name: str) -> str | None:
        target = imports.get(name)
        if not target:
            return None
        for mod in danger:
            if target == mod or target.startswith(mod + "."):
                return f"danger-module:{mod.rsplit('.', 1)[-1]}"
        return None

    # module レベルの名前定義（関数・クラス・代入）。
    defs: dict[str, ast.AST] = {}
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defs[n.name] = n
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    defs[t.id] = n

    def closure_reasons(roots: list[ast.AST]) -> list[str]:
        seen: set[str] = set()
        queue = list(roots)
        reasons: list[str] = []
        visited_nodes: list[ast.AST] = []
        while queue:
            cur = queue.pop()
            visited_nodes.append(cur)
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # fixture 引数名も参照として扱う。
                names = _names_used(cur) | {a.arg for a in cur.args.args}
            else:
                names = _names_used(cur)
            for name in names:
                reason = bad_import(name)
                if reason:
                    reasons.append(reason)
                if name in defs and name not in seen:
                    seen.add(name)
                    queue.append(defs[name])
        for n in visited_nodes:
            if SERVER_PATTERN.search(ast.unparse(n)):
                reasons.append("server/app")
        return sorted(set(reasons))

    # import 時に実行される module レベルの文（サーバー起動など）は全 node の理由にする。
    module_level = [
        n for n in tree.body
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import,
                              ast.ImportFrom, ast.Assign, ast.AnnAssign))
    ]
    module_reasons = ["server/app(module)"] if any(
        SERVER_PATTERN.search(ast.unparse(n)) for n in module_level) else []

    out: list[Node] = []

    def add(fn, cls: ast.ClassDef | None):
        roots: list[ast.AST] = [fn]
        if cls is not None:
            roots += [m for m in cls.body if m is not fn and not (
                isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name.startswith("test"))]
            roots += list(cls.decorator_list)
        name = f"{cls.name}::{fn.name}" if cls else fn.name
        out.append(Node(name, fn.lineno, sorted(set(closure_reasons(roots) + module_reasons))))

    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test"):
            add(n, None)
        elif isinstance(n, ast.ClassDef) and (n.name.startswith("Test") or any(
                isinstance(b, (ast.Attribute, ast.Name)) and "TestCase" in ast.unparse(b) for b in n.bases)):
            for m in n.body:
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name.startswith("test"):
                    add(m, n)
    return out


def test_files(root: Path) -> list[Path]:
    return sorted((root / "tests").rglob("test_*.py"))


def parse_list(text: str) -> list[tuple[str, str]]:
    """``path`` / ``path::node`` / ``path::*`` の行と理由（``#`` 以降）を返す。空行とコメント行は無視。"""
    entries = []
    for line in text.splitlines():
        body, _, reason = line.partition("#")
        body = body.strip()
        if body:
            entries.append((body, reason.strip()))
    return entries


def _split(entry: str) -> tuple[str, str | None]:
    path, _, node = entry.partition("::")
    return path, node or None


def classification_problems(
    root: Path, allow: list[tuple[str, str]], excluded: list[tuple[str, str]]
) -> list[str]:
    """未分類・二重分類・実在しない項目・理由なしの除外を文字列で返す（空なら問題なし）。"""
    problems: list[str] = []
    danger = dangerous_modules(root)
    nodes_by_file = {
        p.relative_to(root).as_posix(): collect_nodes(p, root, danger) for p in test_files(root)
    }

    allow_files = {e for e, _ in allow if "::" not in e}
    allow_nodes = {e for e, _ in allow if "::" in e}
    excl_files = {e for e, _ in excluded if "::" not in e}
    excl_rest = {_split(e)[0] for e, _ in excluded if e.endswith("::*")}
    excl_nodes = {e for e, _ in excluded if "::" in e and not e.endswith("::*")}

    for entry, reason in excluded:
        if not reason:
            problems.append(f"除外に理由がない: {entry}")
    for entry in sorted(allow_files | excl_files | excl_rest):
        if _split(entry)[0] not in nodes_by_file:
            problems.append(f"実在しない test file: {entry}")
    if allow_files & excl_files:
        problems.append(f"許可と除外の両方にある file: {sorted(allow_files & excl_files)}")

    known = {f"{f}::{n.name}" for f, ns in nodes_by_file.items() for n in ns}
    for entry in sorted(allow_nodes | excl_nodes):
        if entry not in known:
            problems.append(f"実在しない node: {entry}")
    if allow_nodes & excl_nodes:
        problems.append(f"許可と除外の両方にある node: {sorted(allow_nodes & excl_nodes)}")

    for rel, nodes in nodes_by_file.items():
        if rel in allow_files:
            if rel in excl_rest or any(f"{rel}::{n.name}" in excl_nodes for n in nodes):
                problems.append(f"file 許可と node 除外が混在: {rel}")
            continue
        if rel in excl_files:
            if any(f"{rel}::{n.name}" in allow_nodes for n in nodes):
                problems.append(f"file 除外なのに node 許可がある: {rel}")
            continue
        for n in nodes:
            key = f"{rel}::{n.name}"
            if key not in allow_nodes and key not in excl_nodes and rel not in excl_rest:
                problems.append(f"未分類: {key}")
    return problems


def attack_problems(root: Path, allow: list[tuple[str, str]]) -> list[str]:
    """許可に載った test（file 単位は全 node、node 単位は該当 node）が攻撃用要素を使っていれば返す。"""
    danger = dangerous_modules(root)
    problems: list[str] = []
    allow_files = {e for e, _ in allow if "::" not in e}
    allow_nodes = {e for e, _ in allow if "::" in e}
    for path in test_files(root):
        rel = path.relative_to(root).as_posix()
        if rel in allow_files:
            # file 単位の許可は、攻撃用 module を import しているだけでも認めない。
            for target in _imports(ast.parse(path.read_text(encoding="utf-8"))).values():
                if any(target == m or target.startswith(m + ".") for m in danger):
                    problems.append(f"{rel}: 攻撃用 module を import している ({target})")
        for n in collect_nodes(path, root, danger):
            if (rel in allow_files or f"{rel}::{n.name}" in allow_nodes) and n.attack:
                problems.append(f"{rel}::{n.name}: {', '.join(n.attack)}")
    return problems
