"""設定の書き出しで flow の入力値を残す欄の規則（node で画面の JS を直接読む）。"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "templates" / "ui" / "config-transfer.js"

# (欄の指定, 値を残すか)
CASES = [
    ("#username", True), ("#user", True), ("#userName", True), ("#login-email", True), ("#search_query", True),
    ("#q1", True), ("[name=q]", True), ('input[name="email"]', True), ("name", True), ("mail", True),
    # 親や兄弟の語で欄を指すもの、複数に当たり得るもの。
    ("#account_email + input", False), ("form.user-login input:last-of-type", False),
    ("#user > input:nth-child(2)", False), ("#user ~ input", False), ("#user input", False),
    ("#name, #pin", False), ("#user:focus", False), (".name", False), ("input.name", False),
    ("textarea[name=name]", False),
    # 秘密の省略形や、許可していない語が混じるもの。
    ("#user_pswd", False), ("#userpw2", False), ("#user_mfa", False), ("input[name=user_mfa]", False),
    ("#loginToken", False), ("[name=otp]", False), ("name=otp", False), ("#password", False),
    ("#pin", False), ("#account_email", False), ("#123", False), ("#", False), ("", False),
]


def test_fill_values_are_kept_only_for_plain_fields():
    node = shutil.which("node")
    if not node:
        pytest.skip("node がありません")
    # 画面の flow は selector と field が同じ値。欄名だけの step も同じ規則。
    steps = [[{"selector": t, "field": t}, {"selector": t}, {"field": t}] for t, _ in CASES]
    code = (f"require({json.dumps(str(SCRIPT))});"
            f"console.log(JSON.stringify({json.dumps(steps)}.map(g => g.map(globalThis.VulixConfigTransfer.plainInput))))")
    result = subprocess.run([node, "-e", code], capture_output=True, text=True, check=True, timeout=30)
    for (target, keep), got in zip(CASES, json.loads(result.stdout), strict=True):
        assert got == [keep] * 3, target
