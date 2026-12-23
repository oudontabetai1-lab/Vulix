"""console と成果物ファイルに設定 URL の秘密を出さない（``wscan.output_masks``）。

サーバー・ブラウザ・ネットワークは使わない。秘密はすべてダミー値。
"""
from __future__ import annotations

import asyncio
import contextvars
import io
import json
import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest
from rich.console import Console
from starlette.testclient import TestClient

import wscan.monitor as monitor_mod
from wscan import checkpoint as cp
from wscan import output_masks, url_scope
from wscan.agent_engine import AgentEngine
from wscan.engine import ScanEngine
from wscan.llm_agent_browser import security_probe_allowed
from wscan.monitor import MonitorServer
from wscan.reproduction import write_reproduction_package
from wscan.scanners.base import Finding

PASSWORD = "DumPw-Aa1"
TOKEN = "DumTok-Bb2"
TARGET = f"http://op:{PASSWORD}@127.0.0.1:9/?page=1&token={TOKEN}"
URLS = {"target_urls": [TARGET], "login_url": "http://127.0.0.1:9/login?k=DumLogin-Cc3#DumFrag-Dd4"}
SECRETS = (PASSWORD, TOKEN, "DumLogin-Cc3", "DumFrag-Dd4")


def _leaks(text: str) -> list[str]:
    return [secret for secret in SECRETS if secret in text]


def _sealed(data) -> str:
    return output_masks.seal(json.dumps(data, ensure_ascii=False))


def _round_trip(data):
    return output_masks.loads(_sealed(data))


def test_mask_is_reversible_keeps_ordinary_arguments_and_ends_with_the_scope():
    line = f"GET {TARGET} then {URLS['login_url']}"
    with output_masks.scope(URLS):
        masked = output_masks.mask(line)
        assert not _leaks(masked) and "page=1" in masked
        record = {"url": TARGET, "evidence": line}
        assert _round_trip(record) == record
    assert output_masks.mask(line) == line
    with pytest.raises(RuntimeError), output_masks.scope(URLS):
        raise RuntimeError("scan failed")
    assert output_masks.mask(line) == line
    assert not isinstance(sys.stdout, output_masks._MaskedStream)


def test_concurrent_scans_do_not_share_masks():
    async def scan(password):
        with output_masks.scope({"proxy": f"http://u:{password}@127.0.0.1:1"}):
            await asyncio.sleep(0)
            return output_masks.mask("u:first-pw@h u:second-pw@h")

    async def both():
        return await asyncio.gather(scan("first-pw"), scan("second-pw"))

    first, second = asyncio.run(both())
    assert "first-pw" not in first and "second-pw" in first
    assert "second-pw" not in second and "first-pw" in second


def test_text_already_containing_a_mark_is_not_restored_to_the_secret():
    """対象サイトが返した ``__redacted__`` が、resume で設定の秘密に化けない。"""
    crafted = f"http://127.0.0.1:9/?token=__redacted__ {TARGET} token=__redacted~__"
    with output_masks.scope(URLS):
        assert _round_trip({"url": TARGET, "note": crafted}) == {"url": TARGET, "note": crafted}
    # 秘密の無い設定で書いたファイルを、proxy を足した設定で読み戻しても同じ。
    crafted = "http://__redacted__@127.0.0.1:9/"
    written = _sealed([crafted])
    with output_masks.scope({"proxy": "http://u:DumPx-Gg7@127.0.0.1:1"}):
        assert output_masks.loads(written) == [crafted]


@pytest.mark.parametrize("userinfo", [
    "op:pa/ss-Ee5", "op:123/ss-Ee5", "op:/ss-Ee5", "tok/ss-Ee5", "op:p@ss/ss-Ee5",
])
def test_userinfo_with_raw_delimiters_is_masked_whole(userinfo):
    proxy = f"http://{userinfo}@127.0.0.1:8080"
    with output_masks.scope({"proxy": proxy}):
        assert "ss-Ee5" not in output_masks.mask(f"proxy={proxy}")


def test_an_at_sign_later_in_the_url_does_not_replace_the_real_userinfo():
    login_url = "http://op:DumPx-Hh8@127.0.0.1:9/login?user=a@b.test"
    with output_masks.scope({"login_url": login_url}):
        for text in (login_url, "http://op:DumPx-Hh8@127.0.0.1:9/other"):
            assert "DumPx-Hh8" not in output_masks.mask(text)


def test_at_sign_in_a_target_path_stays_readable():
    url = "http://127.0.0.1:9/users/a@b.test"
    with output_masks.scope({"target_urls": [url]}):
        assert output_masks.mask(url) == url


def test_checkpoint_on_disk_is_masked_and_resumes_with_the_same_units(tmp_path):
    unit = cp.unit_key(TARGET, "q", 0, "xss")
    state = cp.CheckpointState(target_url=TARGET, checks=["xss"], completed_units={unit},
                               reached_urls=[TARGET])
    with output_masks.scope(URLS):
        path = cp.save_checkpoint(tmp_path, state)
        assert not _leaks(path.read_text(encoding="utf-8"))
        loaded = cp.load_checkpoint(tmp_path)
    assert loaded.completed_units == {unit}
    assert loaded.target_url == url_scope.redact_url_values(TARGET) or loaded.target_url == TARGET


def test_a_new_output_file_is_masked_at_scope_end(tmp_path):
    """書き出し口が増えても、出力ディレクトリに書いたものは伏せる。"""
    with output_masks.scope(URLS):
        output_masks.add_output_dir(tmp_path)
        (tmp_path / "nested").mkdir()
        (tmp_path / "nested" / "brand_new_report.xml").write_text(TARGET, encoding="utf-8")
        (tmp_path / "image.bin").write_bytes(b"\xff\x00")
    assert not _leaks((tmp_path / "nested" / "brand_new_report.xml").read_text(encoding="utf-8"))


def test_in_an_existing_directory_only_scan_artifacts_are_rewritten(tmp_path):
    """``--output .`` でも、利用者のファイルは実行中に保存されたものを含めて書き換えない。"""
    old = tmp_path / "evidence.json.bak"
    old.write_text(TARGET, encoding="utf-8")
    os.utime(old, (1, 1))
    mine = [tmp_path / "wscan.yaml", tmp_path / "config" / "report.txt"]
    with output_masks.scope(URLS):
        output_masks.add_output_dir(tmp_path)
        (tmp_path / "config").mkdir()
        for path in (*mine, tmp_path / "evidence.json"):
            path.write_text(TARGET, encoding="utf-8")
    assert not _leaks((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert all(path.read_text(encoding="utf-8") == TARGET for path in [old, *mine])


def test_one_unreadable_entry_does_not_skip_the_rest_of_the_sweep(tmp_path, monkeypatch):
    real_stat = Path.stat

    def stat(path, *args, **kwargs):
        if path.name == "locked.json":
            raise PermissionError("locked")
        return real_stat(path, *args, **kwargs)

    with output_masks.scope(URLS):
        output_masks.add_output_dir(tmp_path)
        for name in ("locked.json", "evidence.json"):
            (tmp_path / name).write_text(TARGET, encoding="utf-8")
        monkeypatch.setattr(Path, "stat", stat)
    assert not _leaks((tmp_path / "evidence.json").read_text(encoding="utf-8"))


def test_japanese_without_spaces_is_shown_before_the_newline(monkeypatch):
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    with output_masks.scope(URLS):
        sys.stdout.write("脆弱性を")
        sys.stdout.write("確認します")
        assert out.getvalue() == "脆弱性を確認します"
        sys.stdout.write(f"接続先はhttp://op:{PASSWORD[:4]}")
        sys.stdout.write(f"{PASSWORD[4:]}@127.0.0.1:9です")
    assert not _leaks(out.getvalue()) and out.getvalue().endswith("@127.0.0.1:9です")
    # 秘密に非 ASCII があるときは、途中で出さない。
    out.seek(0)
    out.truncate()
    with output_masks.scope({"proxy": "http://u:ダミー秘密@127.0.0.1:1"}):
        sys.stdout.write("u:ダミー")
        sys.stdout.write("秘密@h です")
    assert "秘密@" not in out.getvalue() and "ダミー" not in out.getvalue()


def test_console_print_logging_and_split_writes_are_masked(capsys):
    with output_masks.scope(URLS):
        buffer = io.StringIO()
        Console(file=buffer, width=20).print(f"target {TARGET}")
        record = logging.getLogger("t").makeRecord("t", 20, "f", 1, "GET %s", (TARGET,), None)
        for piece in (TARGET[:15], TARGET[15:-4], TARGET[-4:] + "\n"):
            sys.stdout.write(piece)
        # 改行の無い書き残しがあるときに別の文脈が書いても、途中の秘密は出ない。
        sys.stdout.write(f"tail {TARGET[:-4]}")
        contextvars.Context().run(sys.stdout.write, "other context\n")
        sys.stdout.write(TARGET[-4:])
    out = capsys.readouterr().out
    assert not _leaks(out) and "other context" in out and TOKEN[:6] not in out
    assert not _leaks(buffer.getvalue().replace("\n", ""))
    assert not _leaks(record.getMessage())


def test_tracebacks_are_masked_even_after_the_scope_has_ended(capsys):
    try:
        with output_masks.scope(URLS):
            try:
                raise ValueError(f"cannot reach {TARGET}")
            except ValueError:
                record = logging.getLogger("t").makeRecord("t", 40, "f", 1, "failed", (), sys.exc_info())
                assert not _leaks(logging.Formatter().format(record))
                raise
    except ValueError as exc:
        sys.excepthook(type(exc), exc, exc.__traceback__)
    err = capsys.readouterr().err
    assert "cannot reach" in err and not _leaks(err)


def test_engine_run_masks_without_a_monitor(tmp_path, capsys):
    engine = ScanEngine.__new__(ScanEngine)
    engine.output_dir, engine._mask_urls = tmp_path, URLS

    async def fake_run():
        print(TARGET)
        (tmp_path / "result.txt").write_text(TARGET, encoding="utf-8")

    engine._run = fake_run
    asyncio.run(engine.run())
    assert not _leaks(capsys.readouterr().out)
    assert not _leaks((tmp_path / "result.txt").read_text(encoding="utf-8"))


def test_agent_run_scope_masks_its_outputs(tmp_path):
    agent = AgentEngine.__new__(AgentEngine)
    agent.url, agent.output_dir = TARGET, tmp_path
    agent.target_urls = agent.access_urls = agent.exclude_urls = agent.allowed_llm_endpoints = []
    agent.proxy = agent.login_url = agent.llm_base_url = agent.ollama_url = ""
    agent._configured_secret_values = lambda: []
    with agent._registered_secret_values():
        (tmp_path / "agent.md").write_text(TARGET, encoding="utf-8")
    assert not _leaks((tmp_path / "agent.md").read_text(encoding="utf-8"))


def _finding(url: str, **request) -> Finding:
    return Finding(check_type="xss", severity="high", url=url, field_name="q", payload="p",
                   evidence="e", request={"method": "GET", "url": url, **request})


def _run_script(tmp_path, env: dict) -> str:
    stub = tmp_path / "bin"
    stub.mkdir(exist_ok=True)
    (stub / "curl").write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
    (stub / "curl").chmod(0o755)
    return subprocess.run(
        ["bash", str(tmp_path / "reproduce.sh")], capture_output=True, text=True, check=True,
        env={"PATH": f"{stub}:/usr/bin:/bin", **env},
    ).stdout


def test_reproduction_uses_variables_only_for_masked_parts(tmp_path):
    hostile = "a=${VULIX_SECRET_1}&b=$(echo pwned)"
    with output_masks.scope(URLS):
        write_reproduction_package([_finding(TARGET, post_data=hostile)], tmp_path)
    script = (tmp_path / "reproduce.sh").read_text(encoding="utf-8")
    document = json.loads((tmp_path / "reproduction.json").read_text(encoding="utf-8"))
    assert not _leaks(script) and not _leaks(json.dumps(document))
    names = sorted(document["secret_placeholders"])
    assert names and all(f"export {name}=" in script for name in names)
    env = {name: f"value-of-{name}" for name in names}
    sent = _run_script(tmp_path, env)
    assert all(value in sent for value in env.values())
    # 対象が仕込んだ参照は展開せず、そのまま送る。
    assert hostile in sent


def test_reproduction_without_secrets_is_byte_identical(tmp_path):
    finding = _finding("http://127.0.0.1:9/?id=1", post_data="x=${VULIX_SECRET_1}")
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    write_reproduction_package([finding], tmp_path / "a")
    with output_masks.scope(URLS):
        write_reproduction_package([finding], tmp_path / "b")
    for name in ("reproduce.sh", "reproduction.json"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()


def test_restored_url_with_a_raw_at_sign_is_masked_per_argument():
    url = "http://127.0.0.1:9/users/a@b.test?page=1&sig=DumSig-Ff6"
    masks = url_scope.restored_url_masks({}, {"target_urls": url})
    assert "DumSig-Ff6" not in url_scope.apply_url_masks(
        "http://127.0.0.1:9/users/a@b.test?sig=DumSig-Ff6&extra=2", masks)


def test_exploration_says_why_an_unknown_exclusion_blocks_it(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    scan = tmp_path / "20261221_000000"
    scan.mkdir()
    (scan / "evidence.json").write_text(json.dumps({
        "target": "http://alpha.invalid", "scan_date": "2026-12-21T01:00:00Z", "status": "done",
        "mode": "normal", "assessment_id": "default", "visited_urls": [], "findings": [],
    }), encoding="utf-8")
    (scan / "scan_config.json").write_text(json.dumps({
        "url": "http://alpha.invalid", "exclude_urls": "http://alpha.invalid/__redacted__",
    }), encoding="utf-8")
    server = MonitorServer(port=0, output_dir=str(tmp_path))
    server.default_scan_cfg = {"toggles": {"exploration_only_profile": True}}
    with TestClient(server.app) as client:
        status = client.get("/api/v1/workspace/exploration/status?assessment_id=default").json()
    assert "除外が伏せ字で保存されています" in json.dumps(status, ensure_ascii=False)


# ── resume で設定が変わっても、秘密は設定した接続先にしか戻らない ──────────────
A = "http://zed:DumPw-A1@127.0.0.1:9/a?token=DumTok-A1&page=1"
B = "http://DumUser-B2:DumPw-B2@127.0.0.1:19/b?token=DumTok-B2#access_token=DumFrag-B2"
OTHERS = {
    "proxy": "http://adm:DumPw-Px@127.0.0.1:8",
    "webhook_url": "http://127.0.0.1:7/h?token=DumTok-0hook",
    "llm_base_url": ["http://adm:DumPw-0llm@127.0.0.1:6/v1?token=DumTok-0llm"],
    "allowed_llm_endpoints": ["http://adm:DumPw-0ep@127.0.0.1:5/?token=DumTok-0ep"],
    "exclude_urls": ["http://adm:DumPw-0ex@127.0.0.1:4/x?token=DumTok-0ex"],
}
OWN = {  # origin のポート → そこへ戻ってよい秘密
    9: ("DumPw-A1", "DumTok-A1", "DumTok-A9"),
    19: ("DumUser-B2", "DumPw-B2", "DumTok-B2", "DumFrag-B2"),
}


def _rows(*urls):
    """checkpoint と同じく、URL の無い文字列は dict の ``url`` を手がかりにする。"""
    return [{"url": url, "request": f"GET /x?{url.partition('?')[2]}",
             "nested": {"unit": cp.unit_key(url, "q", 0, "xss")}} for url in urls]


def _no_foreign_secret(rows):
    for row in rows:
        port = 9 if ":9/" in row["url"] else 19
        text = json.dumps(row)
        for other_port, secrets_ in OWN.items():
            if other_port != port:
                assert not [s for s in secrets_ if s in text], (port, text)


@pytest.mark.parametrize("first,second,restored", [
    pytest.param({"target_urls": [A]}, {"target_urls": [A], **OTHERS}, [True], id="add-other-kinds"),
    pytest.param({"target_urls": [A], **OTHERS}, {"target_urls": [A]}, [True], id="remove-other-kinds"),
    pytest.param({"target_urls": [A, B]}, {"target_urls": [B, A]}, [True, True], id="reorder"),
    pytest.param({"target_urls": [A, B]}, {"target_urls": [A], **OTHERS}, [True, False], id="remove-target"),
    pytest.param({"target_urls": [A]}, {"target_urls": [B]}, [False], id="replace-target"),
    pytest.param({"target_urls": [A, B]},
                 {"target_urls": [A.replace("DumTok-A1", "DumTok-A9"), B]}, [True, True], id="new-value"),
    pytest.param({"target_urls": [A]}, {}, [False], id="no-config"),
    pytest.param({"target_urls": [A]}, {"proxy": A, "webhook_url": A}, [False], id="same-url-as-proxy"),
])
def test_resume_with_other_urls_never_moves_a_secret_to_another_destination(first, second, restored):
    originals = _rows(*first["target_urls"])
    with output_masks.scope(first):
        written = _sealed(originals)
    assert "Dum" not in written
    # 範囲の外で読んで書き直しても、内容は変わらない。
    assert _sealed(output_masks.loads(written)) == written
    with output_masks.scope(second):
        loaded = output_masks.loads(written)
        _no_foreign_secret(loaded)
        for row, original, same in zip(loaded, originals, restored):
            assert output_masks.is_unresolved(row) is not same
            if same and "DumTok-A9" not in json.dumps(second):
                assert row == original
        # 戻せなかった分は、書き直しても同じ伏せ字のまま（次の resume でまた選べる）。
        if not all(restored):
            assert "Dum" not in _sealed(loaded)


def test_two_values_for_one_destination_are_told_apart_by_path_or_stay_masked():
    paths = [f"http://127.0.0.1:9/{name}?token=DumTok-{name}" for name in ("a", "b")]
    crawled = "http://127.0.0.1:9/c?token=DumTok-a"
    with output_masks.scope({"target_urls": paths}):
        loaded = _round_trip([*paths, crawled])
    assert loaded[:2] == paths and output_masks.is_unresolved(loaded[2])


@pytest.mark.parametrize("text", [
    # 別の接続先の URL が 1 語に混ざると、どちらの引数か決めない。
    "http://127.0.0.1:19/x?next=http://127.0.0.1:9/&token=__redacted__",
    "http://127.0.0.1:9/x?next=http%3A%2F%2F127.0.0.1%3A19%2F%3Ftoken%3D__redacted__",
    "http://127.0.0.1:19/?token=__redacted__",
    "http://__redacted__@127.0.0.1:19/",
    "http://127.0.0.1:19/#__redacted__",
    "http://127.0.0.1:19/ then token=__redacted__",
    "//127.0.0.1:19/?token=__redacted__",
    "<form action='//127.0.0.1:19/submit?token=__redacted__'>",
    "url(//127.0.0.1:19/?token=__redacted__)",
    r"{\"next\": \"\/\/127.0.0.1:19\/?token=__redacted__\"}",
    r"http:\/\/127.0.0.1:19\/?token=__redacted__",
    "%2F%2F127.0.0.1:19%2F%3Ftoken%3D__redacted__",
    "&#x2F;&#x2F;127.0.0.1:19/?token=__redacted__",
    "http://127.0.0.1:9/x?next=//127.0.0.1:19/&token=__redacted__",
    "Location: //127.0.0.1:19/ token=__redacted__",
    "///127.0.0.1:19/?token=__redacted__",
    "////127.0.0.1:19/?token=__redacted__",
    r"/\127.0.0.1:19/?token=__redacted__",
    "/\t/127.0.0.1:19/?token=__redacted__",
    "http:/\n/127.0.0.1:19/?token=__redacted__",
    r"http:\/\/127.0.0.1:19\/?x=1&next=http://127.0.0.1:9/&token=__redacted__",
    "http://127.0.0.1:19/\n?next=http://127.0.0.1:9/&token=__redacted__",
    "Referer: http://127.0.0.1:19/\r\n\r\ntoken=__redacted__",
])
def test_a_mark_outside_the_configured_destination_stays_masked(text):
    with output_masks.scope({"target_urls": [A, "http://127.0.0.1:9/#DumFrag-A1"]}):
        loaded = output_masks.loads(json.dumps({"url": "http://127.0.0.1:9/", "note": text}))
    assert "Dum" not in loaded["note"] and output_masks.is_unresolved(loaded["note"])


@pytest.mark.parametrize("action", [
    "//127.0.0.1:19/s", " //127.0.0.1:19/s", "/\t/127.0.0.1:19/s", "\\\\127.0.0.1:19/s",
    "http:127.0.0.1:19", "%2F%2F127.0.0.1:19/s",
])
def test_an_unreadable_action_does_not_borrow_the_page_destination(action):
    with output_masks.scope({"target_urls": [A]}):
        loaded = output_masks.loads(json.dumps(
            {"url": "http://127.0.0.1:9/", "form": {"action": action, "body": "token=__redacted__"}}))
    assert output_masks.is_unresolved(loaded["form"]["body"])


@pytest.mark.parametrize("record", [
    {"note": "/x?next=http://127.0.0.1:9/&token=__redacted__"},
    {"note": "next=http://127.0.0.1:9/&token=__redacted__"},
    {"note": "/x?next= http://127.0.0.1:9/&token=__redacted__"},
    {"form": {"action": "s?next=http://127.0.0.1:9/", "body": "token=__redacted__"}},
    {"form": {"action": "\x01http:127.0.0.1:9", "body": "token=__redacted__"}},
    {"form": {"action": "ht\ntp:127.0.0.1:9", "body": "token=__redacted__"}},
    {"form": {"action": "http%3A%2F%2F127.0.0.1:9%2F", "body": "token=__redacted__"}},
])
def test_a_url_inside_a_value_does_not_replace_the_record_destination(record):
    with output_masks.scope({"target_urls": [A]}):
        loaded = output_masks.loads(json.dumps({"url": "http://127.0.0.1:19/", **record}))
    assert "Dum" not in json.dumps(loaded) and output_masks.is_unresolved(loaded)


@pytest.mark.parametrize("record", [
    {"note": "token=__redacted__ http://127.0.0.1:9/"},
    {"action": "s?next=http://127.0.0.1:9/", "body": "token=__redacted__"},
    *({"url": "http://127.0.0.1:9/", "form": {"action": f"http://127.0.0.1:9{mark}@127.0.0.1:19/",
                                               "body": "token=__redacted__"}}
      for mark in ("%2F", "%23", "%3F", "%40", " ", "'", "<")),
    *({"url": "http://127.0.0.1:9/", "note": f"http://127.0.0.1:9{mark}@127.0.0.1:19/?token=__redacted__"}
      for mark in ("%2F", "%23", "%3F", " ", "'")),
    {"url": "http://127.0.0.1:9 @127.0.0.1:19/?token=__redacted__"},
    # 途中まで解いた段階だけが別の宛先を読む形。
    {"url": "http://127.0.0.1:9/", "note": "http&#58;//127.0.0.1:9%2F@127.0.0.1:19/?token=__redacted__"},
    {"url": "http://127.0.0.1:9/", "note": "http%3A//127.0.0.1:9&#47;@127.0.0.1:19/?token=__redacted__"},
])
def test_an_unknown_or_disputed_destination_stays_masked(record):
    with output_masks.scope({"target_urls": [A]}):
        loaded = output_masks.loads(json.dumps(record))
    assert "Dum" not in json.dumps(loaded) and output_masks.is_unresolved(loaded)


def test_a_relative_action_and_a_double_slash_path_keep_the_page_destination():
    row = {"url": "http://127.0.0.1:9//a//b?token=DumTok-A1", "form": {"action": "s?x=1", "body": "token=DumTok-A1"}}
    with output_masks.scope({"target_urls": [A]}):
        assert _round_trip(row) == row


def test_an_unresolved_mark_is_never_sent(tmp_path):
    with output_masks.scope({"target_urls": [A]}):
        written = _sealed({"url": A})
    with output_masks.scope({"target_urls": [B]}):
        url = output_masks.loads(written)["url"]
        finding = Finding(url=url, field_name="q", check_type="xss", severity="low", payload="p",
                          evidence="e", request={"method": "GET", "url": url, "headers": {}},
                          injection_location="url_param")
        assert ScanEngine._finding_has_unsendable_redaction(finding)
        assert not security_probe_allowed(url, ["http://127.0.0.1:9/"], [])
        write_reproduction_package([finding], tmp_path)
    script = (tmp_path / "reproduce.sh").read_text(encoding="utf-8")
    assert "curl " not in script and "skipped:" in script
    assert output_masks._KEEP not in script + (tmp_path / "reproduction.json").read_text(encoding="utf-8")


def test_connection_urls_known_only_to_the_generator_are_masked(monkeypatch):
    """環境変数で決まる候補の URL は、接続を組み立てるまで分からない。"""
    from wscan.payload_gen import agent_fallback_targets

    env_url = "http://eu:DumEnvPw-1@127.0.0.1:9/v1?k=DumEnvQ-2"
    monkeypatch.setenv("WSCAN_LLM_BASE_URL", env_url)
    cfg = {"llm_connections": [{"id": "b", "provider": "openai_compatible", "model": "m"}],
           "llm_fallback": {"fallback_connections": ["b"]}}
    async def build():  # CLI は asyncio.run の中で組み立てる
        return agent_fallback_targets(
            cfg, provider="ollama", model="m", ollama_url="http://127.0.0.1:1", base_url="")

    with output_masks.scope({}):
        [(target, _key)] = asyncio.run(build())
        assert target.base_url == env_url
        shown = output_masks.mask(f"LLM request to {env_url}/chat/completions failed")
    assert "DumEnvPw-1" not in shown and "DumEnvQ-2" not in shown, shown


def test_rules_only_look_around_the_secret_and_match_like_a_full_scan():
    """全位置を試すと、大きな checkpoint の保存が検査の時間予算を食う。"""
    urls = {"target_urls": ["http://user:pass@h.example/a?token=Tokn1&to=%20x#frag"],
            "proxy": "http://prox:word@127.0.0.1:8?key=valu&key2=other#tail",
            "login_url": "http://h.example/l?password=Tokn1Tokn1"}
    with output_masks.scope(urls):
        rules = output_masks.current_rules()
        pieces = ["user:pass@", "user%3Apass%40", "token=Tokn1", "token%3DTokn1", "?token=Tokn1Tokn1&x",
                  "password=Tokn1Tokn1", "?key=valu", "&key=valuu", "key=valu&key=valu", "key2=other", "#tail",
                  "#frag", "to=%20x", "xuser:pass@", "nottoken=Tokn1", "\\u0026key=valu", " ", '"', "Tokn1", "=", "&"]
        text = "".join(a + b for a in pieces for b in pieces)
        near = [(pattern, replace) for pattern, replace in rules if hasattr(pattern, "compiled")]
        assert len(near) >= 6
        for pattern, replace in near:
            assert pattern.sub(replace, text) == pattern.compiled.sub(replace, text), pattern.pattern
        assert output_masks.mask(text) != text
        for pattern, _replace in near:  # 値が無い文字列には、正規表現を 1 回も当てない
            pattern.compiled = None
        assert output_masks.mask("nothing here " * 100) == "nothing here " * 100
