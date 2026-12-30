"""console と成果物ファイルに設定 URL の秘密を出さない（``wscan.output_masks``）。

サーバー・ブラウザ・ネットワークは使わない。秘密はすべてダミー値。
"""
from __future__ import annotations

import asyncio
import contextlib
import contextvars
import html
import io
import json
import logging
import os
import random
import re
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

import httpx
import pytest
from rich.console import Console
from starlette.testclient import TestClient

import wscan.monitor as monitor_mod
from wscan import checkpoint as cp
from wscan import attack_planner, json_body_detect, notification, output_masks, preflight, probe_evidence_ledger, url_scope
from wscan.action_plan import write_action_plan
from wscan.agent_engine import AgentEngine
from wscan.agent_scanner_tools import AgentScannerTools
from wscan.browser import BrowserManager
from wscan.ctf_flag_finder import FlagFinder
from wscan.diff_scan import diff
from wscan.engine import ScanEngine
from wscan.injection_point import InjectionPoint
from wscan.llm_agent_browser import security_probe_allowed
from wscan.monitor import MonitorServer
from wscan.report import ReportGenerator
from wscan.reproduction import write_reproduction_package
from wscan.scanners.base import Finding, finding_dedup_key
from wscan.scanners.race_condition import get_verification_url

PASSWORD = "DumPw-Aa1"
TOKEN = "DumTok-Bb2"
TARGET = f"http://op:{PASSWORD}@127.0.0.1:9/?page=1&token={TOKEN}"
URLS = {"target_urls": [TARGET], "login_url": "http://127.0.0.1:9/login?k=DumLogin-Cc3#DumFrag-Dd4"}
SECRETS = (PASSWORD, TOKEN, "DumLogin-Cc3", "DumFrag-Dd4")


def _leaks(text: str) -> list[str]:
    return [secret for secret in SECRETS if secret in text]


def test_mask_keeps_ordinary_arguments_and_ends_with_the_scope():
    line = f"GET {TARGET} then {URLS['login_url']}"
    with output_masks.scope(URLS):
        masked = output_masks.mask(line)
        assert not _leaks(masked) and "page=1" in masked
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


def test_a_mark_returned_by_the_target_never_becomes_the_secret():
    crafted = "http://127.0.0.1:9/?page=1&token=__redacted__"
    with output_masks.scope(URLS):
        shown = output_masks.mask(TARGET.replace(f"op:{PASSWORD}@", ""))
        assert shown == crafted
        assert output_masks.real_url(crafted, [crafted]) == crafted
        assert cp.unit_key(crafted, "q", 0, "xss") != cp.unit_key(
            crafted.replace("__redacted__", TOKEN), "q", 0, "xss")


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
    with output_masks.scope(URLS):
        unit = cp.unit_key(TARGET, "q", 0, "xss")
        state = cp.CheckpointState(target_url=TARGET, checks=["xss"], completed_units={unit},
                                   reached_urls=[TARGET])
        path = cp.save_checkpoint(tmp_path, state)
        assert not _leaks(path.read_text(encoding="utf-8"))
    with output_masks.scope(URLS):
        loaded = cp.load_checkpoint(tmp_path)
        assert loaded.completed_units == {cp.unit_key(TARGET, "q", 0, "xss")}
        assert loaded.is_compatible_with(TARGET, ["xss"])
        assert not loaded.is_compatible_with(TARGET.replace(":9/", ":19/"), ["xss"])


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


# ── resume の照合は伏せた形どうし。実値へは戻さない ─────────────────────────
A = "http://zed:DumPw-A1@127.0.0.1:9/a?token=DumTok-A1&page=1"
B = "http://127.0.0.1:19/b?token=DumTok-B2"


def _key(url: str) -> str:
    return cp.unit_key(url, "q", 0, "xss")


def test_a_key_with_one_configured_value_matches_the_next_run_without_the_value():
    keys = []
    for _run in range(2):
        with output_masks.scope({"target_urls": [A, B]}):
            keys.append([_key(A), _key(B)])
    assert keys[0] == keys[1] and "Dum" not in "".join(keys[0])
    # 利用者が値を入れ替えても、済みの単位は引き続き一致する。
    with output_masks.scope({"target_urls": [A.replace("DumTok-A1", "DumTok-A9"), B]}):
        assert _key(A.replace("DumTok-A1", "DumTok-A9")) == keys[0][0]


@pytest.mark.parametrize("targets,url", [
    # 同じ origin に値が 2 つ。
    ([A, A.replace("DumTok-A1", "DumTok-A9")], A),
    # 別の origin に設定した値。
    ([A, B], "http://127.0.0.1:19/cb?token=DumTok-A1"),
    # 設定と違う書き方。
    ([A], "http://127.0.0.1:9/a?token=DumTok%2DA1"),
])
def test_an_ambiguous_key_is_unique_to_this_run(targets, url):
    runs = []
    for _run in range(2):
        with output_masks.scope({"target_urls": targets}):
            assert _key(url) == _key(url)
            runs.append(_key(url))
    assert runs[0] != runs[1] and "Dum" not in "".join(runs)


def test_different_urls_never_share_a_key():
    urls = [A, A.replace("DumTok-A1", "DumTok-A9"), A.replace("DumTok-A1", "DumTok-A1x"),
            A.replace("DumTok-A1", "__redacted__"), A.replace("DumTok-A1", "\x1e\x1e"),
            A.replace("DumTok-A1", "other")]
    for targets in ([A], urls[:2]):
        with output_masks.scope({"target_urls": targets}):
            assert len({_key(url) for url in urls}) == len(urls)


def test_a_scan_without_secrets_keeps_the_same_keys():
    url = "http://127.0.0.1:9/a?id=1&next=//home"
    outside = _key(url)
    with output_masks.scope({"target_urls": [url]}):
        assert _key(url) == outside
    with output_masks.scope(URLS):
        assert _key(url) == outside


def test_a_real_url_comes_only_from_an_exact_single_match():
    other = A.replace("DumTok-A1", "DumTok-A9")
    crawled = "http://127.0.0.1:9/c?token=DumTok-A1"
    with output_masks.scope({"target_urls": [A, B]}):
        shown, shown_b, shown_c = map(output_masks.mask, (A, B, crawled))
        assert output_masks.real_url(shown) == A and output_masks.real_url(shown_b) == B
        # 今回の巡回で知った URL だけが追加の候補。無ければ伏せた形のまま。
        assert output_masks.real_url(shown_c) == shown_c
        assert output_masks.real_url(shown_c, [crawled]) == crawled
        # 読み戻した伏せ字の URL は候補にしない。
        assert output_masks.real_url(shown_c, [shown_c, crawled]) == crawled
        # 別の接続先の値が、この接続先へ入ることはない。
        foreign = "http://127.0.0.1:19/cb?token=__redacted__"
        assert output_masks.real_url(foreign, [A, B, crawled]) == foreign
    with output_masks.scope({"target_urls": [A, other]}):
        assert output_masks.real_url(shown) == shown  # 2 つあるので選ばない
    with output_masks.scope({"target_urls": [B]}):
        assert output_masks.real_url(shown) == shown


def test_a_restored_finding_is_replaced_by_the_one_seen_again():
    """同じ形に伏せられた別の URL の finding は 1 件にまとめず、見つけ直した分は今回のものにする。"""
    other = A.replace("DumTok-A1", "DumTok-A9")
    with output_masks.scope({"target_urls": [A, other]}):
        def key_of(finding):
            return finding_dedup_key("xss", finding.url, finding.field_name)

        findings = [_finding(output_masks.mask(A)), _finding(output_masks.mask(other))]
        assert output_masks.replace_restored(findings, _finding(A), key_of)
        assert output_masks.replace_restored(findings, _finding(other), key_of)
        assert [f.url for f in findings] == [A, other]
        # 残りが無ければ、置き換えずに新しい finding として扱わせる。
        assert not output_masks.replace_restored(findings, _finding(A), key_of)
        # 秘密だけが違う復元が 2 件なら、payload が同じ方を置き換える。
        first, second, seen = _finding(output_masks.mask(A)), _finding(output_masks.mask(other)), _finding(other)
        second.payload = seen.payload = "second"
        findings = [first, second]
        assert output_masks.replace_restored(findings, seen, key_of) and findings == [first, seen]


def test_resume_keeps_every_restored_finding(tmp_path):
    other = A.replace("DumTok-A1", "DumTok-A9")
    urls = {"target_urls": [A, other]}
    with output_masks.scope(urls):
        state = cp.CheckpointState(target_url=A, checks=["xss"], findings=[
            _finding(A).to_dict(), _finding(other).to_dict()])
        cp.save_checkpoint(tmp_path, state)
    with output_masks.scope(urls):
        engine = ScanEngine(url=A, checks=["xss"], output_dir=str(tmp_path), llm_provider="none",
                            resume_dir=str(tmp_path))
        engine._init_checkpoint()
        assert len(engine.all_findings) == 2
        # 見つけ直しても増えず、今回の finding に置き換わる（scanner 経由も、engine 経由も）。
        assert asyncio.run(engine.scanners["xss"].record_finding(
            url=A, field_name="q", payload="p", evidence="e", pair={}, screenshot_b64="")) is None
        engine._record_finding(_finding(other))
        assert [f.url for f in engine.all_findings] == [A, other]
        # 読み戻した形と今回の実 URL は、同じ到達先として数える。
        engine.reached_urls = {output_masks.mask(A), A}
        assert len(engine.coverage_summary()["reached_urls"]) == 1


def test_verification_uses_the_real_url_seen_in_this_run(tmp_path):
    crawled = "http://127.0.0.1:9/c?token=DumTok-A1"
    with output_masks.scope({"target_urls": [A]}):
        engine = ScanEngine(url=A, checks=["xss"], output_dir=str(tmp_path), llm_provider="none")
        engine.all_findings = [_finding(output_masks.mask(crawled))]
        engine.visited_urls = {crawled}
        sent = []

        async def verify(finding):
            sent.append(finding.url)
            return "assumed"

        engine._verify_one = verify
        asyncio.run(engine._phase_verify())
    assert sent == [crawled]


def test_a_candidate_holding_a_secret_is_not_replayed_as_saved():
    ip = InjectionPoint(location="url_param", url="http://127.0.0.1:9/", parameter_id="q")
    state = cp.CheckpointState(target_url=A, checks=["xss"])
    with output_masks.scope({"target_urls": [A]}):
        state.save_candidate_snapshot_ip(ip, "xss", "baseline", [A], "llm")
    [unit] = state.candidate_snapshots.values()
    assert unit["baseline"]["secret_redacted"]


def test_diff_compares_a_masked_previous_run_with_this_one():
    now = [{"url": A, "field_name": "q", "check_type": "xss"}]
    with output_masks.scope({"target_urls": [A]}):
        result = diff([{**now[0], "url": output_masks.mask(A)}], now)
    assert not result.new_findings and not result.fixed_findings


def test_ai_outputs_are_masked_when_written(tmp_path):
    with output_masks.scope(URLS):
        engine = ScanEngine(url=TARGET, checks=["xss"], output_dir=str(tmp_path), llm_provider="none")
        engine.all_findings = [_finding(TARGET)]

        async def answer(*_args, **_kwargs):
            return f"see {TARGET}"

        async def available():
            return True

        engine._call_llm_text = answer
        engine.payload_gen._check_llm_available = available
        asyncio.run(engine._ai_analysis_report())
        (tmp_path / "evidence.json").write_text(json.dumps({"target": TARGET}), encoding="utf-8")
        engine._render_report_templates = lambda: None
        engine._refresh_evidence_observability()
        for name in ("ai_analysis.md", "ai_finding_fixes.json", "evidence.json"):
            assert not _leaks((tmp_path / name).read_text(encoding="utf-8")), name


def test_a_restored_value_is_never_sent(tmp_path):
    with output_masks.scope({"target_urls": [A]}):
        url = output_masks.mask(A)
    with output_masks.scope({"target_urls": [B]}):
        finding = Finding(url=url, field_name="q", check_type="xss", severity="low", payload="p",
                          evidence="e", request={"method": "GET", "url": url, "headers": {}},
                          injection_location="url_param")
        assert ScanEngine._finding_has_unsendable_redaction(finding)
        probe = url.replace("__redacted__@", "")  # userinfo が無ければスコープには一致する
        assert not security_probe_allowed(probe, ["http://127.0.0.1:9/"], [])
        assert security_probe_allowed(probe.replace("__redacted__", "1"), ["http://127.0.0.1:9/"], [])
        write_reproduction_package([finding], tmp_path)
    script = (tmp_path / "reproduce.sh").read_text(encoding="utf-8")
    assert "curl " not in script and "skipped:" in script


@pytest.mark.parametrize("source", [{"request": {"body": "k=__redacted__"}},
                                    {"evidence_details": {"ws_url": "ws://h/?k=__redacted__"}}])
def test_a_finding_without_provenance_checks_the_resent_fields_too(source):
    finding = Finding(url="http://h/", field_name="q", check_type="websocket", severity="low",
                      payload="p", evidence="e", **source)
    assert ScanEngine._finding_has_unsendable_redaction(finding)


def test_an_agent_point_with_a_mark_waits_to_be_found_again(tmp_path):
    (tmp_path / "agent_scanner_points.json").write_text(json.dumps(
        {"p1": {"url": "http://h/?token=__redacted__"}, "p2": {"url": "http://h/?id=1"}}), encoding="utf-8")
    tools = AgentScannerTools.__new__(AgentScannerTools)
    tools.points_path = tmp_path / "agent_scanner_points.json"
    tools._load_points()
    assert tools.points["p1"]["resume_unavailable"] is True
    assert "resume_unavailable" not in tools.points["p2"]


def test_audit_and_live_events_drop_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    server = MonitorServer(port=0, output_dir=str(tmp_path))
    # 監査はスキャンの範囲の外（開始前の受付・予約）でも呼ばれる。
    server._audit("scan_start", "127.0.0.1", A)
    server._audit("schedule_add", "127.0.0.1", f"{A} (1h)")
    written = (tmp_path / "management_audit.jsonl").read_text(encoding="utf-8")
    assert "DumPw-A1" not in written and "DumTok-A1" not in written and "page=1" in written
    with output_masks.scope(URLS):
        assert not _leaks(json.dumps(server._masked({"message": f"probe {TARGET}"})))


def test_preflight_and_ai_outputs_are_masked_when_written(tmp_path):
    finding = _finding(TARGET)
    with output_masks.scope(URLS):
        preflight.write_result(tmp_path, {"target": TARGET})
        write_action_plan([finding], tmp_path)
    for name in ("preflight.json", "remediation_tasks.json", "remediation_plan.md"):
        assert not _leaks((tmp_path / name).read_text(encoding="utf-8")), name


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


# ── 伏せる書き方 ──────────────────────────────────────────────────────────────
_ENCODED = f"http://op:{PASSWORD}@127.0.0.1:9/app?page=1&token={TOKEN}#access_token=DumFrag-Dd4"


@pytest.mark.parametrize("write", [
    lambda u: u,
    lambda u: quote(u, safe=""),
    lambda u: quote(quote(u, safe=""), safe=""),
    lambda u: re.sub("%[0-9A-F]{2}", lambda m: m[0].lower(), quote(u, safe="")),
    lambda u: u.replace("/", "\\u002f").replace("=", "\\u003d").replace("&", "\\u0026"),
    lambda u: json.dumps(u).replace("/", "\\/"),
    lambda u: html.escape(u),
    lambda u: u.replace(":", "&#58;").replace("@", "&#x40;").replace("=", "&#61;").replace("?", "&quest;"),
], ids=["raw", "once", "twice", "lower", "json-unicode", "json-slash", "html", "entities"])
def test_every_way_of_writing_the_url_is_masked(write):
    with output_masks.scope({"target_urls": [_ENCODED], "proxy": _ENCODED}):
        for text in (write(_ENCODED), f"next={write(_ENCODED)}&x=1"):
            assert not _leaks(output_masks.mask(text)), output_masks.mask(text)


def test_long_runs_of_delimiters_do_not_backtrack():
    value = "%&\\" * 30
    with output_masks.scope({"proxy": f"http://u:p@h/?k={value}"}):
        started = time.monotonic()
        output_masks.mask(("k=" + "%25" * 2000 + " k=" + "&amp;" * 2000 + " k=" + "\\" * 4000) * 20)
    assert time.monotonic() - started < 5


def test_rules_only_look_around_the_secret_and_match_like_a_full_scan():
    """全位置を試すと、大きな checkpoint の保存が検査の時間予算を食う。"""
    urls = {"target_urls": ["http://user:pass@h.example/a?token=Tokn1&to=%20x#frag"],
            "proxy": "http://p:w@127.0.0.1:8?a=1&b=b&api_key=valu&e=x%20y&n=%21#t",
            "login_url": "http://h.example/l?password=Tokn1Tokn1"}
    heads = ["?", "&", "#", "x", "", " ", "/", "//", '"', "\\"]
    bodies = [("token", "Tokn1"), ("password", "Tokn1Tokn1"), ("a", "1"), ("b", "b"), ("api_key", "valu"),
              ("e", "x y"), ("n", "!"), ("to", " x"), ("token", "Tokn"), ("a", "12"), ("xa", "1")]
    tails = ["", "&", "#", "x", "=", " ", '"', "%", "-", ";"]
    encoders = [lambda c: c, lambda c: quote(c, safe=""), lambda c: quote(quote(c, safe=""), safe=""),
                lambda c: f"%{ord(c):02x}", lambda c: f"&#{ord(c)};", lambda c: f"\\u{ord(c):04x}"]
    rng = random.Random(1)

    def piece():
        encode = rng.choice(encoders)

        def write(text):
            return "".join(c if c.isalnum() else encode(c) for c in text)

        head, tail = write(rng.choice(heads)), write(rng.choice(tails))
        name, value = rng.choice(bodies)
        return rng.choice([
            f"{head}{write(name)}{write('=')}{write(value)}{tail}",
            f"{head}{write(rng.choice(['user:pass', 'p:w', 'user', 'w']))}{write('@')}{tail}",
            f"{write(rng.choice(['#', '?']))}{write(rng.choice(['frag', 't', 'tail']))}{tail}",
            f"{write(name)}{tail}{write(value)}",
        ])

    with output_masks.scope(urls):
        rules = output_masks.current_rules()
        assert len(rules) >= 10
        hits = 0
        for _round in range(1500):
            text = "".join(piece() for _piece in range(rng.randint(1, 5)))
            for rule, replace in rules:
                expected = rule.compiled.sub(replace, text)
                assert rule.sub(replace, text) == expected, (rule.pattern, text)
                hits += expected != text
        assert hits > 300
        for rule, _replace in rules:  # 手掛かりが無い文字列には、正規表現を 1 回も当てない
            rule.compiled = None
        assert output_masks.mask("--- ... ((())) " * 100) == "--- ... ((())) " * 100


def test_urls_registered_in_an_inner_scope_last_until_the_outer_one_ends():
    with output_masks.scope({}):
        with output_masks.scope({"target_urls": [A]}):
            pass
        assert "DumTok-A1" not in output_masks.mask(A)
    assert output_masks.mask(A) == A


# 切ってから伏せると、規則の手掛かり（``@`` や ``名前=``）が無くなって秘密が残る。
_CUT_TEXT = f"x {TARGET} y {URLS['login_url']} z"


def _pieces(text: str) -> list[str]:
    return [secret[i:i + 8] for secret in SECRETS for i in range(len(secret) - 7) if secret[i:i + 8] in text]


def test_cutting_at_any_position_leaves_no_piece_of_a_secret():
    with output_masks.scope(URLS):
        for limit in range(len(_CUT_TEXT) + 1):
            assert not _pieces(output_masks.clip(_CUT_TEXT, limit)), limit
            assert not _pieces(output_masks.clip(_CUT_TEXT, -limit)), -limit
        for start in range(len(_CUT_TEXT)):
            for width in (1, 8, 20):
                piece = output_masks.window(_CUT_TEXT, start, start + width)
                assert not _pieces(piece), (start, width, piece)
    assert output_masks.clip(_CUT_TEXT, 5) == _CUT_TEXT[:5]
    assert output_masks.window(_CUT_TEXT, -3, 5) == _CUT_TEXT[:5]


@pytest.mark.parametrize("secret", ["Dum%25Pw-Aa1", "Dum Pw/Aa1", "Dum'Pw\\\\Aa1", 'Dum"Pw<Aa1',
                                    "Dumpa\\\\ss-Aa1", "Dum100%25-Aa1", "Dumk&amp;z-Aa1"])
def test_decoded_and_escaped_forms_of_a_value_are_masked(secret):
    url = f"http://127.0.0.1:9/?token={quote(secret, safe='')}"
    with output_masks.scope({"proxy": url}):
        written = [secret, quote(secret, safe=""), quote(quote(secret, safe=""), safe=""),
                   json.dumps(secret)[1:-1], json.dumps(json.dumps(secret))[3:-3], html.escape(secret)]
        for value in written:
            masked = output_masks.mask(f"token={value} next")
            assert value not in masked and masked.endswith(" next"), (value, masked)


def test_masking_does_not_eat_the_escape_of_a_closing_quote():
    with output_masks.scope(URLS):
        masked = output_masks.mask(json.dumps({"a": f'go "{TARGET}" now', "b": 1}))
    assert json.loads(masked)["b"] == 1


def test_a_stable_key_names_what_it_hides():
    with output_masks.scope({"target_urls": [A, B], "proxy": "http://127.0.0.1:8/?page=DumPage-Z1"}):
        assert "\x1eparam.token\x1e" in _key(A)
        # 秘密らしい名前でない引数は、実行ごとの印にする（値を替えた URL を済みにしない）。
        assert "page=\x1eparam" not in _key("http://127.0.0.1:8/?page=DumPage-Z1")


def test_notifications_do_not_carry_configured_secrets(monkeypatch):
    sent = []

    class Client:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def post(self, url, json=None, **kwargs):
            sent.append(json)
            return SimpleNamespace(status_code=200, text="", raise_for_status=lambda: None)

    monkeypatch.setattr(httpx, "AsyncClient", Client)
    with output_masks.scope(URLS):
        asyncio.run(notification.NotificationManager("http://127.0.0.1:9/hook")._send(
            {"text": TARGET, "blocks": [{"url": URLS["login_url"]}]}))
    assert sent and not _leaks(json.dumps(sent))


def test_a_replaced_finding_is_verified_like_a_fresh_one(tmp_path):
    url = "http://127.0.0.1:9/transfer?page=DumPage-Z1&token=DumTok-A1"
    display = url.replace("DumTok-A1", "<redacted>")
    with output_masks.scope({"target_urls": [url]}, restored={url}):
        engine = ScanEngine(url=url, checks=["race_condition"], output_dir=str(tmp_path),
                            llm_provider="none")
        scanner = engine.scanners["race_condition"]
        engine.all_findings = [Finding(
            check_type="race_condition", severity="high", url=output_masks.mask(display),
            field_name="(page-level race)", payload="p", evidence="e", request={}, response={},
            evidence_type="race_condition_burst")]

        async def burst(*args, **kwargs):
            return [SimpleNamespace(status_code=200)]

        scanner._send_burst = burst
        scanner.current_page_pair = lambda _url: {"request": {"method": "POST"}}
        scanner._classify_responses = lambda *args: ("e", {"success_count": 2, "duplicate_count": 1})
        scanner.browser = SimpleNamespace(screenshot_b64=lambda **kwargs: asyncio.sleep(0, ""),
                                          dialog_screenshot_b64="")
        assert asyncio.run(scanner.scan_page(url)) == []
        [found] = engine.all_findings
        assert found.url == display and get_verification_url(found) == url


def test_a_value_encoded_many_times_over_is_masked():
    secret = "Dum/Pw-Aa1"
    written = secret
    for _ in range(12):
        written = quote(written, safe="")
    with output_masks.scope({"proxy": f"http://127.0.0.1:9/?token={quote(secret, safe='')}"}):
        assert output_masks.mask(f"token={written}") == f"token={output_masks.MARK}"


def test_a_trailing_backslash_leaves_the_next_quote_escaped():
    with output_masks.scope({"proxy": "http://127.0.0.1:9/?token=DumLast%5C"}):
        masked = output_masks.mask(json.dumps({"a": '/?token=DumLast\\" next', "b": 1}))
    assert "DumLast" not in masked and json.loads(masked)["b"] == 1


def _cut_inside_a_secret(limit: int, lead: int = 0) -> list[str]:
    """*limit* で切ると規則が当たらなくなる文字列（``@`` の直前、値の途中）。

    ``k`` は秘密らしくない名前なので、呼び出し側の別の伏せ方には掛からない。
    """
    cuts = ((TARGET, PASSWORD, len(PASSWORD)), (TARGET, TOKEN, 8), (URLS["login_url"], "DumLogin-Cc3", 8))
    return ["x" * (limit - lead - url.index(secret) - visible) + url + " tail" for url, secret, visible in cuts]


def _clip_callers():
    """切り詰めて出力する関数。*text* を渡し、出力される文字列を返す。"""
    def report(method, text):
        fake = SimpleNamespace(_escape=lambda value: value)
        if method == "_format_request":
            return ReportGenerator._format_request(fake, {"url": "u", "post_data": text})
        return ReportGenerator._format_response(fake, {"status": 200}, SimpleNamespace(response={"body": text}))

    def plan_table(text):
        out = io.StringIO()
        plan = SimpleNamespace(page_purpose=text, sorted_fields=lambda: [])
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(attack_planner, "console", Console(file=out, width=4000, color_system=None))
            attack_planner.AttackPlanner._print_plan_summary(None, plan)
        return out.getvalue()

    return [
        ("finding", 500, lambda text: Finding(
            check_type="xss", severity="high", url="http://127.0.0.1:9/", field_name="q", payload="p",
            evidence="e", request={}, response={"body": text}).to_dict()["response_body_excerpt"]),
        ("report-request", 500, lambda text: report("_format_request", text)),
        ("report-response", 1000, lambda text: report("_format_response", text)),
        ("ledger-excerpt", 200, lambda text: probe_evidence_ledger._redact_excerpt(text, 200)),
        ("ledger-gap", 120, lambda text: probe_evidence_ledger.summarize_probe_events(
            [], purpose="report", gaps=[text]).coverage_gap[0]),
        ("json-match", 200, lambda text: json_body_detect._first_match(text, [r"x.*"])),
        ("plan", 80, plan_table),
    ]


@pytest.mark.parametrize("name,limit,write", _clip_callers(), ids=[c[0] for c in _clip_callers()])
def test_excerpts_are_masked_before_they_are_cut(name, limit, write):
    with output_masks.scope(URLS):
        for text in _cut_inside_a_secret(limit):
            assert not _pieces(write(text)), name


def test_dom_sink_judgment_looks_at_the_same_range_and_the_excerpt_is_masked(tmp_path):
    with output_masks.scope(URLS):
        engine = ScanEngine(url="http://127.0.0.1:9/", checks=["dom_xss"], output_dir=str(tmp_path),
                            llm_provider="none")
        scanner = engine.scanners["dom_xss"]
        seen = []

        async def record(**kwargs):
            seen.extend((kwargs["evidence"], kwargs["evidence_details"]["data_excerpt"]))

        async def quiet(*args, **kwargs):
            return None

        scanner.record_finding, scanner.log_payload_test = record, quiet
        scanner._field_budget_gate = lambda: False
        marker_width = len("__WSCAN_DOMXSS__") + 8
        texts = [text for limit in (120, 200) for text in _cut_inside_a_secret(limit, marker_width)]
        # 最後は marker が判定の範囲（先頭 200 字）の外。
        for text in (*texts, "x" * 250 + " "):
            async def observe(ip, payload, marker, **kwargs):
                padding, found, tail = text.partition("http")
                data = padding + marker + (found + tail if found else TARGET)
                return "", {}, [{"sink": "innerHTML", "data": data}], ""

            scanner._observe_payload = observe
            scanner.evolved_payloads = lambda *args, **kwargs: _no_payloads()
            asyncio.run(scanner.scan_injection_point(
                InjectionPoint.for_url_param("http://127.0.0.1:9/?q=1", "q"), {"name": "q"}))
        assert len(seen) == 2 * len(texts) and not any(map(_pieces, seen))


async def _no_payloads():
    return []


def test_link_text_is_masked_before_it_is_cut():
    """ブラウザ内では長めに切り、伏せてから 120 字にする。"""
    text = "x" * 100 + TARGET

    class Page:
        async def evaluate(self, script, *args):
            assert "text.slice(0, 4000)" in script
            # text は CSS が大小を変えた後の文字、raw は元の文字（textContent）。
            return [{"url": "http://127.0.0.1:9/a", "text": text.title(), "raw": text},
                    {"url": "http://127.0.0.1:9/b", "text": "SHOWN", "raw": "shown"}]

    async def no_links(*args, **kwargs):
        return []

    browser = BrowserManager.__new__(BrowserManager)
    browser._page, browser.collect_links = Page(), no_links
    with output_masks.scope(URLS):
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(BrowserManager, "page", property(lambda self: self._page), raising=False)
            entry, plain = asyncio.run(browser.collect_links_rich("http://127.0.0.1:9/"))
        assert len(entry["text"]) <= 120 and not _pieces(entry["text"].lower().replace("dum", "Dum"))
        assert not _pieces(entry["text"]) and entry["text"].startswith("x" * 100 + "http://")
        assert plain["text"] == "SHOWN" and "raw" not in entry and "raw" not in plain


def _engine(tmp_path, check: str) -> ScanEngine:
    return ScanEngine(url="http://127.0.0.1:9/", checks=[check], output_dir=str(tmp_path), llm_provider="none")


def _mocked_http(handler) -> dict:
    return {"transport": httpx.MockTransport(handler)}


def test_cms_judges_the_original_body_and_saves_a_masked_one(tmp_path):
    hidden = "Dum-secret-Pw9"
    flag_url = f"http://u:{hidden}@127.0.0.1:9/"
    # 短い値は伏せ字で長くなるので、本文の後ろの flag は保存する範囲の外へ出る。
    head = f"FLAG{{{flag_url}}}\n" + "/?k=abcd " * 20
    body = head + "x" * (2000 - len(head) - len(TARGET) + 12) + TARGET
    body = body[:1900] + "FLAG{late}" + body[1910:]

    def handler(request):
        return httpx.Response(200 if request.url.path == "/.env" else 404, text=body)

    async def no_shot(*args, **kwargs):
        return ""

    with output_masks.scope({**URLS, "proxy": flag_url, "login_url": "http://127.0.0.1:9/login?k=abcd"}):
        engine = _engine(tmp_path, "cms")
        engine.flag_finder = FlagFinder()
        engine.httpx_client_kwargs = lambda **kwargs: {**kwargs, **_mocked_http(handler)}
        scanner = engine.scanners["cms"]
        scanner.browser = SimpleNamespace(screenshot_b64=no_shot, dialog_screenshot_b64="")
        [finding] = asyncio.run(scanner.scan_page("http://127.0.0.1:9/"))
        saved = finding.response["body"]
        # 判定は元の本文（伏せると "secret" の語が消える）、保存は伏せてから切る。
        assert "機密情報を含む" in finding.evidence
        assert not _pieces(saved) and hidden not in saved and len(saved) <= 2000
        # 元の本文の flag も探し、engine が保存した本文を見直しても同じ flag は数え直さない。
        engine._check_page_for_flags(saved, finding.url)
        assert "FLAG{late}" not in saved and len(engine.ctf_found_flags) == 2


def test_ctf_flags_differing_only_by_a_secret_stay_two(tmp_path):
    other = "DumToken-Ee5"
    with output_masks.scope({"target_urls": [f"http://h/?token={TOKEN}", f"http://h/?token={other}"]}):
        engine = _engine(tmp_path, "cms")
        engine.flag_finder = FlagFinder()
        first, second = f"FLAG{{/?token={TOKEN}}}", f"FLAG{{/?token={other}}}"
        masked = output_masks.mask(first)
        assert masked != first and masked == output_masks.mask(second)
        for text in (first, second, masked, first):
            engine._check_page_for_flags(text, "page")
        assert [flag for flag, _ in engine.ctf_found_flags] == [first, second]


def test_jwt_cookie_excerpt_is_masked_before_it_is_cut(tmp_path):
    token = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"
    cookies = [f"sid={token}; u={text}" for text in _cut_inside_a_secret(80, len(f"sid={token}; u="))]

    def handler(request):
        return httpx.Response(200, headers=[("set-cookie", cookies[int(request.url.params["i"])])])

    async def no_shot(*args, **kwargs):
        return ""

    for index in range(len(cookies)):
        with output_masks.scope(URLS):
            engine = _engine(tmp_path / str(index), "jwt")
            scanner = engine.scanners["jwt"]
            scanner.browser = SimpleNamespace(screenshot_b64=no_shot, dialog_screenshot_b64="")
            scanner._client_transport_kwargs = lambda: _mocked_http(handler)
            findings = asyncio.run(scanner.scan_page(f"http://127.0.0.1:9/?i={index}"))
            shown = json.dumps([[f.evidence, f.evidence_details] for f in findings])
            assert "Set-Cookie:" in shown and not _pieces(shown)


def test_ai_analysis_prompts_are_masked_before_evidence_is_cut(tmp_path):
    prompts = []

    async def available():
        return True

    async def answer(prompt, **kwargs):
        prompts.append(prompt)
        return ""

    with output_masks.scope(URLS):
        engine = _engine(tmp_path, "xss")
        engine.payload_gen._check_llm_available = available
        engine._call_llm_text = answer
        engine.all_findings = [
            Finding(check_type="xss", severity="high", url="http://127.0.0.1:9/", field_name="q",
                    payload="p", evidence=text)
            for limit in (150, 300) for text in _cut_inside_a_secret(limit)
        ]
        asyncio.run(engine._ai_analysis_report())
        assert len(prompts) > 1 and not any(map(_pieces, prompts))


def test_a_skipped_masked_url_is_recorded(tmp_path):
    with output_masks.scope(URLS):
        engine = ScanEngine(url="http://127.0.0.1:9/", checks=["directory_artifacts"],
                            output_dir=str(tmp_path), llm_provider="none")
        scanner = engine.scanners["directory_artifacts"]

        async def fetch(url, origin):
            return SimpleNamespace(url=url, text="", status_code=404, headers={}, content=b"")

        scanner._fetch = fetch
        engine.reached_urls = {output_masks.mask(TARGET)}
        with contextlib.suppress(Exception):  # 見たいのは記録だけ
            asyncio.run(scanner.scan_page("http://127.0.0.1:9/"))
    assert "unresolved_url_skipped:directory_artifacts" in engine.wave_errors


def _checkpoint_state(url: str, text: str) -> cp.CheckpointState:
    """全部の欄を持つ checkpoint。*text* は対象や利用者に由来する文字列、他はコードが作る値。"""
    unit = cp.unit_key(url, text, 0, "sqli")
    fingerprint = "cafe1234" * 8
    finding = {"check_type": "sqli", "severity": "high", "confidence": "confirmed", "url": url,
               "field_name": text, "payload": text, "evidence": text, "verified": True,
               "cvss_score": 1234, "timestamp": 2024.5, "response": {"status": 2024, "headers": {text: text}},
               "evidence_details": {text: [text, None, True, 1234]}}
    return cp.CheckpointState(
        target_url=url, checks=["sqli"], completed_units={unit}, findings=[finding],
        scan_matrix=[{"url": url, "field_name": text, "check": "sqli", "status": "tested",
                      "finding_count": 1234, "note": text}],
        reached_urls=[url], http_status_counts={"200": 2024},
        attempt_ledger={"max_per_key": 1234, "records": [{"key": [url, text, "0", "f", ""], "check": "sqli",
                        "attempts": [{"payload": text, "status": 2024, "reflected": True, "elapsed": None}]}]},
        truncation_counts={unit: 1234}, exhausted_truncations={unit}, unrecovered_baseline={unit},
        legacy_candidate_unknown={f"{unit}\x1ebaseline"},
        candidate_snapshots={unit: {"baseline": {"version": 1, "source": "default", "candidates": [text]}}},
        payload_fingerprints={unit: {"version": 2, "routes": {"baseline": {
            "fingerprints": [fingerprint], "complete": True, "truncated": False}}}},
        user_skipped=[["form", url, "POST", url, fingerprint[:16], text]],
        llm_usage={"requests": 1234, "cost_usd": None},
        test_values={"version": 1, "seed": fingerprint, "started_at": "2024-01-02T12:34:00+00:00",
                     "env": {"WSCAN_TV_A": fingerprint}, "originals": {},
                     "config": {"defaults": {}, "rules": [{"value": {"generator": "fixed", "value": text}}]}},
        execution={"recording_only": True, "digest": fingerprint, "status": "completed"},
        created_at=1767123456.25, updated_at=1767123456.25,
    )


@pytest.mark.parametrize("secret", [
    "1234", "2024", "true", "null", "cafe", "sqli", "high", "tested", "default", "baseline", "fixed", "POST",
    "form", "completed", "confirmed", "version", "findings", "completed_units", "url", "payload", "digest",
])
def test_checkpoint_structure_and_generated_values_survive_any_registered_secret(tmp_path, secret):
    if len(secret) < url_scope.MIN_SECRET_LEN:
        pytest.skip("4 文字未満は登録されない")
    state = _checkpoint_state("http://h.test/p?q=z", "zz")
    plain = json.dumps(json.loads(cp.save_checkpoint(tmp_path, state).read_text(encoding="utf-8")))
    with output_masks.values_scope([secret]):
        output_masks.add_output_dir(tmp_path)
        path = cp.save_checkpoint(tmp_path, state)
        assert json.dumps(json.loads(path.read_text(encoding="utf-8"))) == plain
    assert json.dumps(json.loads(path.read_text(encoding="utf-8"))) == plain  # 掃き出し後
    assert cp.load_checkpoint(tmp_path).completed_units == state.completed_units


@pytest.mark.parametrize("url_scoped", [False, True])
def test_checkpoint_hides_secrets_in_user_strings_and_data_keys(tmp_path, url_scoped):
    secret = 'Dum "pw\\Ee5'
    url = f"http://op:{PASSWORD}@h.test/p?token={TOKEN}&v={quote(secret)}"
    text = f"x {secret} {quote(secret)} {json.dumps(secret)}"
    with url_scope.secret_scope(), output_masks.scope(URLS | {"target_urls": [url]}, secret_values=[secret]):
        if url_scoped:
            url_scope.register_secret_values([("test_value", secret)])
        output_masks.add_output_dir(tmp_path)
        state = _checkpoint_state(url, text)
        other = cp.unit_key("http://h.test/plain", "q", 0, "sqli")
        state.completed_units.add(other)
        state.payload_fingerprints[other] = {"version": 2, "routes": {}}
        in_query = cp.unit_key(url, "q", 0, "sqli")
        state.completed_units.add(in_query)
        state.candidate_snapshots = {}
        state.findings.append({"check_type": f"leaked {secret}", "source": "agent", "url": url})
        cp.save_checkpoint(tmp_path, state)
    saved = (tmp_path / "checkpoint.json").read_text(encoding="utf-8")
    for leak in ("Ee5", PASSWORD, TOKEN):
        assert leak not in saved
    assert json.loads(saved)["findings"][0]["cvss_score"] == 1234
    with url_scope.secret_scope(), output_masks.scope(URLS | {"target_urls": [url]}, secret_values=[secret]):
        if url_scoped:
            url_scope.register_secret_values([("test_value", secret)])
        loaded = cp.load_checkpoint(tmp_path)
        assert other in loaded.completed_units and other in loaded.payload_fingerprints
        # query の値は url_scope にも登録されていれば同じ形になる。そうでなければ済みと読まない。
        assert (cp.unit_key(url, "q", 0, "sqli") in loaded.completed_units) is url_scoped
