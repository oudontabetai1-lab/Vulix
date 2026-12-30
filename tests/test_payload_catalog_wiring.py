"""検査値カタログを検査へ配線した部分の反証試験。

実 engine と実 scanner を通し、差し替えるのはブラウザへの送信と LLM の生成だけ。値は無害な記号で、
偽のブラウザは指定した記号にだけ「刺さった」応答を返す。通信なし。
"""
import asyncio
import hashlib
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import yaml

from wscan import checkpoint as cp
from wscan import output_masks, payload_catalog as catalog, state_paths
from wscan.engine import ScanEngine
from wscan.injection_point import InjectionPoint
from wscan.scanners import SCANNERS
from wscan.scanners.base import Finding

URL = "http://fixture.test/"
CHECKS = ["sqli", "xss", "os", "path_traversal"]
HIT_BODY = {
    "sqli": "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server",
    "os": "uid=0(root) gid=0(root) groups=0(root)",
    "path_traversal": "root:x:0:0:root:/root:/bin/bash",
}
BUILTIN = ["built-1", "built-2"]


class Browser:
    dialog_total = 0
    dialog_message = ""
    dialog_screenshot_b64 = ""
    last_probe_delivered = True

    def __init__(self, check, hits):
        self.check, self.hits = check, set(hits)
        self.sends = []
        self.dialog_fired = False
        self.body = "<html></html>"
        self.network = SimpleNamespace(status_counts={}, probe_context=None)
        self.page = SimpleNamespace(url=URL, content=AsyncMock(return_value="<html></html>"))

    def reset_dialog(self):
        self.dialog_fired = False

    async def navigate(self, url, **kwargs):
        return True

    async def get_page_source(self):
        return self.body

    async def screenshot_b64(self, *args, **kwargs):
        return ""

    async def has_form_field(self, *args):
        return True

    async def find_forms(self, *args, **kwargs):
        return []

    async def fill_and_submit_form(self, form_index, name, value, *args, **kwargs):
        self.sends.append(str(value))
        self.body = "<html></html>"
        if value in self.hits:
            if self.check == "xss":
                self.dialog_fired = True
            else:
                self.body = f"<html>{HIT_BODY[self.check]}</html>"
        return self.body, {"request": {}, "response": {"status": 200}}


def request(check, values=("user-hit", "user-later"), *, mode="append", conditions=None):
    entries = [{"id": f"item{n}", "version": 1, "enabled": True, "name": "Symbol", "check": check,
                "category": "symbols", "tags": [], "purpose": "", "conditions": conditions or {},
                "literal": value} for n, value in enumerate(values)]
    data = {**catalog.empty_catalog(), "entries": entries, "sets": [
        {"id": "symbols", "check": check, "mode": mode,
         "refs": [{"entry_id": e["id"], "version": 1} for e in entries]}]}
    return {"current": data, "revision": 4, "selection": {check: "symbols"}}


def make(out, check, *, selected=None, hits=(), resume=False, **options):
    engine = ScanEngine(
        URL, checks=[check], llm_provider="none", output_dir=out, open_report=False,
        enable_waf_detection=False, enable_ai_analysis=False, enable_payload_learning=False,
        payload_catalog=selected, resume_dir=str(out) if resume else "",
        **{"enable_adaptive_payloads": False, **options})
    engine._browser = browser = Browser(check, hits)
    engine.scanners = {check: SCANNERS[check](engine)}
    engine.payload_gen.generate = AsyncMock(return_value=list(BUILTIN))
    scanner = engine.scanners[check]
    scanner.evolved_payloads = AsyncMock(return_value=["evolved-1"])
    scanner.run_equivalence_probe = AsyncMock(return_value=None)
    engine._init_payload_catalog()
    engine._init_checkpoint()
    engine.controller._active = True
    return engine, scanner, browser


def scan(engine, name="q"):
    asyncio.run(engine._scan_field(URL, 0, {"name": name, "type": "text"}))


def column(browser, *stage_values):
    """送信のうち、列の値（内蔵・利用者・後段の目印）だけを順に返す。"""
    known = {*BUILTIN, "user-hit", "user-later", "evolved-1", *stage_values}
    return [value for value in browser.sends if value in known]


def marks(engine):
    return [f.evidence_details.get("payload_catalog") for f in engine.all_findings]


def notes(engine):
    return [n for n in engine.wave_errors if n.startswith("payload_catalog")]


@pytest.fixture(autouse=True)
def _state_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path / "state"))


@pytest.mark.parametrize("check", CHECKS)
def test_nothing_changes_without_a_selection(tmp_path, monkeypatch, check):
    def forbidden(*args, **kwargs):
        raise AssertionError("選んでいない検査でカタログを触った")

    monkeypatch.setattr(catalog, "freeze_selection", forbidden)
    monkeypatch.setattr(catalog, "merge_selection", forbidden)
    monkeypatch.setattr("wscan.engine.catalog_source_files", forbidden)
    saved = request(check)
    saved["current"]["active_selection"] = dict(saved["selection"])
    saved["selection"] = {}
    runs = []
    for index, selected in enumerate((None, saved)):
        engine, _, browser = make(tmp_path / str(index), check, selected=selected, hits={"built-1"})
        scan(engine)
        state = json.loads((tmp_path / str(index) / "checkpoint.json").read_text())
        assert "payload_catalog" not in state and not notes(engine)
        assert marks(engine) == [None]
        runs.append((browser.sends, sorted(state["completed_units"])))
    assert runs[0] == runs[1]
    assert column(browser) == BUILTIN[:1]  # 最初の検出で打ち切り、後段も今どおり省く


@pytest.mark.parametrize("hits", [{"user-hit"}, {"user-hit", "user-later"}], ids=["one", "both"])
@pytest.mark.parametrize("check", CHECKS)
def test_a_hit_by_a_user_value_alone_keeps_the_builtin_stages(tmp_path, check, hits):
    # 2 件目の利用者の値は重複で記録されないが、それも後段を省く根拠にしない。
    engine, scanner, browser = make(tmp_path, check, selected=request(check), hits=hits)
    if check != "xss":  # xss に mutation の段は無い
        scanner.mutated_payloads = AsyncMock(return_value=["mutated-1"])
    scan(engine)

    later = ["evolved-1"] + (["mutated-1"] if check != "xss" else [])
    # xss は利用者の値どうしだけを省く（dialog を積まない）。
    users = ["user-hit"] if check == "xss" else ["user-hit", "user-later"]
    assert column(browser, "mutated-1") == [*BUILTIN, *users, *later]
    if check in ("sqli", "xss"):
        assert scanner.run_equivalence_probe.await_count  # 最後の段も省かない
    [finding] = engine.all_findings
    assert finding.payload == "user-hit" and not finding.verified and not finding.dialog_confirmed
    assert finding.confidence != "confirmed"
    assert marks(engine) == [{"compatibility": "unknown", "entry_id": "item0", "version": 1,
                              "set_id": "symbols", "revision": 4}]


def test_xss_stops_sending_user_values_after_one_hit_but_not_builtin_ones(tmp_path):
    """当たるたびに dialog が積もると欄が flood 扱いで未完になる。"""
    builtin = yaml.safe_load((state_paths.INSTALL_CONFIG_DIR / "default_payloads.yaml").read_text())["xss"][-1]
    values = ("user-hit", "user-later", builtin)
    engine, _, browser = make(tmp_path, "xss", selected=request("xss", values), hits=values[:2])
    scan(engine)
    assert column(browser, builtin) == [*BUILTIN, "user-hit", builtin, "evolved-1"]

    # 同じ欄の 2 つ目の単位（重複で記録されない）でも積まない。
    browser.sends.clear()
    asyncio.run(engine._scan_field(URL, 0, {"name": "q", "type": "text"}, is_url_param=True))
    assert "user-later" not in browser.sends


@pytest.mark.parametrize("check", ["sqli", "os", "path_traversal"])
def test_a_later_builtin_detection_replaces_the_held_one(tmp_path, check):
    engine, scanner, browser = make(tmp_path, check, selected=request(check), hits={"user-hit", "mutated-1"})
    scanner.mutated_payloads = AsyncMock(return_value=["mutated-1"])
    scanner.monitor = SimpleNamespace(
        emit_status=AsyncMock(), emit_finding=AsyncMock(), emit_finding_update=AsyncMock(),
        emit_payload_test=AsyncMock(), emit_screenshot=AsyncMock())
    scan(engine)

    [finding] = engine.all_findings
    assert finding.payload == "mutated-1" and marks(engine) == [None]
    assert finding.verified is (check == "sqli")  # sqli のエラー検出は内蔵なら確証
    assert scanner.findings == [finding]
    scanner.monitor.emit_finding_update.assert_awaited_once()
    state = json.loads((tmp_path / "checkpoint.json").read_text())
    assert [f["payload"] for f in state["findings"]] == ["mutated-1"]


def test_a_user_value_never_replaces_a_builtin_detection(tmp_path):
    engine, scanner, _ = make(tmp_path, "sqli", selected=request("sqli"))
    pair = {"request": {}, "response": {}}

    async def record(payload):
        return await scanner.record_finding(URL, "q", payload, "evidence", pair,
                                            confidence="confirmed", evidence_type="sqli_error")

    first = asyncio.run(record("built-1"))
    assert asyncio.run(record("user-hit")) is None
    assert engine.all_findings == [first] and first.verified


@pytest.mark.parametrize("hits", [{"user-hit"}, {"built-2"}], ids=["user", "builtin"])
def test_json_reflection_goes_on_past_a_hit_by_a_user_value(tmp_path, hits):
    engine, scanner, _ = make(tmp_path, "xss", selected=request("xss"))
    sent = []

    async def apply(ip, payload, **kwargs):
        sent.append(payload)
        return payload, {"request": {}, "response": {
            "status": 200, "headers": {"content-type": "text/html"}, "body": payload}}

    scanner._apply_ip = apply
    scanner._analyze_reflection = lambda body, payload, baseline: (
        {"context": "html_text", "confidence": "likely"} if payload in hits else {})
    ip = InjectionPoint.for_json_body("POST", URL, "/q", template_id="t")
    findings = asyncio.run(scanner._scan_json_reflection(ip, {"name": "q"}))

    expected = [*BUILTIN, "user-hit", "user-later"] if hits == {"user-hit"} else BUILTIN
    assert sent[1:] == expected  # 先頭は基準値
    assert [f.payload for f in findings] == sorted(hits)


def test_user_values_are_not_mutation_seeds(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr("wscan.payload_mutator.mutation_payloads",
                        lambda check, seeds: seen.append(list(seeds)) or [])
    engine, _, _ = make(tmp_path, "sqli", selected=request("sqli"), hits={"user-hit"})
    scan(engine)
    assert seen == [BUILTIN]


def test_replace_sends_only_the_selected_values_and_generates_nothing(tmp_path):
    engine, _, browser = make(tmp_path, "path_traversal", selected=request("path_traversal", mode="replace"))
    engine.scanners["path_traversal"].mutated_payloads = AsyncMock(return_value=[])
    scan(engine)
    assert column(browser) == ["user-hit", "user-later", "evolved-1"]
    engine.payload_gen.generate.assert_not_awaited()


def test_replace_with_nothing_usable_on_a_field_does_not_fall_back(tmp_path):
    selected = request("os", mode="replace", conditions={"carrier": "json"})
    engine, _, browser = make(tmp_path, "os", selected=selected)
    engine.scanners["os"].mutated_payloads = AsyncMock(return_value=[])
    scan(engine)
    assert column(browser) == ["evolved-1"]
    engine.payload_gen.generate.assert_not_awaited()
    assert notes(engine) == ["payload_catalog_omitted:os:inapplicable:2", "payload_catalog_no_value:os"]


def test_the_payload_cap_applies_after_merging_and_is_counted(tmp_path):
    engine, _, browser = make(tmp_path, "sqli", selected=request("sqli"), max_payloads=3)
    engine.scanners["sqli"].mutated_payloads = AsyncMock(return_value=[])
    scan(engine)
    assert column(browser) == [*BUILTIN, "user-hit", "evolved-1"]
    assert notes(engine) == ["payload_catalog_omitted:sqli:cap:1"]


def test_the_login_field_recut_counts_the_dropped_user_values(tmp_path):
    from wscan.scanners.sqli import AUTH_BYPASS_PAYLOADS

    engine, _, browser = make(tmp_path, "sqli", selected=request("sqli"),
                              max_payloads=len(AUTH_BYPASS_PAYLOADS) + 3)
    engine.scanners["sqli"].mutated_payloads = AsyncMock(return_value=[])
    scan(engine, name="password")
    assert column(browser) == [*BUILTIN, "user-hit", "evolved-1"]
    assert notes(engine) == ["payload_catalog_omitted:sqli:cap:1"]


def test_baseline_recovery_does_not_resend_a_user_value(tmp_path):
    engine, scanner, _ = make(tmp_path, "sqli", selected=request("sqli"))
    ip = InjectionPoint.for_url_param(URL, "q")
    state = engine.checkpoint
    state.mark_baseline_unrecovered_ip(ip, "sqli")
    for value in ("built-1", "user-hit"):
        assert state.record_payload_fingerprint_ip(ip, "sqli", value)
    state.mark_payload_fingerprints_complete_ip(ip, "sqli")

    assert asyncio.run(scanner.get_payloads("q", URL, ip=ip)) == ["built-2", "user-later"]


def test_adaptive_and_manual_columns_are_left_alone(tmp_path):
    from wscan.engine import _FIELD_PAYLOAD_STAGE, _PAYLOAD_CATALOG_OFF

    engine, scanner, _ = make(tmp_path, "sqli", selected=request("sqli", mode="replace"))
    ip = InjectionPoint.for_url_param(URL, "q")
    for variable, value in ((_FIELD_PAYLOAD_STAGE, "adaptive"), (_PAYLOAD_CATALOG_OFF, True)):
        ip = InjectionPoint.for_url_param(URL, variable.name)
        token = variable.set(value)
        try:
            assert asyncio.run(scanner.get_payloads("q", URL, ip=ip)) == BUILTIN
        finally:
            variable.reset(token)


def test_the_manual_payload_task_sends_only_what_was_typed(tmp_path):
    engine, scanner, browser = make(tmp_path, "sqli", selected=request("sqli", mode="replace"))
    engine.payload_gen.generate = AsyncMock(side_effect=lambda **kw: list(kw["custom_payloads"]))
    scanner.mutated_payloads = AsyncMock(return_value=[])

    async def run():
        queue = asyncio.Queue()
        engine.monitor = SimpleNamespace(manual_payload_queue=queue, emit_status=AsyncMock(), emit=AsyncMock())
        await queue.put({"url": URL, "field": "q", "payload": "typed-1", "check_type": "sqli"})
        task = asyncio.create_task(engine._manual_payload_listener())
        for _ in range(200):
            if queue.empty() and "evolved-1" in browser.sends:
                break
            await asyncio.sleep(0.05)
        engine.controller._active = False
        await task

    asyncio.run(run())
    assert column(browser, "typed-1") == ["typed-1", "evolved-1"]


def test_adaptive_generation_is_told_the_replaced_column(tmp_path):
    engine, _, _ = make(tmp_path, "sqli", selected=request("sqli", mode="replace"),
                        enable_adaptive_payloads=True)
    engine.scanners["sqli"].mutated_payloads = AsyncMock(return_value=[])
    engine.adaptive_enabled = engine._adaptive_llm_available = True
    engine.adaptive_engine.generate = AsyncMock(return_value=([], "ok"))
    engine.attempt_ledger.history = lambda *args: []
    scan(engine)
    assert engine.adaptive_engine.generate.await_args.kwargs["payloads_tried"] == ["user-hit", "user-later"]


def test_resume_uses_only_the_saved_copy(tmp_path, monkeypatch):
    first, _, sent = make(tmp_path, "sqli", selected=request("sqli"))
    saved = json.loads((tmp_path / "checkpoint.json").read_text())["payload_catalog"]
    assert saved == first.payload_catalog_snapshot and saved["revision"] == 4

    monkeypatch.setattr(catalog, "freeze_selection", lambda *a, **k: pytest.fail("再開で作り直した"))
    other = request("sqli", ("other-value",), mode="replace")
    resumed, scanner, browser = make(tmp_path, "sqli", selected=other, resume=True)
    scanner.mutated_payloads = AsyncMock(return_value=[])
    scan(resumed)
    assert resumed.payload_catalog_snapshot == saved
    assert column(browser, "other-value") == [*BUILTIN, "user-hit", "user-later", "evolved-1"]
    assert json.loads((tmp_path / "checkpoint.json").read_text())["payload_catalog"] == saved


@pytest.mark.parametrize("damage", ["value", "shape", "target", "checks"])
def test_resume_with_a_bad_copy_stops_before_anything_is_sent(tmp_path, damage):
    make(tmp_path, "sqli", selected=request("sqli"))
    path = tmp_path / "checkpoint.json"
    state = json.loads(path.read_text())
    if damage == "value":
        state["payload_catalog"]["sets"]["sqli"]["items"][0]["value"] = "swapped"
    elif damage == "shape":
        state["payload_catalog"] = []
    elif damage == "target":
        state["target_url"] = "http://other.test/"
    else:
        state["checks"] = ["xss"]
    path.write_text(json.dumps(state))
    before = path.read_bytes()

    engine = ScanEngine(URL, checks=["sqli"], llm_provider="none", output_dir=tmp_path, open_report=False,
                        resume_dir=str(tmp_path))
    engine._browser.init = AsyncMock(side_effect=AssertionError("ブラウザを起動した"))
    with pytest.raises(catalog.CatalogError):
        asyncio.run(engine.run())
    assert path.read_bytes() == before
    engine._browser.init.assert_not_awaited()


def test_an_old_checkpoint_without_a_copy_resumes_without_the_catalog(tmp_path):
    make(tmp_path, "sqli")
    engine, _, _ = make(tmp_path, "sqli", selected=request("sqli"), resume=True)
    assert engine.payload_catalog_snapshot is None
    assert "payload_catalog" not in json.loads((tmp_path / "checkpoint.json").read_text())


def test_secret_looking_values_never_reach_the_checkpoint(tmp_path):
    engine, _, _ = make(tmp_path, "sqli", selected=request("sqli", ("known-password-1", "user-hit")),
                        auth_user="someone", auth_pass="known-password-1")
    assert "known-password-1" not in (tmp_path / "checkpoint.json").read_text()
    assert notes(engine) == ["payload_catalog_omitted:sqli:secret:1"]


def test_url_masking_of_the_checkpoint_keeps_the_copy_readable(tmp_path):
    with output_masks.scope({"target_urls": ["http://u:masked-secret-1@fixture.test/"]}):
        engine, _, _ = make(tmp_path, "sqli", selected=request("sqli", ("http://127.0.0.1/?q=1", "a\"b\\c")))
        engine._save_checkpoint()
        loaded = cp.load_checkpoint(tmp_path)
        assert catalog.validate_selection(loaded.payload_catalog) == engine.payload_catalog_snapshot


# "evidence" / "details" は権限付きの保存で evidence_details の欄名ごと伏せていた。
@pytest.mark.parametrize("authority", [False, True], ids=["plain", "authority"])
@pytest.mark.parametrize("secret", ["catalog", "load", "details", "evidence"])
def test_a_secret_overlapping_a_field_name_keeps_the_mark(secret, authority):
    finding = Finding(check_type="sqli", severity="high", url=URL, field_name="q", payload="v", evidence="e",
                      evidence_type="error",
                      evidence_details={"payload_catalog": {"entry_id": f"my-{secret}"}})
    state = cp.CheckpointState(target_url=URL, checks=["sqli"])
    state.add_finding(finding.to_dict())
    if authority:
        state.execution = {"recording_only": False}
    with output_masks.scope(secret_values=(secret,)):
        text = output_masks.masked_json(state.to_dict())
    saved = cp.CheckpointState.from_dict(json.loads(text)).findings[0]
    restored = Finding.from_dict(saved)
    restored.apply_verification("reproduced")
    assert not restored.verified
    assert secret not in restored.evidence_details["payload_catalog"]["entry_id"]  # 値は伏せる


@pytest.mark.parametrize("check", CHECKS)
def test_every_builtin_value_counts_as_builtin(tmp_path, check):
    """同じ文字列の利用者項目は内蔵扱い（YAML・scanner の固定値・mutation の種・符号化した変種）。"""
    from wscan.payload_encoder import expand_payloads
    from wscan.payload_mutator import BYPASS_SEEDS
    from wscan.scanners import os_injection, sqli

    listed = yaml.safe_load((state_paths.INSTALL_CONFIG_DIR / "default_payloads.yaml").read_bytes())[check]
    fixed = {"sqli": [*sqli.AUTH_BYPASS_PAYLOADS, *sqli.TIME_BASED_PAYLOADS,
                      *(v for pair in sqli.BOOLEAN_PAIRS for v in pair)],
             "os": os_injection.TIME_BASED_PAYLOADS}
    values = [listed[0], *fixed.get(check, []), *BYPASS_SEEDS.get(check, []),
              *expand_payloads(listed, check, max_variants_per_payload=1, max_total=40)]
    engine, _, _ = make(tmp_path, check, selected=request(check, tuple(dict.fromkeys(values))))
    assert all(item["builtin"] for item in engine.payload_catalog_snapshot["sets"][check]["items"])


def test_a_reference_to_a_builtin_file_is_resolved_at_start(tmp_path):
    raw = (state_paths.INSTALL_CONFIG_DIR / "default_payloads.yaml").read_bytes()
    selected = request("xss", ("placeholder",))
    entry = selected["current"]["entries"][0]
    del entry["literal"]
    entry["source_ref"] = {"source": "default", "revision": "builtin", "path": "config/default_payloads.yaml",
                           "key": "xss", "ordinal": 0, "digest": hashlib.sha256(raw).hexdigest()}
    engine, _, _ = make(tmp_path, "xss", selected=selected)
    [item] = engine.payload_catalog_snapshot["sets"]["xss"]["items"]
    assert item["value"] == yaml.safe_load(raw)["xss"][0] and item["builtin"]


def test_user_values_are_kept_out_of_learning_and_never_reported_confirmed(tmp_path, capsys):
    engine, scanner, _ = make(tmp_path, "sqli", selected=request("sqli"), hits={"user-hit"})
    scanner.mutated_payloads = AsyncMock(return_value=[])
    engine.enable_payload_learning = True
    engine.payload_learner = SimpleNamespace(
        record=lambda *args, **kwargs: pytest.fail("利用者の値を学習した"),
        sort_payloads=lambda check, payloads, domain=None: payloads,
        stats=lambda *a, **k: [], save=lambda: None)
    scan(engine)

    [finding] = engine.all_findings
    engine._verify_one = AsyncMock(return_value="reproduced")
    capsys.readouterr()
    asyncio.run(engine._phase_verify())
    out = capsys.readouterr().out
    assert finding.verification_state == "assumed" and not finding.verified
    assert "CONFIRMED" not in out and "未確証" in out


def test_a_held_finding_does_not_replace_a_restored_builtin_one():
    from wscan.scanners.base import Finding, finding_dedup_key_for

    secret_url = "http://fixture.test/p?token=masked-secret-2"

    def found(url, **details):
        return Finding(check_type="sqli", severity="high", url=url, field_name="q", payload="p",
                       evidence="e", evidence_details=dict(details))

    with output_masks.scope({"target_urls": [secret_url]}):
        restored = found(output_masks.mask(secret_url))
        findings = [restored]
        held = found(secret_url, payload_catalog={"entry_id": "item0"})
        assert not output_masks.replace_restored(findings, held, finding_dedup_key_for)
        assert findings == [restored]
        assert output_masks.replace_restored(findings, found(secret_url), finding_dedup_key_for)
