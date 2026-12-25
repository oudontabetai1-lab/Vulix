"""計画の確認で「飛ばす」にした欄へ攻撃の値を送らない。

実 engine・実 planner（ヒューリスティック）・実スキャナ（SQLi/XSS）・実 ChainScanner を通し、
差し替えるのはブラウザへの送信、画面（確認の応答）、LLM の生成だけ。通信なし。
"""
import asyncio
import collections
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from wscan import output_masks
from wscan.api_spec_importer import RequestTemplate
from wscan.attack_planner import FieldAttackPlan, PageAttackPlan
from wscan.browser import BrowserManager
from wscan.checkpoint import CheckpointState, load_checkpoint
from wscan.engine import CrawledPage, ScanEngine, _api_plan_field_name, _form_skip_ref
from wscan.injection_point import InjectionPoint
from wscan.scanners import SCANNERS
from wscan.scanners.base import Finding
from wscan.url_normalize import key_url

URL = "http://fixture.test/post?q=1"
CHECKS = ["sqli", "xss"]
ADAPTIVE = ["adaptive-probe"]


class Browser:
    """送信を ``(経路, form 番号, 欄名, 値)`` で記録するだけのブラウザ。"""

    dialog_total = 0
    dialog_fired = False
    dialog_message = ""
    dialog_dismiss_failed = False
    last_probe_delivered = True
    _recovery_failed = False
    _page_recreated = False
    timeout = 1000
    auth_user = ""
    auth_pass = ""

    def __init__(self):
        self.sends = []
        self.network = SimpleNamespace(status_counts={}, probe_context=None, latest=lambda: {}, pairs=[])
        self.page = SimpleNamespace(url=URL, content=AsyncMock(return_value="<html></html>"),
                                    title=AsyncMock(return_value=""))

    def reset_dialog(self):
        pass

    async def navigate(self, url, **kwargs):
        return True

    async def get_page_source(self):
        return "<html></html>"

    async def screenshot_b64(self, *args):
        return ""

    async def find_forms(self, *args, **kwargs):
        return []

    async def has_form_field(self, *args, **kwargs):
        return True

    async def fill_and_submit_form(self, form_index, name, value, *args, **kwargs):
        self.sends.append(("form", form_index, name, value))
        return "<html>ok</html>", {"request": {}, "response": {"status": 200}}

    async def fill_and_submit_form_multi(self, form_index, payloads, *args, **kwargs):
        self.sends += [("multi", form_index, name, value) for name, value in payloads.items()]
        return "<html>ok</html>", {"request": {}, "response": {"status": 200}}

    async def test_url_param(self, base_url, name, value):
        self.sends.append(("url", 0, name, value))
        return "<html>ok</html>", {"request": {}, "response": {"status": 200}}


class Monitor:
    """確認画面の代わり。届いた計画に ``edit`` を当てて返す。"""

    def __init__(self, edit=None):
        self.edit = edit
        self.plans = []

    def shown_url(self, url):
        return url

    def has_operator(self):
        return True

    def bind_scan_dir(self, path):
        pass

    async def emit_plan_review(self, plans):
        self.plans = plans

    async def wait_for_plan_confirm(self):
        # dashboard と同じく、全行の現在値を id ごとに返す
        edits = {}
        for page in self.plans:
            for row in page["fields"]:
                value = {"risk_score": row["risk_score"], "priority_checks": row["priority_checks"],
                         "custom_payloads": row["custom_payloads"], "skip": row["skip"]}
                if self.edit:
                    self.edit(row, value)
                edits.setdefault(page["url"], {})[row["id"]] = value
        return edits

    def __getattr__(self, name):
        async def ignore(*args, **kwargs):
            return None
        return ignore


def skip(*targets):
    """``(form 番号, 欄名, URL param か)`` の行の Skip を付ける。"""
    def edit(row, value):
        if (row["form_index"], row["name"], row["is_url_param"]) in targets:
            value["skip"] = True
    return edit


def page():
    def form(*names):
        return {"method": "POST", "action": "http://fixture.test/post",
                "inputs": [{"name": name, "type": "text"} for name in names]}
    return CrawledPage(url=URL, html="<html></html>", depth=0, url_params=["q"],
                       forms=[{**form("comment", "message", "q"), "index": 0},
                              {**form("q"), "index": 1}])


def make_engine(out, *, monitor=None, resume=False, review=True):
    engine = ScanEngine(
        URL, checks=list(CHECKS), llm_provider="none", output_dir=out, open_report=False,
        enable_waf_detection=False, enable_ai_analysis=False, enable_payload_learning=False,
        enable_adaptive_payloads=True, monitor=monitor, interactive_plan=review,
        resume_dir=str(out) if resume else "",
    )
    engine._browser = Browser()
    engine.scanners = {check: SCANNERS[check](engine) for check in CHECKS}
    engine.chain_scanner.browser = engine._browser
    engine.chain_scanner.sleep_factor = 0
    engine.sleep_factor = 0
    engine.payload_gen.generate = AsyncMock(return_value=["standard-probe"])
    engine._init_checkpoint()
    engine.controller._active = True
    engine.adaptive_enabled = True
    engine._adaptive_llm_available = True
    engine.adaptive_engine.generate = AsyncMock(return_value=(list(ADAPTIVE), "ok"))
    return engine


def run(engine, attack=True):
    async def scenario():
        pages = [page()]
        plans = await engine._phase_plan(pages)
        if attack:
            await engine._phase_attack(pages, plans)
        return plans

    return asyncio.run(scenario())


def field_sends(engine, form_index, name, kinds=("form", "multi")):
    return [s for s in engine._browser.sends
            if s[0] in kinds and s[2] == name and (s[0] == "url" or s[1] == form_index)]


@pytest.fixture(scope="module")
def unskipped(tmp_path_factory):
    engine = make_engine(tmp_path_factory.mktemp("all"), monitor=Monitor())
    run(engine)
    return engine


@pytest.fixture(scope="module")
def skipped(tmp_path_factory):
    engine = make_engine(tmp_path_factory.mktemp("skip"), monitor=Monitor(skip((0, "comment", False))))
    run(engine)
    return engine


STAGES = {
    "standard": lambda s: s[0] == "form" and s[3] == "standard-probe",
    "adaptive": lambda s: s[0] == "form" and s[3] == ADAPTIVE[0],
    "multi-param": lambda s: s[0] == "multi",
    "chain": lambda s: s[0] == "form" and "wscc_" in s[3],
    "evolution": lambda s: s[0] == "form" and s[3].startswith("wscanEVO"),
    "mutation": lambda s: s[0] == "form" and s[3] == "' OR '1'='1",
    "equivalence probe": lambda s: s[0] == "form" and "'+'" in s[3],
}


@pytest.mark.parametrize("stage", STAGES)
def test_every_stage_leaves_the_skipped_field_alone(unskipped, skipped, stage):
    sent_by_stage = [s for s in field_sends(unskipped, 0, "comment") if STAGES[stage](s)]
    assert sent_by_stage, "この段が欄へ送ること（送らなければ下の確認は空振り）"
    assert field_sends(skipped, 0, "comment") == []
    assert [s for s in field_sends(skipped, 0, "message") if STAGES[stage](s)]


def test_only_the_chosen_row_is_skipped_among_same_names(unskipped, skipped, tmp_path):
    engine = make_engine(tmp_path, monitor=Monitor(skip((0, "q", False))))
    run(engine)
    assert field_sends(engine, 0, "q") == []
    assert field_sends(engine, 1, "q")
    assert field_sends(engine, 0, "q", kinds=("url",))


def test_skipped_url_parameter_is_not_tested(tmp_path):
    engine = make_engine(tmp_path, monitor=Monitor(skip((0, "q", True))))
    run(engine)
    assert field_sends(engine, 0, "q", kinds=("url",)) == []
    assert field_sends(engine, 0, "q") and field_sends(engine, 1, "q")


def test_skip_is_counted_and_not_recorded_as_done(skipped):
    coverage = skipped.coverage_summary()
    assert coverage["user_skipped_count"] == 1
    assert coverage["user_skipped"][0]["field"] == "comment"
    state = load_checkpoint(skipped.output_dir)
    assert not [unit for unit in state.completed_units if "comment" in unit]
    assert any("message" in unit for unit in state.completed_units)
    assert state.user_skipped
    html = skipped._render_report_templates().read_text(encoding="utf-8")
    assert "利用者が飛ばした欄" in html and "<code>comment</code>" in html


def test_resume_without_review_still_skips(tmp_path):
    run(make_engine(tmp_path, monitor=Monitor(skip((0, "comment", False)))), attack=False)
    resumed = make_engine(tmp_path, resume=True, review=False)
    run(resumed)
    assert field_sends(resumed, 0, "comment") == []
    assert field_sends(resumed, 0, "message")


def test_resume_review_shows_the_skip_and_can_release_it(tmp_path):
    run(make_engine(tmp_path, monitor=Monitor(skip((0, "comment", False)))), attack=False)

    def release(row, value):
        if row["name"] == "comment":
            assert row["skip"] is True
            value["skip"] = False

    resumed = make_engine(tmp_path, monitor=Monitor(release), resume=True)
    run(resumed)
    assert field_sends(resumed, 0, "comment")
    assert load_checkpoint(tmp_path).user_skipped == []


def test_terminal_page_skip_sends_no_field_value(tmp_path, monkeypatch):
    answers = iter(["s", ""])
    monkeypatch.setattr("builtins.input", lambda *args: next(answers))
    engine = make_engine(tmp_path)
    run(engine)
    assert engine._browser.sends == []
    assert engine.coverage_summary()["user_skipped_count"] == 5


def test_old_edit_formats(tmp_path):
    plan = run(make_engine(tmp_path, review=False), attack=False)[URL]
    rows = [fp for fp in plan.fields if fp.name == "q"]
    # 名前だけの旧形式は同名の全行に当たる。skip を持たなければ risk_score 0 を「飛ばす」と読む
    ScanEngine._apply_page_edits(plan, {"q": {"risk_score": 0}})
    assert [fp.skip for fp in rows] == [True] * len(rows)
    ScanEngine._apply_page_edits(plan, {"q": {"skip": False, "risk_score": 0}})
    assert not any(fp.skip for fp in rows)


def test_without_plan_review_the_requests_are_unchanged(unskipped, tmp_path):
    engine = make_engine(tmp_path, review=False)
    run(engine)

    def shape(target):
        return collections.Counter((kind, index, name) for kind, index, name, _ in target._browser.sends)

    assert shape(engine) == shape(unskipped)


def _finding(name):
    return Finding(check_type="sqli", severity="high", url=URL, field_name=name, payload="'",
                   evidence="e", injection_location="form", injection_form_index=0,
                   injection_dom_index=0)


def test_verification_does_not_resend_to_a_skipped_field(tmp_path):
    engine = make_engine(tmp_path, monitor=Monitor(skip((0, "comment", False))))
    run(engine)
    engine.all_findings = [_finding("comment"), _finding("message")]
    engine.scanners["sqli"].verify_finding = AsyncMock(return_value=True)

    asyncio.run(engine._phase_verify())

    assert [c.args[0].field_name for c in engine.scanners["sqli"].verify_finding.await_args_list] == ["message"]
    assert len(engine.all_findings) == 2


def test_chain_probes_go_to_the_form_that_was_checked(tmp_path):
    """入力の無い form があると一覧の番号と DOM の番号がずれる。飛ばした form へは送らない。"""
    engine = make_engine(tmp_path, review=False)
    forms = [{"method": "POST", "action": URL, "index": dom,
              "inputs": [{"name": "comment", "type": "text"}]} for dom in (1, 2)]
    source = CrawledPage(url=URL, html="", depth=0, url_params=[], forms=forms)

    asyncio.run(engine.chain_scanner.run(
        [source], [], is_skipped=lambda page, form, name: form is forms[0]))

    assert {s[1] for s in engine._browser.sends} == {2}


def test_skip_survives_resume_when_the_url_is_masked(tmp_path):
    """別 origin で使われた設定値は、伏せ字の印が実行ごとに変わる。飛ばす指定は外れない。"""
    targets = ["http://127.0.0.1:9/a?token=dummy-token-a", "http://127.0.0.1:19/b?token=dummy-token-b"]
    seen = "http://127.0.0.1:19/cb?token=dummy-token-a"
    refs, keys = [], []
    for _run in range(2):
        with output_masks.scope({"target_urls": targets}):
            refs.append(_form_skip_ref(seen, {"method": "POST"}, "comment"))
            keys.append(key_url(seen))
    assert keys[0] != keys[1], "永続キーの印は実行ごとに変わる（この前提が無いと確認にならない）"
    assert refs[0] == refs[1]
    assert "dummy-token" not in str(refs)


# ── 次の実行で並びや内容が変わっても、止めたフォームへ送らない ──────────────
LIST = "http://fixture.test/list"


def item(action, **extra):
    return {"method": "POST", "action": action, "inputs": [{"name": "reason", "type": "text"}], **extra}


ARCHIVE = item("http://fixture.test/item?do=archive", labels="Archive")
DELETE = item("http://fixture.test/item?do=delete", labels="Delete")


def resumed_sends(out, before, chosen, after):
    """``before[chosen]`` を飛ばすと決めた後、``after`` の並びを検査する。``(送った form, engine)``。"""
    engine = make_engine(out, review=False)
    engine._user_skips = {_form_skip_ref(LIST, before[chosen], "reason")}
    target = CrawledPage(url=LIST, html="", depth=0, url_params=[],
                         forms=[{**form, "index": index} for index, form in enumerate(after)])

    async def scenario():
        await engine._phase_attack([target], await engine._phase_plan([target]))

    asyncio.run(scenario())
    return {send[1] for send in engine._browser.sends}, engine


def reasons(engine):
    return {row.get("reason", "") for row in engine.coverage_summary().get("user_skipped", [])}


SAME = item("http://fixture.test/item", labels="Go", hidden_digest="id-1")
OTHER = item("http://fixture.test/item", labels="Go", hidden_digest="id-2")


@pytest.mark.parametrize("before,chosen,after,sent,reason", [
    ([ARCHIVE, DELETE], 1, [DELETE, ARCHIVE], {1}, ""),
    ([ARCHIVE, DELETE], 1, [item("http://fixture.test/item?do=new"), ARCHIVE, DELETE], {0, 1}, ""),
    ([ARCHIVE, item("item?do=delete")], 1, [item("item?do=delete"), ARCHIVE], {1}, ""),
    ([ARCHIVE, item("")], 1, [item(""), ARCHIVE], {1}, ""),
    # 揮発値: 既知のものはキーから外れる。知らない名前でも中身の違う隣は検査する
    ([ARCHIVE, item("http://fixture.test/item?do=delete&_=1", labels="Delete")], 1,
     [item("http://fixture.test/item?do=delete&_=2", labels="Delete"), ARCHIVE], {1}, ""),
    ([ARCHIVE, item("http://fixture.test/item?rid=aaa", labels="Delete")], 1,
     [item("http://fixture.test/item?rid=bbb", labels="Delete"), ARCHIVE], {1}, "changed"),
    # 送り先が同じなら hidden で区別する
    ([SAME, OTHER], 1, [OTHER, SAME], {1}, ""),
    # 区別できないものは全部飛ばす
    ([SAME, SAME], 1, [SAME, SAME], set(), "ambiguous"),
    ([SAME, OTHER], 1, [SAME, {**OTHER, "hidden_digest": "id-9"}], set(), "ambiguous"),
    ([SAME, OTHER], 1, [SAME], set(), "changed"),
    # 送り先の path が変わっても、中身で当てるか、全部飛ばす
    ([item("http://fixture.test/item/aaa/delete", labels="Delete"), ARCHIVE], 0,
     [item("http://fixture.test/item/bbb/delete", labels="Delete"), ARCHIVE], {1}, "changed"),
    ([item("http://fixture.test/item/aaa/delete", labels="Delete"), ARCHIVE], 0,
     [item("http://fixture.test/item/bbb/remove", labels="Remove"), ARCHIVE], set(), "ambiguous"),
    # 位置で番号が付く送り先と毎回変わる hidden: 中身がどこにも無ければ、数字だけ違う path も飛ばす
    ([item("http://fixture.test/items/0/delete", hidden_digest="n1")], 0,
     [item("http://fixture.test/items/0/delete", hidden_digest="n2"),
      item("http://fixture.test/items/1/delete", hidden_digest="n3")], set(), "ambiguous"),
    ([item("http://fixture.test/items/0/delete", hidden_digest="n1")], 0,
     [item("http://fixture.test/items/0/delete", hidden_digest="n2"),
      item("http://fixture.test/items/1/archive", hidden_digest="n3")], {1}, "changed"),
    # 番号がクエリの値にあっても同じ。項目名の数字や、数字以外の違いには広げない
    ([item("http://fixture.test/delete?i=0", hidden_digest="n1")], 0,
     [item("http://fixture.test/delete?i=0", hidden_digest="n2"),
      item("http://fixture.test/delete?i=1", hidden_digest="n3")], set(), "ambiguous"),
    ([item("http://fixture.test/item?op=a", hidden_digest="n1")], 0,
     [item("http://fixture.test/item?op=a", hidden_digest="n2"),
      item("http://fixture.test/item?op=b", hidden_digest="n3")], {1}, "changed"),
    ([item("http://fixture.test/item?x1=a", hidden_digest="n1")], 0,
     [item("http://fixture.test/item?x1=a", hidden_digest="n2"),
      item("http://fixture.test/item?x2=a", hidden_digest="n3")], {1}, "changed"),
    # 同じ送り先の GET フォームは、止めた POST フォームの身代わりにならない
    ([item("http://fixture.test/item/delete", labels="Delete")], 0,
     [{**item("http://fixture.test/item/delete", labels="Delete"), "method": "GET"},
      item("http://fixture.test/item/v2/delete", labels="Remove")], {0}, "changed"),
])
def test_skip_follows_the_chosen_form(tmp_path, before, chosen, after, sent, reason):
    got, engine = resumed_sends(tmp_path, before, chosen, after)

    assert got == sent
    assert reasons(engine) == {reason}
    if reason:
        html = engine._render_report_templates().read_text(encoding="utf-8")
        assert {"ambiguous": "見分けられない", "changed": "フォームが変わっている"}[reason] in html


def test_a_form_taking_over_the_old_destination_does_not_release_the_chosen_one(tmp_path):
    old = "http://fixture.test/item/delete"
    delete = item(old, labels="Delete")
    moved = [item(old, labels="Restore"), item("http://fixture.test/item/v2/delete", labels="Delete")]

    sent, engine = resumed_sends(tmp_path, [delete], 0, moved)

    assert sent == set() and reasons(engine) == {"ambiguous"}


def test_old_content_on_another_path_does_not_release_the_chosen_destination(tmp_path):
    delete = item("http://fixture.test/item?rid=aaa", labels="Delete")
    now = [item("http://fixture.test/item?rid=bbb", labels="Remove"),
           item("http://fixture.test/other", labels="Delete")]

    sent, engine = resumed_sends(tmp_path, [delete], 0, now)

    assert sent == set() and reasons(engine) == {"ambiguous"}


def test_secrets_in_the_destination_are_not_kept_in_the_reference():
    form = item("http://user:dummy-pass@fixture.test/item?do=delete&access_token=dummy-token")

    ref = _form_skip_ref(LIST + "?session_id=dummy-session", form, "reason")

    assert "dummy" not in str(ref) and "do=delete" in ref[3]


def test_review_can_release_a_skip_that_no_longer_matches_exactly(tmp_path):
    engine = make_engine(tmp_path, monitor=Monitor(lambda row, value: value.update(skip=False)))
    old = _form_skip_ref(URL, {**page().forms[0], "hidden_digest": "old"}, "comment")
    engine._user_skips = {old}

    saved = set(engine._user_skips)

    run(engine)

    # 元の指定は残し、戻した欄を「元の指定に対する解除」として覚える
    assert field_sends(engine, 0, "comment")
    assert engine._user_skips == saved | {
        ("allow", *_form_skip_ref(URL, page().forms[0], "comment"), old[3], old[4])
    }


# ── 保存した指定は、利用者が操作したときだけ変わる ──────────────────────────
STOP = item("http://fixture.test/delete", labels="Go", hidden_digest="x")
NEXT = item("http://fixture.test/archive", labels="Go", hidden_digest="x")


def resume_run(out, forms, edit=None, review=False):
    """checkpoint を読み込んで 1 回検査する。``(値が届いた送り先, 保存された指定)``。

    指定だけを引き継ぎ、検査の進み具合は毎回捨てる（済み単位は送らず、確認にならないため）。
    ``edit(送り先, 値)`` は確認画面での操作。
    """
    target = CrawledPage(url=LIST, html="", depth=0, url_params=[],
                         forms=[{**form, "index": index} for index, form in enumerate(forms)])
    monitor = None
    if review or edit:
        monitor = Monitor(edit and (lambda row, value: edit(forms[row["form_index"]]["action"], value)))
    engine = make_engine(out, monitor=monitor, resume=True, review=monitor is not None)
    engine.checkpoint = CheckpointState(target_url=URL, checks=list(CHECKS))

    async def scenario():
        await engine._phase_attack([target], await engine._phase_plan([target]))

    asyncio.run(scenario())
    engine._save_checkpoint()
    saved = sorted(load_checkpoint(out).user_skipped, key=repr)
    return {forms[send[1]]["action"] for send in engine._browser.sends}, saved


def press(skip_value, *forms):
    actions = {form["action"] for form in forms}
    return lambda action, value: value.update(skip=skip_value) if action in actions else None


def test_a_chosen_form_that_disappears_is_still_skipped_when_it_returns(tmp_path):
    sent, saved = resume_run(tmp_path, [STOP, NEXT], press(True, STOP))
    assert sent == {NEXT["action"]}

    # 消えている間は見分けられない隣を飛ばすが、指定は移さない
    assert resume_run(tmp_path, [NEXT]) == (set(), saved)
    assert resume_run(tmp_path, [STOP, NEXT]) == ({NEXT["action"]}, saved)


def test_releasing_a_loosely_skipped_form_keeps_the_original_choice(tmp_path):
    saved = resume_run(tmp_path, [STOP, NEXT], press(True, STOP))[1]

    sent, released = resume_run(tmp_path, [NEXT], press(False, NEXT))

    assert sent == {NEXT["action"]} and all(row in released for row in saved)
    assert resume_run(tmp_path, [NEXT]) == ({NEXT["action"]}, released)
    assert resume_run(tmp_path, [STOP, NEXT]) == ({NEXT["action"]}, released)


def test_confirming_without_changes_never_rewrites_the_choices(tmp_path):
    saved = resume_run(tmp_path, [STOP, NEXT], press(True, STOP))[1]
    moved = {**STOP, "hidden_digest": "y"}

    for forms in ([NEXT], [moved, NEXT], [NEXT, STOP]):
        assert resume_run(tmp_path, forms, review=True)[1] == saved


def test_allow_entry_does_not_suppress_another_skip_on_the_same_page(tmp_path):
    """ある指定に対する allow が、同一ページ内の別指定のゆるい一致を消さない。"""
    third = item("http://fixture.test/purge", labels="Go", hidden_digest="x")

    assert resume_run(tmp_path, [STOP, NEXT, third], press(True, STOP))[0] == {NEXT["action"], third["action"]}
    # STOP が消えて NEXT・third がゆるく飛ぶ。NEXT だけ戻す（STOP に対する allow が付く）
    assert resume_run(tmp_path, [NEXT, third], press(False, NEXT))[0] == {NEXT["action"]}
    # STOP が戻り、新たに third を飛ばす
    assert resume_run(tmp_path, [STOP, NEXT, third], press(True, third))[0] == {NEXT["action"]}
    # third が消えても NEXT は third のゆるい一致で飛ばされる（STOP の allow に握りつぶされない）
    assert resume_run(tmp_path, [STOP, NEXT])[0] == set()


def test_allow_entry_is_dropped_when_its_original_skip_is_removed(tmp_path):
    """元の指定を解除すると紐づく allow も消え、後から追加した別指定をすり抜けない。"""
    third = item("http://fixture.test/purge", labels="Go", hidden_digest="x")

    resume_run(tmp_path, [STOP, NEXT], press(True, STOP))
    assert resume_run(tmp_path, [NEXT], press(False, NEXT))[0] == {NEXT["action"]}
    # STOP を解除すると、STOP に紐づいていた NEXT の allow も消える
    sent, saved = resume_run(tmp_path, [STOP, NEXT], press(False, STOP))
    assert sent == {STOP["action"], NEXT["action"]} and saved == []

    # 後から third を飛ばし、third が消えたときに NEXT がゆるく飛ばされる（STOP・NEXT とも hidden=x のため両方飛ぶ）
    assert resume_run(tmp_path, [STOP, NEXT, third], press(True, third))[0] == {STOP["action"], NEXT["action"]}
    assert resume_run(tmp_path, [STOP, NEXT])[0] == set()

    # hidden が変わった NEXT(y) を飛ばして y→x に戻った場合も飛ばされる
    alt_dir = tmp_path / "alt"
    alt_dir.mkdir()
    resume_run(alt_dir, [STOP, NEXT], press(True, STOP))
    resume_run(alt_dir, [NEXT], press(False, NEXT))
    assert resume_run(alt_dir, [STOP, NEXT], press(False, STOP))[1] == []
    changed_next = {**NEXT, "hidden_digest": "y"}
    resume_run(alt_dir, [STOP, changed_next], press(True, changed_next))
    assert resume_run(alt_dir, [STOP, NEXT])[0] == {STOP["action"]}


@pytest.mark.parametrize("legacy_kind", ["no_key", "no_allow", "seven_tuple_allow"])
def test_legacy_checkpoint_formats_load_and_record_without_error(tmp_path, legacy_kind):
    """古い形式の checkpoint（user_skipped 無し・allow 無し・7 要素 allow）でも例外なく読み書きできる。"""
    resume_run(tmp_path, [STOP, NEXT], press(True, STOP))
    cp_path = tmp_path / "checkpoint.json"
    data = json.loads(cp_path.read_text(encoding="utf-8"))
    if legacy_kind == "no_key":
        data.pop("user_skipped", None)
    elif legacy_kind == "no_allow":
        data["user_skipped"] = [list(_form_skip_ref(LIST, STOP, "reason"))]
    else:
        data["user_skipped"] = [
            list(_form_skip_ref(LIST, STOP, "reason")),
            list(("allow", *_form_skip_ref(LIST, NEXT, "reason"))),
        ]
    cp_path.write_text(json.dumps(data), encoding="utf-8")

    # 非対話再開でも確認確定でも例外が出ない（7 要素 allow は安全側で無視され、確定時に落ちる）
    sent, saved = resume_run(tmp_path, [NEXT], review=False)
    if legacy_kind == "no_key":
        assert sent == {NEXT["action"]}
    else:
        assert sent == set()
    sent_review, saved_review = resume_run(tmp_path, [NEXT], review=True)
    if legacy_kind == "seven_tuple_allow":
        assert sent_review == set()
        assert all(row[0] != "allow" for row in saved_review)


def test_malformed_skip_rows_with_unexpected_length_are_ignored(tmp_path):
    """要素数が 6 でない壊れた form 行や空行が混ざっていても例外なく無視する。"""
    resume_run(tmp_path, [STOP, NEXT], press(True, STOP))
    cp_path = tmp_path / "checkpoint.json"
    data = json.loads(cp_path.read_text(encoding="utf-8"))
    data["user_skipped"] = [
        [],
        ["form", key_url(LIST), "POST", "reason"],  # 4 要素（6 未満の壊れた form 行）
        ["form", key_url(LIST), "POST", STOP["action"], "deadbeef", "extra", "reason"],  # 7 要素
    ]
    cp_path.write_text(json.dumps(data), encoding="utf-8")

    # 壊れた行で例外が出ず、誤って飛ばし指定にも当たらない
    sent, _ = resume_run(tmp_path, [STOP, NEXT], review=False)
    assert sent == {STOP["action"], NEXT["action"]}


def test_the_chosen_form_stays_untouched_across_many_changing_resumes(tmp_path):
    changed, again = {**STOP, "hidden_digest": "y"}, {**STOP, "hidden_digest": "z"}
    other = item("http://fixture.test/other", labels="Other")
    steps = [
        ([STOP, NEXT, other], press(True, STOP)),
        ([NEXT, other], None),
        ([other, NEXT, STOP], None),
        ([changed, NEXT], None),
        ([NEXT], press(False, NEXT)),           # 見分けられない隣だけを戻す
        ([STOP, NEXT, other], None),
        ([other, again], None),
        ([NEXT, changed, other], press(False, other)),
        ([STOP], None),
        ([NEXT, STOP, other], None),
    ]
    for number, (forms, edit) in enumerate(steps):
        sent, _ = resume_run(tmp_path, forms, edit, review=number % 2 == 0)

        chosen = {STOP["action"]} & {form["action"] for form in forms}
        assert not sent & chosen, f"step {number}"
        assert other not in forms or other["action"] in sent, f"step {number}"


def test_releasing_one_row_of_a_skipped_page_keeps_the_others(tmp_path):
    def release(row, value):
        if row["name"] == "comment":
            value["skip"] = False

    engine = make_engine(tmp_path, monitor=Monitor(release))
    engine._user_skips = {("page", key_url(URL))}   # ページの指定だけがある行（後から増えた行など）
    run(engine, attack=False)
    resumed = make_engine(tmp_path, resume=True, review=False)
    run(resumed)

    assert field_sends(resumed, 0, "comment")
    assert not field_sends(resumed, 0, "message") and not field_sends(resumed, 1, "q")


def test_hidden_values_are_only_kept_as_a_digest():
    def forms(*hidden):
        browser = BrowserManager.__new__(BrowserManager)
        browser.page = SimpleNamespace(evaluate=AsyncMock(
            return_value=[{"hidden": [list(pair) for pair in hidden]}]))
        return asyncio.run(browser.find_forms())

    first = forms(("id", "dummy-row-5"), ("csrf_token", "dummy-token-a"))
    assert first == forms(("id", "dummy-row-5"), ("csrf_token", "dummy-token-b"))
    assert first != forms(("id", "dummy-row-6"), ("csrf_token", "dummy-token-a"))
    # 秘密らしい名前の値は要約に入れない（要約から当てられる）
    assert forms(("api_key", "dummy-1")) == forms(("api_key", "dummy-2")) != forms(("id", "dummy-1"))
    assert "dummy" not in str(first)


@pytest.mark.parametrize("location", ["json_body", "xml_body"])
def test_skipped_body_field_receives_nothing(tmp_path, location):
    engine = make_engine(tmp_path, review=False)
    points = [InjectionPoint(location=location, url=OP_A, method="POST", parameter_id=pointer)
              for pointer in ("/name", "/note")]
    setattr(engine, "json_injection_points" if location == "json_body" else "xml_injection_points", points)
    scan = AsyncMock(return_value=[])
    engine.scanners = {"sqli": SimpleNamespace(
        SUPPORTS_JSON_BODY=True, SUPPORTS_XML_BODY=True, scan_injection_point=scan)}
    engine._api_session_looks_expired = AsyncMock(return_value=False)
    engine._user_skips = {("api", key_url(OP_A), _api_plan_field_name("POST", OP_A, "/name"))}

    asyncio.run(engine._run_json_injection_checks() if location == "json_body"
                else engine._run_xml_injection_checks())

    assert [call.args[0].parameter_id for call in scan.await_args_list] == ["/note"]


def test_a_field_missing_from_the_plan_can_still_be_skipped(tmp_path):
    engine = make_engine(tmp_path, monitor=Monitor(skip((0, "comment", False))))
    engine.attack_planner.analyze_page = AsyncMock(return_value=PageAttackPlan(
        url=URL, page_purpose="", planned_by="llm",
        fields=[FieldAttackPlan("message", 0, False, 5, [], "")]))

    run(engine)

    assert field_sends(engine, 0, "comment") == []
    assert field_sends(engine, 0, "message")


# ── ページ単位の検査のうち、API 操作やフォームへ書き込むもの ─────────────────
OP_A, OP_B = "http://fixture.test/api/a", "http://fixture.test/api/b"
PAGE_URL = "http://fixture.test/api/transfer/update/graphql"


@pytest.fixture
def requests_sent(monkeypatch):
    """httpx の送信を通信せずに記録する。"""
    sent = []

    def respond(request):
        sent.append((request.method, str(request.url), request.content.decode("utf-8", "replace")))
        return httpx.Response(200, json={"data": {"__typename": "Query"}, "ok": True})

    real = httpx.AsyncClient

    def client(*args, **kwargs):
        kwargs.pop("proxy", None)
        return real(*args, **{**kwargs, "transport": httpx.MockTransport(respond)})

    monkeypatch.setattr(httpx, "AsyncClient", client)
    return sent


def writer_engine(out, check, *, monitor=None):
    engine = ScanEngine(
        "http://fixture.test/", checks=[check], llm_provider="none", output_dir=out,
        open_report=False, enable_waf_detection=False, enable_ai_analysis=False,
        enable_payload_learning=False, monitor=monitor, interactive_plan=True,
    )
    engine._browser = Browser()
    post = {"request": {"method": "POST", "post_data": "amount=1", "headers": {}},
            "response": {"status": 200}}
    engine._browser.network.latest_for_url = lambda *args, **kwargs: post
    engine.scanners = {check: SCANNERS[check](engine)}
    engine.sleep_factor = 0
    engine._init_checkpoint()
    engine.controller._active = True
    return engine


def api_scan(out, check, skipped_fields, monkeypatch):
    def edit(row, value):
        value["skip"] = row["name"] in skipped_fields

    engine = writer_engine(out, check, monitor=Monitor(edit))
    engine.api_seed_requests = [
        RequestTemplate("POST", OP_A, {}, {"name": "a-name", "note": "a-note"}, "api"),
        RequestTemplate("POST", OP_B, {}, {"title": "b-title", "body": "b-body"}, "api"),
    ]
    monkeypatch.setattr(engine, "_maybe_relogin_for_page", AsyncMock())
    monkeypatch.setattr(engine, "_api_session_looks_expired", AsyncMock(return_value=False))

    async def scenario():
        await engine._run_api_template_checks(await engine._phase_plan([]))

    asyncio.run(scenario())
    return engine


@pytest.mark.parametrize("check", ["mass_assignment", "prototype_pollution"])
def test_fully_skipped_operation_receives_nothing(tmp_path, requests_sent, monkeypatch, check):
    all_of_a = {_api_plan_field_name("POST", OP_A, pointer) for pointer in ("/name", "/note")}
    one_of_b = {_api_plan_field_name("POST", OP_B, "/title")}
    engine = api_scan(tmp_path, check, all_of_a | one_of_b, monkeypatch)

    assert [r for r in requests_sent if r[1] == OP_A] == []
    to_b = [body for _, url, body in requests_sent if url == OP_B]
    assert to_b and all("b-title" in body for body in to_b)   # 飛ばした欄には普通の値
    assert not engine._checkpoint_is_done(OP_A, "(api-template)", 0, check)
    assert engine._checkpoint_is_done(OP_B, "(api-template)", 0, check)
    assert {name for url, _, _, name in engine._skipped_targets if url.endswith("/a")} == {"/name", "/note"}
    assert [row["status"] for row in engine.scan_matrix if row["url"] == OP_A] == ["skipped"]


def test_unskipped_operations_are_both_written(tmp_path, requests_sent, monkeypatch):
    api_scan(tmp_path, "mass_assignment", set(), monkeypatch)

    assert {url for _, url, _ in requests_sent} == {OP_A, OP_B}


def test_verification_does_not_rewrite_a_skipped_operation(tmp_path):
    engine = writer_engine(tmp_path, "mass_assignment")
    engine.api_seed_requests = [RequestTemplate("POST", OP_A, {}, {"name": "x"}, "api")]
    finding = Finding(check_type="mass_assignment", severity="high", url=OP_A,
                      field_name="(JSON body: admin)", payload="{}", evidence="")

    assert not engine._finding_user_skipped(finding)
    engine._user_skips = {("api", OP_A, _api_plan_field_name("POST", OP_A, "/name"))}
    assert engine._finding_user_skipped(finding)


@pytest.mark.parametrize("skipped_page", [False, True])
@pytest.mark.parametrize("check", [
    "prototype_pollution", "graphql", "race_condition", "request_smuggling", "privesc",
])
def test_page_level_writes_stop_for_a_skipped_form(tmp_path, requests_sent, check, skipped_page):
    engine = writer_engine(tmp_path, check)
    form = {"method": "POST", "action": PAGE_URL, "inputs": [{"name": "amount", "type": "text"}]}
    target = CrawledPage(url=PAGE_URL, html="", depth=0, url_params=[], forms=[form])
    engine._skip_pages = [target]
    if skipped_page:
        engine._user_skips = {_form_skip_ref(PAGE_URL, form, "amount")}
    scanner = engine.scanners[check]
    if check == "privesc":
        engine.low_priv_cookies = "session=low"
        action = scanner._test_state_changing_forms(target)
    else:
        action = scanner.scan_page(PAGE_URL)

    asyncio.run(action)

    # graphql は別の既知パスも掃引する。飛ばしたフォームの送り先だけを見る
    writes = [r for r in requests_sent if r[0] == "POST" and r[1] == PAGE_URL]
    assert bool(writes) is not skipped_page


def test_forms_seen_before_the_postauth_plan_stay_skipped(tmp_path):
    engine = writer_engine(tmp_path, "privesc")
    engine.interactive_plan = False
    form = {"method": "POST", "action": PAGE_URL, "inputs": [{"name": "amount", "type": "text"}]}
    target = CrawledPage(url=PAGE_URL, html="", depth=0, url_params=[], forms=[form])
    engine._user_skips = {_form_skip_ref(PAGE_URL, form, "amount")}

    async def scenario():
        await engine._phase_plan([target])
        await engine._phase_plan([CrawledPage(url=URL, html="", depth=0, url_params=[], forms=[])])

    asyncio.run(scenario())

    assert engine.write_skipped(PAGE_URL, "POST")


def test_verification_does_not_resubmit_a_skipped_form(tmp_path):
    engine = writer_engine(tmp_path, "privesc")
    form = {"method": "POST", "action": PAGE_URL, "inputs": [{"name": "amount", "type": "text"}]}
    target = CrawledPage(url=URL, html="", depth=0, url_params=[], forms=[form])
    engine._skip_pages = [target]
    finding = Finding(check_type="privesc_action", severity="high", url=URL,
                      field_name="(state-changing action)", payload="", evidence="",
                      request={"url": PAGE_URL, "method": "POST"})

    assert not engine._finding_user_skipped(finding)
    engine._user_skips = {_form_skip_ref(URL, form, "amount")}
    assert engine._finding_user_skipped(finding)
