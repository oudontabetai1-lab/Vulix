"""FlowRunner が存在しない入力欄/送信先を成功扱いにしないことを検証する。

fill 対象欄が無いのに成功扱いで後続へ進むと、前提操作の欠落を見逃す。
非存在欄への fill / 送信先の無い submit は失敗として run() を False にし、
後続の依存 step を実行しないことを確認する。正常な fill は完走する。
"""
import asyncio
import types
from unittest.mock import MagicMock, patch

from wscan.flow_runner import FlowRunner, FlowStep, ScanFlow


class _FakePage:
    def __init__(self, *, fill_ok=True, submit_ok=True):
        self.fill_ok = fill_ok
        self.submit_ok = submit_ok

    async def evaluate(self, js, arg=None):
        # fill は [selector, field, value] を渡す。submit は form selector（空可）を渡す。
        self.last_arg = arg
        return self.submit_ok if "requestSubmit" in js else self.fill_ok

    async def wait_for_load_state(self, *a, **k):
        return None


class _FakeBrowser:
    def __init__(self, page, nav_ok=True):
        self.page = page
        self.navigated = []
        self.nav_ok = nav_ok

    async def navigate(self, url):
        self.navigated.append(url)
        return self.nav_ok


def _run(browser, steps):
    flow = ScanFlow(name="t", steps=steps)
    return asyncio.run(FlowRunner(browser).run(flow))


def test_non_finite_or_huge_timeouts_are_rejected():
    # 1e309/"Infinity"/負値/上限超は flow 構築時に拒否し、asyncio.sleep(inf) でスキャンを停止させない。
    import pytest
    for bad in (1e309, "Infinity", "nan", -1, 10_000):
        with pytest.raises(ValueError):
            FlowStep.from_dict({"action": "wait", "timeout": bad})
    assert FlowStep.from_dict({"action": "wait", "timeout": "2.5"}).timeout == 2.5


def test_wait_uses_the_milliseconds_sent_by_the_screen():
    # /app の Setup は wait の時間を ms で送る。読まないと必ず既定の 5 秒になる。
    assert FlowStep.from_dict({"action": "wait", "target": "1500", "ms": 1500}).timeout == 1.5
    assert FlowStep.from_dict({"action": "wait", "ms": 0}).timeout == 0
    assert FlowStep.from_dict({"action": "wait", "ms": 1500, "timeout": 2}).timeout == 2
    assert FlowStep.from_dict({"action": "wait"}).timeout == 5.0
    assert FlowStep.from_dict({"action": "click", "ms": 1}).timeout == 5.0


def test_intake_rejects_step_numbers_the_engine_cannot_use():
    # 受付で断らないと、検査を受け付けた後で engine の構築が失敗する。
    from wscan.monitor import _flow_validation_error

    def error(**step):
        return _flow_validation_error([{"name": "x", "steps": [{"action": "wait", **step}]}])

    for bad in (-1, 600_001, "abc", [1], {}, 10 ** 400):
        assert "600000" in (error(ms=bad) or ""), bad
    assert error(timeout="nan")
    for good in (0, 1500, "1500", 600_000, "", None):
        assert error(ms=good) is None, good


def test_fill_value_with_rich_markup_does_not_fail_flow():
    # 記録値に Rich markup（`[/admin]`）があっても fill 成功後に MarkupError で前提失敗扱いにしない。
    browser = _FakeBrowser(_FakePage(fill_ok=True))
    ok = _run(browser, [FlowStep(action="fill", selector="[name=x]", value="[/admin]")])
    assert ok is True


def test_submit_passes_recorded_form_selector():
    # Enter 送信で記録された form selector を submit に渡す。
    page = _FakePage(submit_ok=True)
    ok = _run(_FakeBrowser(page), [FlowStep(action="submit", selector="#login")])
    assert ok is True
    assert page.last_arg == "#login"


def test_click_zero_timeout_is_bounded_but_wait_zero_allowed():
    # click の timeout=0 は Playwright で無制限になるので既定の有界値へ（wait の 0 秒は許可）。
    assert FlowStep.from_dict({"action": "click", "selector": "#b", "timeout": 0}).timeout == 5.0
    assert FlowStep.from_dict({"action": "wait", "timeout": 0}).timeout == 0.0


def test_flow_name_with_rich_markup_does_not_abort():
    # flow 名の Rich markup（`[/admin]`）で MarkupError を起こさない。
    browser = _FakeBrowser(_FakePage(fill_ok=True))
    flow = ScanFlow(name="[/admin]", steps=[FlowStep(action="fill", field="user", value="x")])
    assert asyncio.run(FlowRunner(browser).run(flow)) is True


def test_landed_url_is_metadata_not_executed_navigation():
    # 初期 redirect の着地は照合用メタデータとして往復し、実行 step にはならない。
    step = FlowStep.from_dict({"action": "navigate", "url": "http://t/start", "landed_url": "http://t/landing"})
    assert step.to_dict()["landed_url"] == "http://t/landing"
    browser = _FakeBrowser(_FakePage())
    assert asyncio.run(FlowRunner(browser).run(ScanFlow(name="f", steps=[step]))) is True
    assert browser.navigated == ["http://t/start"]


def test_fill_missing_field_fails_and_stops_dependent_steps():
    browser = _FakeBrowser(_FakePage(fill_ok=False))
    ok = _run(browser, [
        FlowStep(action="fill", field="ghost", value="x"),
        FlowStep(action="navigate", url="http://after.test/"),  # 後続（依存）
    ])
    assert ok is False                 # 前提 fill 失敗で flow 失敗
    assert browser.navigated == []     # 後続の依存 step を成功扱いで進めない


def test_fill_existing_field_completes():
    browser = _FakeBrowser(_FakePage(fill_ok=True))
    ok = _run(browser, [FlowStep(action="fill", field="user", value="x")])
    assert ok is True


def test_submit_without_target_fails():
    browser = _FakeBrowser(_FakePage(submit_ok=False))
    ok = _run(browser, [FlowStep(action="submit")])
    assert ok is False


def test_unknown_action_fails_flow():
    # タイプミス等の不明アクションを skip して成功扱いにせず、flow を失敗させる。
    browser = _FakeBrowser(_FakePage())
    ok = _run(browser, [
        FlowStep(action="clik", selector="#buy"),           # typo
        FlowStep(action="navigate", url="http://after.test/"),
    ])
    assert ok is False
    assert browser.navigated == []                          # 後続の依存 step へ進めない


def test_navigate_failure_fails_flow():
    # navigate が False（4xx/timeout）を返したら flow 失敗（成功扱いにしない）。
    browser = _FakeBrowser(_FakePage(), nav_ok=False)
    ok = _run(browser, [FlowStep(action="navigate", url="http://t.test/x")])
    assert ok is False


def test_attack_one_page_skips_when_pre_attack_flow_fails():
    """前提 flow 失敗時、caller(_attack_one_page)が攻撃を skip し unscannable 記録すること。

    本丸: run() が False を返しても production caller が無視すると、未認証ページを
    そのまま攻撃してしまう。caller が結果を見て skip＋coverage gap 記録することを検証。
    """
    from wscan.engine import ScanEngine

    eng = ScanEngine.__new__(ScanEngine)
    eng._is_access_allowed_url = lambda url: True  # flow navigate scope 検証用スタブ
    eng._is_url_excluded = lambda url: False

    page_scanned = {"called": False}

    class _PageScanner:
        HAS_PAGE_LEVEL = True

        async def scan_page(self, url):
            page_scanned["called"] = True
            return []

    eng.scanners = {"security_headers": _PageScanner()}  # page-level 検査の番兵
    eng._checkpoint_is_done = lambda *a, **k: False
    eng._checkpoint_mark_done = lambda *a, **k: None
    eng._record_scan_matrix = lambda *a, **k: None
    eng._record_finding = lambda *a, **k: None
    eng.concurrency = 1
    eng.navigation_retries = 0
    eng.flows = [ScanFlow(name="login", steps=[
        FlowStep(action="fill", field="ghost", value="x"),
        FlowStep(action="navigate", url="http://t.test/admin"),
    ])]
    eng._browser = types.SimpleNamespace(   # browser プロパティは worker 非在時 _browser を返す
        page=types.SimpleNamespace(url="http://t.test/admin")
    )
    eng._record_unscannable_url = MagicMock()

    async def _noop(*a, **k):
        return None

    eng._maybe_relogin_for_page = _noop
    eng._sync_cookies_from_browser = _noop
    eng._save_checkpoint = lambda *a, **k: None

    page = types.SimpleNamespace(
        url="http://t.test/admin", forms=[{"x": 1}], url_params=[]
    )

    class _FailRunner:
        def __init__(self, browser, **kwargs):
            pass

        async def run(self, flow):
            return False  # 前提 flow 失敗

    attacked = {"called": False}
    # flow ブロック以降（攻撃）へ進んだら検知できるよう番兵を置く。
    eng._attack_field = lambda *a, **k: attacked.__setitem__("called", True)

    with patch("wscan.engine.FlowRunner", _FailRunner):
        asyncio.run(eng._attack_one_page(page, {}))

    eng._record_unscannable_url.assert_called_once()
    assert "flow" in str(eng._record_unscannable_url.call_args).lower()
    assert attacked["called"] is False        # 攻撃（field）へ進んでいない
    assert page_scanned["called"] is False    # page-level 検査も走っていない（前提flow前に判定）


def test_cookies_resynced_after_successful_pre_attack_flow():
    """成功した flow の後、page-level 検査の前に engine.cookies を採り直すこと。

    login flow がセッション Cookie を発行/更新するため、flow 前の sync だけだと HTTP
    scanner が空/失効 Cookie で protected を叩く。flow 後に再 sync することを検証。
    """
    from wscan.engine import ScanEngine

    order = []
    eng = ScanEngine.__new__(ScanEngine)
    eng._is_access_allowed_url = lambda url: True  # flow navigate scope 検証用スタブ
    eng._is_url_excluded = lambda url: False

    class _PageScanner:                # 未完了の page-level 単位＝実作業あり（flow を再生させる）
        HAS_PAGE_LEVEL = True

        async def scan_page(self, url):
            return []

    eng.scanners = {"security_headers": _PageScanner()}
    eng._checkpoint_is_done = lambda *a, **k: False
    eng._checkpoint_mark_done = lambda *a, **k: None
    eng._record_scan_matrix = lambda *a, **k: None
    eng._record_finding = lambda *a, **k: None
    eng.concurrency = 1
    eng.flows = [ScanFlow(name="login", steps=[
        FlowStep(action="navigate", url="http://t.test/admin"),
    ])]
    eng._browser = types.SimpleNamespace(
        page=types.SimpleNamespace(url="http://t.test/admin")
    )
    eng._record_unscannable_url = MagicMock()

    async def _relogin(*a, **k):
        return None

    async def _sync(*a, **k):
        order.append("sync")

    eng._maybe_relogin_for_page = _relogin
    eng._sync_cookies_from_browser = _sync
    eng._save_checkpoint = lambda *a, **k: None

    page = types.SimpleNamespace(url="http://t.test/admin", forms=[], url_params=[])

    class _OkRunner:
        def __init__(self, browser, **kwargs):
            pass

        async def run(self, flow):
            order.append("flow")
            return True

    with patch("wscan.engine.FlowRunner", _OkRunner):
        asyncio.run(eng._attack_one_page(page, {}))

    assert "flow" in order and "sync" in order
    # flow の後に少なくとも1回 sync が走る（fresh cookie を engine.cookies へ反映）。
    assert order.index("sync", order.index("flow") + 1) > order.index("flow")
    eng._record_unscannable_url.assert_not_called()  # 成功時は unscannable 記録しない


def test_pre_attack_flow_redirected_to_login_is_skipped():
    """flow が 200 で login/別URL へ redirect した場合、page-level 検査前に skip する。"""
    from wscan.engine import ScanEngine

    page_scanned = {"called": False}

    class _PageScanner:
        HAS_PAGE_LEVEL = True

        async def scan_page(self, url):
            page_scanned["called"] = True
            return []

    eng = ScanEngine.__new__(ScanEngine)
    eng._is_access_allowed_url = lambda url: True  # flow navigate scope 検証用スタブ
    eng._is_url_excluded = lambda url: False
    eng.scanners = {"security_headers": _PageScanner()}
    eng._checkpoint_is_done = lambda *a, **k: False
    eng._checkpoint_mark_done = lambda *a, **k: None
    eng._record_scan_matrix = lambda *a, **k: None
    eng._record_finding = lambda *a, **k: None
    eng.concurrency = 1
    eng.navigation_retries = 0
    eng.flows = [ScanFlow(name="login", steps=[
        FlowStep(action="navigate", url="http://t.test/admin"),
    ])]

    class _Br:
        def __init__(self):
            self.page = types.SimpleNamespace(url="http://t.test/login")  # redirect 着地

        async def navigate(self, url, retries=0):
            return True  # 200 だが依然 login に留まる（復帰失敗）

    eng._browser = _Br()
    eng._record_unscannable_url = MagicMock()

    async def _noop(*a, **k):
        return None

    eng._maybe_relogin_for_page = _noop
    eng._sync_cookies_from_browser = _noop
    eng._save_checkpoint = lambda *a, **k: None

    page = types.SimpleNamespace(url="http://t.test/admin", forms=[{"x": 1}], url_params=[])

    class _OkRunner:
        def __init__(self, browser, **kwargs):
            pass

        async def run(self, flow):
            return True  # run 自体は成功扱いだが着地が target でない

    with patch("wscan.engine.FlowRunner", _OkRunner):
        asyncio.run(eng._attack_one_page(page, {}))

    eng._record_unscannable_url.assert_called_once()
    assert page_scanned["called"] is False  # 誤ページに page-level を当てない


def test_pre_attack_flow_fragment_change_is_on_target():
    """flow 後に #fragment だけ変わった場合（tab遷移等）は target 上とみなし skip しない。"""
    from wscan.engine import ScanEngine

    page_scanned = {"called": False}

    class _PageScanner:
        HAS_PAGE_LEVEL = True

        async def scan_page(self, url):
            page_scanned["called"] = True
            return []

    eng = ScanEngine.__new__(ScanEngine)
    eng._is_access_allowed_url = lambda url: True  # flow navigate scope 検証用スタブ
    eng._is_url_excluded = lambda url: False
    eng.scanners = {"security_headers": _PageScanner()}
    eng._checkpoint_is_done = lambda *a, **k: False
    eng._checkpoint_mark_done = lambda *a, **k: None
    eng._record_scan_matrix = lambda *a, **k: None
    eng._record_finding = lambda *a, **k: None
    eng.concurrency = 1
    eng.navigation_retries = 0
    eng.flag_finder = None
    eng.flows = [ScanFlow(name="login", steps=[
        FlowStep(action="navigate", url="http://t.test/admin"),
    ])]

    navs = []

    class _Br:
        def __init__(self):
            self.page = types.SimpleNamespace(url="http://t.test/admin#settings")  # fragment のみ差

        async def navigate(self, url, retries=0):
            navs.append(url)
            return True

    eng._browser = _Br()
    eng._record_unscannable_url = MagicMock()

    async def _noop(*a, **k):
        return None

    eng._maybe_relogin_for_page = _noop
    eng._sync_cookies_from_browser = _noop
    eng._save_checkpoint = lambda *a, **k: None
    eng._ensure_authenticated = _noop

    page = types.SimpleNamespace(url="http://t.test/admin", forms=[], url_params=[])

    class _OkRunner:
        def __init__(self, browser, **kwargs):
            pass

        async def run(self, flow):
            return True

    with patch("wscan.engine.FlowRunner", _OkRunner):
        asyncio.run(eng._attack_one_page(page, {}))

    eng._record_unscannable_url.assert_not_called()  # fragment 差は離脱扱いしない
    assert navs == []                                # 不要な base への再navもしない
    assert page_scanned["called"] is True            # target 上として page-level 実行


def test_match_pre_attack_flow_uses_normalized_url():
    """flow 選択も _urls_same_page で行う。

    fragment 付き flow を取りこぼさず、query 値だけ違う別 target を誤選択しない。
    """
    from wscan.engine import ScanEngine

    eng = ScanEngine.__new__(ScanEngine)

    def _flow(nav_url, name="f"):
        return ScanFlow(name=name, steps=[FlowStep(action="navigate", url=nav_url)])

    # 1) fragment 差は同一ページとして選択される（生 rstrip では取りこぼしていた）。
    eng.flows = [_flow("http://t.test/admin#settings", "frag")]
    page = types.SimpleNamespace(url="http://t.test/admin")
    assert [f.name for f in eng._match_pre_attack_flows(page)] == ["frag"]

    # 2) query 値差（末尾スラッシュ）は別 target＝誤選択しない。
    eng.flows = [_flow("http://t.test/view?next=/", "wrong")]
    page2 = types.SimpleNamespace(url="http://t.test/view?next=")
    assert eng._match_pre_attack_flows(page2) == []

    # 3) 素の一致は従来どおり選択（path 末尾スラッシュ差は正規化）。
    eng.flows = [_flow("http://t.test/admin/", "base")]
    assert [f.name for f in eng._match_pre_attack_flows(page)] == ["base"]

    # 4) 同一遷移先の複数 flow は全て（file 順に）返す（統合せず順次再生する）。
    eng.flows = [_flow("http://t.test/admin", "a"), _flow("http://t.test/admin/", "b")]
    assert [f.name for f in eng._match_pre_attack_flows(page)] == ["a", "b"]


def test_urls_same_page_ignores_fragment_only():
    """_urls_same_page: fragment 差は同一、path/query 差は別（着地先検証・attack前re-navで共有）。"""
    from wscan.engine import ScanEngine

    same = ScanEngine._urls_same_page
    assert same("http://t/admin", "http://t/admin#settings") is True
    assert same("http://t/admin/", "http://t/admin") is True  # path 末尾スラッシュは正規化
    assert same("http://t/admin", "http://t/login") is False
    assert same("http://t/view?page=admin", "http://t/view?page=home") is False
    # クエリ値末尾の `/` は消さない（別状態を同一視しない）
    assert same("http://t/view?next=/", "http://t/view?next=") is False
    assert same("", "http://t/admin") is False
    # SPA hash route は別ページ（urldefrag で潰さない）
    assert same("http://app/#/login", "http://app/#/admin") is False
    assert same("http://app/#/admin", "http://app/#/admin") is True
    # query を伴う path 末尾スラッシュ差は区別（url_normalize と整合）
    assert same("http://t/app/?action=save", "http://t/app?action=save") is False
    # トークン値は保持して区別（checkpoint 正規化と違い csrf/nonce を落とさない）
    assert same("http://t/checkout?csrf=A", "http://t/checkout?csrf=B") is False
    assert same("http://t/checkout?csrf=A", "http://t/checkout?csrf=A") is True
    # 明示的な空クエリ `?` の有無を区別（サーバが別ルートへ写しうる）
    assert same("http://t/confirm?", "http://t/confirm") is False
    assert same("http://t/confirm?", "http://t/confirm?") is True


def test_pre_auth_mode_skips_pre_attack_flow():
    """run_pre_attack_flows=False（pre-auth ログインフォーム検査）では flow を実行しない。"""
    from wscan.engine import ScanEngine

    ran = {"flow": False}
    eng = ScanEngine.__new__(ScanEngine)
    eng.scanners = {}
    eng.concurrency = 1
    eng.flows = [ScanFlow(name="login", steps=[
        FlowStep(action="navigate", url="http://t.test/login"),
    ])]
    eng._browser = types.SimpleNamespace(page=types.SimpleNamespace(url="http://t.test/login"))
    eng._record_unscannable_url = MagicMock()

    async def _noop(*a, **k):
        return None

    eng._maybe_relogin_for_page = _noop
    eng._sync_cookies_from_browser = _noop
    eng._save_checkpoint = lambda *a, **k: None

    page = types.SimpleNamespace(url="http://t.test/login", forms=[], url_params=[])

    class _Runner:
        def __init__(self, browser, **kwargs):
            pass

        async def run(self, flow):
            ran["flow"] = True
            return True

    with patch("wscan.engine.FlowRunner", _Runner):
        asyncio.run(eng._attack_one_page(page, {}, run_pre_attack_flows=False))

    assert ran["flow"] is False  # pre-auth 検査では flow を走らせない


def _build_eng_for_flow_skip(page_check_done: bool):
    """入力の無いページ＋page-level scanner 1つの最小 ScanEngine を組む。"""
    from wscan.engine import ScanEngine

    class _PageScanner:
        HAS_PAGE_LEVEL = True

        async def scan_page(self, url):
            return []

    eng = ScanEngine.__new__(ScanEngine)
    eng.scanners = {"security_headers": _PageScanner()}
    # _checkpoint_has_field_units が参照する。checkpoint 無しの最小構成。
    eng.enable_checkpoint = False
    eng.checkpoint = None
    # flow navigate の scope 検証用スタブ。テストの flow URL は in-scope。
    eng._is_access_allowed_url = lambda url: True
    eng._is_url_excluded = lambda url: False
    # page_check_done は「前回 run で page-level も当該 flow（flow-ran marker）も完了済み」を表す。
    eng._checkpoint_is_done = lambda url, field, *a, **k: (
        field in ("(page)", "(flow-ran)") and page_check_done)
    eng._checkpoint_mark_done = lambda *a, **k: None
    eng._record_scan_matrix = lambda *a, **k: None
    eng._record_finding = lambda *a, **k: None
    eng.concurrency = 1
    eng.navigation_retries = 0
    eng.flows = [ScanFlow(name="setup", steps=[
        FlowStep(action="navigate", url="http://t.test/cart"),
    ])]
    eng._browser = types.SimpleNamespace(page=types.SimpleNamespace(url="http://t.test/cart"))
    eng._record_unscannable_url = MagicMock()

    async def _noop(*a, **k):
        return None

    eng._maybe_relogin_for_page = _noop
    eng._sync_cookies_from_browser = _noop
    eng._save_checkpoint = lambda *a, **k: None
    return eng


def test_pre_attack_flow_skipped_when_no_input_page_fully_checkpointed():
    """再開時、入力の無いページで page-level 単位が全済みなら pre-attack flow を再生しない。

    state 変更を伴う前提 flow（add-to-cart 等）を「残 probe 0」で再実行してアプリ操作を
    無駄に繰り返す/状態を汚すのを防ぐ。
    """
    ran = {"flow": False}
    eng = _build_eng_for_flow_skip(page_check_done=True)
    page = types.SimpleNamespace(url="http://t.test/cart", forms=[], url_params=[])

    class _Runner:
        def __init__(self, browser, **kwargs):
            pass

        async def run(self, flow):
            ran["flow"] = True
            return True

    with patch("wscan.engine.FlowRunner", _Runner):
        asyncio.run(eng._attack_one_page(page, {}))

    assert ran["flow"] is False  # 残作業なし → flow 再生しない


def test_new_or_changed_flow_replays_on_fully_checkpointed_page():
    """resume で --flows を追加/変更した場合、旧 checkpoint が page-level 完了でも新しい flow は
    完走記録（内容 fingerprint）が無いので skip せず再生する。"""
    from wscan.checkpoint import CheckpointState
    from wscan.engine import ScanEngine
    ran = {"flow": False}
    eng = _build_eng_for_flow_skip(page_check_done=True)
    eng.enable_checkpoint = True
    cp = CheckpointState()
    old_flow = ScanFlow(name="setup", steps=[FlowStep(action="navigate", url="http://t.test/old")])
    fp_old = ScanEngine._flow_fingerprint(old_flow)
    cp.mark_done("http://t.test/cart", "(flow-ran)", 0, f"(flow-ran:{fp_old})")
    eng.checkpoint = cp
    eng._checkpoint_is_done = lambda url, field, *a, **k: (
        field == "(page)" or cp.is_done(url, field, a[0] if a else 0, a[1] if len(a) > 1 else ""))
    page = types.SimpleNamespace(url="http://t.test/cart", forms=[], url_params=[])

    class _Runner:
        def __init__(self, browser, **kwargs):
            pass

        async def run(self, flow):
            ran["flow"] = True
            return True

    with patch("wscan.engine.FlowRunner", _Runner):
        async def _noop_refresh(page):
            return None
        eng._refresh_page_after_flow = _noop_refresh
        eng._urls_same_page = lambda a, b: True
        asyncio.run(eng._attack_one_page(page, {}))

    assert ran["flow"] is True  # 現 flow の完走記録なし → 再生


def test_flow_ran_marker_not_written_when_landing_off_target():
    """step は成功しても login へ着地し target へ戻れない flow には完走記録を書かない。"""
    marked = []
    eng = _build_eng_for_flow_skip(page_check_done=False)
    eng._checkpoint_mark_flow_ran = lambda url, flow: marked.append(flow.name)
    eng._browser = types.SimpleNamespace(page=types.SimpleNamespace(url="http://t.test/login"))

    async def _nav(url, retries=0):
        return False
    eng._browser.navigate = _nav
    page = types.SimpleNamespace(url="http://t.test/cart", forms=[], url_params=[])

    class _Runner:
        def __init__(self, browser, **kwargs):
            pass

        async def run(self, flow):
            return True

    with patch("wscan.engine.FlowRunner", _Runner):
        asyncio.run(eng._attack_one_page(page, {}))
    assert marked == []


def test_pre_attack_flow_runs_when_no_input_page_has_pending_check():
    """対照: 同じ入力無しページでも未完了の page-level 単位が残れば flow を再生する（偽陰性防止）。"""
    ran = {"flow": False}
    eng = _build_eng_for_flow_skip(page_check_done=False)
    page = types.SimpleNamespace(url="http://t.test/cart", forms=[], url_params=[])

    class _Runner:
        def __init__(self, browser, **kwargs):
            pass

        async def run(self, flow):
            ran["flow"] = True
            return True

    with patch("wscan.engine.FlowRunner", _Runner):
        asyncio.run(eng._attack_one_page(page, {}))

    assert ran["flow"] is True  # 残 probe あり → 従来どおり flow 再生


def test_pre_attack_flow_runs_when_checkpoint_has_flow_exposed_field_units():
    """入力無し crawl・page-level 済みでも、前回 flow が露出した入力の field 単位が checkpoint に
    あれば flow を再生する（中断された field 検査を取りこぼさない）。"""
    from wscan.checkpoint import CheckpointState
    ran = {"flow": False}
    eng = _build_eng_for_flow_skip(page_check_done=True)
    # 実 checkpoint を有効化し、この URL に field 単位（field_name != "(page)"）を1つ記録する。
    eng.enable_checkpoint = True
    cp = CheckpointState()
    cp.mark_done("http://t.test/cart", "coupon", 0, "xss")  # flow が露出した想定の入力
    eng.checkpoint = cp
    eng._checkpoint_is_done = lambda url, field, *a, **k: field == "(page)"
    page = types.SimpleNamespace(url="http://t.test/cart", forms=[], url_params=[])

    class _Runner:
        def __init__(self, browser, **kwargs):
            pass

        async def run(self, flow):
            ran["flow"] = True
            return True

    with patch("wscan.engine.FlowRunner", _Runner):
        # refresh 内の find_forms 等は browser 依存なので最小スタブ。
        async def _noop_refresh(page):
            return None
        eng._refresh_page_after_flow = _noop_refresh
        eng._urls_same_page = lambda a, b: True
        asyncio.run(eng._attack_one_page(page, {}))

    assert ran["flow"] is True  # field 単位あり → skip せず再生


def test_checkpoint_sentinel_units_do_not_block_flow_skip():
    """checkpoint の sentinel 単位（(page)/(api-template)）は field 単位と誤カウントしない。
    無関係な API 完了記録のせいで入力無しページの flow skip が阻害され、状態変更 flow を
    無駄に再生しないこと（回帰防止）。"""
    from wscan.checkpoint import CheckpointState
    ran = {"flow": False}
    eng = _build_eng_for_flow_skip(page_check_done=True)
    eng.enable_checkpoint = True
    cp = CheckpointState()
    cp.mark_done("http://t.test/cart", "(api-template)", 0, "mass_assignment")  # sentinel
    cp.mark_done("http://t.test/cart", "(page)", 0, "security_headers")          # sentinel
    eng.checkpoint = cp
    eng._checkpoint_is_done = lambda url, field, *a, **k: field in ("(page)", "(flow-ran)")
    page = types.SimpleNamespace(url="http://t.test/cart", forms=[], url_params=[])

    class _Runner:
        def __init__(self, browser, **kwargs):
            pass

        async def run(self, flow):
            ran["flow"] = True
            return True

    with patch("wscan.engine.FlowRunner", _Runner):
        asyncio.run(eng._attack_one_page(page, {}))

    assert ran["flow"] is False  # sentinel のみ → 本物の field 単位なし → skip される


def test_flow_exposed_marker_forces_replay_before_any_field_checkpoint():
    """flow が入力を露出したが field checkpoint 完了前に中断されたページは、(flow-exposed) marker
    により resume で skip せず再生する（露出フィールドの恒久取りこぼし防止）。"""
    from wscan.checkpoint import CheckpointState
    ran = {"flow": False}
    eng = _build_eng_for_flow_skip(page_check_done=True)
    eng.enable_checkpoint = True
    cp = CheckpointState()
    cp.mark_done("http://t.test/cart", "(flow-exposed)", 0, "(flow-exposed)")  # 露出痕跡のみ
    eng.checkpoint = cp
    # 実 cp を使う（page-level は済み扱い、field 単位は無い）。
    eng._checkpoint_is_done = lambda url, field, *a, **k: cp.is_done(url, field, a[0] if a else 0, a[1] if len(a) > 1 else "") or (field == "(page)")
    page = types.SimpleNamespace(url="http://t.test/cart", forms=[], url_params=[])

    class _Runner:
        def __init__(self, browser, **kwargs):
            pass

        async def run(self, flow):
            ran["flow"] = True
            return True

    with patch("wscan.engine.FlowRunner", _Runner):
        async def _noop_refresh(page):
            return None
        eng._refresh_page_after_flow = _noop_refresh
        eng._urls_same_page = lambda a, b: True
        asyncio.run(eng._attack_one_page(page, {}))

    assert ran["flow"] is True  # flow-exposed marker あり → skip せず再生


def test_pre_attack_flow_with_out_of_scope_navigate_is_refused():
    """flow の中間 navigate が scope 外/除外なら、最終遷移が target でも実行しない。"""
    from wscan.engine import ScanEngine
    ran = {"flow": False}
    eng = _build_eng_for_flow_skip(page_check_done=False)  # pending あり → skip されない
    # /evil.test は scope 外。
    eng._is_access_allowed_url = lambda url: "evil.test" not in url
    eng._is_url_excluded = lambda url: False
    eng.flows = [ScanFlow(name="setup", steps=[
        FlowStep(action="navigate", url="http://evil.test/steal"),
        FlowStep(action="navigate", url="http://t.test/cart"),
    ])]
    page = types.SimpleNamespace(url="http://t.test/cart", forms=[], url_params=[])

    class _Runner:
        def __init__(self, browser, **kwargs):
            pass

        async def run(self, flow):
            ran["flow"] = True
            return True

    with patch("wscan.engine.FlowRunner", _Runner):
        asyncio.run(eng._attack_one_page(page, {}))

    assert ran["flow"] is False  # scope 外 navigate を含む flow は実行しない
    eng._record_unscannable_url.assert_called_once()
