"""Setup 画面の実ブラウザ E2E（Chromium）。実スキャンは開始せず、開始時に送る設定だけを捕捉する。

- 設定キー × モードの表示・編集可否が宣言（settings_schema）どおりか。
- 2 アカウントの追加/削除、2 ステップ flow、Agent の認証、Hybrid の除外・安全設定。
- 検査項目が全て未選択のとき 3 モードとも開始せず、理由を読める形で出す。
- パスワードが開始 payload 以外（DOM 属性・ストレージ・console・URL・共有 context）に出ない。
"""
from __future__ import annotations

import json
import time
from typing import Any

import pytest

from tests.ui_harness import UIHarness, require_browser
from wscan.settings_schema import ALL_MODES, FIELDS

PERSISTENT_KEYS = {"url", "agent_mode", "hybrid_mode"}
# 宣言上は全モード対応だが、Agent では検査一覧が決定論スキャナ非対応として無効表示になるキー。
# 値は引き継がれた選択が Agent の探索対象になる（開始時は選択済みの有無だけを検証する）。
DISABLED_LIST_IN_AGENT = {"checks"}
# 同じ設定なので別の欄に統合して描画するキー → 統合先（2 つ描画すると食い違う）。
MERGED_FIELDS = {"tls_verify": "toggles.tls_verify"}


@pytest.fixture(scope="module")
def harness():
    require_browser()
    with UIHarness(seed_fixtures=False) as h:
        yield h


class Session:
    """Setup を開き、開始時に WS へ送られる start_scan 設定を捕捉する（サーバーには届けない）。"""

    def __init__(self, harness: UIHarness):
        self.page = harness.new_page()
        self.harness = harness
        self.started: list[dict[str, Any]] = []
        self.console: list[str] = []
        self.page.on("console", lambda msg: self.console.append(msg.text))
        self.page.route_web_socket("**/ws", self._route_ws)

    def _route_ws(self, ws) -> None:
        server = ws.connect_to_server()

        def from_page(message):
            try:
                data = json.loads(message)
            except (TypeError, ValueError):
                data = None
            if isinstance(data, dict) and data.get("action") == "start_scan":
                self.started.append(data["config"])
                return  # 実スキャンは開始しない
            server.send(message)

        ws.on_message(from_page)

    def open(self) -> "Session":
        page = self.page
        page.goto(f"{self.harness.server_url}/app#/setup", wait_until="domcontentloaded")
        page.wait_for_selector("#setupSurface")
        page.wait_for_function(
            "() => document.querySelectorAll('#setupChecks input[data-check]').length > 0"
        )
        page.wait_for_function(
            "() => Boolean(document.querySelector('#monitorFrame')?.contentWindow?._eventStream?.connected)"
        )
        page.evaluate("() => document.querySelectorAll('#setupSurface details').forEach((d) => { d.open = true; })")
        page.locator("#cfgInputUrl").fill("http://127.0.0.1:18080")
        return self

    def mode(self, name: str) -> None:
        self.page.locator(f'.setup-mode-btn[data-mode="{name}"]').click()
        self.page.wait_for_function(
            "(m) => document.querySelector(`.setup-mode-btn[data-mode=\"${m}\"]`)?.getAttribute('aria-pressed') === 'true'"
            " || document.querySelector(`.setup-mode-btn[data-mode=\"${m}\"]`)?.classList.contains('active')",
            arg=name,
        )

    def set(self, element_id: str, value: str) -> None:
        """隠れたタブ内の欄も操作できるよう、値設定と input/change を DOM に直接送る。"""
        self.page.evaluate(
            """([id, v]) => { const el = document.getElementById(id);
                 if (!el) throw new Error('no element ' + id);
                 el.value = v;
                 el.dispatchEvent(new Event('input', {bubbles: true}));
                 el.dispatchEvent(new Event('change', {bubbles: true})); }""",
            [element_id, value],
        )

    def toggle(self, name: str, checked: bool) -> None:
        self.page.evaluate(
            """([n, c]) => { const el = document.querySelector(`input[data-toggle="${n}"]`);
                 if (!el) throw new Error('no toggle ' + n);
                 if (el.checked !== c) el.click(); }""",
            [name, checked],
        )

    def start(self) -> dict[str, Any] | None:
        """開始を押し、捕捉できた設定（開始が拒否されたなら None）を返す。"""
        before = len(self.started)
        self.page.locator("#setupStartScanBtn").click()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if len(self.started) > before:
                return self.started[-1]
            self.page.wait_for_timeout(50)
        return None

    def close(self) -> None:
        self.page.close()


@pytest.fixture
def session(harness):
    s = Session(harness).open()
    try:
        yield s
    finally:
        s.close()


# ── 1. 宣言どおりの表示・編集可否 ─────────────────────────────────

def test_fields_show_and_lock_per_mode_as_declared(session: Session):
    page = session.page
    declared = {
        f["key"]: f for f in FIELDS
        if f["key"] not in PERSISTENT_KEYS and f.get("ui_exposed", True)
    }
    problems: list[str] = []
    for mode in ALL_MODES:
        session.mode(mode)
        rows = page.evaluate(
            """() => [...document.querySelectorAll('.setup-field[data-field-key]')].map((w) => ({
                 key: w.dataset.fieldKey,
                 na: w.dataset.notApplicable === 'true',
                 badge: (w.querySelector('.setup-na-badge:not([hidden])') || {}).textContent || '',
                 controls: [...w.querySelectorAll('input,select,textarea,button')]
                   .filter((c) => !c.classList.contains('setup-check-info') && !c.classList.contains('context-help-trigger') && !c.closest('.setup-check-item'))
                   .map((c) => ({disabled: c.disabled}))
               }))"""
        )
        shown = {r["key"]: r for r in rows}
        missing = sorted(set(declared) - set(shown) - set(MERGED_FIELDS))
        if missing:
            problems.append(f"{mode}: 画面に出ない宣言キー {missing}")
        for key, target in MERGED_FIELDS.items():
            if target not in shown:
                problems.append(f"{mode}: {key} の統合先 {target} が画面に出ない")
            if key in shown:
                problems.append(f"{mode}: {key} が統合先と重複して描画される")
            if declared[key]["applicable_modes"] != declared[target]["applicable_modes"]:
                problems.append(f"{mode}: {key} と統合先 {target} の対応モードが違う")
        for key, row in shown.items():
            field = declared.get(key)
            if field is None:
                problems.append(f"{mode}: 宣言に無いキーが画面にある {key}")
                continue
            applicable = mode in field["applicable_modes"]
            if row["na"] == applicable:
                problems.append(f"{mode}: {key} の対応表示が宣言と逆（applicable={applicable}）")
            if not applicable:
                if "非対応" not in row["badge"]:
                    problems.append(f"{mode}: {key} に非対応の理由が表示されない")
                if row["controls"] and not all(c["disabled"] for c in row["controls"]):
                    problems.append(f"{mode}: 非対応キー {key} が編集できる")
            elif key not in DISABLED_LIST_IN_AGENT and any(c["disabled"] for c in row["controls"]) \
                    and key not in {"accounts", "flows"}:
                problems.append(f"{mode}: 対応キー {key} が編集できない")
    assert problems == [], "\n".join(problems)

    # 非対応モードでロックされたトグルの context-help を開いて操作しても、
    # 実チェックボックスが無効のまま値が変化しないことを検証する
    for locked_mode, tab_id, toggle_name, help_id in (
        ("normal", "ai", "exploration_only_profile", "setup.exploration_only_profile"),
        ("agent", "crawl", "passive_observation", "setup.passive_observation"),
    ):
        session.mode(locked_mode)
        page.locator(f"#setupTab-{tab_id}").click()
        panel = page.locator(f"#setupPanel-{tab_id}")
        panel.wait_for(state="visible")
        disclosure = panel.locator("details.setup-disclosure")
        if disclosure.get_attribute("open") is None:
            disclosure.locator("summary").click()

        checkbox = panel.locator(f'input[type="checkbox"][data-toggle="{toggle_name}"]')
        checkbox.wait_for(state="visible")
        assert checkbox.is_disabled() is True
        assert checkbox.is_checked() is False

        trigger = panel.locator(f'button.context-help-trigger[data-context-help-for="{help_id}"]')
        trigger.wait_for(state="visible")
        assert trigger.is_disabled() is False
        trigger.click()

        popover = page.locator("aside.context-help-popover[role='dialog']")
        popover.wait_for(state="visible")
        popover.locator("p").first.click()
        assert checkbox.is_disabled() is True
        assert checkbox.is_checked() is False

        popover.locator("button.context-help-close").click()
        popover.wait_for(state="detached")
        assert checkbox.is_disabled() is True
        assert checkbox.is_checked() is False


# ── 2. 2 アカウントの追加/削除 ───────────────────────────────────

def test_two_accounts_add_and_remove(session: Session):
    page = session.page
    session.set("cfgLoginUrl", "http://127.0.0.1:18080/login")
    for _ in range(3):
        page.evaluate("() => document.getElementById('addAccountRowBtn').click()")
    rows = page.locator("#accountsList .setup-account-row")
    assert rows.count() == 3
    for idx, (user, role) in enumerate([("alice", "user"), ("mallory", "guest"), ("bob", "admin")]):
        row = rows.nth(idx)
        row.locator(".acc-user").evaluate("(el, v) => { el.value = v; el.dispatchEvent(new Event('input', {bubbles: true})); }", user)
        row.locator(".acc-pass").evaluate("(el, v) => { el.value = v; el.dispatchEvent(new Event('input', {bubbles: true})); }", f"pw-{user}-A1")
        row.locator(".acc-role").evaluate("(el, v) => { el.value = v; el.dispatchEvent(new Event('change', {bubbles: true})); }", role)
    rows.nth(1).locator(".acc-remove-btn").evaluate("el => el.click()")
    assert page.locator("#accountsList .setup-account-row").count() == 2

    cfg = session.start()
    assert cfg is not None and "agent_mode" not in cfg and "hybrid_mode" not in cfg
    assert [(a["username"], a["role"]) for a in cfg["accounts"]] == [("alice", "user"), ("bob", "admin")]
    assert [a["password"] for a in cfg["accounts"]] == ["pw-alice-A1", "pw-bob-A1"]

    # Agent は複数アカウントを扱わない: 追加・削除が無効で、payload に accounts が無い
    session.mode("agent")
    assert page.locator("#addAccountRowBtn").is_disabled()
    assert page.locator("#accountsList .acc-remove-btn").first.is_disabled()
    agent_cfg = session.start()
    assert agent_cfg is not None and agent_cfg["agent_mode"] is True and "accounts" not in agent_cfg


# ── 3. 2 ステップ flow ───────────────────────────────────────────

def test_two_step_flow_is_sent(session: Session):
    page = session.page
    page.evaluate("() => document.getElementById('addFlowBtn').click()")
    page.evaluate("""() => {
        const item = document.querySelector('#cfgFlowsList .flow-item') || document.querySelector('.flow-item');
        item.querySelector('.flow-name').value = 'cart-checkout';
        item.querySelector('.add-flow-step-btn').click();
        if (item.querySelectorAll('.flow-step-row').length < 2) item.querySelector('.add-flow-step-btn').click();
        const rows = item.querySelectorAll('.flow-step-row');
        rows[0].querySelector('.flow-step-action').value = 'navigate';
        rows[0].querySelector('.flow-step-target').value = 'http://127.0.0.1:18080/cart';
        rows[1].querySelector('.flow-step-action').value = 'click';
        rows[1].querySelector('.flow-step-target').value = '#checkout';
    }""")
    cfg = session.start()
    assert cfg is not None
    assert len(cfg["flows"]) == 1 and cfg["flows"][0]["name"] == "cart-checkout"
    steps = cfg["flows"][0]["steps"]
    assert [s["action"] for s in steps] == ["navigate", "click"]
    assert steps[0]["url"] == "http://127.0.0.1:18080/cart" and steps[1]["selector"] == "#checkout"

    session.mode("agent")
    assert page.locator("#addFlowBtn").is_disabled()
    assert "flows" not in session.start()


# ── 4. Agent の認証 ───────────────────────────────────────────────

def test_agent_auth_and_options_are_sent(session: Session):
    session.mode("agent")
    session.set("cfgLoginUrl", "http://127.0.0.1:18080/login")
    session.set("cfgAuthUser", "agent_user")
    session.set("cfgAuthPass", "agent-pass-Q9")
    session.set("agentMaxSteps", "0")
    cfg = session.start()
    assert cfg is not None
    assert cfg["agent_mode"] is True and "hybrid_mode" not in cfg
    assert (cfg["login_url"], cfg["auth_user"], cfg["auth_pass"]) == (
        "http://127.0.0.1:18080/login", "agent_user", "agent-pass-Q9")
    assert cfg["agent_max_steps"] == 0  # 0 を既定の 50 へ戻さない
    assert "accounts" not in cfg and "flows" not in cfg


# ── 5. Hybrid の除外・安全設定 ───────────────────────────────────

def test_hybrid_exclusions_and_safety_settings_are_sent(session: Session):
    session.mode("hybrid")
    session.set("cfgExcludeUrls", "http://127.0.0.1:18080/logout\nhttp://127.0.0.1:18080/admin/delete")
    session.set("cfgExcludeFields", "csrf_token, captcha")
    session.set("cfgStateProfile", "read-only")
    session.set("cfgMaxForms", "0")
    session.toggle("allow_state_changing_probes", False)
    session.toggle("enable_waf_detection", False)
    cfg = session.start()
    assert cfg is not None and cfg["hybrid_mode"] is True
    assert cfg["exclude_urls"] == ["http://127.0.0.1:18080/logout", "http://127.0.0.1:18080/admin/delete"]
    assert cfg["exclude_fields"] == ["csrf_token", "captcha"]
    assert cfg["state_profile"] == "read-only"
    assert cfg["allow_state_changing_probes"] is False
    assert cfg["enable_waf_detection"] is False  # Hybrid でも Normal 同様に反映される
    assert cfg["max_forms"] == 0


# ── 6. 検査項目が全て未選択 ───────────────────────────────────────

@pytest.mark.parametrize("mode", ALL_MODES)
def test_no_selected_checks_blocks_start_in_every_mode(session: Session, mode: str):
    page = session.page
    session.mode("normal")
    page.evaluate("""() => document.querySelectorAll('#setupChecks input[data-check]').forEach((cb) => {
        if (cb.checked) { cb.disabled = false; cb.click(); }
    })""")
    session.mode(mode)
    assert page.evaluate("() => document.querySelectorAll('#setupChecks input[data-check]:checked').length") == 0
    assert session.start() is None
    err = page.locator("#setupChecksError")
    assert err.is_visible() and "検査項目を1つ以上選択してください" in err.inner_text()
    assert page.locator("#setupChecks").get_attribute("aria-invalid") == "true"


# ── 7. パスワードの非漏洩 ─────────────────────────────────────────

def test_passwords_do_not_leak_outside_start_payload(session: Session):
    page = session.page
    secrets = {
        "auth": "CANARY-auth-pass-7Hq2",
        "account": "CANARY-acct-pass-4Zk9",
        "tls": "CANARY-tls-pass-1Lm5",
    }
    session.set("cfgAuthUser", "leak_user")
    session.set("cfgAuthPass", secrets["auth"])
    session.set("cfgTlsClientCertPassword", secrets["tls"])
    page.evaluate("() => document.getElementById('addAccountRowBtn').click()")
    row = page.locator("#accountsList .setup-account-row").first
    row.locator(".acc-user").evaluate("(el) => { el.value = 'leak_acct'; el.dispatchEvent(new Event('input', {bubbles: true})); }")
    row.locator(".acc-pass").evaluate("(el, v) => { el.value = v; el.dispatchEvent(new Event('input', {bubbles: true})); }", secrets["account"])

    cfg = session.start()
    assert cfg is not None
    assert cfg["auth_pass"] == secrets["auth"] and cfg["accounts"][0]["password"] == secrets["account"]
    assert cfg["tls_client_cert_password"] == secrets["tls"]

    page.locator('[data-route="settings"]').click()
    page.wait_for_function("() => location.hash.includes('/settings')")

    def surfaces() -> dict[str, str]:
        return {
            "url": page.url,
            "dom_attributes": page.evaluate(
                """() => { const out = [];
                     const walk = (root) => { for (const el of root.querySelectorAll('*')) {
                       for (const a of el.attributes) out.push(a.name + '=' + a.value);
                       if (el.shadowRoot) walk(el.shadowRoot); } };
                     walk(document);
                     return out.join('\\n'); }"""),
            "storage": page.evaluate(
                "() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)])"),
            "console": "\n".join(session.console),
            "shared_context": page.evaluate(
                """() => { try { const b = document.querySelector('#monitorFrame').contentWindow.VulixAppBridge;
                     return JSON.stringify(b && typeof b.getContext === 'function' ? b.getContext() : null); }
                     catch (e) { return ''; } }"""),
        }

    for name, text in surfaces().items():
        for label, secret in secrets.items():
            assert secret not in text, f"{label} のパスワードが {name} に出ている"
