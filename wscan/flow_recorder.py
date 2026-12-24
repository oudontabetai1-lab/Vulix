"""
Flow Recorder / Replayer
========================
Playwright のナビゲーション・フォーム送信を JSON ステップとして記録し、
記録した手順を再生してペイロードを注入する。

シナリオ記録/再生により、ログイン後や複数画面にまたがる操作を再利用する。

記録コマンド:
    python main.py record --output flows/login_flow.json http://example.com/login

再生 (エンジン内部から呼び出し):
    from wscan.flow_recorder import FlowRecorder
    recorder = FlowRecorder()
    html, pair = await recorder.replay_with_payloads(steps, "bio", "<script>alert(1)</script>", browser)

ステップ形式 (JSON):
    [
      {"action": "navigate", "url": "http://example.com/login"},
      {"action": "fill",     "selector": "#username", "value": "admin"},
      {"action": "fill",     "selector": "#password", "value": "password"},
      {"action": "click",    "selector": "button[type=submit]"},
      {"action": "fill_inject", "selector": "#bio", "field_name": "bio"}
    ]

"fill_inject" ステップが payload 注入ポイント。
"""
from __future__ import annotations

import asyncio
import json
import secrets
import time
from pathlib import Path
from typing import Optional

from wscan.browser import _playwright_proxy_options
from wscan.proxy_relay import browser_proxy
from wscan.url_normalize import normalize_proxy_server


# click から main-frame 遷移までを「click 起因」とみなす上限秒数。
VIA_CLICK_WINDOW_S = 3.0


def _make_navigate_step(prev_steps: list[dict], url: str, click_age: Optional[float] = None) -> dict:
    """記録用 navigate step を作る純粋関数。

    直前 step が click **かつ** その click から click_age 秒以内（VIA_CLICK_WINDOW_S）の遷移だけを
    click 起因とみなし via_click を付す。navigate step 自体は `_match_pre_attack_flows` の照合用に残し、
    replay 側は via_click を実行 skip して二重ロードを防ぐ。AJAX のみの click の後に操作者が
    アドレスバー等で遷移した場合は時間窓外になり通常 navigate として残る。
    ceiling: 窓内の無関係な遅延 redirect は誤って via_click 化しうる（欠落は再 GET 1 回）。"""
    step = {"action": "navigate", "url": url}
    if (
        prev_steps
        and prev_steps[-1].get("action") == "click"
        and click_age is not None
        and click_age <= VIA_CLICK_WINDOW_S
    ):
        step["via_click"] = True
    return step


# click 記録で「操作を意味する」祖先とみなすセレクタ（vault）。closest でこのいずれかに
# 一致した要素だけを click ステップとして記録し、装飾 div 等の無関係なクリックは拾わない。
# role は操作を表すものだけ（button/link/menuitem/tab）を明示列挙して過剰記録を避ける。
# 既存の button/a/submit 系は後方互換のため維持する。
CLICKABLE_ANCESTOR_SELECTOR = (
    "button, a, "
    "input[type=submit], input[type=button], input[type=reset], "
    "[type=submit], "
    "label, [onclick], [tabindex], "
    "[role=button], [role=link], [role=menuitem], [role=tab]"
)


def _build_recorder_script(fn_fill: str, fn_click: str, fn_submit: str, fn_notify: str) -> str:
    """記録側の監視スクリプト（change/submit/click を捕捉）を組み立てる純粋関数。

    fn_* は expose_function で公開したページ側グローバル名。ブラウザ非依存でテストできるよう
    record_interactive から切り出してある（vault）。
    """
    # __WSCAN_CLICKABLE_SEL は closest 対象セレクタ（上記定数を JS 文字列リテラルへ埋め込む）。
    click_sel_literal = json.dumps(CLICKABLE_ANCESTOR_SELECTOR)
    return f"""
                const __WSCAN_CLICKABLE_SEL = {click_sel_literal};
                // id 無し要素の一意な CSS パスを組み立てる。`button[type=submit]`（type 無しの
                // 既定 submit ボタンに一致しない）や `a`（先頭リンクを掴む）では replay が別要素を
                // click し得るため、祖先 id か nth-of-type チェーンで一意化する。
                const __wscanEsc = (v) => (window.CSS && CSS.escape) ? CSS.escape(v) : v;
                function __wscanPath(el) {{
                    if (el.id) return '#' + __wscanEsc(el.id);
                    const parts = [];
                    let node = el;
                    while (node && node.nodeType === 1
                           && node.tagName !== 'HTML' && node.tagName !== 'BODY') {{
                        if (node.id) {{ parts.unshift('#' + __wscanEsc(node.id)); break; }}
                        let i = 1, sib = node;
                        while ((sib = sib.previousElementSibling)) {{
                            if (sib.tagName === node.tagName) i++;
                        }}
                        parts.unshift(node.tagName.toLowerCase() + ':nth-of-type(' + i + ')');
                        node = node.parentElement;
                    }}
                    return parts.join(' > ');
                }}
                document.addEventListener('change', function(e) {{
                    const el = e.target;
                    if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT') {{
                        // CSS.escape で id を安全化（`user:name` 等の CSS 特殊文字が
                        // querySelector で pseudo-class 等と誤解釈され throw するのを防ぐ・#170 P2）。
                        const esc = (window.CSS && CSS.escape) ? CSS.escape(el.id) : el.id;
                        const escv = (v) => (window.CSS && CSS.escape) ? CSS.escape(v) : v;
                        // name/value は CSS.escape した**引用符なし**属性セレクタで組む。生の
                        // `[name="..."]` だと name に引用符/バックスラッシュを含むと無効セレクタになり、
                        // 通常入力は replay 不能、radio/checkbox は querySelectorAll が throw して step
                        // ごと欠落する。CSS.escape 出力は選択子として妥当。
                        let sel = el.id
                            ? '#' + esc
                            : (el.name ? '[name=' + escv(el.name) + ']' : __wscanPath(el));
                        // radio/checkbox は name を共有するのが普通で、[name="plan"] だけだと
                        // グループ内のどの選択肢か判別できず replay が誤って先頭を click する。
                        // id が無い場合、**明示 value 属性がグループ内で一意なとき**だけ
                        // [name][value] で弁別する。value 属性が無い（DOM の el.value は既定 "on" で
                        // 属性は不在＝そのセレクタは何にも一致しない）／同名グループで value が重複する
                        // 場合は一意な要素パスへフォールバックする。
                        if (!el.id && (el.type === 'radio' || el.type === 'checkbox')) {{
                            const attrVal = el.getAttribute('value');
                            let uniqueByValue = false;
                            let valueSel = '';
                            if (el.name && attrVal !== null) {{
                                valueSel = '[name=' + escv(el.name) + '][value=' + escv(attrVal) + ']';
                                let group = [];
                                try {{ group = document.querySelectorAll(valueSel); }} catch (e) {{ group = []; }}
                                uniqueByValue = (group.length === 1);
                            }}
                            sel = uniqueByValue ? valueSel : __wscanPath(el);
                        }}
                        // checkbox/radio は value ではなく checked 状態が本質。fill は value を
                        // 代入するだけで checked を変えず、規約同意等の前提を再現できない。click で
                        // 相互作用そのものを記録・再現する（#170 P2）。
                        if (el.type === 'checkbox' || el.type === 'radio') {{
                            // 見た目用 label で操作される**非表示**の input は replay の page.click
                            // （actionability 検査付き）が timeout する。checked 状態を明示トークンで
                            // fill 記録し、replay は要素のクリック可否に依存せず状態を復元する。
                            const cs = window.getComputedStyle(el);
                            const hidden = !el.getClientRects().length || cs.visibility === 'hidden';
                            if (hidden) {{
                                if (typeof window['{fn_fill}'] === 'function') {{
                                    window['{fn_fill}'](sel, el.checked ? 'true' : 'false');
                                }}
                            }} else if (typeof window['{fn_click}'] === 'function') {{
                                window['{fn_click}'](sel);
                            }}
                        }} else if (el.type === 'file') {{
                            // file input は録画しない。ブラウザは value を "C:\\fakepath\\..." で返し、
                            // replay で type=file の value 代入は InvalidStateError で拒否され flow 全体が
                            // 失敗＝ページの全検査を skip してしまう。skip を記録
                            // プロセスへ通知して操作者に見えるようにする（console.warn だけでは埋もれる）。
                            if (typeof window['{fn_notify}'] === 'function') {{
                                window['{fn_notify}']('file input はリプレイ不可のため記録しません: ' + sel);
                            }}
                        }} else if (typeof window['{fn_fill}'] === 'function') {{
                            window['{fn_fill}'](sel, el.value);
                        }}
                    }}
                }}, true);
                let __wscanClickRecorded = false;
                document.addEventListener('submit', function(e) {{
                    const form = e.target;
                    if (!form || form.tagName !== 'FORM' || e.submitter || __wscanClickRecorded) return;
                    if (typeof window['{fn_submit}'] === 'function') {{
                        window['{fn_submit}'](__wscanPath(form));
                    }}
                }}, true);
                document.addEventListener('click', function(e) {{
                    // script 生成の click（element.click()/dispatchEvent）は記録しない。
                    if (!e.isTrusted) return;
                    const target = e.target;
                    if (!target || !target.closest) return;
                    const inputType = target.tagName === 'INPUT' ? target.type.toLowerCase() : '';
                    if (inputType === 'checkbox' || inputType === 'radio') return;
                    if (inputType === 'file' || inputType === 'image') {{
                        if (typeof window['{fn_notify}'] === 'function') {{
                            window['{fn_notify}'](
                                inputType + ' input はリプレイ不可のため記録しません: ' + __wscanPath(target)
                            );
                        }}
                        return;
                    }}
                    const label = target.closest('label');
                    if (label && label.control) {{
                        // クリックが label の control を実際に活性化するときだけ記録抑止する。
                        // label 内に独立した操作要素（リンク/ボタン/[onclick] 等 control 以外の
                        // clickable 子孫）があり、その内側をクリックした場合、HTML 仕様上 control は
                        // トグルされず子孫自身の副作用（遷移/AJAX）が走る。closest(CLICKABLE) が
                        // label 自身を指す＝独立操作要素を経由していない＝control 活性化のときだけ
                        // 抑止し、独立要素へのクリックは下の通常記録へ流す。
                        const inner = target.closest(__WSCAN_CLICKABLE_SEL);
                        if (inner === label) {{
                            const controlType = (label.control.type || '').toLowerCase();
                            if (controlType === 'file' || controlType === 'image') {{
                                if (typeof window['{fn_notify}'] === 'function') {{
                                    window['{fn_notify}'](
                                        controlType + ' input はリプレイ不可のため記録しません: ' + __wscanPath(label.control)
                                    );
                                }}
                                return;
                            }}
                            if (controlType === 'checkbox' || controlType === 'radio') return;
                        }}
                    }}
                    const el = target.closest(__WSCAN_CLICKABLE_SEL);
                    if (el && el.tagName !== 'BODY' && el.tagName !== 'HTML') {{
                        const sel = __wscanPath(target);
                        if (sel && typeof window['{fn_click}'] === 'function') {{
                            __wscanClickRecorded = true;
                            setTimeout(() => {{ __wscanClickRecorded = false; }}, 0);
                            // 座標依存要素（canvas・offsetX/offsetY を使う大きな div 等）は要素中心の
                            // 再生では別動作になり得るため、相対クリック座標を保存し replay で渡す
                            // （page.click(position=...)）。ただし座標を常に付すと、inline/小要素では
                            // 記録 offset の hit-test が親要素へずれて replay が別要素を click し得る
                            // （委譲メニューの span 等）。座標志向とみなせる canvas / block 要素のときだけ、
                            // かつ offset が有限・非負のときだけ付す。
                            let ox = e.offsetX, oy = e.offsetY;
                            let coordLike = false;
                            try {{
                                const cs = window.getComputedStyle(target);
                                coordLike = target.tagName === 'CANVAS' || (cs && cs.display === 'block');
                            }} catch (err) {{ coordLike = target.tagName === 'CANVAS'; }}
                            const hasPos = coordLike
                                && Number.isFinite(ox) && Number.isFinite(oy) && ox >= 0 && oy >= 0;
                            window['{fn_click}'](sel, hasPos ? ox : null, hasPos ? oy : null);
                        }}
                    }}
                }}, true);
            """


class FlowRecorder:
    """Playwright 操作を JSON ステップとして記録・再生する。"""

    def __init__(self, proxy: str = ""):
        self.proxy = normalize_proxy_server(proxy) if proxy else ""
        self._steps: list[dict] = []

    # ──────────────────────────────────────────────────────────────────────────
    # Recording
    # ──────────────────────────────────────────────────────────────────────────

    async def record_interactive(
        self,
        start_url: str,
        output_path: str,
        headless: bool = False,
        proxy: Optional[str] = None,
    ) -> list[dict]:
        """
        非ヘッドレスで Playwright を起動し、ユーザー操作を記録する。
        Ctrl+C で記録終了 → JSON 保存。

        Returns
        -------
        記録されたステップのリスト
        """
        from playwright.async_api import async_playwright

        effective_proxy = normalize_proxy_server(proxy) if proxy is not None else self.proxy

        print(f"[FlowRecorder] 記録開始: {start_url}")
        print("[FlowRecorder] 操作を行い、終了したら Ctrl+C を押してください。")
        steps: list[dict] = [{"action": "navigate", "url": start_url}]

        async with browser_proxy(effective_proxy) as proxy_url, async_playwright() as pw:
            proxy_opt = _playwright_proxy_options(proxy_url)
            launch_kwargs: dict = {"headless": headless}
            if proxy_opt:
                launch_kwargs["proxy"] = proxy_opt
            browser = await pw.chromium.launch(**launch_kwargs)
            context_kwargs: dict = {}
            if proxy_opt:
                context_kwargs["proxy"] = proxy_opt
            context = await browser.new_context(**context_kwargs)
            page = await context.new_page()

            # ナビゲーション追跡。初期 goto（steps[0] と重複）だけを除き、いったん離れて
            # start_url へ**戻ってきた**遷移は記録する。全 start_url 遷移を潰すと、最後の
            # navigate が中間ページのままになり _match_pre_attack_flows が誤ったページへ flow を
            # 適用してしまう。
            _initial_load = {"seen": False}
            _last_click: dict = {"t": None}  # 直近 click 記録の monotonic 時刻（via_click の時間窓判定用）

            def on_navigate(frame):
                if frame != page.main_frame:
                    return
                url = frame.url
                if not url or url == "about:blank":
                    return
                # 最初の main-frame ナビゲーション（初期 goto）は steps[0] と重複するので新規
                # append しない。ただし初期 goto が別 scheme/host/path へ **redirect** した場合は、
                # 実着地 URL を steps[0] に反映する。さもないと最後の navigate が pre-redirect の
                # start_url のままになり _match_pre_attack_flows が crawl 済み着地ページと結び付けられ
                # ない／最終 target チェックで弾かれる。
                if not _initial_load["seen"]:
                    _initial_load["seen"] = True
                    if url != start_url:
                        # steps[0]（start_url への navigate）は残す。redirect 応答が SSO callback/
                        # magic link の Set-Cookie 等の前提 state を作るため、置換すると replay が
                        # それを受け取れない。実着地は**実行しない照合用メタデータ**
                        # として steps[0] に持たせる。別 navigate として追記すると replay が着地ページを
                        # 二重に GET し、one-shot の確認/コールバック token を消費してしまう。
                        if steps and steps[0].get("action") == "navigate":
                            steps[0]["landed_url"] = url
                    return
                age = time.monotonic() - _last_click["t"] if _last_click["t"] is not None else None
                steps.append(_make_navigate_step(steps, url, age))

            page.on("framenavigated", on_navigate)

            # フォーム送信の追跡 (input change)
            # Use random token in function names so malicious page JS cannot
            # inject fake steps by calling the predictable global names.
            _tok = secrets.token_hex(12)
            _fn_fill = f"__wscan_fill_{_tok}__"
            _fn_click = f"__wscan_click_{_tok}__"
            _fn_submit = f"__wscan_submit_{_tok}__"
            _fn_notify = f"__wscan_notify_{_tok}__"

            await page.expose_function(_fn_fill, lambda selector, value: steps.append(
                {"action": "fill", "selector": selector, "value": value}
            ))
            # click は相対座標付き（座標依存要素の replay 用）。x/y は有限・非負のときだけ付す
            # （記録スクリプトが offsetX/offsetY を検査して None 化する）。
            def _record_click(selector, x=None, y=None):
                step = {"action": "click", "selector": selector}
                if x is not None and y is not None:
                    step["x"] = x
                    step["y"] = y
                _last_click["t"] = time.monotonic()
                steps.append(step)

            await page.expose_function(_fn_click, _record_click)
            await page.expose_function(_fn_submit, lambda selector: steps.append(
                {"action": "submit", "selector": selector}
            ))
            # ページ側の警告（file input skip 等）を **記録プロセスの stdout** へ出す。ページの
            # console.warn だけだと DevTools 非表示の headed recorder では操作者に届かない。
            await page.expose_function(
                _fn_notify, lambda message: print(f"[FlowRecorder][warn] {message}")
            )

            # ページに監視スクリプト注入
            await page.add_init_script(
                _build_recorder_script(_fn_fill, _fn_click, _fn_submit, _fn_notify)
            )

            await page.goto(start_url)

            try:
                # ユーザーが Ctrl+C するまで待機
                while True:
                    await asyncio.sleep(1)
            except (KeyboardInterrupt, asyncio.CancelledError):
                pass
            finally:
                await browser.close()

        # 保存
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(steps, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[FlowRecorder] {len(steps)} ステップを保存: {output_path}")
        self._steps = steps
        return steps

    # ──────────────────────────────────────────────────────────────────────────
    # Loading / saving
    # ──────────────────────────────────────────────────────────────────────────

    def load(self, path: str) -> list[dict]:
        """JSON ファイルからステップを読み込む。"""
        from .textio import read_text_resilient
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Flow file not found: {path}")
        steps = json.loads(read_text_resilient(p))
        self._steps = steps
        return steps

    # ──────────────────────────────────────────────────────────────────────────
    # Replay
    # ──────────────────────────────────────────────────────────────────────────

    async def replay_with_payloads(
        self,
        steps: list[dict],
        inject_field: str,
        payload: str,
        browser,
    ) -> tuple[str, dict]:
        """
        記録されたステップを再生し、inject_field の fill/fill_inject を payload に差し替える。

        Parameters
        ----------
        steps        : load() で得たステップリスト
        inject_field : ペイロードを注入するフィールド名 (field_name) または CSS セレクタ
        payload      : 注入するペイロード文字列
        browser      : BrowserManager インスタンス

        Returns
        -------
        (html_after_replay, request_response_pair)
        """
        html = ""
        pair: dict = {"request": {}, "response": {}}

        for step in steps:
            action = step.get("action", "")

            if action == "navigate":
                url = step.get("url", "")
                # via_click な navigate は click step が既に遷移させるため通常は再実行しない。
                # ただし click が skip/timeout/非遷移で記録先へ到達していない場合は
                # skip すると payload fill が誤ページで走るため、到達を確認できたときだけ skip し、
                # 未到達なら通常 navigate で fallback する（flow_runner と同じ比較器）。
                if step.get("via_click"):
                    from wscan import url_scope
                    if url and url_scope.same_page(getattr(browser.page, "url", ""), url):
                        continue
                    # 未到達: fallback navigate（下へ流す）
                if url:
                    await browser.navigate(url)
                    await asyncio.sleep(0.3)

            elif action == "fill":
                selector = step.get("selector", "")
                value = step.get("value", "")
                if selector:
                    try:
                        await browser.page.fill(selector, value, timeout=5000)
                    except Exception:
                        pass

            elif action == "fill_inject":
                # ペイロード注入ポイント — field_name または selector でマッチ
                selector = step.get("selector", "")
                field_name = step.get("field_name", "")
                if field_name == inject_field or selector == inject_field:
                    if selector:
                        try:
                            await browser.page.fill(selector, payload, timeout=5000)
                        except Exception:
                            pass
                else:
                    # 他のフィールドはデフォルト値をそのまま入力
                    default_val = step.get("value", "")
                    if selector and default_val:
                        try:
                            await browser.page.fill(selector, default_val, timeout=5000)
                        except Exception:
                            pass

            elif action == "click":
                selector = step.get("selector", "")
                if selector:
                    # 座標依存要素は記録した相対座標で click する（要素中心 click だと別動作）。
                    x, y = step.get("x"), step.get("y")
                    click_kw = {"position": {"x": x, "y": y}} if x is not None and y is not None else {}
                    try:
                        req_ts = time.time()
                        await browser.page.click(selector, timeout=5000, **click_kw)
                        await asyncio.sleep(0.5)
                        resp_ts = time.time()
                        html = await browser.page.content()
                        pair = {
                            "request": {"timestamp": req_ts, "url": browser.page.url},
                            "response": {"timestamp": resp_ts, "body": html, "status": 200},
                        }
                    except Exception:
                        pass

            elif action == "wait":
                ms = step.get("ms", 500)
                await asyncio.sleep(ms / 1000)

        # 最終状態の HTML
        try:
            html = await browser.page.content()
        except Exception:
            pass

        return html, pair

    # ──────────────────────────────────────────────────────────────────────────
    # Helper: inject_fields discovery
    # ──────────────────────────────────────────────────────────────────────────

    @staticmethod
    def get_inject_fields(steps: list[dict]) -> list[str]:
        """
        ステップリストから fill_inject ステップの field_name を収集する。
        スキャンエンジンがどのフィールドにペイロードを注入すべきか確認する際に使用。
        """
        return [
            s.get("field_name") or s.get("selector", "")
            for s in steps
            if s.get("action") == "fill_inject"
        ]
