"""
Attack Flow Runner
Executes multi-step attack flows defined by the operator.

A ScanFlow is a named sequence of FlowSteps that the browser executes before
the scanner attacks a target page.  This enables scenarios such as:
  - Login → navigate to protected page → attack
  - Add item to cart → go to checkout → attack checkout form
  - Fill search box → submit → attack result page

Supported step actions
----------------------
navigate  : navigate to ``url``
fill      : fill a form field (``field`` = name/id, ``value`` = content)
submit    : click the submit button (or call form.submit() as fallback)
click     : click an arbitrary CSS selector (``selector``)
wait      : pause for ``timeout`` seconds (useful after AJAX transitions)
"""
from __future__ import annotations

from . import output_masks
import asyncio
import logging
import math
from dataclasses import dataclass, field
from typing import Optional, TYPE_CHECKING

from rich.console import Console
from rich.markup import escape

if TYPE_CHECKING:
    from wscan.browser import BrowserManager

console = Console()
logger = logging.getLogger(__name__)

# wait/click timeout の上限（秒）。無限大（1e309/"Infinity"）や巨大値で asyncio.sleep が返らず
# スキャン全体が停止するのを防ぐ。
MAX_STEP_TIMEOUT_S = 600.0


def _parse_timeout(value) -> float:
    """有限・非負・上限以内の timeout だけを受理する（純粋）。不正値は ValueError（flow を skip させる）。"""
    t = float(value)
    if not math.isfinite(t) or t < 0 or t > MAX_STEP_TIMEOUT_S:
        raise ValueError(f"flow step timeout must be finite and within 0..{MAX_STEP_TIMEOUT_S:g}s: {value!r}")
    return t


class FlowStepError(Exception):
    """前提 step の失敗（対象欄・送信先の欠落等）。run() が失敗として扱う。"""


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

def _click_was_dispatched(exc: Exception) -> bool:
    """Playwright の click timeout が dispatch 後（遷移待ち）で起きたかを call log から判定する純粋関数。
    actionability 段階の timeout は "performing click action" 前に発生し "click action done" /
    "waiting for scheduled navigations" を含まない。"""
    msg = str(exc)
    return "click action done" in msg or "scheduled navigations" in msg


@dataclass
class FlowStep:
    """A single step inside a ScanFlow."""
    action: str          # navigate | fill | submit | click | wait
    url: str = ""        # navigate
    field: str = ""      # fill (name or id attribute)
    value: str = ""      # fill
    selector: str = ""   # click
    timeout: float = 5.0 # wait duration (s) or click timeout (s)
    # record 時の初期 redirect の実着地 URL（照合用メタデータ・実行はしない）。
    landed_url: str = ""
    # click の相対クリック座標（座標依存要素の replay 用）。両方 None のとき要素中心 click。
    pos_x: Optional[float] = None
    pos_y: Optional[float] = None
    # この navigate は直前の click が起こした遷移。照合用に残すが replay では実行を skip する。
    via_click: bool = False

    def to_dict(self) -> dict:
        d: dict = {"action": self.action}
        if self.url:      d["url"]      = self.url
        if self.field:    d["field"]    = self.field
        if self.value:    d["value"]    = self.value
        if self.selector: d["selector"] = self.selector
        if self.landed_url: d["landed_url"] = self.landed_url
        if self.pos_x is not None and self.pos_y is not None:
            d["x"] = self.pos_x
            d["y"] = self.pos_y
        if self.via_click: d["via_click"] = True
        if self.action == "wait" or self.action == "click":
            d["timeout"] = self.timeout
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "FlowStep":
        action = d.get("action", "navigate")
        timeout = d.get("timeout")
        if timeout is None:
            # 画面の flow は wait の時間をミリ秒の ms で送る。
            ms = d.get("ms") if action == "wait" else None
            timeout = float(ms) / 1000 if ms not in (None, "") else 5.0
        timeout = _parse_timeout(timeout)
        # Playwright は click の timeout=0 を「無制限」と解釈し、欠落/非 actionable な selector で
        # スキャン全体が停止する。click の 0 は既定の有界値に置き換える（wait の 0 秒は許可）。
        if action == "click" and timeout == 0:
            timeout = 5.0
        x, y = d.get("x"), d.get("y")
        return cls(
            action=action,
            landed_url=str(d.get("landed_url", "") or ""),
            url=d.get("url", ""),
            field=d.get("field", ""),
            value=d.get("value", ""),
            selector=d.get("selector", ""),
            timeout=timeout,
            pos_x=float(x) if x is not None else None,
            pos_y=float(y) if y is not None else None,
            via_click=bool(d.get("via_click", False)),
        )


@dataclass
class ScanFlow:
    """
    A named, ordered sequence of steps executed before attacking a page.

    ``name``  — human-readable label shown in the dashboard and console
    ``steps`` — list of FlowStep objects executed in order
    """
    name: str
    steps: list[FlowStep] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"name": self.name, "steps": [s.to_dict() for s in self.steps]}

    @classmethod
    def from_dict(cls, d: dict) -> "ScanFlow":
        return cls(
            name=d.get("name", "Flow"),
            steps=[FlowStep.from_dict(s) for s in d.get("steps", [])],
        )

    @classmethod
    def list_from_dicts(cls, lst: list[dict]) -> list["ScanFlow"]:
        return [cls.from_dict(d) for d in (lst or [])]


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

class FlowRunner:
    """
    Executes ScanFlow instances sequentially using a BrowserManager.

    Usage::

        runner = FlowRunner(browser)
        ok = await runner.run(flow)
        # browser is now on the last page of the flow
    """

    def __init__(self, browser: "BrowserManager", *, scope_check=None, recorder=None, engine=None):
        self.browser = browser
        self._engine = engine
        self._recorder = recorder
        # navigate 後の実着地 URL を検証するコールバック（url->bool、in-scope なら True）。
        # browser.navigate は redirect を追従し最終応答で成功を返すため、静的な step-URL 検査だけ
        # では scope 外へ redirect した先で fill/click が走るのを防げない。
        self._scope_check = scope_check
        # Increment 3: token lifecycle manager が有効なときの Flow step トークン継承用
        self._flow_token_bindings: dict[str, str] = {}

    def _flow_token_manager_enabled(self) -> bool:
        if getattr(self._engine, "token_lifecycle_manager", False) is not True:
            return False
        from wscan.token_lifecycle import TokenCarrier, TokenTransport, build_token_capability_matrix
        return build_token_capability_matrix().is_supported(
            TokenCarrier.FORM_URLENCODED, TokenTransport.FLOW
        )

    def _record(self, index, total, outcome):
        if self._recorder is not None:
            try:
                return self._recorder(index, total, outcome)
            except Exception as exc:
                # Evidence failure must not replay state-changing steps or stop existing execution.
                from .browser_evidence import logger_for
                logger = logger_for(self.browser)
                if logger:
                    logger.probe_ledger.manifest.note_gap("flow_recorder_error:" + type(exc).__name__)

    def _assert_landing_in_scope(self) -> None:
        """直近の action 後の実着地 URL を scope 検証する（navigate/submit/click 共通）。

        submit/click も redirect や JS 遷移で scope 外/除外へ着地し得るため、静的 step 検査では
        検知できない runtime landing をここで弾き、その先で後続の fill/click を走らせない。
        """
        if self._scope_check is None:
            return
        landed = ""
        try:
            landed = self.browser.page.url or ""
        except Exception:
            landed = ""
        if landed and not self._scope_check(landed):
            raise FlowStepError(f"flow step landed on out-of-scope/excluded URL: {landed}")

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def run(self, flow: ScanFlow) -> bool:
        """
        Execute every step of *flow*.
        Returns True on success, False if any step raises an exception.
        """
        console.print(f"  [cyan][Flow][/cyan] {escape(flow.name)} ({len(flow.steps)} steps)")
        for i, step in enumerate(flow.steps, 1):
            try:
                from contextlib import nullcontext
                scope = self._record(i, len(flow.steps), "started")
                with scope if hasattr(scope, "__enter__") else nullcontext():
                    status = await self._execute(step, i, len(flow.steps))
                self._record(i, len(flow.steps), status or "no_match")
            except Exception as exc:
                outcome = "timeout" if type(exc).__name__ == "TimeoutError" else "unexecutable"
                if "out-of-scope/excluded" in str(exc):
                    outcome = "blocked"
                self._record(i, len(flow.steps), outcome)
                console.print(
                    f"  [yellow][Flow] Step {i}/{len(flow.steps)} "
                    f"({escape(str(step.action))}) failed: {escape(str(exc))}[/yellow]"
                )
                return False
        console.print(f"  [green][Flow] Completed:[/green] {escape(flow.name)}")
        return True

    # ------------------------------------------------------------------
    # Internal step dispatch
    # ------------------------------------------------------------------

    async def _execute(self, step: FlowStep, num: int, total: int) -> None:
        label = f"[Flow {num}/{total}]"

        # 直前の action が非同期遷移を起こし、その後の wait 中に scope 外/除外へ着地した状態で
        # fill/click/submit を実行しないよう、対話 step の**着手前**に現在 URL を再検証する
        # （click 直後だけの検査では遅延遷移＋wait を取りこぼす）。
        if step.action in ("fill", "click", "submit"):
            self._assert_landing_in_scope()

        if step.action == "navigate":
            from wscan import url_scope
            if step.via_click and url_scope.same_page(getattr(self.browser.page, "url", ""), step.url):
                # 直前 click が記録先へ既に遷移済みなので再ロードしない（二重ロード防止）。
                # 未到達（click が skip/非遷移）なら下で通常 navigate する（fallback）。
                # 照合には last navigate step の URL を使うので step 自体は残す。
                console.print(f"  [dim]{label} navigate (click 起因・skip) → {escape(step.url)}[/dim]")
                return
            console.print(f"  [dim]{label} navigate → {escape(step.url)}[/dim]")
            # navigate は 4xx/timeout で False を返す（例外は投げない）。破棄すると失敗した
            # 遷移を成功扱いし、前提未達のまま後続/攻撃へ進む。
            if not await self.browser.navigate(step.url):
                raise FlowStepError(f"navigate failed (non-OK response/timeout): {step.url}")
            self._assert_landing_in_scope()

        elif step.action == "fill":
            # Increment 3: token lifecycle manager が有効なとき、flow definition の
            # 古いトークン値がライブ DOM の新しい値で上書きされないように、
            # トークン欄がはじき出す前に live DOM から再抽出する。
            ident = step.selector or step.field
            live_token_ref = None
            # フィールド名がトークン欄の場合、live DOM からトークン値を再抽出
            try:
                if self._flow_token_manager_enabled():
                    from wscan.token_lifecycle import derive_token_ref_id, is_token_field_name
                    field_lower = str(ident).lower().replace("-", "_").replace(" ", "_")
                else:
                    field_lower = ""
                if field_lower and is_token_field_name(field_lower) and hasattr(self.browser, "page"):
                    # すでにページ上に同名のトークン入力が存在すれば、そちらの値を採用
                    dom_value = await self.browser.page.evaluate(
                        """(field) => {
                            // hidden/input フィールドからトークン値を探す
                            const elements = document.querySelectorAll(
                                'input:not([type=submit]):not([type=button]):not([type=reset]):not([type=image]):not([type=file]), input[type=hidden], textarea, select'
                            );
                            for (const el of elements) {
                                const name = (el.name || el.id || '').trim();
                                if (name && name.toLowerCase() === field.toLowerCase()) {
                                    return el.value || '';
                                }
                            }
                            return '';
                        }"""
                        , [field_lower]
                    )
                    if dom_value:
                        # ライブ DOM 値を _flow_token_bindings で記録（生値はログ/notesから除去）
                        ref_id = derive_token_ref_id(dom_value)
                        live_token_ref = ref_id
                        self._flow_token_bindings[field_lower] = ref_id
                        step.value = dom_value
            except Exception as exc:
                # page.evaluate 例外は flow 実行を止めない
                logger.debug("Flow token fill extraction failed (%s)", type(exc).__name__)

            filled = await self.browser.page.evaluate(
                """([sel, f, v]) => {
                    const find = (s) => { try { return document.querySelector(s); } catch (e) { return null; } };
                    // 独自要素（Web Components）の入力部品は、タグ名に - があり value を持つ。
                    const findCustom = (n) => {
                        try {
                            return [...document.querySelectorAll(`[name="${n}"],[id="${n}"]`)]
                                .find(e => e.localName.includes('-') && 'value' in e) || null;
                        } catch (e) { return null; }
                    };
                    const setNative = (el, prop, val) => {
                        let proto = Object.getPrototypeOf(el), desc = null;
                        while (proto && !(desc = Object.getOwnPropertyDescriptor(proto, prop))) {
                            proto = Object.getPrototypeOf(proto);
                        }
                        if (desc && desc.set) desc.set.call(el, val); else el[prop] = val;
                    };
                    let el = null;
                    if (sel) {
                        el = find(sel);
                        // 未エスケープの id セレクタ（`#user:name` 等）は querySelector が
                        // pseudo-class と誤解釈して throw/null になる。`#id` を属性セレクタで
                        // 再試行して既存の記録でも解決する。
                        if (!el && sel[0] === '#')
                            el = find('[id="' + sel.slice(1).replace(/"/g, '\\\\"') + '"]');
                    }
                    // 欄名だけの指定。画面は対象を 1 つの欄で受け、selector と field に同じ値を入れるので、
                    // selector として入力欄に当たらない時も欄名とみなす（meta や囲みの div に当てない）。
                    if (!sel || (sel === f && !(el && 'value' in el)))
                        el = find(`:is(input,textarea,select):is([name="${f}"],[id="${f}"])`) || findCustom(f);
                    if (!el) return {ok: false, ambiguous: false, sensitive: false};
                    // 独自要素は中身がパスワード欄か確かめられないので、値を表示しない。
                    const sensitive = (el.type === 'password' || el.localName.includes('-'));
                    // 旧記録は checkbox/radio も fill(value) で保存する。value は checked を符号化
                    // しない（未チェックでも value は "on"/value属性のまま）ため、明示的な真偽トークン
                    // だけを信頼し、それ以外は checked と仮定しつつ ambiguous を返して呼び出し側で
                    // 警告する（黙ってチェック状態を反転させない）。現行 record は
                    // checkbox/radio を click で記録するのでこの曖昧さは生じない。
                    let ambiguous = false;
                    if (el.type === 'checkbox' || el.type === 'radio') {
                        const low = String(v).toLowerCase();
                        const falsy = (v === '' || low === 'false' || low === 'off'
                                       || low === '0' || low === 'no' || low === 'unchecked');
                        const truthyExplicit = (low === 'true' || low === '1'
                                                || low === 'checked' || low === 'yes');
                        // React 等の controlled input は value tracker を持ち、el.checked/el.value の
                        // 直接代入だと onChange が「変化なし」と判断して state を更新しない。prototype の
                        // native setter 経由で設定してから event を送る。
                        setNative(el, 'checked', !falsy);
                        ambiguous = !falsy && !truthyExplicit;
                    } else {
                        setNative(el, 'value', v);
                    }
                    ['input', 'change', 'blur'].forEach(e =>
                        el.dispatchEvent(new Event(e, {bubbles: true}))
                    );
                    return {ok: true, ambiguous: ambiguous, sensitive: sensitive};
                }""",
                [step.selector, step.field, step.value],
            )
            # JS は {ok, ambiguous, sensitive} を返す。安全に取り出す（旧 bool 返しにも耐性）。
            ok = filled.get("ok") if isinstance(filled, dict) else bool(filled)
            ambiguous = filled.get("ambiguous") if isinstance(filled, dict) else False
            sensitive = filled.get("sensitive") if isinstance(filled, dict) else False
            if not ok:
                # 存在しない欄への fill を成功扱いにすると前提の欠落を見逃す。
                raise FlowStepError(f"fill target not found: {ident!r}")
            # 平文パスワードを console/CI ログへ出さない。recorder は input type を保存しないため、
            # replay 時に実要素の type=password（sensitive）で判定し、加えて secret 系識別子も伏せる
            # （selector 文字列だけの判定では type=password で id が中立な欄を漏らす）。
            masked = sensitive or any(
                p in ident.lower()
                for p in ("password", "passwd", "pass", "pwd", "secret")
            )
            if masked:
                display_val = "***"
            elif live_token_ref:
                display_val = live_token_ref
            elif self._flow_token_manager_enabled() and field_lower and is_token_field_name(field_lower):
                from wscan.token_lifecycle import derive_token_ref_id
                display_val = derive_token_ref_id(str(step.value))
            else:
                display_val = step.value
            # 記録値/selector に Rich markup（`[/admin]` 等）が含まれても MarkupError で fill 成功後に
            # 前提失敗扱いにならないよう escape する。
            console.print(f"  [dim]{label} fill \\[{escape(ident)}] = {escape(output_masks.clip(display_val, 40))}[/dim]")
            if ambiguous:
                # 旧記録の checkbox/radio は真の checked を値から復元できない。checked と仮定した
                # ことを明示し、現行 record（click 記録）での再取得を促す（黙って反転させない）。
                console.print(
                    f"  [yellow]{label} fill \\[{escape(ident)}]: 旧記録の checkbox/radio は値から "
                    f"checked 状態を復元できません（checked と仮定）。現行の record は click で "
                    f"記録するため再記録を推奨[/yellow]"
                )

        elif step.action == "submit":
            # Increment 3: token lifecycle manager が有効なとき、flow definition の
            # 古いトークン値がライブ DOM の新しい値で上書きされないように、
            # submit 直前に live DOM からトークンを再抽出する。
            console.print(f"  [dim]{label} submit[/dim]")
            # submit 直前に live DOM からトークン値を再抽出（トークン欄が存在する場合）
            try:
                if self._flow_token_manager_enabled() and hasattr(self.browser, "page"):
                    from wscan.token_lifecycle import derive_token_ref_id
                    # form 内のすべてのトークン入力を拾う
                    dom_tokens = await self.browser.page.evaluate(
                        """() => {
                            const result = {};
                            const inputs = document.querySelectorAll(
                                'input:not([type=submit]):not([type=button]):not([type=reset]):not([type=image]):not([type=file]), input[type=hidden], textarea, select'
                            );
                            for (const el of inputs) {
                                const name = (el.name || el.id || '').trim();
                                if (!name) continue;
                                const lower = name.toLowerCase();
                                // トークンフィールド名とみなされるものだけを収集
                                if (/csrf|token|nonce|__requestverificationtoken/.test(lower)) {
                                    result[lower] = (el.value || '').trim();
                                }
                            }
                            // metaタグからもトークンを拾う
                            const metas = document.querySelectorAll('meta');
                            for (const el of metas) {
                                const name = (el.name || el.property || '').trim().toLowerCase();
                                if (name.includes('csrf') || name.includes('token') || name.includes('nonce')) {
                                    const content = (el.content || '').trim();
                                    if (content) {
                                        const key = name.replace(/[-_]/g, '_');
                                        if (!result[key]) result[key] = content;
                                    }
                                }
                            }
                            return result;
                        }"""
                    )
                    # 記録（生値はログ/notesから除去するため derive_token_ref_id で参照IDのみ記録）
                    for name, value in dom_tokens.items():
                        ref_id = derive_token_ref_id(value)
                        self._flow_token_bindings[name] = ref_id
            except Exception as exc:
                # page.evaluate 例外は flow 実行を止めない
                logger.debug("Flow token submit extraction failed (%s)", type(exc).__name__)

            clicked = await self.browser.page.evaluate(
                """(sel) => {
                    // record が Enter 送信等で保存した form selector があればその form を送信する。
                    // requestSubmit は submit event を発火するので SPA の submit handler も動く。
                    if (sel) {
                        let form = null;
                        try { form = document.querySelector(sel); } catch (e) { form = null; }
                        if (form && form.tagName !== 'FORM') form = form.closest('form');
                        if (!form) return false;
                        if (form.requestSubmit) form.requestSubmit(); else form.submit();
                        return true;
                    }
                    // Prefer clicking the submit button (handles JS frameworks)
                    const btn = document.querySelector(
                        'button[type="submit"],input[type="submit"]'
                    ) || document.querySelector('[type="submit"]');
                    if (btn) { btn.click(); return true; }
                    const form = document.querySelector('form');
                    if (form) { form.submit(); return true; }
                    return false;
                }""",
                step.selector,
            )
            if not clicked:
                # 送信ボタン/フォームが無いのに成功扱いすると後続を誤って進める。
                raise FlowStepError("submit target not found (no submit button or form)")
            try:
                await self.browser.page.wait_for_load_state(
                    "domcontentloaded", timeout=15_000
                )
            except Exception:
                pass
            self._assert_landing_in_scope()

        elif step.action == "click":
            sel = step.selector or step.field
            console.print(f"  [dim]{label} click \\[{escape(sel)}][/dim]")
            # 座標依存要素（canvas・offsetX/offsetY を使う div 等）は記録した相対座標で click する。
            # 無記録なら要素中心（従来動作）。ceiling: 記録後に要素が大きく変形すると座標が外れ得る。
            click_kw = (
                {"position": {"x": step.pos_x, "y": step.pos_y}}
                if step.pos_x is not None and step.pos_y is not None
                else {}
            )
            try:
                await self.browser.page.click(sel, timeout=int(step.timeout * 1000), **click_kw)
            except Exception as exc:
                # 記録した操作要素（role=button/label/[onclick] 等のカスタム操作要素も含む）が
                # Playwright の actionability 検査を通らない場合（非表示の実体・overlay に隠れる・
                # 遷移で消えた等）は、file input skip-notify や非表示 label→input の方針とそろえ、
                # notify した上で当該ステップを skip する。前提操作が1つ抜けても flow 全体は落とさず
                # 後続手順とページ検査を継続する（vault）。
                from playwright.async_api import TimeoutError as PlaywrightTimeoutError
                if not isinstance(exc, PlaywrightTimeoutError):
                    # selector 構文不正、page/browser close、transport failure 等まで成功扱いすると、
                    # 必須の前提操作を欠いた状態で scan/checkpoint を進めてしまう。
                    raise FlowStepError(f"click failed for {sel!r}: {exc}") from exc
                if _click_was_dispatched(exc):
                    # click 自体は発火済みで、後続の遷移待ちが timeout しただけ。actionability skip
                    # ではないので握り潰さず、下の load-state / scope 検査へ進める。
                    console.print(f"  [yellow]{label} click 後の遷移待ち timeout（続行）[/yellow]")
                else:
                    try:
                        target_count = await self.browser.page.locator(sel).count()
                    except Exception as inspect_exc:
                        raise FlowStepError(f"click target inspection failed for {sel!r}: {inspect_exc}") from inspect_exc
                    if target_count == 0:
                        # 「存在するが overlay/非表示で actionability を満たさない」場合だけ skip 可。
                        # 対象自体の欠落は必須前提の欠落なので と同様に flow を失敗させる。
                        raise FlowStepError(f"click target not found: {sel!r}") from exc
                    console.print(
                        f"  [yellow]{label} click \\[{escape(sel)}] skip"
                        f"（クリック不能: {escape(str(exc))}）[/yellow]"
                    )
                    return "skipped"
            try:
                await self.browser.page.wait_for_load_state(
                    "domcontentloaded", timeout=10_000
                )
            except Exception:
                pass
            self._assert_landing_in_scope()

        elif step.action == "wait":
            console.print(f"  [dim]{label} wait {step.timeout}s[/dim]")
            await asyncio.sleep(step.timeout)
            # wait 中に遅延遷移で scope 外へ着地していないか検証する。
            self._assert_landing_in_scope()

        else:
            # 不明アクション（タイプミス等）を skip して flow を成功扱いにすると、前提未達のまま
            # 誤った状態で検査してしまう。失敗として扱い run() を False にする。
            raise FlowStepError(f"unknown flow action: {step.action!r}")
