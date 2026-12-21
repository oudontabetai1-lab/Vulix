"""Headless readability measurements using the isolated application harness."""
import json
from pathlib import Path

import pytest

from tests.ui_harness import UIHarness, require_browser, ui_harness


@pytest.mark.parametrize("width", [1440, 1280, 768, 720, 640, 384])
def test_readability_measurements(ui_harness: UIHarness, width, tmp_path):
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(width=width, height=1000)
    results = []
    try:
        for route in ["portal", "monitor", "findings", "crawl", "setup", "agent-skills", "settings", "history", "audit"]:
            page.goto(f"{ui_harness.server_url}/app#/{route}")
            page.wait_for_selector("main")
            if route == "setup":
                page.wait_for_selector("#setupSurface")
            page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
            result = page.evaluate("""() => ({
                overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
            })""")
            results.append(dict(route=route, width=width, **result))
            assert not result["overflow"], f"Horizontal overflow on route={route} at width={width}"
        (tmp_path / "readability.json").write_text(json.dumps(results, ensure_ascii=False))
    finally:
        page.close()


def test_setup_check_rows_and_keyboard(ui_harness: UIHarness, tmp_path):
    require_browser()
    page = ui_harness.new_page(width=1440, height=1000)
    measurements = []
    try:
        for language in ["ja", "en"]:
            page.add_init_script(f"document.addEventListener('DOMContentLoaded', () => document.documentElement.lang = '{language}')")
            page.goto(f"{ui_harness.server_url}/app#/setup")
            page.wait_for_selector("#setupSurface")
            page.wait_for_selector('.setup-check-item', state='attached')
            for mode in ["normal", "agent", "hybrid", "exploration"]:
                target_mode = mode if mode != "exploration" else "agent"
                page.locator(f'.setup-mode-btn[data-mode="{target_mode}"]').click()
                page.wait_for_function(
                    "(m) => document.querySelector(`.setup-mode-btn[data-mode=\"${m}\"]`)?.getAttribute('aria-checked') === 'true'",
                    arg=target_mode,
                )
                if mode == "exploration":
                    page.locator('#field_toggles_exploration_only_profile').evaluate("e => {e.checked=true;e.dispatchEvent(new Event('change',{bubbles:true}));}")
                page.evaluate("""() => {
                    document.querySelectorAll('details').forEach(e => e.open = true);
                    const list = document.querySelector('.setup-check-item');
                    const panel = list && list.closest('[role=tabpanel]');
                    if(panel) document.querySelector(`[aria-controls="${panel.id}"]`).click();
                    document.querySelectorAll('.setup-check-name').forEach(e => e.textContent = document.documentElement.lang === 'en' ? 'Extended authorization and access control verification' : '認証とアクセス制御の詳細な検査項目');
                }""")
                for width in [1440, 1280, 768, 640, 384]:
                    page.set_viewport_size(dict(width=width, height=1000))
                    page.evaluate("""() => {
                        document.querySelectorAll('.setup-check-name').forEach(e => e.textContent = document.documentElement.lang === 'en' ? 'Extended authorization and access control verification' : '認証とアクセス制御の詳細な検査項目');
                        document.querySelectorAll('input').forEach(e => {if(e.id === 'cfgInputUrl') e.value='https://example.test/'+'segment/'.repeat(100); if(e.id.toLowerCase().includes('model')) e.value='synthetic-model-'.repeat(50);});
                    }""")
                    rows = page.evaluate("""() => [...document.querySelectorAll('.setup-check-item')].filter(e => e.getClientRects().length).map(row => {
                        const parts = [...row.querySelectorAll('input,.setup-check-name,.setup-check-info,[class*=badge],[class*=chip]')];
                        const rects = parts.map(e => {const r=e.getBoundingClientRect();return {x:r.x,y:r.y,width:r.width,height:r.height};});
                        const overlaps=[];
                        for(let i=0;i<rects.length;i++) for(let j=i+1;j<rects.length;j++) {const a=rects[i],b=rects[j];if(Math.min(a.x+a.width,b.x+b.width)-Math.max(a.x,b.x)>1 && Math.min(a.y+a.height,b.y+b.height)-Math.max(a.y,b.y)>1) overlaps.push([i,j]);}
                        const name=row.querySelector('.setup-check-name');
                        return {rects,overlaps,clipped:parts.filter(e=>e.scrollWidth>e.clientWidth+1).length,nameWidth:name.getBoundingClientRect().width,lines:Math.round(name.getBoundingClientRect().height/parseFloat(getComputedStyle(name).lineHeight))};
                    })""")
                    measurements.append(dict(language=language, mode=mode, width=width, rows=rows))
        (tmp_path / 'setup-measurements.json').write_text(json.dumps(measurements, ensure_ascii=False))
        print(json.dumps(measurements, ensure_ascii=False))
        assert all(m['rows'] for m in measurements), 'A matrix case has no visible check rows'
        assert all(not r['overlaps'] and not r['clipped'] and r['nameWidth'] >= 80 and 1 <= r['lines'] <= 8 for m in measurements for r in m['rows'])
        page.locator('.setup-mode-btn[data-mode="normal"]').click()
        page.wait_for_function(
            "() => document.querySelector('.setup-mode-btn[data-mode=\"normal\"]')?.getAttribute('aria-checked') === 'true'"
        )
        row = page.locator('.setup-check-item').filter(has=page.locator('input:enabled')).first
        checkbox = row.locator('input')
        checkbox.focus()
        before = checkbox.is_checked()
        page.keyboard.press('Shift+Tab')
        page.keyboard.press('Tab')
        assert checkbox.evaluate('(e) => e === document.activeElement')
        page.keyboard.press('Space')
        assert checkbox.is_checked() != before
        page.keyboard.press('Tab')
        info = row.locator('.setup-check-info')
        assert info.evaluate('(e) => e === document.activeElement')
        page.keyboard.press('Enter')
        page.wait_for_selector('.setup-check-popover', state='visible')
        page.keyboard.press('Escape')
        page.wait_for_selector('.setup-check-popover', state='hidden')
    finally:
        page.close()


def test_setup_llm_form_layout(ui_harness: UIHarness, tmp_path):
    require_browser()
    page = ui_harness.new_page(width=1440, height=1000)
    results = []
    try:
        for language in ['ja', 'en']:
            page.add_init_script(f"document.addEventListener('DOMContentLoaded', () => document.documentElement.lang = '{language}')")
            page.goto(f'{ui_harness.server_url}/app#/setup')
            page.wait_for_selector('#cfgLlm', state='attached')
            page.evaluate("""() => {
                const panel=document.querySelector('#cfgLlm').closest('[role=tabpanel]');
                document.querySelector(`[aria-controls="${panel.id}"]`).click();
                document.querySelectorAll('details').forEach(e=>e.open=true);
            }""")
            for provider in ['ollama','claude','openai','openai_compatible','gemini','none']:
                page.locator('#cfgLlm').select_option(provider)
                for width in [1440,1280,768,640,384]:
                    page.set_viewport_size(dict(width=width,height=1000))
                    result = page.evaluate("""() => {
                        const panel=document.querySelector('#cfgLlm').closest('[role=tabpanel]');
                        const panelBox=panel.getBoundingClientRect();
                        const panelStyle=getComputedStyle(panel);
                        const panelRect={
                            x: panelBox.x + parseFloat(panelStyle.borderLeftWidth || 0) + parseFloat(panelStyle.paddingLeft || 0),
                            right: panelBox.right - parseFloat(panelStyle.borderRightWidth || 0) - parseFloat(panelStyle.paddingRight || 0),
                        };
                        const controls=[...panel.querySelectorAll('input,select')].filter(e=>e.getClientRects().length);
                        controls.forEach(e=>{if(e.tagName==='INPUT' && e.type!=='checkbox') e.value=e.id.includes('Url') ? 'https://example.test/'+'segment/'.repeat(40) : 'synthetic-model-'.repeat(6);});
                        const rect=e=>{const r=e.getBoundingClientRect();return {x:r.x,y:r.y,width:r.width,height:r.height,right:r.right,bottom:r.bottom};};
                        return {overflow:document.documentElement.scrollWidth>document.documentElement.clientWidth,panelRect,fields:controls.map(e=>{
                            const label=document.querySelector(`label[for="${e.id}"]`);
                            const a=rect(e),b=label?rect(label):null;
                            // Compare control bounds to the tabpanel content box and viewport instead of clientWidth vs offsetWidth (Chromium 159 以降 excludes horizontal padding from input.clientWidth).
                            const inputClipped=a.width<=0 || a.height<=0 || a.right>panelRect.right+1 || a.x<panelRect.x-1 || a.right>window.innerWidth+1;
                            const labelClipped=Boolean(label && label.scrollWidth>label.clientWidth+1);
                            return {id:e.id,input:a,label:b,overlap:Boolean(b && Math.min(a.right,b.right)>Math.max(a.x,b.x)+1 && Math.min(a.bottom,b.bottom)>Math.max(a.y,b.y)+1),inputClipped,labelClipped,clipped:inputClipped || labelClipped};
                        })};
                    }""")
                    results.append(dict(language=language,provider=provider,width=width,**result))
        (tmp_path/'llm-measurements.json').write_text(json.dumps(results))
        print(json.dumps(results))
        assert all(r['fields'] and not r['overflow'] for r in results)
        failing = [
            {
                'language': r['language'],
                'provider': r['provider'],
                'width': r['width'],
                'id': f['id'],
                'overlap': f['overlap'],
                'inputClipped': f['inputClipped'],
                'labelClipped': f['labelClipped'],
                'input_x': f['input']['x'],
                'input_right': f['input']['right'],
                'panelRect_x': r['panelRect']['x'],
                'panelRect_right': r['panelRect']['right'],
            }
            for r in results
            for f in r['fields']
            if f['overlap'] or f['clipped']
        ]
        assert not failing, f"LLM form layout overlap/clipping failures: {failing[:10]}"
        controls=page.locator('#cfgLlm').evaluate("""e => [...e.closest('[role=tabpanel]').querySelectorAll('input,select')].filter(e=>e.getClientRects().length && !e.disabled).map(e=>e.id)""")
        for first,second in zip(controls,controls[1:]):
            a=page.locator(f'#{first}').bounding_box()
            b=page.locator(f'#{second}').bounding_box()
            assert b['y'] >= a['y'] - 1
            if abs(a['y']-b['y']) < 1:
                assert b['x'] >= a['x']
            page.locator(f'#{first}').focus()
            for _ in range(20):
                page.keyboard.press('Tab')
                if page.locator(f'#{second}').evaluate('e=>e===document.activeElement'):
                    break
            else:
                pytest.fail(f'Cannot reach {second} after {first}')
        page.set_viewport_size(dict(width=1440,height=1000))
        page.evaluate('() => {localStorage.clear();sessionStorage.clear();}')
        page.goto(f'{ui_harness.server_url}/app#/setup')
        page.wait_for_selector('.setup-check-item',state='attached')
        page.locator('.setup-tab').first.click()
        page.evaluate('''() => {window.scrollTo(0,0);document.querySelectorAll("details").forEach(e=>e.open=false);document.querySelectorAll(".setup-check-popover").forEach(e=>e.remove());const w=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);while(w.nextNode()) w.currentNode.textContent=w.currentNode.textContent.replaceAll("admin.internal.local","example.test");}''')
        ui_harness.save_doc_image(page,'app-setup')
    finally:
        page.close()
