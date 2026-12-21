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
            page.wait_for_timeout(300)
            result = page.evaluate("""() => {
                const visible = e => e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden';
                const clipped = [...document.querySelectorAll('label, button, .setup-check-name')].filter(visible).filter(e => e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).textOverflow !== 'ellipsis').map(e => ({text:e.textContent.trim(),class:e.className}));
                return {overflow:document.documentElement.scrollWidth > document.documentElement.clientWidth, clipped};
            }""")
            results.append(dict(route=route, width=width, **result))
        (tmp_path / "readability.json").write_text(json.dumps(results, ensure_ascii=False))
        print(json.dumps(results, ensure_ascii=False))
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
                page.locator(f'.setup-mode-btn[data-mode="{mode if mode != "exploration" else "agent"}"]').click()
                page.wait_for_timeout(100)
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
        page.wait_for_timeout(100)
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
