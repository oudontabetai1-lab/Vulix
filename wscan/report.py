"""
WScan Report Generator
Generates a self-contained HTML security assessment report.
"""
import datetime
import json
import os
import re
from pathlib import Path
from typing import Optional, TYPE_CHECKING

from . import output_masks, url_scope
from .i18n import DEFAULT_LANG, normalize_lang, observability_caveat, translator
from .check_catalog import get_check_description, get_check_references
from .scanners.base import Finding

if TYPE_CHECKING:
    from .attack_planner import PageAttackPlan

TEMPLATES_DIR = Path(__file__).parent.parent / "templates"

# Plain JS for the offline report's screen-transition map (compact / shots / explorer
# modes). Kept as a normal string (single braces) so it can sit inside an f-string
# without brace-escaping. Reads the global `RPT_SM_NODES` injected before it.
# 文言は `@@key@@` を `_render_sitemap_js` が言語別に置換する（ja は旧出力とバイト不変）。
_RPT_SITEMAP_JS = r"""
(function() {
  var NS = 'http://www.w3.org/2000/svg';
  var svg = document.getElementById('rpt-sm-svg');
  var explorer = document.getElementById('rpt-sm-explorer');
  var wrap = document.getElementById('rpt-sm-wrap');
  var pop = document.getElementById('rpt-sm-pop');
  var tip = document.getElementById('rpt-sm-tip');
  if (!svg || !wrap) return;

  var all = {}, children = {}, desc = {};
  RPT_SM_NODES.forEach(function(n) { all[n.url] = n; });
  Object.keys(all).forEach(function(u) {
    var p = all[u].parent;
    if (p && all[p]) (children[p] = children[p] || []).push(u);
  });
  function count(u) { if (desc[u] != null) return desc[u]; var c = 0; (children[u] || []).forEach(function(k){ c += 1 + count(k); }); desc[u] = c; return c; }
  Object.keys(all).forEach(count);

  var st = { mode: 'compact', collapsed: {}, search: '', view: { scale: 1, tx: 0, ty: 0 }, selected: null, autoCollapsed: false };
  if (Object.keys(all).length > 12) {
    Object.keys(all).forEach(function(u) { if ((children[u] || []).length >= 6) st.collapsed[u] = true; });
  }

  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]; }); }
  function color(n) { if (n.status === 'vuln') return '#f85149'; if (n.status === 'scanning') return '#f0883e'; if (n.status === 'done') return '#388bfd'; return '#3a3f4a'; }
  function short(url) { try { var p = new URL(url).pathname || '/'; return p.length > 22 ? '…' + p.slice(-20) : p; } catch(e) { return (url || '').slice(-20); } }
  function norm(via) {
    if (!via || !via.rect || !via.viewport || !via.viewport.w || !via.viewport.h) return null;
    var r = via.rect, v = via.viewport;
    // クランプ前の端点。スクショ範囲外（下方向にスクロールした要素等）だと 0..1 を外れる。
    var x1 = r.x/v.w, y1 = r.y/v.h, x2 = (r.x+r.w)/v.w, y2 = (r.y+r.h)/v.h;
    var offscreen = x1 < 0 || y1 < 0 || x2 > 1 || y2 > 1;
    var cl = function(x){ return Math.max(0, Math.min(1, x)); };
    var cx1 = cl(x1), cy1 = cl(y1), cx2 = cl(x2), cy2 = cl(y2), MIN = 0.05;
    // クランプで潰れる軸は最も近い端に最小サイズで固定し、範囲外でも赤い囲みが必ず見えるようにする。
    if (cx2 - cx1 < MIN) { if (x2 <= 0) { cx1 = 0; cx2 = MIN; } else if (x1 >= 1) { cx2 = 1; cx1 = 1 - MIN; } else { var xc = cl((cx1+cx2)/2); cx1 = Math.max(0, Math.min(1-MIN, xc-MIN/2)); cx2 = cx1+MIN; } }
    if (cy2 - cy1 < MIN) { if (y2 <= 0) { cy1 = 0; cy2 = MIN; } else if (y1 >= 1) { cy2 = 1; cy1 = 1 - MIN; } else { var yc = cl((cy1+cy2)/2); cy1 = Math.max(0, Math.min(1-MIN, yc-MIN/2)); cy2 = cy1+MIN; } }
    return { x: cx1, y: cy1, w: cx2 - cx1, h: cy2 - cy1, offscreen: offscreen };
  }
  function mk(tag, a) { var e = document.createElementNS(NS, tag); if (a) for (var k in a) e.setAttribute(k, a[k]); return e; }
  function hashId(s) { var h = 0; for (var i = 0; i < s.length; i++) { h = (h << 5) - h + s.charCodeAt(i); h |= 0; } return Math.abs(h); }

  function model() {
    var q = (st.search || '').trim().toLowerCase();
    var matches = function(u) { return !q || u.toLowerCase().indexOf(q) >= 0 || ((all[u].via && all[u].via.text) || '').toLowerCase().indexOf(q) >= 0; };
    var hidden = function(u) { var p = all[u].parent; while (p && all[p]) { if (st.collapsed[p]) return true; p = all[p].parent; } return false; };
    var ids = Object.keys(all), vis;
    if (q) {
      var show = {}; ids.forEach(function(u){ if (matches(u)) { show[u] = 1; var p = all[u].parent; while (p && all[p]) { show[p] = 1; p = all[p].parent; } } });
      vis = ids.filter(function(u){ return show[u]; });
    } else { vis = ids.filter(function(u){ return !hidden(u); }); }
    return vis.map(function(u){ return all[u]; });
  }

  function arrowDefs() { return '<defs><marker id="rpt-arr" viewBox="0 -5 10 10" refX="9" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,-5L10,0L0,5" fill="#4a5568"/></marker></defs>'; }
  function applyView() { var g = document.getElementById('rpt-sm-vp'); if (g) g.setAttribute('transform', 'translate(' + st.view.tx + ',' + st.view.ty + ') scale(' + st.view.scale + ')'); }

  function edgeLabel(vp, txt, lx, ly) {
    if (!txt) return;
    var tw = Math.min(txt.length, 14) * 7 + 12;
    vp.appendChild(mk('rect', { x: lx - tw/2, y: ly - 8, width: tw, height: 16, rx: 4, fill: '#0d1117', stroke: '#21262d' }));
    var t = mk('text', { x: lx, y: ly + 3, 'text-anchor': 'middle', 'font-size': '10px', fill: '#c9d1d9' });
    t.textContent = txt.length > 14 ? txt.slice(0, 13) + '…' : txt; vp.appendChild(t);
  }

  function renderCompact(vis) {
    svg.innerHTML = arrowDefs();
    var vp = mk('g', { id: 'rpt-sm-vp' }); svg.appendChild(vp);
    var W = 220, RH = 60, BW = 156, BH = 38, byId = {};
    vis.forEach(function(n){ byId[n.url] = n; });
    var byDepth = {}; vis.forEach(function(n){ (byDepth[n.depth||0] = byDepth[n.depth||0] || []).push(n); });
    Object.keys(byDepth).map(Number).sort(function(a,b){return a-b;}).forEach(function(d){
      byDepth[d].sort(function(a,b){return a.url.localeCompare(b.url);}).forEach(function(n,i){ n._x = 40 + d*W; n._y = 40 + i*RH; });
    });
    vis.forEach(function(n){
      var p = n.parent && byId[n.parent]; if (!p) return;
      var x1 = p._x + BW, y1 = p._y + BH/2, x2 = n._x, y2 = n._y + BH/2, mx = (x1+x2)/2;
      vp.appendChild(mk('path', { d: 'M'+x1+','+y1+' C'+mx+','+y1+' '+mx+','+y2+' '+x2+','+y2, fill: 'none', stroke: '#4a5568', 'stroke-width': 1.5, 'marker-end': 'url(#rpt-arr)' }));
      vp.appendChild(mk('circle', { cx: x1, cy: y1, r: 3.2, fill: '#f85149', stroke: '#fff', 'stroke-width': 1 }));
      edgeLabel(vp, (n.via && n.via.text) || '', mx, (y1+y2)/2);
    });
    vis.forEach(function(n){
      var hasKids = (children[n.url] || []).length > 0;
      var g = mk('g', { transform: 'translate(' + n._x + ',' + n._y + ')' }); g.style.cursor = 'pointer';
      g.appendChild(mk('rect', { width: BW, height: BH, rx: 8, fill: '#11151b', stroke: color(n), 'stroke-width': 2 }));
      var tx = 12;
      if (hasKids) {
        var car = mk('text', { x: 10, y: BH/2 + 4, 'font-size': '10px', fill: '#8b949e' });
        car.textContent = st.collapsed[n.url] ? '▶' : '▼'; car.style.cursor = 'pointer';
        car.addEventListener('click', function(ev){ ev.stopPropagation(); st.collapsed[n.url] = !st.collapsed[n.url]; render(); });
        g.appendChild(car); tx = 24;
      }
      g.appendChild(mk('circle', { cx: tx + 4, cy: BH/2, r: 4.5, fill: color(n) }));
      var title = mk('text', { x: tx + 14, y: BH/2 - 2, 'font-size': '10.5px', fill: '#e6edf3' }); title.textContent = short(n.url); g.appendChild(title);
      var sub = mk('text', { x: tx + 14, y: BH/2 + 11, 'font-size': '9px', fill: '#8b949e' });
      sub.textContent = (st.collapsed[n.url] && desc[n.url]) ? (desc[n.url] + '@@pages@@') : ((n.forms||0) + 'f / ' + (n.inputs||0) + 'i');
      g.appendChild(sub);
      g.addEventListener('click', function(ev){ showPop(ev, n); });
      g.addEventListener('mousemove', function(ev){ showTip(ev, n); });
      g.addEventListener('mouseleave', hideTip);
      vp.appendChild(g);
    });
    applyView();
  }

  function renderShots(vis) {
    svg.innerHTML = arrowDefs();
    var vp = mk('g', { id: 'rpt-sm-vp' }); svg.appendChild(vp);
    var W = 290, RH = 168, CW = 210, CH = 132, IMGH = 96, byId = {};
    vis.forEach(function(n){ byId[n.url] = n; });
    var byDepth = {}; vis.forEach(function(n){ (byDepth[n.depth||0] = byDepth[n.depth||0] || []).push(n); });
    Object.keys(byDepth).map(Number).sort(function(a,b){return a-b;}).forEach(function(d){
      byDepth[d].sort(function(a,b){return a.url.localeCompare(b.url);}).forEach(function(n,i){ n._x = 30 + d*W; n._y = 30 + i*RH; });
    });
    vis.forEach(function(n){
      var p = n.parent && byId[n.parent]; if (!p) return;
      var x1 = p._x + CW, y1 = p._y + CH/2, x2 = n._x, y2 = n._y + CH/2, mx = (x1+x2)/2;
      vp.appendChild(mk('path', { d: 'M'+x1+','+y1+' C'+mx+','+y1+' '+mx+','+y2+' '+x2+','+y2, fill: 'none', stroke: '#4a5568', 'stroke-width': 1.5, 'marker-end': 'url(#rpt-arr)' }));
      edgeLabel(vp, (n.via && n.via.text) || '', mx, (y1+y2)/2);
    });
    vis.forEach(function(n){
      var g = mk('g', { transform: 'translate(' + n._x + ',' + n._y + ')' }); g.style.cursor = 'pointer';
      g.appendChild(mk('rect', { width: CW, height: CH, rx: 8, fill: '#11151b', stroke: color(n), 'stroke-width': 2 }));
      var clip = 'rptclip-' + hashId(n.url);
      var defs = mk('defs'); defs.innerHTML = '<clipPath id="' + clip + '"><rect x="6" y="6" width="' + (CW-12) + '" height="' + IMGH + '" rx="4"/></clipPath>'; g.appendChild(defs);
      if (n.shot) {
        // 'none' fills the box exactly so the click-rect overlays stay aligned.
        var img = mk('image', { x: 6, y: 6, width: CW-12, height: IMGH, preserveAspectRatio: 'none', 'clip-path': 'url(#' + clip + ')' });
        img.setAttributeNS('http://www.w3.org/1999/xlink', 'href', 'data:image/jpeg;base64,' + n.shot);
        img.setAttribute('href', 'data:image/jpeg;base64,' + n.shot);
        g.appendChild(img);
      } else {
        g.appendChild(mk('rect', { x: 6, y: 6, width: CW-12, height: IMGH, rx: 4, fill: '#0e1420' }));
        [22,32,42].forEach(function(yy,i){ g.appendChild(mk('rect', { x: 12, y: yy, width: (CW-24)*(i%2?0.6:0.85), height: 4, rx: 2, fill: '#2a3344' })); });
      }
      (children[n.url] || []).forEach(function(ku){
        var k = byId[ku]; if (!k) return; var nr = norm(k.via); if (!nr) return;
        g.appendChild(mk('rect', { x: 6 + (CW-12)*nr.x, y: 6 + IMGH*nr.y, width: Math.max(8, (CW-12)*nr.w), height: Math.max(7, IMGH*nr.h), rx: 3, fill: 'rgba(248,81,73,.18)', stroke: '#f85149', 'stroke-width': 1.5, 'stroke-dasharray': nr.offscreen ? '3 2' : 'none' }));
      });
      var title = mk('text', { x: 8, y: CH-11, 'font-size': '10.5px', fill: '#e6edf3' }); title.textContent = short(n.url); g.appendChild(title);
      var sub = mk('text', { x: 8, y: CH-2, 'font-size': '9px', fill: '#8b949e' }); sub.textContent = (n.forms||0)+'f / '+(n.inputs||0)+'i / '+(n.params||0)+'p'; g.appendChild(sub);
      g.appendChild(mk('circle', { cx: CW-12, cy: CH-9, r: 5, fill: color(n) }));
      g.addEventListener('click', function(ev){ showPop(ev, n); });
      g.addEventListener('mousemove', function(ev){ showTip(ev, n); });
      g.addEventListener('mouseleave', hideTip);
      vp.appendChild(g);
    });
    applyView();
  }

  function detailHtml(n) {
    var p = n.parent && all[n.parent], nr = norm(n.via), shot = (p && p.shot) || n.shot;
    var h = '<h4 style="margin:0 0 10px;color:#58a6ff;font-size:.86rem">' + (n.via ? ('@@click_path@@' + esc(short(p ? p.url : '')) + ' → ' + esc(short(n.url))) : (esc(n.url) + '@@origin@@')) + '</h4>';
    if (shot) {
      h += '<div style="position:relative;border:1px solid #30363d;border-radius:8px;overflow:hidden;max-width:560px"><img style="display:block;width:100%" src="data:image/jpeg;base64,' + shot + '">';
      if (nr && p && p.shot) h += '<div title="' + (nr.offscreen ? '@@click_offscreen@@' : '@@click_spot@@') + '" style="position:absolute;border:2px ' + (nr.offscreen ? 'dashed' : 'solid') + ' #f85149;border-radius:4px;box-shadow:0 0 0 3px rgba(248,81,73,.25);left:' + (nr.x*100) + '%;top:' + (nr.y*100) + '%;width:' + (nr.w*100) + '%;height:' + (nr.h*100) + '%"></div>';
      h += '</div>';
    }
    h += '<div style="margin-top:12px;font-size:.78rem;color:#8b949e;line-height:1.8">';
    if (n.via) h += '@@clicked_element@@<b style="color:#e6edf3">「' + esc(n.via.text || '@@no_text@@') + '」</b><br>@@selector@@<code style="color:#79c0ff">' + esc(n.via.selector || '-') + '</code><br>';
    h += '@@url@@<code style="color:#79c0ff">' + esc(n.url) + '</code><br>@@status@@<b style="color:#e6edf3">' + n.status + '</b> ／ ' + (n.forms||0) + ' forms / ' + (n.inputs||0) + ' inputs / ' + (n.params||0) + ' params';
    if (n.findings > 0) h += '<br><span style="color:#f85149">' + n.findings + ' finding' + (n.findings>1?'s':'') + '</span>';
    h += '<br><a href="' + esc(n.url) + '" target="_blank" style="color:#58a6ff">@@open_this_page@@</a></div>';
    return h;
  }

  function renderExplorer() {
    hideTip(); hidePop();
    if (!st.selected || !all[st.selected]) {
      var fv = Object.keys(all).filter(function(u){ return all[u].status === 'vuln'; })[0];
      st.selected = fv || Object.keys(all)[0] || null;
    }
    var roots = Object.keys(all).filter(function(u){ return !all[u].parent || !all[all[u].parent]; });
    // URLs go into HTML-escaped data attributes (never a JS-string handler) and are
    // dispatched via one delegated listener, so untrusted URLs cannot inject script.
    function row(u, ind) {
      var n = all[u], kids = children[u] || [], c = color(n);
      var caret = kids.length ? '<span class="rsm-caret" data-act="toggle" data-u="' + esc(u) + '">' + (st.collapsed[u] ? '▶' : '▼') + '</span>' : '<span class="rsm-caret"></span>';
      var label = short(u).replace(/^…?\/?/, '') || '/';
      var html = '<div class="rsm-trow ' + (u === st.selected ? 'sel' : '') + '" style="padding-left:' + (ind*14+4) + 'px" data-act="sel" data-u="' + esc(u) + '">' + caret + '<span class="sm-dot" style="width:8px;height:8px;border-radius:50%;display:inline-block;background:' + c + '"></span><span>' + esc(label) + '</span>' + (kids.length ? '<span class="rsm-cnt">' + desc[u] + '</span>' : '') + '</div>';
      if (!st.collapsed[u]) kids.sort(function(a,b){return a.localeCompare(b);}).forEach(function(k){ html += row(k, ind+1); });
      return html;
    }
    var treeHtml = '<div style="width:280px;flex-shrink:0;overflow:auto;background:rgba(13,17,23,.7);border:1px solid #21262d;border-radius:8px;padding:6px">' + (roots.map(function(r){ return row(r, 0); }).join('') || '') + '</div>';
    var n = all[st.selected];
    var detail = '<div style="flex:1;overflow:auto;background:rgba(13,17,23,.7);border:1px solid #21262d;border-radius:8px;padding:14px">' + (n ? detailHtml(n) : '') + '</div>';
    explorer.innerHTML = treeHtml + detail;
    explorer.onclick = function(ev) {
      var t = ev.target.closest('[data-act]'); if (!t) return;
      var u = t.getAttribute('data-u'); if (u == null) return;
      if (t.getAttribute('data-act') === 'toggle') { ev.stopPropagation(); st.collapsed[u] = !st.collapsed[u]; }
      else { st.selected = u; }
      render();
    };
  }

  function render() {
    var mode = st.mode;
    svg.style.display = (mode === 'explorer') ? 'none' : '';
    explorer.style.display = (mode === 'explorer') ? 'flex' : 'none';
    var vis = model();
    if (mode === 'explorer') { renderExplorer(); return; }
    if (mode === 'shots') renderShots(vis); else renderCompact(vis);
  }

  function showTip(ev, n) {
    var rect = wrap.getBoundingClientRect();
    tip.innerHTML = '<strong>Depth ' + n.depth + '</strong><br>' + esc(n.url) + '<br><span style="color:#8b949e">' + (n.forms||0) + ' forms / ' + (n.inputs||0) + ' inputs</span>' + (n.findings>0 ? '<br><span style="color:#f85149">' + n.findings + ' findings</span>' : '');
    tip.style.display = 'block';
    var x = ev.clientX - rect.left + 12, y = ev.clientY - rect.top + 12;
    if (x + 340 > rect.width) x = rect.width - 340;
    tip.style.left = x + 'px'; tip.style.top = y + 'px';
  }
  function hideTip() { tip.style.display = 'none'; }

  function showPop(ev, n) {
    var p = n.parent && all[n.parent], nr = norm(n.via), shot = (p && p.shot) || n.shot;
    // 閉じるボタン（一度開くと閉じられない問題の対策）。背景クリック / Esc でも閉じる。
    var h = '<span onclick="rptSmClosePop()" title="@@close@@" style="position:absolute;top:6px;right:8px;width:20px;height:20px;line-height:18px;text-align:center;border:1px solid #30363d;border-radius:5px;background:#161b22;color:#8b949e;cursor:pointer">×</span>';
    h += '<h4 style="margin:0 20px 6px 0;color:#58a6ff;font-size:.78rem">' + (n.via ? ('@@click_path@@' + esc(short(p ? p.url : '')) + ' → ' + esc(short(n.url))) : (esc(short(n.url)) + '@@origin@@')) + '</h4>';
    if (shot) {
      h += '<div style="position:relative;border:1px solid #30363d;border-radius:8px;overflow:hidden"><img style="display:block;width:100%" src="data:image/jpeg;base64,' + shot + '">';
      if (nr && p && p.shot) h += '<div title="' + (nr.offscreen ? '@@click_offscreen@@' : '@@click_spot@@') + '" style="position:absolute;border:2px ' + (nr.offscreen ? 'dashed' : 'solid') + ' #f85149;border-radius:4px;box-shadow:0 0 0 3px rgba(248,81,73,.25);left:' + (nr.x*100) + '%;top:' + (nr.y*100) + '%;width:' + (nr.w*100) + '%;height:' + (nr.h*100) + '%"></div>';
      h += '</div>';
    }
    h += '<div style="margin-top:8px;font-size:.74rem;color:#8b949e;line-height:1.7">';
    if (n.via) h += '@@clicked_element@@<b style="color:#e6edf3">「' + esc(n.via.text || '@@no_text@@') + '」</b><br>@@selector@@<code style="color:#79c0ff">' + esc(n.via.selector || '-') + '</code><br>';
    h += '<a href="' + esc(n.url) + '" target="_blank" style="color:#58a6ff">@@open_page@@</a></div>';
    pop.innerHTML = h; pop.style.display = 'block';
    var rect = wrap.getBoundingClientRect();
    var x = ev.clientX - rect.left + 14, y = ev.clientY - rect.top + 8;
    if (x + 350 > rect.width) x = rect.width - 350;
    if (y + 250 > rect.height) y = Math.max(8, rect.height - 250);
    pop.style.left = x + 'px'; pop.style.top = y + 'px';
  }
  function hidePop() { pop.style.display = 'none'; }

  // Global handlers (toolbar)
  window.rptSmMode = function(m) { st.mode = m; ['compact','shots','explorer'].forEach(function(k){ var b = document.getElementById('rpt-sm-m-' + k); if (b) b.classList.toggle('active', k === m); }); hidePop(); render(); };
  window.rptSmSearch = function(v) { st.search = v || ''; hidePop(); render(); };
  window.rptSmExpand = function(open) { Object.keys(all).forEach(function(u){ st.collapsed[u] = !open; }); render(); };
  window.rptSmZoom = function(f) { st.view.scale = Math.max(0.2, Math.min(4, st.view.scale * f)); applyView(); };
  window.rptSmReset = function() { st.view = { scale: 1, tx: 0, ty: 0 }; applyView(); };
  window.rptSmClosePop = function() { hidePop(); };
  // Esc でも遷移元ポップオーバーを閉じられるようにする。
  document.addEventListener('keydown', function(ev) { if (ev.key === 'Escape') hidePop(); });

  // Pan & zoom
  var drag = false, lx = 0, ly = 0;
  wrap.addEventListener('mousedown', function(ev) {
    if (st.mode === 'explorer') return;
    if (ev.target.closest('#rpt-sm-pop')) return;
    // ノード以外（背景）をクリックしたら遷移元ポップオーバーを閉じる。
    var onNode = ev.target.closest('g[transform]') && ev.target.tagName !== 'svg';
    if (!onNode) hidePop();
    drag = true; lx = ev.clientX; ly = ev.clientY;
  });
  window.addEventListener('mousemove', function(ev) { if (!drag) return; st.view.tx += ev.clientX - lx; st.view.ty += ev.clientY - ly; lx = ev.clientX; ly = ev.clientY; applyView(); });
  window.addEventListener('mouseup', function() { drag = false; });
  wrap.addEventListener('wheel', function(ev) {
    if (st.mode === 'explorer') return;
    ev.preventDefault();
    var rect = wrap.getBoundingClientRect(), cx = ev.clientX - rect.left, cy = ev.clientY - rect.top, f = ev.deltaY < 0 ? 1.1 : 0.9;
    st.view.tx = cx - (cx - st.view.tx) * f; st.view.ty = cy - (cy - st.view.ty) * f;
    st.view.scale = Math.max(0.2, Math.min(4, st.view.scale * f)); applyView();
  }, { passive: false });

  render();
})();
"""


def _js_str_body(s: str) -> str:
    """<script> 内の JS 文字列リテラル本体へ埋める形にエスケープする（純粋）。

    非 ASCII はそのまま出す（ja 出力を旧来のリテラル日本語とバイト不変に保つ）。
    引用符・改行・``</script>`` 等は抜けられないようエスケープする。
    """
    body = json.dumps(s, ensure_ascii=False)[1:-1]
    return (
        body.replace("'", "\\'")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def _js_str(s: str) -> str:
    """単一引用符の JS 文字列リテラルを返す（旧来の手書きリテラルと同じ形）。"""
    return "'" + _js_str_body(s) + "'"


def _render_sitemap_js(t, *, use_node_href: bool = False) -> str:
    """サイトマップ JS の ``@@key@@`` を言語別文言で置換する。"""
    js = re.sub(
        r"@@(\w+)@@",
        lambda m: _js_str_body(t(f"report.sitemap.js.{m.group(1)}")),
        _RPT_SITEMAP_JS,
    )
    if use_node_href:
        # 番号付き表示名や壊れた URL を含む図だけ、リンク先を番号無しの伏せ字 URL（壊れた URL はリンク無し）にする。
        open_this = _js_str_body(t("report.sitemap.js.open_this_page"))
        open_page = _js_str_body(t("report.sitemap.js.open_page"))
        js = js.replace(
            f"""h += '<br><a href="' + esc(n.url) + '" target="_blank" style="color:#58a6ff">{open_this}</a></div>';""",
            f"""var _u = ('href' in n) ? n.href : n.url; h += (_u ? '<br><a href="' + esc(_u) + '" target="_blank" style="color:#58a6ff">{open_this}</a>' : '') + '</div>';""",
            1,
        )
        js = js.replace(
            f"""h += '<a href="' + esc(n.url) + '" target="_blank" style="color:#58a6ff">{open_page}</a></div>';""",
            f"""var _u = ('href' in n) ? n.href : n.url; h += (_u ? '<a href="' + esc(_u) + '" target="_blank" style="color:#58a6ff">{open_page}</a>' : '') + '</div>';""",
            1,
        )
    return js


SEVERITY_ORDER ={"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_COLORS = {
    "critical": "#e53e3e",
    "high": "#dd6b20",
    "medium": "#d69e2e",
    "low": "#38a169",
    "info": "#4299e1",
}

# Risk score → colour
def _risk_color(score: int) -> str:
    if score >= 8:
        return "#e53e3e"
    if score >= 6:
        return "#dd6b20"
    if score >= 4:
        return "#d69e2e"
    return "#38a169"


class ReportGenerator:
    def __init__(self, output_dir: Path, lang: str = DEFAULT_LANG):
        self.output_dir = output_dir
        # 出力言語（既定 ja＝現行挙動）。未知コードは ja へ正規化する。
        self.lang = normalize_lang(lang)
        self._t = translator(self.lang)

    def generate(
        self,
        target: str,
        findings: list[Finding],
        visited_urls: list[str],
        checks: list[str],
        attack_plans: "Optional[list[PageAttackPlan]]" = None,
        ctf_flags: "Optional[list]" = None,
        page_graph: "Optional[dict]" = None,
        scan_matrix: "Optional[list[dict]]" = None,
        llm_summary: "Optional[dict]" = None,
        template: str = "audit",
        diff_result=None,
        observability: "Optional[dict]" = None,
        coverage: "Optional[dict]" = None,
        lang: "Optional[str]" = None,
    ):
        """
        Generate HTML report and save to output directory.

        Parameters
        ----------
        template  : "audit" (default/full detail) | "executive" | "developer"
        diff_result : DiffResult or None
        lang      : 出力言語の都度上書き（省略時はインスタンスの言語＝既定 ja）
        """
        if lang is not None:
            self.lang = normalize_lang(lang)
            self._t = translator(self.lang)
        sorted_findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 99))

        if template == "executive":
            html = self._build_executive_html(target, sorted_findings, visited_urls, checks,
                                               attack_plans or [], ctf_flags or [], page_graph or {},
                                               diff_result, scan_matrix or [], observability or {},
                                               coverage or {})
            report_path = self.output_dir / "report_executive.html"
        elif template == "developer":
            html = self._build_developer_html(target, sorted_findings, visited_urls, checks,
                                               attack_plans or [], ctf_flags or [], page_graph or {},
                                               diff_result, scan_matrix or [], observability or {},
                                               coverage or {})
            report_path = self.output_dir / "report_developer.html"
        else:
            html = self._build_html(target, sorted_findings, visited_urls, checks,
                                    attack_plans or [], ctf_flags or [], page_graph or {},
                                    diff_result, scan_matrix or [], llm_summary or {},
                                    observability or {}, coverage or {})
            report_path = self.output_dir / "report.html"

        # アトミックに置換する。post-analysis の再描画で write_text が既存の有効な report を
        # truncate し、中断/ディスク満杯で空・部分 HTML を残さないようにする。
        tmp = report_path.with_name(report_path.name + ".tmp")
        tmp.write_text(output_masks.mask(url_scope.redact_secret_values(html)), encoding="utf-8")
        os.replace(tmp, report_path)
        return report_path

    def _build_html(
        self,
        target: str,
        findings: list[Finding],
        visited_urls: list[str],
        checks: list[str],
        attack_plans: "list[PageAttackPlan]" = None,
        ctf_flags: list = None,
        page_graph: dict = None,
        diff_result=None,
        scan_matrix: list = None,
        llm_summary: dict = None,
        observability: dict = None,
        coverage: dict = None,
    ) -> str:
        attack_plans = attack_plans or []
        ctf_flags = ctf_flags or []
        page_graph = page_graph or {}
        scan_matrix = scan_matrix or []
        llm_summary = llm_summary or {}
        observability = observability or {}
        coverage = coverage or {}
        t = self._t
        scan_date = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        confirmed_findings = [f for f in findings if f.verified]
        hypothesis_findings = [f for f in findings if not f.verified]
        total = len(confirmed_findings)
        hypothesis_total = len(hypothesis_findings)
        counts = {}
        for sev in ["critical", "high", "medium", "low"]:
            counts[sev] = sum(1 for f in confirmed_findings if f.severity == sev)

        findings_html = ""
        for i, f in enumerate(findings):
            color = SEVERITY_COLORS.get(f.severity, "#718096")
            is_agent = getattr(f, "source", "scanner") == "agent"
            source_class = " finding-card-agent" if is_agent else ""
            screenshot_html = ""
            if f.screenshot_b64:
                screenshot_html = f"""
                <div class="screenshot-container">
                    <h4>Screenshot</h4>
                    <img src="data:image/jpeg;base64,{f.screenshot_b64}" alt="Evidence screenshot" class="evidence-screenshot">
                </div>"""

            req = f.request or {}
            resp = f.response or {}
            req_html = self._format_request(req)
            resp_html = self._format_response(resp, f)
            structured_evidence_html = self._format_structured_evidence(f)

            extra_badges = self._agent_badges_html(f)
            if "[ChainDetect]" in f.evidence:
                extra_badges += '<span class="badge-chain">🔗 Chain</span>'
            if "[MultiParam]" in f.evidence:
                extra_badges += '<span class="badge-multi">⚡ MultiParam</span>'
            if "[AdaptiveAI]" in f.evidence:
                extra_badges += '<span class="badge-ai">🧠 AdaptiveAI</span>'
            extra_badges += self._verification_badges_html(f)
            # E: 信頼度バッジ
            conf = getattr(f, "confidence", "tentative")
            conf_colors = {"confirmed": "#276749", "likely": "#744210", "tentative": "#4a5568"}
            conf_key = conf if conf in conf_colors else "tentative"
            conf_label = t(f"report.badge.confidence.{conf_key}")
            conf_color = conf_colors[conf_key]
            extra_badges += f'<span class="badge-confidence" style="background:{conf_color}">{conf_label}</span>'
            # I: 差分バッジ
            diff_status = getattr(f, "_diff_status", "") or f.__dict__.get("_diff_status", "")
            if diff_status == "new":
                extra_badges += f'<span class="badge-diff-new">{t("report.badge.diff.new")}</span>'
            elif diff_status == "persistent":
                extra_badges += f'<span class="badge-diff-persist">{t("report.badge.diff.persistent")}</span>'

            cvss_score = getattr(f, "cvss_score", 0.0)
            cvss_vector = getattr(f, "cvss_vector", "")
            cvss_html = ""
            if cvss_score > 0:
                sc = cvss_score
                sc_color = "#e53e3e" if sc >= 9 else ("#dd6b20" if sc >= 7 else ("#d69e2e" if sc >= 4 else "#38a169"))
                cvss_html = (
                    f'<span class="cvss-badge" style="background:{sc_color}" '
                    f'title="{self._escape(cvss_vector)}">CVSS {sc:.1f}</span>'
                )

            # ⑨ 修正ガイダンス。engine が付与した ai_fix を表示するが、実際に LLM で
            # 生成したものだけを "AI 推奨修正" と表示する。LLM 未使用（静的テンプレート）
            # のときは "AI" と偽らず「推奨修正（静的ガイダンス）」として出す。
            ai_fix_text = f.__dict__.get("ai_fix", "")
            ai_fix_is_ai = bool(f.__dict__.get("ai_fix_is_ai", False))
            if ai_fix_text and not ai_fix_is_ai and self.lang == "en":
                from .remediation import _get_static
                ai_fix_text = _get_static(f.check_type, lang=self.lang)
            ai_fix_html = ""
            if ai_fix_text:
                ai_fix_safe = self._escape(ai_fix_text).replace("\n", "<br>")
                if ai_fix_is_ai:
                    fix_heading = t("report.fix.heading.ai")
                else:
                    fix_heading = t("report.fix.heading.static")
                ai_fix_html = f"""
                    <div class="finding-detail ai-fix-section">
                        <h4>{fix_heading}</h4>
                        <div class="ai-fix-body">{ai_fix_safe}</div>
                    </div>"""

            findings_html += f"""
            <div class="finding-card{source_class}" id="finding-{i}"
                 data-severity="{f.severity}" data-check="{f.check_type}"
                 data-source="{self._escape(getattr(f, 'source', 'scanner'))}"
                 data-url="{self._escape(f.url)}" data-field="{self._escape(f.field_name)}">
                <div class="finding-header" style="border-left: 4px solid {color}">
                    <div class="finding-title">
                        <span class="badge" style="background:{color}">{f.severity.upper()}</span>
                        <span class="check-type">{f.check_type.upper()}</span>
                        <span class="field-name">Field: {self._escape(f.field_name)}</span>
                        {cvss_html}
                        {extra_badges}
                    </div>
                    <div class="finding-url">{self._escape(f.url)}</div>
                </div>
                <div class="finding-body">
                    {self._catalog_guidance_html(f.check_type)}
                    <div class="finding-detail">
                        <h4>Evidence</h4>
                        <p class="evidence-text">{self._escape(f.evidence)}</p>
                    </div>
                    {structured_evidence_html}
                    <div class="finding-detail">
                        <h4>Payload Used</h4>
                        <code class="payload-code">{self._escape(f.payload)}</code>
                    </div>
                    {screenshot_html}
                    <div class="network-grid">
                        {req_html}
                        {resp_html}
                    </div>
                    {ai_fix_html}
                </div>
            </div>"""

        # Map URL → finding counts so the URL list can show vuln/done status,
        # mirroring the dashboard's URL panel.
        url_finding_counts: dict[str, int] = {}
        for f in findings:
            if not f.url:
                continue
            url_finding_counts[f.url] = url_finding_counts.get(f.url, 0) + 1

        url_status_labels = {
            "vuln": t("report.url.status.vuln"),
            "done": t("report.url.status.done"),
        }
        url_items_parts = []
        for u in visited_urls:
            n = url_finding_counts.get(u, 0)
            status = "vuln" if n > 0 else "done"
            label = url_status_labels[status]
            if status == "vuln":
                label = f"{label} ({n})"
            url_items_parts.append(
                f'<div class="url-item" data-status="{status}" title="{self._escape(u)}">'
                f'<span class="url-text">{self._escape(u)}</span>'
                f'<span class="url-badge url-badge-{status}">{label}</span>'
                f'</div>'
            )
        urls_html = "".join(url_items_parts)
        url_total = len(visited_urls)
        url_vuln_total = sum(1 for u in visited_urls if url_finding_counts.get(u, 0) > 0)
        url_done_total = url_total - url_vuln_total

        no_findings_html = ""
        if not findings:
            no_findings_html = """
            <div class="no-findings">
                <div class="no-findings-icon">✓</div>
                <p>No vulnerabilities detected in scanned scope.</p>
                <p class="note">This does not guarantee security. The tool tests known patterns only.</p>
            </div>"""

        # ── Attack Plan section ──────────────────────────────────────────
        attack_plan_html = self._build_attack_plan_html(attack_plans)

        # ── CTF Flags section ────────────────────────────────────────────
        ctf_flags_html = self._build_ctf_flags_html(ctf_flags)

        # ── Page flow diagram section ─────────────────────────────────────
        page_flow_html = self._build_page_flow_html(page_graph, url_finding_counts)

        # ⑧ Attack chain / AI analysis section (reads ai_analysis.md if present)
        ai_analysis_html = self._build_ai_analysis_html()

        checklist_html = self._build_scan_checklist_html(scan_matrix)
        remediation_summary_html = self._build_remediation_summary_html(findings)
        llm_summary_html = self._build_llm_summary_html(llm_summary)
        observability_html = self._build_observability_html(observability, len(findings))
        coverage_html = self._build_coverage_html(coverage)

        auth_status = (coverage or {}).get("auth_verification_status")
        auth_meta_html = ""
        if auth_status:
            auth_color = "#2f855a" if auth_status == "verified" else "#b7791f"
            auth_meta_html = (
                f'\n            <div class="meta-item">\n'
                f'                <span class="meta-label">Agent Auth</span>\n'
                f'                <span class="meta-value" style="color:{auth_color}">{self._escape(auth_status)}</span>\n'
                f'            </div>'
            )

        return f"""<!DOCTYPE html>
<html lang="{t('report.lang.html')}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>WScan Security Report — {self._escape(target)}</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Crect width='16' height='16' rx='3' fill='%231a202c'/%3E%3Cpath d='M4 4h8v2H6v2h5v2H6v2h6v2H4z' fill='%2363b3ed'/%3E%3C/svg%3E">
<!-- レポートは self-contained（オフライン/エアギャップ前提）。外部フォント(Google Fonts)は
     読み込まず、font-family のシステムフォント fallback に委ねる。 -->
<style>
/* WScan レポート — ダークなマット上のライトな印刷向け document（承認済みデザイン）。
   パレット: 紫アクセント / Inter + JetBrains Mono / 抑えめ severity。単一ライト紙面にコミット。 */
:root {{
  --mat:#161826; --sheet:#ffffff; --ink:#292b31; --ink2:#3f424d; --muted:#595d6c; --faint:#75798c;
  --accent:#5d5294; --accent2:#9184d9; --lav-bg:#f5f4ff; --lav-br:#d2cefd;
  --panel:#f3f5fe; --rule:#e4e7f5; --rule2:#cfd3e5;
  --s-crit:#a3234a; --s-high:#8f4d15; --s-med:#6f5c11; --s-low:#2b6076;
  --dark-card:#232532; --dark-card2:#1c1e2c; --dark-ring:#3f424d; --dark-ink:#e9e9ed; --dark-muted:#9397ab;
  --code-bg:#12141f; --code-fg:#cdd9e5;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{ font-family:"Inter",system-ui,-apple-system,sans-serif; background:var(--mat); color:var(--ink); line-height:1.6; -webkit-font-smoothing:antialiased; padding:26px 14px; }}
code, pre, .mono {{ font-family:"JetBrains Mono","Cascadia Code","Consolas",monospace; }}
a {{ color:var(--accent); }}

/* 紙面 = header + container を連続した白シートに */
.header {{ max-width:980px; margin:0 auto; background:var(--sheet); color:var(--ink);
  border-radius:10px 10px 0 0; padding:40px 48px 24px; border-bottom:1px solid var(--rule);
  display:flex; flex-direction:column; gap:7px; box-shadow:0 24px 60px rgba(0,0,0,.35); }}
.header h1 {{ font-size:1.9rem; font-weight:500; letter-spacing:-.01em; color:var(--ink); line-height:1.15; }}
.header .subtitle {{ order:-1; font-size:.7rem; letter-spacing:.16em; text-transform:uppercase; color:var(--accent); }}
.header .target {{ font-family:"JetBrains Mono",monospace; font-size:.95rem; color:var(--ink2); word-break:break-all; }}
.container {{ max-width:980px; margin:0 auto; background:var(--sheet); border-radius:0 0 10px 10px;
  padding:28px 48px 40px; box-shadow:0 24px 60px rgba(0,0,0,.35); }}

/* 概要 */
.summary-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:28px; }}
.summary-card {{ background:var(--panel); border:1px solid var(--rule); border-radius:8px; padding:16px; text-align:center; }}
.summary-card .count {{ font-size:2.1rem; font-weight:500; line-height:1; }}
.summary-card .label {{ font-size:.72rem; color:var(--muted); margin-top:6px; text-transform:uppercase; letter-spacing:.05em; }}
.critical-count {{ color:var(--s-crit); }}
.high-count {{ color:var(--s-high); }}
.medium-count {{ color:var(--s-med); }}
.low-count {{ color:var(--s-low); }}
.total-count {{ color:var(--accent); }}

/* セクション（白シート内の区切り。カード乱用しない） */
.section {{ background:transparent; border-radius:0; padding:0; margin-bottom:30px; box-shadow:none; }}
.section h2 {{ font-size:1.15rem; font-weight:500; color:var(--ink); margin-bottom:16px; padding-bottom:10px; border-bottom:1px solid var(--rule); }}

/* Finding カード */
.finding-card {{ border:1px solid var(--rule); border-radius:8px; margin-bottom:18px; overflow:hidden; background:var(--sheet); }}
.finding-card-agent {{ border-color:#eccfaf; }}
.finding-card-agent .finding-header {{ background:#fdf6ee; }}
.finding-header {{ padding:13px 16px; background:var(--panel); display:flex; flex-direction:column; gap:8px; border-bottom:1px solid var(--rule); }}
.finding-title {{ display:flex; align-items:center; gap:9px; flex-wrap:wrap; }}
.check-type {{ font-weight:500; font-size:1rem; font-family:"JetBrains Mono",monospace; color:var(--ink); }}
.field-name {{ color:var(--muted); font-size:.88rem; }}
.finding-url {{ font-size:.82rem; color:var(--ink2); word-break:break-all; font-family:"JetBrains Mono",monospace; }}
.finding-body {{ padding:16px; display:flex; flex-direction:column; gap:14px; }}
.finding-detail h4 {{ font-size:.72rem; text-transform:uppercase; letter-spacing:.09em; color:var(--accent); margin-bottom:6px; }}

/* バッジ（抑えめ palette へ再トーン） */
.badge {{ padding:3px 10px; border-radius:5px; font-size:.72rem; font-weight:600; letter-spacing:.03em; color:#fff; }}
.badge-chain {{ background:#f7f1da; color:var(--s-med); padding:2px 8px; border-radius:5px; font-size:.7rem; font-weight:600; }}
.badge-multi {{ background:#e7e5fe; color:var(--accent); padding:2px 8px; border-radius:5px; font-size:.7rem; font-weight:600; }}
.badge-ai {{ background:#e7e5fe; color:var(--accent); padding:2px 8px; border-radius:5px; font-size:.7rem; font-weight:600; }}
.badge-agent {{ background:#fbeee1; color:var(--s-high); padding:2px 8px; border-radius:5px; font-size:.7rem; font-weight:600; }}
.badge-agent-verified {{ background:#e4e7f5; color:var(--ink2); padding:2px 8px; border-radius:5px; font-size:.7rem; font-weight:600; }}
.badge-confirmed {{ background:#e4e7f5; color:var(--ink2); padding:2px 8px; border-radius:5px; font-size:.7rem; font-weight:600; }}
.badge-unconfirmed {{ background:#f7f1da; color:var(--s-med); padding:2px 8px; border-radius:5px; font-size:.7rem; font-weight:600; cursor:help; }}
.badge-assumed {{ background:#f7f1da; color:var(--s-med); padding:2px 8px; border-radius:5px; font-size:.7rem; font-weight:600; }}
.badge-confidence {{ color:#fff; padding:2px 8px; border-radius:5px; font-size:.7rem; font-weight:600; }}
.badge-diff-new {{ background:#e4e7f5; color:var(--s-low); padding:2px 8px; border-radius:5px; font-size:.7rem; font-weight:600; }}
.badge-diff-persist {{ background:#e7e5fe; color:var(--accent); padding:2px 8px; border-radius:5px; font-size:.7rem; font-weight:600; }}
.cvss-badge {{ color:#fff; padding:2px 8px; border-radius:5px; font-size:.7rem; font-weight:600; cursor:help; }}

/* フィルタ */
.filter-bar {{ display:flex; gap:12px; flex-wrap:wrap; margin-bottom:18px; align-items:center; }}
.filter-bar label {{ font-size:.82rem; color:var(--muted); font-weight:600; }}
.filter-bar select, .filter-bar input {{ border:1px solid var(--rule2); border-radius:6px; padding:6px 10px; font-size:.82rem; background:var(--sheet); color:var(--ink); }}
.filter-bar input {{ min-width:200px; }}

/* Evidence / network */
.evidence-text {{ background:var(--lav-bg); border:1px solid var(--lav-br); border-radius:6px; padding:10px 14px; font-size:.88rem; color:var(--ink); }}
.evidence-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:8px; margin-top:6px; }}
.evidence-cell {{ border:1px solid var(--rule); border-radius:6px; padding:8px 10px; background:var(--panel); }}
.evidence-cell .k {{ font-size:.66rem; color:var(--muted); text-transform:uppercase; letter-spacing:.06em; margin-bottom:3px; }}
.evidence-cell .v {{ font-size:.82rem; color:var(--ink); word-break:break-word; font-family:"JetBrains Mono",monospace; }}
.repro-list {{ margin:6px 0 0 18px; color:var(--ink2); font-size:.88rem; }}
.payload-code {{ display:block; background:var(--code-bg); color:#b5abfc; padding:10px 14px; border-radius:6px; font-size:.82rem; word-break:break-all; white-space:pre-wrap; }}
.network-grid {{ display:grid; grid-template-columns:1fr 1fr; gap:14px; }}
@media (max-width:768px) {{ .network-grid {{ grid-template-columns:1fr; }} }}
.network-box h4, .screenshot-container h4 {{ font-size:.72rem; text-transform:uppercase; letter-spacing:.09em; color:var(--muted); margin-bottom:6px; }}
.network-content {{ background:var(--panel); border:1px solid var(--rule); border-radius:6px; padding:10px 12px; font-size:.78rem; max-height:220px; overflow:auto; white-space:pre-wrap; word-break:break-all; color:var(--ink); }}
.evidence-screenshot {{ width:100%; border:1px solid var(--rule); border-radius:6px; cursor:pointer; transition:transform .2s; }}
.evidence-screenshot:hover {{ transform:scale(1.01); }}
.no-findings {{ text-align:center; padding:44px; color:var(--muted); }}
.no-findings-icon {{ font-size:3.4rem; color:var(--s-low); margin-bottom:14px; }}
.no-findings p {{ font-size:1.05rem; margin-bottom:8px; color:var(--ink); }}
.no-findings .note {{ font-size:.82rem; color:var(--faint); }}

/* ── ダーク URL パネル（意図的な濃色カード） ── */
.url-panel-section {{ background:var(--dark-card); color:var(--dark-ink); border:1px solid var(--dark-ring); border-radius:8px; padding:16px 18px; }}
.url-panel-section h2 {{ color:var(--dark-ink); border-bottom-color:var(--dark-ring); }}
.url-panel-header {{ display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; margin-bottom:12px; }}
.url-panel-header h2 {{ margin:0; padding:0; border-bottom:none; }}
.url-panel-summary {{ display:flex; gap:6px; flex-wrap:wrap; }}
.url-panel-toolbar {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:10px; }}
.url-filter-input {{ flex:1; min-width:220px; background:var(--dark-card2); border:1px solid var(--dark-ring); color:var(--dark-ink); border-radius:6px; padding:6px 10px; font-size:.8rem; }}
.url-filter-input:focus {{ outline:none; border-color:var(--accent2); }}
.url-filter-tabs {{ display:flex; gap:4px; }}
.url-filter-tab {{ background:var(--dark-card2); border:1px solid var(--dark-ring); color:var(--dark-muted); border-radius:999px; padding:4px 12px; font-size:.72rem; font-weight:600; cursor:pointer; }}
.url-filter-tab:hover {{ color:var(--dark-ink); border-color:var(--accent2); }}
.url-filter-tab.active {{ background:#2b2741; color:#d2cefd; border-color:var(--accent2); }}
.url-list {{ list-style:none; max-height:360px; overflow-y:auto; border:1px solid var(--dark-ring); border-radius:8px; background:#0f111a; padding:4px 0; }}
.url-item {{ display:flex; align-items:center; gap:10px; padding:6px 12px; font-family:"JetBrains Mono",monospace; font-size:.8rem; border-bottom:1px solid var(--dark-ring); }}
.url-item:last-child {{ border-bottom:none; }}
.url-item .url-text {{ flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:var(--dark-muted); }}
.url-item[data-status="vuln"] .url-text {{ color:#e2708f; }}
.url-badge {{ flex-shrink:0; padding:2px 9px; border-radius:999px; font-size:.68rem; font-weight:600; letter-spacing:.03em; }}
.url-badge-done {{ background:#2b2741; color:#b5abfc; }}
.url-badge-vuln {{ background:#4a2530; color:#e2708f; }}
.url-list::-webkit-scrollbar {{ width:8px; }}
.url-list::-webkit-scrollbar-thumb {{ background:var(--dark-ring); border-radius:4px; }}

/* メタ / フッタ */
.scan-meta {{ display:flex; gap:22px; flex-wrap:wrap; }}
.meta-item {{ display:flex; flex-direction:column; gap:2px; }}
.meta-label {{ font-size:.72rem; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); }}
.meta-value {{ font-weight:600; color:var(--ink); }}
.footer {{ text-align:center; color:var(--faint); font-size:.78rem; padding:24px; }}

/* lightbox */
.lightbox {{ display:none; position:fixed; inset:0; background:rgba(0,0,0,.85); z-index:1000; justify-content:center; align-items:center; }}
.lightbox.active {{ display:flex; }}
.lightbox img {{ max-width:95%; max-height:95vh; border-radius:8px; }}
.lightbox-close {{ position:fixed; top:20px; right:20px; color:#fff; font-size:2rem; cursor:pointer; background:rgba(0,0,0,.5); width:44px; height:44px; border-radius:50%; display:flex; align-items:center; justify-content:center; }}

/* ── Attack Plan ── */
.plan-section-meta {{ display:flex; gap:12px; flex-wrap:wrap; margin-bottom:18px; }}
.plan-stat-card {{ background:var(--panel); border:1px solid var(--rule); border-radius:8px; padding:12px 20px; text-align:center; min-width:100px; }}
.plan-stat-card .ps-count {{ font-size:1.7rem; font-weight:500; }}
.plan-stat-card .ps-label {{ font-size:.72rem; color:var(--muted); text-transform:uppercase; letter-spacing:.05em; }}
.ps-high {{ background:#fbeadf; border-color:#eccfaf; }} .ps-high .ps-count {{ color:var(--s-high); }}
.ps-mid {{ background:#f7f1da; border-color:#e6dcb2; }} .ps-mid .ps-count {{ color:var(--s-med); }}
.ps-low {{ background:#eef3fb; border-color:#cfdcec; }} .ps-low .ps-count {{ color:var(--s-low); }}
.plan-card {{ border:1px solid var(--rule); border-radius:8px; margin-bottom:18px; overflow:hidden; }}
.plan-card-header {{ background:var(--panel); padding:13px 18px; border-bottom:1px solid var(--rule); display:flex; justify-content:space-between; align-items:start; cursor:pointer; user-select:none; }}
.plan-card-header:hover {{ background:#eaeefb; }}
.plan-header-left {{ display:flex; flex-direction:column; gap:4px; }}
.plan-url {{ font-family:"JetBrains Mono",monospace; font-size:.82rem; color:var(--accent); word-break:break-all; }}
.plan-purpose {{ font-size:.88rem; color:var(--ink); font-weight:600; }}
.plan-by {{ font-size:.72rem; color:var(--muted); }}
.plan-by.llm {{ color:var(--accent); font-weight:600; }}
.plan-toggle {{ font-size:1.1rem; color:var(--accent); transition:transform .2s; padding-left:12px; }}
.plan-card.collapsed .plan-toggle {{ transform:rotate(-90deg); }}
.plan-card.collapsed .plan-fields {{ display:none; }}
.plan-fields {{ padding:14px 18px; display:flex; flex-direction:column; gap:10px; }}
.plan-cols-header {{ display:grid; grid-template-columns:160px 56px 1fr 1.6fr; gap:12px; padding:0 0 6px; font-size:.7rem; font-weight:600; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); border-bottom:1px solid var(--rule2); margin-bottom:6px; }}
.plan-field-row {{ display:grid; grid-template-columns:160px 56px 1fr 1.6fr; gap:12px; align-items:start; font-size:.84rem; border-bottom:1px solid var(--rule); padding-bottom:10px; }}
.plan-field-row:last-child {{ border-bottom:none; padding-bottom:0; }}
.plan-field-name {{ font-family:"JetBrains Mono",monospace; font-weight:600; color:var(--ink2); word-break:break-all; }}
.plan-risk-badge {{ width:42px; height:42px; border-radius:50%; display:flex; align-items:center; justify-content:center; color:#fff; font-size:1rem; font-weight:600; flex-shrink:0; }}
.plan-checks {{ display:flex; flex-wrap:wrap; gap:4px; align-content:start; }}
.plan-check-badge {{ background:var(--rule); color:var(--ink2); border-radius:4px; padding:2px 7px; font-size:.74rem; font-weight:600; }}
.plan-check-badge.priority-0 {{ background:#f1d6dd; color:var(--s-crit); }}
.plan-check-badge.priority-1 {{ background:#f7f1da; color:var(--s-med); }}
.plan-rationale-col {{ display:flex; flex-direction:column; gap:6px; }}
.plan-rationale {{ color:var(--muted); font-size:.82rem; font-style:italic; }}
.cross-page-tag {{ display:inline-block; background:#e7e5fe; color:var(--accent); border-radius:4px; padding:1px 6px; font-size:.72rem; font-weight:600; font-style:normal; }}
.plan-payloads-toggle {{ font-size:.75rem; color:var(--accent); cursor:pointer; text-decoration:underline; margin-top:4px; }}
.plan-payload-list {{ display:none; margin-top:6px; background:var(--code-bg); border-radius:6px; padding:8px 12px; }}
.plan-payload-list.open {{ display:block; }}
.plan-payload-list code {{ display:block; color:#b5abfc; font-size:.78rem; padding:2px 0; word-break:break-all; }}
.plan-payload-type {{ color:var(--dark-muted); font-size:.7rem; margin-bottom:4px; }}
.no-plans {{ color:var(--faint); font-size:.9rem; padding:16px 0; }}
@media (max-width:768px) {{ .plan-cols-header,.plan-field-row {{ grid-template-columns:1fr 44px 1fr; }} .plan-rationale-col {{ display:none; }} }}

/* ── Page Flow ── */
.page-flow-wrapper {{ overflow-x:auto; max-width:100%; }}
.page-flow-svg {{ width:100%; max-width:100%; min-width:0; }}
#site-map-graph svg {{ display:block; width:100% !important; max-width:100%; }}
.page-node {{ cursor:pointer; }}
.page-node rect {{ fill:var(--panel); stroke:var(--accent2); stroke-width:1.5; rx:6; }}
.page-node.root rect {{ fill:var(--lav-bg); stroke:var(--accent); stroke-width:2; }}
.page-node text {{ font-size:11px; fill:var(--ink2); font-family:"JetBrains Mono",monospace; }}
.page-edge {{ stroke:var(--accent); stroke-width:1.4; fill:none; marker-end:url(#arrow); }}
.page-thumb {{ border:1px solid var(--rule); border-radius:4px; }}

/* ── CTF Flags（濃色カード） ── */
.ctf-section {{ background:var(--dark-card); border-radius:8px; padding:20px; margin-bottom:24px; box-shadow:0 0 0 1px var(--dark-ring); }}
.ctf-section h2 {{ color:#d2cefd; font-size:1.2rem; font-weight:500; margin-bottom:14px; padding-bottom:10px; border-bottom:1px solid var(--dark-ring); letter-spacing:.02em; }}
.ctf-flag-list {{ display:flex; flex-direction:column; gap:10px; }}
.ctf-flag-item {{ background:var(--dark-card2); border:1px solid var(--dark-ring); border-radius:8px; padding:13px 16px; display:flex; flex-direction:column; gap:4px; }}
.ctf-flag-value {{ font-family:"JetBrains Mono",monospace; font-size:1rem; font-weight:500; color:#b5abfc; letter-spacing:.03em; word-break:break-all; }}
.ctf-flag-source {{ font-size:.78rem; color:var(--dark-muted); }}
.ctf-flag-copy {{ display:inline-block; margin-top:4px; font-size:.75rem; color:#8fb9c9; cursor:pointer; text-decoration:underline; }}
.ctf-no-flags {{ color:var(--dark-muted); font-style:italic; }}

/* ── AI Analysis / Chains（濃色カード） ── */
.ai-analysis-section {{ background:var(--dark-card); border-radius:8px; padding:20px; margin-bottom:24px; box-shadow:0 0 0 1px var(--dark-ring); color:var(--dark-ink); }}
.ai-analysis-section h2 {{ color:#9184d9; font-size:1.15rem; font-weight:500; margin-bottom:14px; padding-bottom:10px; border-bottom:1px solid var(--dark-ring); }}
.ai-analysis-body {{ font-size:.88rem; line-height:1.8; white-space:pre-wrap; word-break:break-word; color:var(--dark-ink); }}
.ai-fix-section {{ background:var(--lav-bg); border:1px solid var(--lav-br); border-radius:8px; padding:13px 16px; }}
.ai-fix-section h4 {{ color:var(--accent); font-size:.78rem; text-transform:uppercase; letter-spacing:.08em; margin-bottom:8px; }}
.ai-fix-body {{ font-size:.86rem; color:var(--ink); line-height:1.7; }}

/* チェックリスト / 充足 */
.table-scroll {{ max-width:100%; overflow-x:auto; }}
.checklist-table {{ width:100%; border-collapse:collapse; font-size:.84rem; }}
.checklist-table th {{ text-align:left; background:var(--panel); color:var(--muted); padding:8px 10px; border-bottom:1px solid var(--rule2); font-weight:500; text-transform:uppercase; letter-spacing:.04em; font-size:.72rem; }}
.checklist-table td {{ padding:8px 10px; border-bottom:1px solid var(--rule); vertical-align:top; }}
.status-pill {{ display:inline-block; padding:2px 8px; border-radius:999px; font-weight:600; font-size:.7rem; }}
.status-tested {{ background:#e7e5fe; color:var(--accent); }}
.status-finding {{ background:#f1d6dd; color:var(--s-crit); }}
.status-error {{ background:#f7ede0; color:var(--s-high); }}
.status-partial {{ background:#faf6e8; color:var(--s-high); }}
.status-skipped {{ background:var(--rule); color:var(--ink2); }}

/* 修正サマリ */
.remediation-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:14px; }}
.remediation-card {{ border:1px solid var(--rule); border-radius:8px; padding:16px; background:var(--panel); }}
.remediation-card.p0 {{ border-color:#e0b6c0; background:#fbeef1; }}
.remediation-card.p1 {{ border-color:#e6dcb2; background:#faf6e8; }}
.remediation-card.p2 {{ border-color:var(--lav-br); background:var(--lav-bg); }}
.remediation-card.p3 {{ border-color:#cfdcec; background:#eef3fb; }}
.remediation-head {{ display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:8px; }}
.priority-pill {{ color:#fff; background:var(--ink2); border-radius:999px; padding:2px 9px; font-size:.7rem; font-weight:600; }}
.priority-pill.p0 {{ background:var(--s-crit); }} .priority-pill.p1 {{ background:var(--s-high); }} .priority-pill.p2 {{ background:var(--accent); }} .priority-pill.p3 {{ background:var(--s-low); }}
.remediation-title {{ font-weight:600; color:var(--ink); }}
.remediation-meta {{ display:flex; flex-wrap:wrap; gap:6px; margin:8px 0; }}
.remediation-meta span {{ background:var(--sheet); border:1px solid var(--rule); border-radius:999px; padding:2px 8px; font-size:.72rem; color:var(--ink2); }}
.remediation-evidence {{ font-size:.82rem; color:var(--ink2); margin-top:8px; }}
.remediation-related {{ margin-top:8px; font-size:.78rem; color:var(--muted); }}
.review-list {{ margin-top:18px; border-top:1px solid var(--rule); padding-top:14px; }}
.review-item {{ padding:10px 12px; border:1px dashed var(--rule2); border-radius:8px; margin-top:8px; background:var(--sheet); font-size:.84rem; }}

@media (max-width:640px) {{
  .header {{ padding:30px 22px 20px; }}
  .header h1 {{ font-size:1.6rem; }}
  .container {{ padding:24px 18px 32px; }}
  .summary-grid {{ grid-template-columns:repeat(2,minmax(0,1fr)); gap:10px; }}
  .remediation-grid {{ grid-template-columns:1fr; }}
  .evidence-grid {{ grid-template-columns:1fr; }}
  .network-grid {{ grid-template-columns:1fr; }}
  .checklist-table {{ min-width:640px; }}
  #site-map-graph {{ height:320px !important; }}
}}
</style>
</head>
<body>
<div class="header">
    <h1>WScan Security Report</h1>
    <div class="subtitle">Automated Web Security Assessment</div>
    <div class="target">🎯 {self._escape(target)}</div>
</div>

<div class="container">
    <!-- Summary Cards -->
    <div class="summary-grid">
        <div class="summary-card">
            <div class="count total-count">{total}</div>
            <div class="label">{t('report.summary.confirmed')}</div>
        </div>
        <div class="summary-card">
            <div class="count" style="color:#d97706">{hypothesis_total}</div>
            <div class="label">{t('report.summary.hypothesis')}</div>
        </div>
        <div class="summary-card">
            <div class="count critical-count">{counts.get('critical', 0)}</div>
            <div class="label">Critical</div>
        </div>
        <div class="summary-card">
            <div class="count high-count">{counts.get('high', 0)}</div>
            <div class="label">High</div>
        </div>
        <div class="summary-card">
            <div class="count medium-count">{counts.get('medium', 0)}</div>
            <div class="label">Medium</div>
        </div>
        <div class="summary-card">
            <div class="count low-count">{counts.get('low', 0)}</div>
            <div class="label">Low</div>
        </div>
    </div>

    <!-- CTF Flags -->
    {ctf_flags_html}

    <!-- Scan Metadata -->
    <div class="section">
        <h2>Scan Information</h2>
        <div class="scan-meta">
            <div class="meta-item">
                <span class="meta-label">Target</span>
                <span class="meta-value">{self._escape(target)}</span>
            </div>
            <div class="meta-item">
                <span class="meta-label">Scan Date</span>
                <span class="meta-value">{scan_date}</span>
            </div>
            <div class="meta-item">
                <span class="meta-label">Checks Performed</span>
                <span class="meta-value">{', '.join(c.upper() for c in checks)}</span>
            </div>
            <div class="meta-item">
                <span class="meta-label">Pages Scanned</span>
                <span class="meta-value">{len(visited_urls)}</span>
            </div>
            <div class="meta-item">
                <span class="meta-label">Tool</span>
                <span class="meta-value">WScan v1.0</span>
            </div>
            <div class="meta-item">
                <span class="meta-label">Reproduction Package</span>
                <span class="meta-value"><a href="reproduction.json">reproduction.json</a> / <a href="reproduce.sh">reproduce.sh</a></span>
            </div>
            <div class="meta-item">
                <span class="meta-label">Remediation Plan</span>
                <span class="meta-value"><a href="remediation_plan.md">remediation_plan.md</a> / <a href="remediation_tasks.json">remediation_tasks.json</a></span>
            </div>{auth_meta_html}
        </div>
    </div>

    <!-- AI Analysis / Attack Chains (⑧ ⑨) -->
    {ai_analysis_html}

    <!-- LLM Runtime Summary -->
    {llm_summary_html}

    <!-- Observability -->
    {observability_html}

    <!-- Coverage -->
    {coverage_html}

    <!-- Attack Plans -->
    {attack_plan_html}

    <!-- Remediation Summary -->
    {remediation_summary_html}

    <!-- Scan Checklist -->
    {checklist_html}

    <!-- Findings -->
    <div class="section">
        <h2>Vulnerability Findings ({total})</h2>
        <div class="filter-bar" id="finding-filters">
            <label>Filter:</label>
            <select id="filter-severity" onchange="applyFilters()">
                <option value="">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
            </select>
            <select id="filter-check" onchange="applyFilters()">
                <option value="">All Check Types</option>
                {' '.join(f'<option value="{c}">{c.upper()}</option>' for c in sorted(set(f.check_type for f in findings)))}
            </select>
            <input type="text" id="filter-search" placeholder="Search URL or field…" oninput="applyFilters()">
            <button onclick="document.getElementById('filter-severity').value='';document.getElementById('filter-check').value='';document.getElementById('filter-search').value='';applyFilters();" style="padding:6px 12px;border:1px solid #e2e8f0;border-radius:6px;cursor:pointer;font-size:0.85rem;">Reset</button>
        </div>
        {no_findings_html}
        <div id="findings-container">
        {findings_html}
        </div>
    </div>

    <!-- Page Flow Diagram -->
    {page_flow_html}

    <!-- Visited URLs (dashboard-style URL panel) -->
    <div class="section url-panel-section">
        <div class="url-panel-header">
            <h2>Scanned URLs ({url_total})</h2>
            <div class="url-panel-summary">
                <span class="url-badge url-badge-done">{t('report.url.status.done')} {url_done_total}</span>
                <span class="url-badge url-badge-vuln">{t('report.url.status.vuln')} {url_vuln_total}</span>
            </div>
        </div>
        <div class="url-panel-toolbar">
            <input type="text" id="url-filter" class="url-filter-input" placeholder="{t('report.url.filter.placeholder')}">
            <div class="url-filter-tabs">
                <button class="url-filter-tab active" data-filter="all">{t('report.url.tab.all')}</button>
                <button class="url-filter-tab" data-filter="vuln">{t('report.url.tab.vuln')}</button>
                <button class="url-filter-tab" data-filter="done">{t('report.url.tab.done')}</button>
            </div>
        </div>
        <div class="url-list" id="url-list">
            {urls_html}
        </div>
    </div>
</div>

<!-- Lightbox for screenshots -->
<div class="lightbox" id="lightbox" onclick="this.classList.remove('active')">
    <div class="lightbox-close">✕</div>
    <img id="lightbox-img" src="" alt="">
</div>

<div class="footer">
    Generated by WScan — Authorized Security Testing Only
</div>

<script>
// Screenshot lightbox
document.querySelectorAll('.evidence-screenshot').forEach(img => {{
    img.addEventListener('click', (e) => {{
        e.stopPropagation();
        document.getElementById('lightbox-img').src = img.src;
        document.getElementById('lightbox').classList.add('active');
    }});
}});
// Finding filter (U-2 equivalent in report)
function applyFilters() {{
    const sev = document.getElementById('filter-severity').value.toLowerCase();
    const chk = document.getElementById('filter-check').value.toLowerCase();
    const q   = document.getElementById('filter-search').value.toLowerCase();
    document.querySelectorAll('#findings-container .finding-card').forEach(card => {{
        const cardSev   = (card.dataset.severity || '').toLowerCase();
        const cardCheck = (card.dataset.check || '').toLowerCase();
        const cardUrl   = (card.dataset.url || '').toLowerCase();
        const cardField = (card.dataset.field || '').toLowerCase();
        const sevOk   = !sev || cardSev === sev;
        const chkOk   = !chk || cardCheck === chk;
        const searchOk = !q  || cardUrl.includes(q) || cardField.includes(q);
        card.style.display = (sevOk && chkOk && searchOk) ? '' : 'none';
    }});
}}
// Plan card collapse/expand
document.querySelectorAll('.plan-card-header').forEach(header => {{
    header.addEventListener('click', () => {{
        header.closest('.plan-card').classList.toggle('collapsed');
    }});
}});
// URL panel: filter + tab switching (dashboard-style)
(function() {{
    const list = document.getElementById('url-list');
    if (!list) return;
    const items = Array.from(list.querySelectorAll('.url-item'));
    const input = document.getElementById('url-filter');
    const tabs = document.querySelectorAll('.url-filter-tab');
    let activeFilter = 'all';
    function apply() {{
        const q = (input && input.value || '').toLowerCase();
        items.forEach(it => {{
            const status = it.dataset.status || 'done';
            const text = (it.querySelector('.url-text')?.textContent || '').toLowerCase();
            const statusOk = activeFilter === 'all' || status === activeFilter;
            const textOk = !q || text.includes(q);
            it.style.display = (statusOk && textOk) ? '' : 'none';
        }});
    }}
    if (input) input.addEventListener('input', apply);
    tabs.forEach(t => t.addEventListener('click', () => {{
        tabs.forEach(x => x.classList.remove('active'));
        t.classList.add('active');
        activeFilter = t.dataset.filter;
        apply();
    }}));
}})();
// Payload list expand
document.querySelectorAll('.plan-payloads-toggle').forEach(btn => {{
    btn.addEventListener('click', (e) => {{
        e.stopPropagation();
        const list = btn.nextElementSibling;
        list.classList.toggle('open');
        btn.textContent = list.classList.contains('open') ? {_js_str(t('report.plan.payloads.hide'))} : {_js_str(t('report.plan.payloads.show'))};
    }});
}});
</script>
</body>
</html>"""

    def _build_ai_analysis_html(self) -> str:
        """
        ⑧ Render the AI Analysis / Attack Chain section.
        Reads ai_analysis.md from the output directory (written by engine._ai_analysis_report).
        """
        analysis_path = self.output_dir / "ai_analysis.md"
        if not analysis_path.exists():
            return ""
        try:
            text = analysis_path.read_text(encoding="utf-8")
        except Exception:
            return ""
        if not text.strip():
            return ""

        safe_text = self._escape(text)
        return f"""
    <div class="ai-analysis-section">
        <h2>🤖 AI Security Analysis &amp; Attack Chains (⑧⑨)</h2>
        <div class="ai-analysis-body">{safe_text}</div>
    </div>"""

    def _build_ctf_flags_html(self, ctf_flags: list) -> str:
        """Render the CTF Flags section (only shown when CTF mode is active)."""
        if not ctf_flags:
            return ""

        items = ""
        for flag, source in ctf_flags:
            esc_flag = self._escape(flag)
            esc_src = self._escape(source)
            items += f"""
            <div class="ctf-flag-item">
                <div class="ctf-flag-value">{esc_flag}</div>
                <div class="ctf-flag-source">Found on: {esc_src}</div>
                <span class="ctf-flag-copy" data-flag="{esc_flag}" onclick="navigator.clipboard.writeText(this.dataset.flag).then(()=>this.textContent='Copied!')">📋 Copy to clipboard</span>
            </div>"""

        return f"""
    <div class="ctf-section">
        <h2>🚩 CTF Flags Captured ({len(ctf_flags)})</h2>
        <div class="ctf-flag-list">
            {items}
        </div>
    </div>"""

    def _build_attack_plan_html(self, attack_plans: list) -> str:
        """Render the Attack Planning section of the report (Phase 2 results)."""
        if not attack_plans:
            return ""

        # ── Risk distribution across all fields ─────────────────────
        all_fields = [fp for plan in attack_plans for fp in plan.fields]
        high_count = sum(1 for fp in all_fields if fp.risk_score >= 8)
        mid_count  = sum(1 for fp in all_fields if 5 <= fp.risk_score < 8)
        low_count  = sum(1 for fp in all_fields if fp.risk_score < 5)
        llm_pages  = sum(1 for p in attack_plans if p.planned_by == "llm")

        stat_html = f"""
        <div class="plan-section-meta">
            <div class="plan-stat-card">
                <div class="ps-count">{len(attack_plans)}</div>
                <div class="ps-label">Pages planned</div>
            </div>
            <div class="plan-stat-card">
                <div class="ps-count">{len(all_fields)}</div>
                <div class="ps-label">Fields analyzed</div>
            </div>
            <div class="plan-stat-card ps-high">
                <div class="ps-count">{high_count}</div>
                <div class="ps-label">High risk (8-10)</div>
            </div>
            <div class="plan-stat-card ps-mid">
                <div class="ps-count">{mid_count}</div>
                <div class="ps-label">Medium risk (5-7)</div>
            </div>
            <div class="plan-stat-card ps-low">
                <div class="ps-count">{low_count}</div>
                <div class="ps-label">Low risk (1-4)</div>
            </div>
            <div class="plan-stat-card" style="background:#faf5ff;border-color:#d6bcfa;">
                <div class="ps-count" style="color:#6b46c1;">{llm_pages}</div>
                <div class="ps-label" style="color:#6b46c1;">LLM planned</div>
            </div>
        </div>"""

        # ── Per-page plan cards ──────────────────────────────────────
        cards_html = ""
        for plan in attack_plans:
            sorted_fields = sorted(plan.fields, key=lambda f: f.risk_score, reverse=True)
            fields_rows = ""
            for fp in sorted_fields:
                color = _risk_color(fp.risk_score)
                checks_html = "".join(
                    f'<span class="plan-check-badge priority-{min(i, 2)}">{self._escape(c)}</span>'
                    for i, c in enumerate(fp.priority_checks)
                ) or '<span style="color:#a0aec0">—</span>'

                # Cross-page indicator
                rationale_text = fp.rationale or ""
                cross_tag = ""
                cross_keywords = ["cross-page", "stored", "second-order", "another page",
                                   "格納型", "別ページ", "クロスページ"]
                if any(kw.lower() in rationale_text.lower() for kw in cross_keywords):
                    cross_tag = '<span class="cross-page-tag">⚠ Cross-page</span> '

                # LLM-generated payloads
                payload_html = ""
                if fp.custom_payloads:
                    payload_items = ""
                    for check_type, payloads in fp.custom_payloads.items():
                        if not payloads:
                            continue
                        codes = "".join(
                            f'<code>{self._escape(p)}</code>' for p in payloads[:6]
                        )
                        payload_items += f'<div class="plan-payload-type">{self._escape(check_type)}</div>{codes}'
                    if payload_items:
                        payload_html = f"""
                        <span class="plan-payloads-toggle">{self._t("report.plan.payloads.show_count", count=sum(len(v) for v in fp.custom_payloads.values()))}</span>
                        <div class="plan-payload-list">{payload_items}</div>"""

                fields_rows += f"""
                <div class="plan-field-row">
                    <div class="plan-field-name">{self._escape(fp.name)}</div>
                    <div><div class="plan-risk-badge" style="background:{color}">{fp.risk_score}</div></div>
                    <div class="plan-checks">{checks_html}</div>
                    <div class="plan-rationale-col">
                        <div class="plan-rationale">{cross_tag}{self._escape(rationale_text)}</div>
                        {payload_html}
                    </div>
                </div>"""

            planned_by_label = "🤖 AI (LLM)" if plan.planned_by == "llm" else "📐 Heuristic"
            by_class = "plan-by llm" if plan.planned_by == "llm" else "plan-by"
            cards_html += f"""
            <div class="plan-card">
                <div class="plan-card-header">
                    <div class="plan-header-left">
                        <div class="plan-url">{self._escape(plan.url)}</div>
                        <div class="plan-purpose">{self._escape(plan.page_purpose)}</div>
                        <div class="{by_class}">{planned_by_label} · {len(plan.fields)} fields</div>
                    </div>
                    <div class="plan-toggle">▾</div>
                </div>
                <div class="plan-fields">
                    <div class="plan-cols-header">
                        <span>Field / Parameter</span><span>Risk</span>
                        <span>Priority Checks</span><span>Rationale &amp; LLM Payloads</span>
                    </div>
                    {fields_rows or '<div class="no-plans">No testable fields found.</div>'}
                </div>
            </div>"""

        return f"""
    <div class="section">
        <h2>🗺 Attack Plan — Phase 2 ({len(attack_plans)} page{'s' if len(attack_plans) != 1 else ''})</h2>
        <p style="color:#718096;font-size:.9rem;margin-bottom:16px;">
            {self._t("report.plan.note")}
        </p>
        {stat_html}
        {cards_html}
    </div>"""

    def _build_page_flow_html(self, page_graph: dict, url_finding_counts: dict = None) -> str:
        """
        ビジュアルサイトマップ。3つの表示モード（コンパクト / スクショ / 一覧）を切り替えられる
        自己完結 (CDN なし) の SVG + JS として埋め込む。各遷移には「どの要素をクリックして
        そのページへ来たか」(via) を、ノードにはページのスクリーンショットを保持する。

        page_graph: {url: {"parent", "depth", "forms", "inputs", "params",
                            "via": {text,selector,rect,viewport}, "screenshot_b64": str}}
        url_finding_counts: {url: count}  検出ありは赤くマーキング
        """
        if not page_graph:
            return ""

        import json as _json
        from .request_logger import redact_url as _redact_url
        from .traffic_reader import _redact_authority_userinfo, _redact_link_url_params

        def _safe_graph_url(raw: str) -> str:
            if not raw:
                return ""
            safe = _redact_url(raw)
            if _redact_link_url_params(safe) == "[redacted-url]":
                return "[redacted-url]"
            return _redact_authority_userinfo(safe)

        t = self._t
        url_finding_counts = url_finding_counts or {}
        # 伏せた後の URL が重なる親子・兄弟で図のキーが衝突しないよう一意名を割り当てる（重ならなければ不変）。
        names = {
            real: name
            for name, real in url_scope.numbered_shown_urls(page_graph, _safe_graph_url).items()
        }

        nodes = []
        use_node_href = False
        for url, info in page_graph.items():
            findings = int(url_finding_counts.get(url, 0))
            raw_parent = info.get("parent") or ""
            parent_name = names[raw_parent] if raw_parent in names else _safe_graph_url(raw_parent)
            safe_url = _safe_graph_url(url)
            shown = names[url]
            node = {
                "url": shown,
                "parent": parent_name,
                "depth": int(info.get("depth", 0) or 0),
                "forms": int(info.get("forms", 0) or 0),
                "inputs": int(info.get("inputs", 0) or 0),
                "params": int(info.get("params", 0) or 0),
                "findings": findings,
                "status": "vuln" if findings > 0 else "done",
                "via": info.get("via") or None,
                "shot": info.get("screenshot_b64") or "",
            }
            # 壊れた URL はリンクなし、番号付きで区別した URL は番号無しの伏せ字 URL をリンク先にする。
            if safe_url == "[redacted-url]":
                node["href"] = ""
                use_node_href = True
            elif shown != safe_url:
                node["href"] = safe_url
                use_node_href = True
            nodes.append(node)
        # 自参照・循環する親があると図の JS が再帰・while で止まるため、閉路を作る parent だけ O(n) で切る。
        # state: 0=未確認, 1=探索中, 2=確認済み。閉路へ入る尾のノードの親は維持する。
        by_url = {n["url"]: n for n in nodes}
        state: dict[str, int] = {}
        for n in nodes:
            u = n["url"]
            if state.get(u, 0) == 2:
                continue
            path: list[str] = []
            cur = u
            while cur and cur in by_url and state.get(cur, 0) == 0:
                state[cur] = 1
                path.append(cur)
                cur = by_url[cur]["parent"]
            if cur and state.get(cur, 0) == 1:
                by_url[path[-1]]["parent"] = ""
            for v in path:
                state[v] = 2
        vuln_count = sum(1 for n in nodes if n["status"] == "vuln")
        done_count = len(nodes) - vuln_count
        # Serialize for an HTML <script> context: escape characters that could break out
        # of the script tag (e.g. attacker-controlled link text containing "</script>").
        nodes_json = (
            _json.dumps(nodes)
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("&", "\\u0026")
        )

        # テキストフォールバック (ツリー)
        def _fb_row(url, info):
            n = url_finding_counts.get(url, 0)
            col = "#f85149" if n > 0 else "#8b949e"
            indent = "&nbsp;" * 3 * int(info.get("depth", 0) or 0)
            tail = f' <span style="color:#f85149">({n} findings)</span>' if n > 0 else ""
            safe_url = _safe_graph_url(url)
            shown = names[url]
            if safe_url == "[redacted-url]":
                label_html = self._escape(shown)
            else:
                label_html = (
                    f'<a href="{self._escape(safe_url)}" target="_blank" style="color:inherit">'
                    f'{self._escape(shown)}</a>'
                )
            return (
                f'<li style="padding:2px 0;font-family:monospace;font-size:.78rem;color:{col}">'
                f'{indent}↳ {label_html}{tail}</li>'
            )
        fallback_items = "".join(_fb_row(u, info) for u, info in page_graph.items())

        header = f"""
    <div class="section" id="site-map-section">
        <h2>🗺 Visual Site Map ({len(page_graph)} pages)</h2>
        <div class="sm-toolbar">
            <span class="sm-pill">{t('report.sitemap.pill')} <strong>{len(page_graph)}</strong></span>
            <input id="rpt-sm-search" class="sm-search" placeholder="{t('report.sitemap.search')}" oninput="rptSmSearch(this.value)">
            <span class="sm-modes">
                <button class="sm-mode-btn active" id="rpt-sm-m-compact" type="button" onclick="rptSmMode('compact')">{t('report.sitemap.mode.compact')}</button>
                <button class="sm-mode-btn" id="rpt-sm-m-shots" type="button" onclick="rptSmMode('shots')">{t('report.sitemap.mode.shots')}</button>
                <button class="sm-mode-btn" id="rpt-sm-m-explorer" type="button" onclick="rptSmMode('explorer')">{t('report.sitemap.mode.explorer')}</button>
            </span>
            <button class="sm-pill sm-btn" type="button" onclick="rptSmExpand(true)">{t('report.sitemap.expand_all')}</button>
            <button class="sm-pill sm-btn" type="button" onclick="rptSmExpand(false)">{t('report.sitemap.collapse_all')}</button>
            <button class="sm-pill sm-btn" type="button" onclick="rptSmZoom(0.8)">－</button>
            <button class="sm-pill sm-btn" type="button" onclick="rptSmZoom(1.25)">＋</button>
            <button class="sm-pill sm-btn" type="button" onclick="rptSmReset()">⟲</button>
            <span class="sm-pill sm-spacer"></span>
            <span class="sm-pill"><span class="sm-dot" style="background:#388bfd"></span>{t('report.sitemap.legend.done')} {done_count}</span>
            <span class="sm-pill"><span class="sm-dot" style="background:#f85149"></span>{t('report.sitemap.legend.vuln')} {vuln_count}</span>
        </div>
        <div id="rpt-sm-wrap" style="position:relative;height:560px;background:#0a0c0f;border:1px solid #21262d;border-radius:8px;overflow:hidden">
            <svg id="rpt-sm-svg" style="width:100%;height:100%;display:block"></svg>
            <div id="rpt-sm-explorer" style="position:absolute;inset:8px;display:none;gap:8px"></div>
            <div id="rpt-sm-tip" style="position:absolute;display:none;z-index:3;max-width:340px;background:rgba(13,17,23,.96);border:1px solid #30363d;color:#e6edf3;border-radius:6px;padding:6px 8px;font-size:.72rem;pointer-events:none;box-shadow:0 8px 24px rgba(0,0,0,.45)"></div>
            <div id="rpt-sm-pop" style="position:absolute;display:none;z-index:5;width:340px;background:rgba(13,17,23,.97);border:1px solid #58a6ff;border-radius:10px;padding:10px;font-size:.74rem;box-shadow:0 10px 30px rgba(0,0,0,.6)"></div>
            <div id="rpt-sm-fallback" style="display:none;position:absolute;inset:8px;overflow:auto;padding:8px;background:#0d1117;border-radius:6px">
                <ul style="list-style:none;padding:0;margin:0">{fallback_items}</ul>
            </div>
        </div>
        <p style="font-size:.75rem;color:#718096;margin-top:6px">
            {t('report.sitemap.hint')}
        </p>
        <style>
            .sm-toolbar {{ display:flex; gap:6px; align-items:center; margin-bottom:8px; flex-wrap:wrap; }}
            .sm-pill {{ background:rgba(13,17,23,.82); border:1px solid #30363d; color:#8b949e;
                        border-radius:999px; padding:4px 10px; font-size:.72rem; font-weight:700; white-space:nowrap; }}
            .sm-pill .sm-dot {{ width:8px; height:8px; border-radius:50%; display:inline-block; margin-right:5px; vertical-align:middle; }}
            .sm-spacer {{ flex:1; background:transparent; border:0; padding:0; }}
            .sm-btn {{ cursor:pointer; }}
            .sm-btn:hover {{ color:#e6edf3; border-color:#58a6ff; }}
            .sm-search {{ background:#0d1117; border:1px solid #30363d; color:#e6edf3; border-radius:6px; padding:4px 9px; font-size:.72rem; width:140px; }}
            .sm-modes {{ display:inline-flex; border:1px solid #30363d; border-radius:6px; overflow:hidden; }}
            .sm-mode-btn {{ background:transparent; border:0; color:#8b949e; cursor:pointer; padding:4px 9px; font-size:.72rem; font-weight:700; }}
            .sm-mode-btn.active {{ background:#1f6feb; color:#fff; }}
            #rpt-sm-svg .sm-node-g {{ cursor:pointer; }}
            .rsm-trow {{ display:flex; align-items:center; gap:6px; padding:4px 6px; border-radius:6px; cursor:pointer; white-space:nowrap; font-size:.76rem; color:#c9d1d9; }}
            .rsm-trow:hover {{ background:#161b22; }}
            .rsm-trow.sel {{ background:rgba(56,139,253,.18); outline:1px solid #58a6ff; }}
            .rsm-caret {{ width:12px; color:#8b949e; text-align:center; flex-shrink:0; }}
            .rsm-cnt {{ margin-left:auto; color:#8b949e; font-size:.68rem; }}
        </style>
        <script>"""
        data_js = f"\nvar RPT_SM_NODES = {nodes_json};\n"
        return header + data_js + _render_sitemap_js(t, use_node_href=use_node_href) + "\n        </script>\n    </div>"

    def _format_request(self, req: dict) -> str:
        if not req:
            return '<div class="network-box"><h4>Request</h4><div class="network-content">N/A</div></div>'
        method = req.get("method", "GET")
        url = req.get("url", "")
        # Authorization/Cookie/X-Api-Key 等の認証ヘッダはレポート成果物へ平文で残さない
        # （request_logger と同じ _redact_headers を単一の真実として再利用）。
        from .request_logger import _redact_headers
        headers = _redact_headers(req.get("headers", {}))
        body = req.get("post_data", "") or ""
        headers_text = "\n".join(f"{k}: {v}" for k, v in list(headers.items())[:10])
        content = f"{method} {url}\n\n{headers_text}"
        if body:
            content += f"\n\n{output_masks.clip(body, 500)}"
        return f'<div class="network-box"><h4>HTTP Request</h4><div class="network-content">{self._escape(content)}</div></div>'

    def _format_response(self, resp: dict, finding: Finding) -> str:
        if not resp:
            return '<div class="network-box"><h4>Response</h4><div class="network-content">N/A</div></div>'
        status = resp.get("status", "")
        # Set-Cookie 等の機微な応答ヘッダも伏字化する。
        from .request_logger import _redact_headers
        headers = _redact_headers(resp.get("headers", {}))
        body = finding.response.get("body", "") or ""
        headers_text = "\n".join(f"{k}: {v}" for k, v in list(headers.items())[:10])
        content = f"HTTP {status}\n\n{headers_text}"
        if body:
            content += f"\n\n{output_masks.clip(body, 1000)}"
        return f'<div class="network-box"><h4>HTTP Response</h4><div class="network-content">{self._escape(content)}</div></div>'

    def _format_structured_evidence(self, finding: Finding) -> str:
        evidence_type = getattr(finding, "evidence_type", "") or finding.check_type
        details = getattr(finding, "evidence_details", {}) or {}
        try:
            from wscan.content_provenance import normalize_injection_signals
            injection_signals, discarded_count = normalize_injection_signals(
                details.get("injection_signals", ()),
                previously_discarded=details.get("injection_signals_discarded_count", 0),
            )
        except Exception:
            injection_signals, discarded_count = [], 0
        steps = getattr(finding, "reproduction_steps", []) or []
        if not details and not steps and not evidence_type and not injection_signals:
            return ""

        # 明示的な verification_state を legacy boolean より優先する。verified=False でも
        # state="assumed"（Agent 仮説など一度も retry していない finding）を "not reproduced"
        # ＝失敗した再現試行、と偽らないため。state 空（旧 Finding）だけ verified に fallback。
        state = getattr(finding, "verification_state", "")
        if state == "reproduced":
            v_label = "reproduced"
        elif state == "assumed":
            v_label = "assumed (not re-verified)"
        elif state == "unreproduced":
            v_label = "not reproduced"
        elif state == "skipped":
            v_label = "skipped (needs review)"
        elif not getattr(finding, "verified", True):
            v_label = "not reproduced"
        else:
            v_label = "reproduced/assumed"

        cells = [
            ("Evidence Type", evidence_type),
            ("Confidence", getattr(finding, "confidence", "tentative")),
            ("Verification", v_label),
        ]
        if injection_signals:
            labels = ", ".join(
                f"{signal['pattern']} ({signal['start']}–{signal['end']})"
                if "start" in signal else signal["pattern"]
                for signal in injection_signals
            )
            cells.append(("Prompt Injection Signals", labels))
        if discarded_count:
            cells.append(("Discarded Injection Signal Values", discarded_count))
        reserved = {"injection_signals", "injection_signals_discarded_count"}
        for key, value in [(k, v) for k, v in details.items() if k not in reserved][:8]:
            cells.append((str(key).replace("_", " ").title(), value))

        cells_html = "".join(
            '<div class="evidence-cell">'
            f'<div class="k">{self._escape(k)}</div>'
            f'<div class="v">{self._escape(self._short_value(v))}</div>'
            '</div>'
            for k, v in cells
        )
        steps_html = ""
        if steps:
            steps_html = "<ol class=\"repro-list\">" + "".join(
                f"<li>{self._escape(step)}</li>" for step in steps[:8]
            ) + "</ol>"
        return f"""
        <div class="finding-detail">
            <h4>Structured Evidence</h4>
            <div class="evidence-grid">{cells_html}</div>
            {steps_html}
        </div>"""

    def _short_value(self, value) -> str:
        if isinstance(value, (dict, list)):
            text = json.dumps(value, ensure_ascii=False)
        else:
            text = str(value)
        text = output_masks.mask(text)
        return text if len(text) <= 240 else text[:237] + "..."

    def _build_remediation_summary_html(self, findings: list[Finding]) -> str:
        if not findings:
            return ""
        try:
            from .action_plan import build_action_plan
            plan = build_action_plan(findings)
        except Exception:
            return ""

        tasks = plan.get("tasks", [])
        review_items = plan.get("review_items", [])
        if not tasks and not review_items:
            return ""

        task_cards = ""
        for task in tasks:
            priority = self._escape(task.get("priority", "P3"))
            priority_class = priority.lower()
            related = task.get("related_findings", [])
            related_html = ""
            if related:
                related_html = (
                    f'<div class="remediation-related">Related findings: '
                    f'{len(related)} additional path(s)</div>'
                )
            v_state = task.get("verification_state", "") or "reproduced/assumed"
            confirm_html = (
                f'<span class="badge-unconfirmed" title="{self._t("report.badge.needs_manual.title")}">'
                f'{self._t("report.badge.needs_manual")}</span>'
                if task.get("needs_confirmation")
                else ""
            )
            task_cards += f"""
            <div class="remediation-card {priority_class}">
                <div class="remediation-head">
                    <span class="priority-pill {priority_class}">{priority}</span>
                    <span class="remediation-title">{self._escape(task.get("title", ""))}</span>
                    {confirm_html}
                </div>
                <div class="remediation-meta">
                    <span>{self._escape(task.get("check_type", ""))}</span>
                    <span>{self._escape(task.get("severity", ""))}</span>
                    <span>{self._escape(task.get("confidence", ""))}</span>
                    <span>{self._escape(task.get("evidence_type", ""))}</span>
                    <span>verify: {self._escape(v_state)}</span>
                </div>
                <div><code>{self._escape(task.get("field_name", ""))}</code></div>
                <div class="remediation-evidence">{self._escape(task.get("evidence", ""))}</div>
                {related_html}
            </div>"""

        review_html = ""
        if review_items:
            rows = ""
            for item in review_items[:20]:
                rows += f"""
                <div class="review-item">
                    <b>{self._escape(item.get("id", ""))}</b>
                    {self._escape(item.get("check_type", ""))}
                    / <code>{self._escape(item.get("field_name", ""))}</code>
                    / {self._escape(item.get("confidence", ""))}
                    / verified={self._escape(str(item.get("verified", "")))}
                    / verify={self._escape(", ".join(item.get("verification_states") or [item.get("verification_state", "") or "unknown"]))}
                    / related={len(item.get("related_signals", []))}
                    <br>{self._escape(item.get("reason", ""))}
                </div>"""
            if len(review_items) > 20:
                rows += f'<div class="review-item">Showing first 20 of {len(review_items)} review-only signals.</div>'
            review_html = f"""
            <div class="review-list">
                <h3>Review-only Signals ({len(review_items)})</h3>
                {rows}
            </div>"""

        return f"""
        <div class="section">
            <h2>Remediation Summary ({len(tasks)} tasks)</h2>
            <p class="note" style="margin-bottom:14px">
                Confirmed or likely findings are grouped by fix target. Tentative or unreproduced signals are kept separate for manual review.
            </p>
            <div class="remediation-grid">
                {task_cards}
            </div>
            {review_html}
        </div>"""

    def _build_scan_checklist_html(self, scan_matrix: list[dict]) -> str:
        if not scan_matrix:
            return ""
        summary: dict[str, int] = {}
        for row in scan_matrix:
            status = row.get("status", "tested")
            summary[status] = summary.get(status, 0) + 1

        summary_html = " ".join(
            f'<span class="status-pill status-{self._escape(status)}">{self._escape(status)}: {count}</span>'
            for status, count in sorted(summary.items())
        )
        rows_html = ""
        for row in scan_matrix[:500]:
            status = row.get("status", "tested")
            rows_html += f"""
            <tr>
                <td><span class="status-pill status-{self._escape(status)}">{self._escape(status)}</span></td>
                <td>{self._escape(row.get("check", ""))}</td>
                <td>{self._escape(row.get("location", ""))}</td>
                <td><code>{self._escape(row.get("field_name", ""))}</code></td>
                <td>{self._escape(row.get("url", ""))}</td>
                <td>{self._escape(row.get("severity", "") or row.get("note", ""))}</td>
            </tr>"""

        truncated = ""
        if len(scan_matrix) > 500:
            truncated = f"<p class=\"note\">Showing first 500 of {len(scan_matrix)} checklist rows.</p>"

        return f"""
        <div class="section">
            <h2>Scan Checklist ({len(scan_matrix)} checks)</h2>
            <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px">{summary_html}</div>
            <div class="table-scroll">
            <table class="checklist-table">
                <thead>
                    <tr>
                        <th>Status</th>
                        <th>Check</th>
                        <th>Location</th>
                        <th>Field</th>
                        <th>URL</th>
                        <th>Severity / Note</th>
                    </tr>
                </thead>
                <tbody>{rows_html}</tbody>
            </table>
            </div>
            {truncated}
        </div>"""

    def _build_observability_html(self, observability: dict, findings_count: int = 0) -> str:
        """劣化・脱落した probe/wave を Finding と分離して明示する。"""
        t = self._t
        total = int(observability.get("total", 0) or 0)
        categories = observability.get("by_category", {}) or {}
        samples = observability.get("samples", []) or []
        llm_calls = int(observability.get("llm_calls", 0) or 0)
        from wscan.terminal_outcome import terminal_outcome
        scan_status = str(observability.get("scan_status") or "done").lower()
        outcome = observability.get("terminal_outcome") or terminal_outcome(
            scan_status,
            "; ".join(str(reason) for reason in observability.get("completion_reasons", [])),
        )
        status_html = ""
        if scan_status not in {"idle", "scanning", "running"} and not outcome["is_success"]:
            reason_text = self._escape(outcome.get("reason", "")) if not outcome["is_success"] else ""
            status_html = (
                f'<p style="color:{outcome["color"]};font-weight:700">{self._escape(outcome["label"])}</p>'
                + (f'<p style="color:{outcome["color"]}">Reason: {reason_text}</p>' if reason_text else "")
            )
        none_label = t("report.common.none")
        category_html = "".join(
            f"<li><code>{self._escape(category)}</code>: {count}</li>"
            for category, count in sorted(categories.items())
        ) or f"<li>{none_label}</li>"
        sample_html = "".join(
            f"<li><code>{self._escape(str(sample))}</code></li>"
            for sample in samples
        ) or f"<li>{none_label}</li>"
        budget_html = ""
        if skipped := observability.get("budget_skipped"):
            budget_html = (
                '<p style="color:#975a16;font-weight:600">'
                + t('report.observability.budget_skipped', items=self._escape(", ".join(map(str, skipped))))
                + "</p>")
            if any(str(item).startswith("connection_tpm:") for item in skipped):
                budget_html += f'<p style="color:#975a16">{t("report.observability.budget_tpm")}</p>'
        warning = ""
        if total:
            warning = (
                '<p style="color:#975a16;font-weight:600;margin-top:10px">'
                f'{observability_caveat(findings_count, self.lang)}</p>'
            )
        return f"""
        <div class="section observability-section">
            <h2>{t('report.observability.heading')}</h2>
            {status_html}<p>{t('report.observability.dropped', total=total)}</p>
            <p>{t('report.observability.llm_calls', count=llm_calls)}</p>
            {warning}{budget_html}
            <h3 style="margin-top:14px">by_category</h3>
            <ul>{category_html}</ul>
            <h3 style="margin-top:14px">{t('report.observability.samples')}</h3>
            <ul>{sample_html}</ul>
        </div>"""

    def _build_coverage_html(self, coverage: dict) -> str:
        """到達性、試行結果、HTTP status を Finding と分離して表示する。

        coverage 未提供（Agent モード等 metrics を渡さない caller）では None/空 dict に
        なる。矛盾した「Findings: 0」セクションを描画せず、セクションごと省略する。
        """
        if not coverage:
            return ""
        t = self._t

        auth_verification_status = coverage.get("auth_verification_status")
        scan_status = str(coverage.get("scan_status") or "").lower()
        completion_reasons = coverage.get("completion_reasons") or []
        from wscan.terminal_outcome import terminal_outcome
        outcome = coverage.get("terminal_outcome") or terminal_outcome(
            scan_status or "done", "; ".join(str(reason) for reason in completion_reasons)
        )
        status_banner = ""
        if scan_status and not outcome["is_success"]:
            color = outcome["color"]
            reasons = self._escape(outcome.get("reason", "")) if not outcome["is_success"] else ""
            status_banner = (
                f'<p style="color:{color};font-weight:700">{self._escape(outcome["label"])}</p>'
                + (f'<p style="color:{color}">Reason: {reasons}</p>' if reasons else "")
            )
        auth_reasons = coverage.get("auth_verification_reasons") or []
        coverage_gaps = coverage.get("coverage_gaps") or []
        auth_cov_html = ""
        if auth_verification_status:
            is_ver = auth_verification_status == "verified"
            cov_color = "#2f855a" if is_ver else "#b7791f"
            reasons_html = ""
            if auth_reasons and not is_ver:
                reasons_html = f"<p style='color:#718096;font-size:.85rem;margin-top:4px'>Reasons: {self._escape(', '.join(auth_reasons))}</p>"
            auth_cov_html = f"""
            <h3 style="margin-top:14px">Agent Auth Ground-Truth Verification</h3>
            <p>Status: <strong style="color:{cov_color}">{self._escape(auth_verification_status)}</strong></p>
            {reasons_html}"""
        gaps_html = ""
        if coverage_gaps:
            gaps_items = "".join(f"<li><code>{self._escape(g)}</code></li>" for g in coverage_gaps)
            gaps_html = f"""
            <h3 style="margin-top:14px">Coverage Gaps</h3>
            <ul>{gaps_items}</ul>"""

        if not coverage.get("http_status") and (auth_verification_status or coverage_gaps or status_banner):
            return f"""
        <div class="section coverage-section">
            <h2>{t('report.coverage.heading')}</h2>{status_banner}{auth_cov_html}
            {gaps_html}
        </div>"""

        none_label = t("report.common.none")
        http_status = coverage.get("http_status", {}) or {}
        reached_count = self._escape(coverage.get("reached_count", 0))
        attempts = self._escape(coverage.get("attempts", 0))
        findings_total = self._escape(coverage.get("findings_total", 0))
        http_total = self._escape(http_status.get("total", 0))
        blocked_raw = http_status.get("blocked", 0) or 0
        blocked = self._escape(blocked_raw)
        server_error = self._escape(http_status.get("server_error", 0))
        client_error = self._escape(http_status.get("client_error", 0))

        by_status = coverage.get("by_status", {}) or {}
        by_status_html = "".join(
            f"<li><code>{self._escape(status)}</code>: {self._escape(count)}</li>"
            for status, count in sorted(by_status.items(), key=lambda item: str(item[0]))
        ) or f"<li>{none_label}</li>"
        reached_rows = "".join(
            "<tr>" f"<td>{self._escape(url)}</td>" "</tr>"
            for url in (coverage.get("reached_urls", []) or [])
        ) or f'<tr><td colspan="1">{none_label}</td></tr>'
        unreached_rows = "".join(
            "<tr>"
            f"<td>{self._escape((row or {}).get('url', ''))}</td>"
            f"<td>{self._escape((row or {}).get('reason', ''))}</td>"
            "</tr>"
            for row in (coverage.get("unreached", []) or [])
            if isinstance(row, dict)
        ) or f'<tr><td colspan="2">{none_label}</td></tr>'
        blocked_warning = ""
        try:
            has_blocked = int(blocked_raw) > 0
        except (TypeError, ValueError):
            has_blocked = False
        if has_blocked:
            blocked_warning = (
                '<p style="color:#975a16;font-weight:600;margin-top:10px">'
                f'{t("report.coverage.blocked_warning", blocked=blocked)}</p>'
            )

        user_skipped_html = ""
        if coverage.get("user_skipped_count"):
            items = "".join(
                f"<li><code>{self._escape(row.get('field', ''))}</code> "
                f"({self._escape(row.get('location', ''))}) {self._escape(row.get('url', ''))}"
                + (f" — {t('report.coverage.user_skipped.' + row['reason'])}" if row.get("reason") else "")
                + "</li>"
                for row in coverage.get("user_skipped", [])
            )
            user_skipped_html = (
                '<p style="color:#975a16;font-weight:600;margin-top:10px">'
                f'{t("report.coverage.user_skipped", count=self._escape(coverage["user_skipped_count"]))}</p>'
                f"<ul>{items}</ul>"
            )

        # check レベル coverage: in-scope の scanner 数と未実行（未選択）の検査を出す。
        # 「in-scope＝実行対象」であって「実行済み」ではない点をラベルで明確にする。
        cc = coverage.get("check_coverage", {}) or {}
        completion = coverage.get("evidence_completion") or {}
        completion_html = ""
        if completion:
            entries = ", ".join(
                f'{self._escape(check)}: {self._escape(item.get("status", "EVIDENCE_INCOMPLETE"))}'
                for check, item in completion.get("checks", {}).items()
            )
            completion_html = (
                '<h3>Evidence completion</h3>'
                f'<p><strong>{self._escape(completion.get("status", "EVIDENCE_INCOMPLETE"))}</strong></p>'
                f'<p>{entries}</p>'
                '<p>Missing evidence, unknown plans and uninstrumented paths are incomplete. '
                'Timeout, blocked and skipped outcomes are not successful negative coverage. '
                'Finding counts and check selection are separate.</p>'
            )
        check_coverage_html = ""
        if cc:
            cc_status = self._escape(cc.get("coverage_status", ""))
            cc_sel = self._escape(cc.get("selected_count", 0))
            cc_total = self._escape(cc.get("registry_total", 0))
            not_selected = cc.get("not_selected", []) or []
            not_selected_reasons = cc.get("not_selected_reasons") or {}
            not_selected_parts = []
            for c in not_selected:
                reasons = not_selected_reasons.get(c)
                if reasons:
                    reason_text = "; ".join(self._escape(r) for r in reasons)
                    not_selected_parts.append(f"<code>{self._escape(c)}</code> ({reason_text})")
                else:
                    not_selected_parts.append(f"<code>{self._escape(c)}</code>")
            not_selected_html = ", ".join(not_selected_parts) or none_label
            cc_warning = ""
            if cc.get("coverage_status") in ("PARTIAL", "INCOMPLETE"):
                cc_warning = (
                    '<p style="color:#b45309">'
                    f'{t("report.coverage.check.warning")}</p>'
                )
            # 設定に未知の検査名（誤記等）があれば、全 check 選択でも COMPLETE 表示に紛れて
            # 無視されるため、設定警告として明示する（config は argparse choices 未検証）。
            unknown_selected = cc.get("unknown_selected", []) or []
            unknown_html = ""
            if unknown_selected:
                names = ", ".join(f"<code>{self._escape(c)}</code>" for c in unknown_selected)
                unknown_html = (
                    '<p style="color:#b00">'
                    f'{t("report.coverage.check.unknown", names=names)}</p>'
                )
            check_coverage_html = (
                f'<h3 style="margin-top:14px">{t("report.coverage.check.heading")}</h3>'
                f'<p>{t("report.coverage.check.summary", selected=cc_sel, total=cc_total, status=cc_status)}</p>'
                f"{cc_warning}"
                f"{unknown_html}"
                f'<p>{t("report.coverage.check.not_selected", names=not_selected_html)}</p>'
            )

        # prerequisite 会計: 選択されたが実行条件（前提／state profile）を満たさず
        # 実質検査できない check を理由付きで出す。「選択済み＝検査済み」ではない点を明示し、
        # 0 findings=安全 の誤解を防ぐ。前提不足と state profile skip を1表に併記する。
        from .check_coverage import localize_prerequisite_reasons, localize_state_profile_reason
        prereq_html = ""
        pcov = coverage.get("prerequisite_coverage", {}) or {}
        missing = pcov.get("prerequisite_missing", []) or []
        profile_skipped = pcov.get("state_profile_skipped", []) or []
        unmet_rows = [
            (
                (m or {}).get("check", ""),
                t("report.coverage.prereq.kind.missing"),
                ", ".join(localize_prerequisite_reasons(m, self.lang)),
            )
            for m in missing
            if isinstance(m, dict)
        ] + [
            (
                (s or {}).get("check", ""),
                t("report.coverage.prereq.kind.state_profile"),
                localize_state_profile_reason((s or {}).get("reason", ""), self.lang),
            )
            for s in profile_skipped
            if isinstance(s, dict)
        ]
        if unmet_rows:
            rows = "".join(
                "<tr>"
                f"<td><code>{self._escape(check)}</code></td>"
                f"<td>{self._escape(kind)}</td>"
                f"<td>{self._escape(reason)}</td>"
                "</tr>"
                for check, kind, reason in unmet_rows
            )
            prereq_html = (
                f'<h3 style="margin-top:14px">{t("report.coverage.prereq.heading")}</h3>'
                f'<p style="color:#b45309">{t("report.coverage.prereq.note")}</p>'
                '<div class="table-wrap"><table><thead><tr>'
                f'<th>{t("report.coverage.table.check")}</th>'
                f'<th>{t("report.coverage.table.kind")}</th>'
                f'<th>{t("report.coverage.table.reason")}</th>'
                f"</tr></thead><tbody>{rows}</tbody></table></div>"
            )

        # capability matrix: in-scope の scanner × carrier の射程を可視化する。
        # 純粋 renderer が生成した安全な HTML 断片をそのまま埋める（空 matrix では空文字）。
        capability_matrix_html = ""
        cap_matrix = coverage.get("capability_matrix", {}) or {}
        if cap_matrix:
            try:
                from .scanner_contract import render_capability_matrix_html
                capability_matrix_html = render_capability_matrix_html(cap_matrix, lang=self.lang)
            except Exception:
                capability_matrix_html = ""

        transport_rows = "".join(
            "<tr>" + "".join(f"<td>{self._escape(row.get(key, ''))}</td>"
                             for key in ("url", "unit", "status", "reason", "details")) + "</tr>"
            for row in coverage.get("transport_security", [])
        )
        transport_html = (
            '<h3>Transport security observations</h3><p>Gaps are untested, not safe. '
            'A negotiated connection does not enumerate all server protocols or ciphers.</p>'
            '<div class="table-wrap"><table><thead><tr><th>URL</th><th>Probe</th><th>Status</th>'
            f'<th>Reason</th><th>Evidence</th></tr></thead><tbody>{transport_rows}</tbody></table></div>'
        ) if transport_rows else ""
        return f"""
        <div class="section coverage-section">
            <h2>{t('report.coverage.heading')}</h2>{status_banner}<p>{t('report.coverage.summary', reached=reached_count, attempts=attempts, findings=findings_total)}</p>
            {check_coverage_html}
            {completion_html}
            {prereq_html}
            {capability_matrix_html}{transport_html}
            <h3 style="margin-top:14px">{t('report.coverage.by_status')}</h3>
            <ul>{by_status_html}</ul>
            <h3 style="margin-top:14px">HTTP status</h3>
            <p>total: <strong>{http_total}</strong> / blocked (403/429): <strong>{blocked}</strong> /
            client_error (4xx): <strong>{client_error}</strong> /
            server_error: <strong>{server_error}</strong></p>
            {blocked_warning}{user_skipped_html}
            <h3 style="margin-top:14px">{t('report.coverage.reached')}</h3>
            <div class="table-wrap"><table><thead><tr><th>URL</th></tr></thead>
            <tbody>{reached_rows}</tbody></table></div>
            <h3 style="margin-top:14px">{t('report.coverage.unreached')}</h3>
            <div class="table-wrap"><table><thead><tr><th>URL</th><th>Reason</th></tr></thead>
            <tbody>{unreached_rows}</tbody></table></div>
        </div>"""

    def _build_llm_summary_html(self, summary: dict) -> str:
        if not summary:
            return ""
        provider = summary.get("provider", "none")
        if provider == "none":
            return ""
        fields = [
            ("Provider", provider),
            ("Model", summary.get("model", "")),
            ("Plans", summary.get("total_plans", 0)),
            ("LLM Plans", summary.get("llm_plans", 0)),
            ("Fallback Plans", summary.get("heuristic_plans", 0)),
        ]
        cells = "".join(
            '<div class="meta-item">'
            f'<span class="meta-label">{self._escape(label)}</span>'
            f'<span class="meta-value">{self._escape(value)}</span>'
            '</div>'
            for label, value in fields
        )
        role_models = summary.get("role_models") or {}
        role_html = ""
        if role_models:
            role_cells = "".join(
                '<div class="meta-item">'
                f'<span class="meta-label">{self._escape(role.title())}</span>'
                f'<span class="meta-value">{self._escape(model)}</span>'
                '</div>'
                for role, model in sorted(role_models.items())
            )
            role_html = f"""
            <h3 style="margin:16px 0 8px;font-size:1rem;color:#2d3748">Role Models</h3>
            <div class="scan-meta">{role_cells}</div>"""
        note = summary.get("note", "")
        note_html = f'<p class="note" style="margin-top:12px">{self._escape(note)}</p>' if note else ""
        return f"""
        <div class="section">
            <h2>LLM Runtime Summary</h2>
            <div class="scan-meta">{cells}</div>
            {role_html}
            {note_html}
        </div>"""

    @staticmethod
    def _escape(text: str) -> str:
        return (
            str(text)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#39;")
        )

    def _catalog_guidance_html(self, check_id: str) -> str:
        description = get_check_description(check_id, self.lang)
        if description is None:
            fallback = "一般的なチェックガイダンスは利用できません。" if self.lang == "ja" else "General check guidance is unavailable."
            return f'<div class="catalog-guidance" style="background:#f7f8fc;border-left:3px solid #5d5294;padding:10px 12px;font-size:.85rem"><h4 style="margin:0 0 6px;color:#5d5294;font-size:.72rem">{"一般的なチェックガイダンス" if self.lang == "ja" else "General check guidance"}</h4><p style="margin:4px 0">{fallback}</p></div>'

        labels = ("一般的なチェックガイダンス", "概要", "リスク", "緩和策", "参照") if self.lang == "ja" else ("General check guidance", "Overview", "Risk", "Mitigation", "References")
        fields = (description.short_description, description.risk_if_vulnerable, description.remediation_overview)
        parts = [f'<p><strong>{self._escape(label)}:</strong> {self._escape(value)}</p>'
                 for label, value in zip(labels[1:4], fields)]
        references = []
        for ref in get_check_references(check_id):
            text = f"{ref.kind} {ref.id}"
            safe_text = self._escape(text)
            if ref.url and re.match(r"^https?://", ref.url, re.IGNORECASE):
                references.append(f'<a href="{self._escape(ref.url)}">{safe_text}</a>')
            else:
                references.append(safe_text)
        if references:
            parts.append(f'<p><strong>{self._escape(labels[4])}:</strong> {" / ".join(references)}</p>')
        styled_parts = "".join(part.replace("<p>", '<p style="margin:4px 0">') for part in parts)
        return (f'<div class="catalog-guidance" style="background:#f7f8fc;border-left:3px solid #5d5294;padding:10px 12px;font-size:.85rem">'
                f'<h4 style="margin:0 0 6px;color:#5d5294;font-size:.72rem">{self._escape(labels[0])}</h4>{styled_parts}</div>')

    def _agent_badges_html(self, finding: Finding) -> str:
        """Agent由来の解釈と、任意の決定論再現結果を明示する。"""
        if getattr(finding, "source", "scanner") != "agent":
            return ""
        if getattr(finding, "agent_verified", False):
            return (
                f'<span class="badge-agent">{self._t("report.badge.agent")}</span>'
                f'<span class="badge-agent-verified">{self._t("report.badge.agent.verified")}</span>'
            )
        return f'<span class="badge-agent">{self._t("report.badge.agent.unconfirmed")}</span>'

    def _verification_badges_html(self, finding: Finding) -> str:
        """確証と未確証を verified の派生値で明示する。"""
        if finding.verified:
            return f'<span class="badge-confirmed">{self._t("report.badge.confirmed")}</span>'
        state = finding.verification_state
        assumed = (
            f'<span class="badge-assumed">{self._t("report.badge.assumed")}</span>'
            if state == "assumed" else ""
        )
        note = self._escape(finding.verification_note)
        return assumed + (
            f'<span class="badge-unconfirmed" '
            f'title="{self._t("report.badge.unconfirmed.title", note=note)}">'
            f'{self._t("report.badge.unconfirmed")}</span>'
        )

    # =========================================================================
    # F: Executive Report
    # =========================================================================

    def _build_executive_html(
        self, target, findings, visited_urls, checks,
        attack_plans, ctf_flags, page_graph, diff_result=None, scan_matrix=None,
        observability=None, coverage=None,
    ) -> str:
        """経営層向け: サマリーカード・リスク分布・コンプライアンス適合率・推奨事項。"""
        t = self._t
        scan_date = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        confirmed_findings = [f for f in findings if f.verified]
        hypothesis_findings = [f for f in findings if not f.verified]
        counts = {sev: sum(1 for f in confirmed_findings if f.severity == sev)
                  for sev in ["critical", "high", "medium", "low", "info"]}
        total = len(confirmed_findings)
        hypothesis_total = len(hypothesis_findings)
        agent_total = sum(
            1 for f in findings if getattr(f, "source", "scanner") == "agent"
        )
        agent_confirmed_total = sum(
            1 for f in findings
            if getattr(f, "source", "scanner") == "agent"
            and f.verified
        )
        agent_summary_html = ""
        if agent_total:
            agent_summary_html = f"""
            <div class="exec-card" style="border-left:4px solid #6b46c1">
              <div class="exec-count" style="color:#6b46c1">{agent_total}</div>
              <div class="exec-label">{t('report.exec.agent_label')}</div>
              <div style="font-size:.75rem;color:#718096;margin-top:6px">
                {t('report.exec.agent_breakdown', confirmed=agent_confirmed_total, unconfirmed=agent_total - agent_confirmed_total)}
              </div>
            </div>"""

        agent_auth_status = (coverage or {}).get("auth_verification_status")
        agent_auth_html = ""
        if agent_auth_status:
            is_ver = agent_auth_status == "verified"
            color = "#2f855a" if is_ver else "#b7791f"
            subtext = "ground-truth confirmed" if is_ver else "unverified claim (auth:login_not_verified)"
            agent_auth_html = f"""\n    <div class="exec-card" style="border-left:4px solid {color}">
      <div class="exec-count" style="color:{color};font-size:1.15rem;margin-bottom:4px">{self._escape(agent_auth_status)}</div>
      <div class="exec-label">Agent Auth Verification</div>
      <div style="font-size:.75rem;color:#718096;margin-top:6px">{subtext}</div>
    </div>"""

        # リスクスコア (CVSS重み付き平均)
        cvss_scores = [getattr(f, "cvss_score", 0.0) for f in confirmed_findings]
        avg_cvss = (sum(cvss_scores) / len(cvss_scores)) if cvss_scores else 0.0

        # コンプライアンス違反タイプ集計
        top10_violations: dict[str, int] = {}
        pci_violations: dict[str, int] = {}
        for f in confirmed_findings:
            refs = getattr(f, "compliance_refs", None) or {}
            if callable(getattr(refs, "get", None)):
                for ref in refs.get("owasp_top10", []):
                    top10_violations[ref] = top10_violations.get(ref, 0) + 1
                for ref in refs.get("pci_dss", []):
                    pci_violations[ref] = pci_violations.get(ref, 0) + 1

        top10_html = "".join(
            f'<li>{self._escape(k)}: <b>{t("report.exec.count_suffix", count=v)}</b></li>'
            for k, v in sorted(top10_violations.items(), key=lambda x: -x[1])[:5]
        ) or f"<li>{t('report.exec.no_violation')}</li>"

        pci_html = "".join(
            f'<li>{self._escape(k)}: <b>{t("report.exec.count_suffix", count=v)}</b></li>'
            for k, v in sorted(pci_violations.items(), key=lambda x: -x[1])[:5]
        ) or f"<li>{t('report.exec.no_violation')}</li>"

        # 差分サマリー
        diff_html = ""
        if diff_result:
            diff_html = f"""
            <div class="exec-card" style="border-left:4px solid #4299e1">
                <div class="exec-label">{t('report.exec.diff_heading')}</div>
                <div style="font-size:0.9rem;margin-top:8px">
                    {t('report.exec.diff_body', new=len(diff_result.new_findings), fixed=len(diff_result.fixed_findings), persistent=len(diff_result.persistent_findings))}
                </div>
            </div>"""

        # 推奨事項 (重要度別)
        recs = []
        if counts.get("critical", 0) > 0:
            recs.append(t("report.exec.rec.critical"))
        if counts.get("high", 0) > 0:
            recs.append(t("report.exec.rec.high"))
        if "security_headers" in checks:
            recs.append(t("report.exec.rec.headers"))
        recs.append(t("report.exec.rec.pentest"))
        rec_html = "".join(f"<li>{self._escape(r)}</li>" for r in recs)
        observability_html = self._build_observability_html(observability or {}, len(findings))
        coverage_html = self._build_coverage_html(coverage or {})

        return f"""<!DOCTYPE html>
<html lang="{self.lang}"><head><meta charset="UTF-8">
<title>Executive Report — {self._escape(target)}</title>
<!-- self-contained（オフライン前提）: 外部フォントは読み込まない。 -->
<style>
body{{font-family:"Inter",system-ui,sans-serif;background:#161826;color:#292b31;margin:0;padding:26px 14px;-webkit-font-smoothing:antialiased}}
.hdr{{max-width:1000px;margin:0 auto;background:#fff;border-radius:10px 10px 0 0;padding:38px 44px 22px;border-bottom:1px solid #e4e7f5;box-shadow:0 24px 60px rgba(0,0,0,.35);display:flex;flex-direction:column;gap:6px}}
.hdr h1{{font-size:1.7rem;font-weight:500;color:#292b31;line-height:1.15}} .hdr .sub{{order:-1;color:#5d5294;font-size:.7rem;letter-spacing:.16em;text-transform:uppercase}}
.container{{max-width:1000px;margin:0 auto;background:#fff;border-radius:0 0 10px 10px;padding:28px 44px 38px;box-shadow:0 24px 60px rgba(0,0,0,.35)}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:24px}}
.exec-card{{background:#f3f5fe;border:1px solid #e4e7f5;border-radius:8px;padding:16px}}
.exec-count{{font-size:2.1rem;font-weight:500}} .exec-label{{font-size:.72rem;color:#595d6c;text-transform:uppercase;letter-spacing:.05em}}
.critical{{color:#a3234a}} .high{{color:#8f4d15}} .medium{{color:#6f5c11}} .low{{color:#2b6076}}
.section{{background:transparent;border-radius:0;padding:0;margin-bottom:26px;box-shadow:none}}
.section h2{{font-size:1.1rem;font-weight:500;margin-bottom:14px;border-bottom:1px solid #e4e7f5;padding-bottom:8px;color:#292b31}}
ul li{{margin:4px 0;font-size:.9rem}} .footer{{text-align:center;color:#75798c;font-size:.75rem;padding:22px}}
</style></head><body>
<div class="hdr">
  <h1>Executive Security Report</h1>
  <div class="sub">{self._escape(target)} &nbsp;|&nbsp; {scan_date} &nbsp;|&nbsp; {self._t('report.exec.checks_count', count=len(checks))}</div>
</div>
<div class="container">
  <div class="grid">
    <div class="exec-card" style="border-left:4px solid #e53e3e">
      <div class="exec-count critical">{counts.get("critical",0)}</div>
      <div class="exec-label">Critical</div>
    </div>
    <div class="exec-card" style="border-left:4px solid #dd6b20">
      <div class="exec-count high">{counts.get("high",0)}</div>
      <div class="exec-label">High</div>
    </div>
    <div class="exec-card" style="border-left:4px solid #d69e2e">
      <div class="exec-count medium">{counts.get("medium",0)}</div>
      <div class="exec-label">Medium</div>
    </div>
    <div class="exec-card" style="border-left:4px solid #38a169">
      <div class="exec-count low">{counts.get("low",0)}</div>
      <div class="exec-label">Low</div>
    </div>
    <div class="exec-card">
      <div class="exec-count" style="color:#4299e1">{total}</div>
      <div class="exec-label">{self._t('report.summary.confirmed')}</div>
    </div>
    <div class="exec-card">
      <div class="exec-count" style="color:#d97706">{hypothesis_total}</div>
      <div class="exec-label">{self._t('report.summary.hypothesis')}</div>
    </div>
    <div class="exec-card">
      <div class="exec-count" style="color:#805ad5">{avg_cvss:.1f}</div>
      <div class="exec-label">Avg CVSS Score</div>
    </div>
    {agent_summary_html}{agent_auth_html}
    {diff_html}
  </div>
  <div class="section">
    <h2>{self._t('report.exec.owasp_heading')}</h2>
    <ul>{top10_html}</ul>
  </div>
  <div class="section">
    <h2>{self._t('report.exec.pci_heading')}</h2>
    <ul>{pci_html}</ul>
  </div>
  <div class="section">
    <h2>{self._t('report.exec.recommendations')}</h2>
    <ul>{rec_html}</ul>
  </div>
  {observability_html}
  {coverage_html}
  <div class="section">
    <h2>{self._t('report.exec.scope_heading')}</h2>
    <p style="font-size:.9rem">{self._t('report.exec.scope_body', pages=len(visited_urls), checks=', '.join(checks))}</p>
  </div>
</div>
<div class="footer">WScan Security Report &mdash; Executive Summary</div>
</body></html>"""

    # =========================================================================
    # F: Developer Report
    # =========================================================================

    def _build_developer_html(
        self, target, findings, visited_urls, checks,
        attack_plans, ctf_flags, page_graph, diff_result=None, scan_matrix=None,
        observability=None, coverage=None,
    ) -> str:
        """開発者向け: チェックリスト形式・修正コード例・重要度別ソート。"""
        scan_date = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        confirmed_total = sum(1 for f in findings if f.verified)
        hypothesis_total = len(findings) - confirmed_total

        items_html = ""
        for i, f in enumerate(findings):
            color = SEVERITY_COLORS.get(f.severity, "#718096")
            is_agent = getattr(f, "source", "scanner") == "agent"
            source_class = " finding-item-agent" if is_agent else ""
            source_badges = self._agent_badges_html(f) + self._verification_badges_html(f)
            ai_fix = getattr(f, "ai_fix", "") or ""
            if ai_fix and not getattr(f, "ai_fix_is_ai", False) and self.lang == "en":
                from .remediation import _get_static
                ai_fix = _get_static(f.check_type, lang=self.lang)
            ai_fix_html = ""
            if ai_fix:
                safe_fix = self._escape(ai_fix).replace("\n", "<br>")
                ai_fix_html = f'<div class="fix-box"><b>{self._t("report.dev.fix_label")}</b><br>{safe_fix}</div>'

            compliance_refs = getattr(f, "compliance_refs", None) or {}
            refs_parts = []
            if compliance_refs.get("owasp_top10"):
                refs_parts.append(", ".join(compliance_refs["owasp_top10"]))
            if compliance_refs.get("pci_dss"):
                refs_parts.append(", ".join(compliance_refs["pci_dss"][:2]))
            refs_html = f'<div class="refs">{self._escape(" / ".join(refs_parts))}</div>' if refs_parts else ""

            conf = getattr(f, "confidence", "tentative")
            diff_status = getattr(f, "_diff_status", "") or f.__dict__.get("_diff_status", "")
            status_badge = ""
            if diff_status == "new":
                status_badge = '<span class="new-badge">NEW</span>'
            elif diff_status == "fixed":
                status_badge = '<span class="fixed-badge">FIXED</span>'

            items_html += f"""
            <div class="finding-item{source_class}" style="border-left:4px solid {color}">
                <div class="fi-header">
                    <input type="checkbox" class="fi-check" id="fix-{i}">
                    <label for="fix-{i}">
                        <span class="sev-tag" style="background:{color}">{f.severity.upper()}</span>
                        <b>{self._escape(f.check_type.upper())}</b>
                        {source_badges}
                        {status_badge}
                        — <code>{self._escape(f.field_name)}</code>
                    </label>
                    <span class="conf-tag">{self._t('report.dev.confidence', confidence=self._escape(conf))}</span>
                </div>
                <div class="fi-body">
                    <div class="fi-url">{self._escape(f.url)}</div>
                    <div class="fi-evidence">{self._escape(f.evidence)}</div>
                    <code class="fi-payload">{self._escape(f.payload)}</code>
                    {refs_html}
                    {ai_fix_html}
                </div>
            </div>"""

        diff_summary = ""
        if diff_result:
            diff_summary = f"""
            <div class="diff-bar">
                {self._t('report.dev.diff_bar', new=len(diff_result.new_findings), fixed=len(diff_result.fixed_findings), persistent=len(diff_result.persistent_findings))}
            </div>"""
        observability_html = self._build_observability_html(observability or {}, len(findings))
        coverage_html = self._build_coverage_html(coverage or {})

        return f"""<!DOCTYPE html>
<html lang="{self.lang}"><head><meta charset="UTF-8">
<title>Developer Report — {self._escape(target)}</title>
<!-- self-contained（オフライン前提）: 外部フォントは読み込まない。 -->
<style>
body{{font-family:"Inter",system-ui,sans-serif;background:#161826;color:#292b31;margin:0;padding:26px 14px;-webkit-font-smoothing:antialiased}}
.hdr{{max-width:960px;margin:0 auto;background:#fff;border-radius:10px 10px 0 0;padding:30px 40px 20px;border-bottom:1px solid #e4e7f5;box-shadow:0 24px 60px rgba(0,0,0,.35);display:flex;flex-direction:column;gap:6px}} .hdr h1{{font-size:1.5rem;font-weight:500;color:#292b31}}
.hdr .sub{{order:-1;color:#5d5294;font-size:.7rem;letter-spacing:.16em;text-transform:uppercase}}
.container{{max-width:960px;margin:0 auto;background:#fff;border-radius:0 0 10px 10px;padding:24px 40px 34px;box-shadow:0 24px 60px rgba(0,0,0,.35)}}
.finding-item{{border:1px solid #e4e7f5;border-radius:8px;margin-bottom:12px;overflow:hidden;background:#fff}}
.finding-item-agent{{border-color:#eccfaf}}
.finding-item-agent .fi-header{{background:#fdf6ee}}
.fi-header{{padding:11px 14px;display:flex;align-items:center;gap:9px;flex-wrap:wrap;background:#f3f5fe;border-bottom:1px solid #e4e7f5}}
.fi-header label{{display:flex;align-items:center;gap:8px;cursor:pointer;flex:1}}
.fi-body{{padding:12px 14px;display:none}}
.fi-check:checked ~ label + * + .fi-body, input:checked ~ .fi-body {{ display:block }}
.finding-item:has(.fi-check:checked) .fi-body{{display:block}}
.sev-tag{{color:#fff;padding:2px 8px;border-radius:5px;font-size:.72rem;font-weight:600}}
.conf-tag{{font-size:.75rem;color:#595d6c;margin-left:auto;font-family:"JetBrains Mono",monospace}}
.fi-url{{font-size:.82rem;color:#3f424d;font-family:"JetBrains Mono",monospace;word-break:break-all;margin-bottom:6px}}
.fi-evidence{{background:#f5f4ff;border:1px solid #d2cefd;border-radius:5px;padding:8px 10px;font-size:.85rem;margin-bottom:6px;color:#292b31}}
.fi-payload{{display:block;background:#12141f;color:#b5abfc;padding:8px 10px;border-radius:5px;font-size:.8rem;word-break:break-all;margin-bottom:6px;white-space:pre-wrap;font-family:"JetBrains Mono",monospace}}
.fix-box{{background:#f5f4ff;border:1px solid #d2cefd;border-radius:5px;padding:10px;font-size:.85rem;margin-top:6px;color:#292b31}}
.refs{{font-size:.75rem;color:#595d6c;margin-top:4px}}
.new-badge{{background:#e4e7f5;color:#2b6076;padding:2px 6px;border-radius:5px;font-size:.7rem;font-weight:600}}
.fixed-badge{{background:#e7e5fe;color:#5d5294;padding:2px 6px;border-radius:5px;font-size:.7rem;font-weight:600}}
.badge-agent{{background:#fbeee1;color:#8f4d15;padding:2px 8px;border-radius:5px;font-size:.72rem;font-weight:600}}
.badge-agent-verified{{background:#e4e7f5;color:#3f424d;padding:2px 8px;border-radius:5px;font-size:.72rem;font-weight:600}}
.badge-confirmed{{background:#e4e7f5;color:#3f424d;padding:2px 8px;border-radius:5px;font-size:.72rem;font-weight:600}}
.badge-unconfirmed{{background:#f7f1da;color:#6f5c11;padding:2px 8px;border-radius:5px;font-size:.72rem;font-weight:600}}
.badge-assumed{{background:#f7f1da;color:#6f5c11;padding:2px 8px;border-radius:5px;font-size:.72rem;font-weight:600}}
.diff-bar{{background:#f5f4ff;border:1px solid #d2cefd;border-radius:8px;padding:10px 16px;margin-bottom:16px;font-size:.9rem;color:#292b31}}
.footer{{text-align:center;color:#a0aec0;font-size:.75rem;padding:20px}}
</style></head><body>
<div class="hdr">
  <h1>Developer Security Checklist</h1>
  <div class="sub">{self._escape(target)} &nbsp;|&nbsp; {scan_date} &nbsp;|&nbsp; {self._t('report.dev.subtitle', confirmed=confirmed_total, hypothesis=hypothesis_total)}</div>
</div>
<div class="container">
  {diff_summary}
  {observability_html}
  {coverage_html}
  <p style="font-size:.85rem;color:#4a5568;margin-bottom:12px">{self._t('report.dev.intro')}</p>
  {items_html or ('<p style="color:#38a169;font-weight:600">' + self._t('report.dev.no_findings') + '</p>')}
</div>
<div class="footer">WScan Security Report &mdash; Developer Checklist</div>
<script>
document.querySelectorAll('.finding-item').forEach(function(item) {{
    item.querySelector('.fi-header').addEventListener('click', function(e) {{
        if (e.target.classList.contains('fi-check')) return;
        var body = item.querySelector('.fi-body');
        body.style.display = body.style.display === 'block' ? 'none' : 'block';
    }});
}});
</script>
</body></html>"""
