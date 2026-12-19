/**
 * knowledge-task-module.js — Read-only Knowledge View and Task View renderer
 * for the Vulix /app Crawl screen.
 *
 * INVARIANTS:
 * - Read-only snapshot rendering from /api/v1/scan/knowledge-view and
 *   /api/v1/scan/task-view (or /api/v1/scans/{id}/...). Never mutates server state
 *   and never triggers target network traffic.
 * - Provenance (observed / discovered / inferred / unknown) is always displayed
 *   separately from inspection status (untested / in_progress / tested / verified /
 *   unverified / blocked / error / unknown).
 * - All text rendered via textContent (never innerHTML).
 * - All evidence links use safe in-app hash routes (#/findings, #/traffic, #/crawl).
 */
(function (global) {
  'use strict';

  const ENTITY_KIND_LABELS = Object.freeze({
    page: 'Page',
    operation: 'Operation',
    endpoint: 'Endpoint',
    test_surface_ref: 'TestSurfaceRef',
    auth_state: '認証状態',
    traffic: 'Traffic',
    evidence: 'Evidence',
    note: 'Note',
    alert: 'Alert',
    finding: 'Finding',
  });

  const PROVENANCE_LABELS = Object.freeze({
    observed: 'Observed (観測)',
    discovered: 'Discovered (発見)',
    inferred: 'Inferred (推論)',
    unknown: 'Unknown (不明)',
  });

  const INSPECTION_LABELS = Object.freeze({
    untested: '未検査 (Untested)',
    in_progress: '検査中 (In Progress)',
    tested: '検査済 (Tested)',
    verified: '確証済 (Verified)',
    unverified: '未確証 (Unverified)',
    blocked: 'ブロック (Blocked)',
    error: 'エラー (Error)',
    unknown: '不明 (Unknown)',
  });

  function safeText(value) {
    if (value === null || value === undefined) return '';
    return String(value);
  }

  function safeHashHref(href) {
    const str = safeText(href).trim();
    if (str.startsWith('#/')) return str;
    return '#/crawl';
  }

  function formatProvenance(provenance) {
    const key = safeText(provenance).trim().toLowerCase();
    const norm = Object.prototype.hasOwnProperty.call(PROVENANCE_LABELS, key) ? key : 'unknown';
    return {
      key: norm,
      label: PROVENANCE_LABELS[norm],
      className: `kt-badge kt-prov-${norm}`,
    };
  }

  function formatInspectionStatus(status) {
    const key = safeText(status).trim().toLowerCase();
    const norm = Object.prototype.hasOwnProperty.call(INSPECTION_LABELS, key) ? key : 'unknown';
    return {
      key: norm,
      label: INSPECTION_LABELS[norm],
      className: `kt-badge kt-insp-${norm}`,
    };
  }

  function buildKnowledgeLink(scanId, nodeId) {
    const params = [];
    if (scanId) params.push(`scan=${encodeURIComponent(scanId)}`);
    params.push('mode=knowledge');
    if (nodeId) params.push(`node=${encodeURIComponent(nodeId)}`);
    return `#/crawl?${params.join('&')}`;
  }

  function buildTaskLink(scanId, taskId) {
    const params = [];
    if (scanId) params.push(`scan=${encodeURIComponent(scanId)}`);
    params.push('mode=tasks');
    if (taskId) params.push(`task=${encodeURIComponent(taskId)}`);
    return `#/crawl?${params.join('&')}`;
  }

  function filterKnowledgeEntities(entities, filters) {
    const list = Array.isArray(entities) ? entities : [];
    const f = filters || {};
    const kind = safeText(f.kind || 'all').toLowerCase();
    const provenance = safeText(f.provenance || 'all').toLowerCase();
    const inspection = safeText(f.inspection || 'all').toLowerCase();
    const query = safeText(f.query || '').trim().toLowerCase();

    return list.filter((ent) => {
      if (!ent || typeof ent !== 'object') return false;
      if (kind !== 'all' && safeText(ent.kind).toLowerCase() !== kind) return false;
      if (provenance !== 'all' && safeText(ent.provenance).toLowerCase() !== provenance) return false;
      if (inspection !== 'all' && safeText(ent.inspection_status).toLowerCase() !== inspection) return false;
      if (query) {
        const hay = `${safeText(ent.id)} ${safeText(ent.label)} ${safeText(ent.url)} ${safeText(ent.kind)} ${safeText(ent.actor)}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });
  }

  function filterTaskItems(workItems, filters) {
    const list = Array.isArray(workItems) ? workItems : [];
    const f = filters || {};
    const status = safeText(f.status || 'all').toLowerCase();
    const worker = safeText(f.worker || 'all').toLowerCase();
    const query = safeText(f.query || '').trim().toLowerCase();

    return list.filter((item) => {
      if (!item || typeof item !== 'object') return false;
      if (status !== 'all' && safeText(item.status).toLowerCase() !== status) return false;
      if (worker !== 'all' && safeText(item.worker).toLowerCase() !== worker) return false;
      if (query) {
        const hay = `${safeText(item.work_id)} ${safeText(item.title)} ${safeText(item.target)} ${safeText(item.worker)} ${safeText(item.completion_reason)}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });
  }

  function extractEvidenceLinks(item) {
    const refs = item && Array.isArray(item.evidence_refs) ? item.evidence_refs : [];
    return refs
      .filter((r) => r && typeof r === 'object' && r.ref_id)
      .map((r) => ({
        kind: safeText(r.kind || 'evidence'),
        ref_id: safeText(r.ref_id),
        label: safeText(r.label || r.ref_id),
        api_path: safeText(r.api_path || ''),
        ui_link: safeHashHref(r.ui_link || '#/crawl'),
        ref_version: safeText(r.ref_version || ''),
      }));
  }

  function clearEl(el) {
    if (typeof el.replaceChildren === 'function') {
      el.replaceChildren();
    } else {
      while (el.firstChild) el.removeChild(el.firstChild);
    }
  }

  function renderContextBar(doc, context, completeness, schemaId, schemaVersion) {
    const bar = doc.createElement('div');
    bar.className = 'kt-context-bar';
    const ctx = context && typeof context === 'object' ? context : {};

    const items = [
      ['階層', ctx.hierarchy || `${ctx.project_id || 'default'} > ${ctx.assessment_id || 'default'} > ${ctx.scan_id || 'active'}`],
      ['Actor', ctx.actor || '—'],
      ['Correlation', ctx.correlation_id || '—'],
      ['完全性', completeness || 'unknown'],
      ['Schema', `${schemaId || ''} v${schemaVersion || 1}`],
    ];
    items.forEach(([label, val]) => {
      const chip = doc.createElement('span');
      chip.className = 'kt-ctx-chip';
      const strong = doc.createElement('strong');
      strong.textContent = `${label}: `;
      const span = doc.createElement('span');
      span.textContent = safeText(val);
      chip.appendChild(strong);
      chip.appendChild(span);
      bar.appendChild(chip);
    });
    return bar;
  }

  function renderKnowledgeView(container, data, options) {
    const opts = options || {};
    const doc = opts.document || (typeof document !== 'undefined' ? document : null);
    if (!doc || !container) return;
    clearEl(container);

    const view = data && typeof data === 'object' ? data : {};
    const entities = Array.isArray(view.entities) ? view.entities : [];
    const edges = Array.isArray(view.edges) ? view.edges : [];
    const scanId = (view.context && view.context.scan_id) || opts.scanId || '';

    const root = doc.createElement('div');
    root.className = 'kt-root kt-knowledge-root';
    root.dataset.view = 'knowledge';

    root.appendChild(renderContextBar(doc, view.context, view.completeness, view.schema_id, view.schema_version));

    // Filter row
    const filters = {
      kind: opts.kind || 'all',
      provenance: opts.provenance || 'all',
      inspection: opts.inspection || 'all',
      query: opts.query || '',
    };
    let selectedId = opts.selectedNodeId || (entities[0] ? entities[0].id : '');

    const filterRow = doc.createElement('div');
    filterRow.className = 'kt-filter-row';

    const kindSelect = doc.createElement('select');
    kindSelect.className = 'crawl-select';
    kindSelect.setAttribute('aria-label', 'Knowledge entity kind filter');
    const allKindOpt = doc.createElement('option');
    allKindOpt.value = 'all';
    allKindOpt.textContent = 'すべてのエンティティ種別';
    kindSelect.appendChild(allKindOpt);
    Object.keys(ENTITY_KIND_LABELS).forEach((k) => {
      const opt = doc.createElement('option');
      opt.value = k;
      opt.textContent = ENTITY_KIND_LABELS[k];
      if (filters.kind === k) opt.selected = true;
      kindSelect.appendChild(opt);
    });

    const provSelect = doc.createElement('select');
    provSelect.className = 'crawl-select';
    provSelect.setAttribute('aria-label', 'Knowledge provenance filter');
    const allProvOpt = doc.createElement('option');
    allProvOpt.value = 'all';
    allProvOpt.textContent = 'すべての出自 (Provenance)';
    provSelect.appendChild(allProvOpt);
    Object.keys(PROVENANCE_LABELS).forEach((p) => {
      const opt = doc.createElement('option');
      opt.value = p;
      opt.textContent = PROVENANCE_LABELS[p];
      if (filters.provenance === p) opt.selected = true;
      provSelect.appendChild(opt);
    });

    const inspSelect = doc.createElement('select');
    inspSelect.className = 'crawl-select';
    inspSelect.setAttribute('aria-label', 'Knowledge inspection status filter');
    const allInspOpt = doc.createElement('option');
    allInspOpt.value = 'all';
    allInspOpt.textContent = 'すべての検査状況';
    inspSelect.appendChild(allInspOpt);
    Object.keys(INSPECTION_LABELS).forEach((s) => {
      const opt = doc.createElement('option');
      opt.value = s;
      opt.textContent = INSPECTION_LABELS[s];
      if (filters.inspection === s) opt.selected = true;
      inspSelect.appendChild(opt);
    });

    const countSpan = doc.createElement('span');
    countSpan.className = 'kt-count-summary';
    countSpan.setAttribute('aria-live', 'polite');

    filterRow.appendChild(kindSelect);
    filterRow.appendChild(provSelect);
    filterRow.appendChild(inspSelect);
    filterRow.appendChild(countSpan);
    root.appendChild(filterRow);

    const split = doc.createElement('div');
    split.className = 'kt-split-view';
    const listPane = doc.createElement('div');
    listPane.className = 'kt-list-pane';
    const detailPane = doc.createElement('div');
    detailPane.className = 'kt-detail-pane';
    split.appendChild(listPane);
    split.appendChild(detailPane);
    root.appendChild(split);
    container.appendChild(root);

    function renderDetail(ent) {
      clearEl(detailPane);
      if (!ent) {
        const empty = doc.createElement('p');
        empty.className = 'kt-empty';
        empty.textContent = 'エンティティを選択すると出自・検査状況・証跡参照を表示します。';
        detailPane.appendChild(empty);
        return;
      }

      const h3 = doc.createElement('h3');
      h3.className = 'kt-detail-title';
      h3.textContent = `${ENTITY_KIND_LABELS[ent.kind] || ent.kind}: ${safeText(ent.label)}`;
      detailPane.appendChild(h3);

      const badges = doc.createElement('div');
      badges.className = 'kt-badges-row';
      const pInfo = formatProvenance(ent.provenance);
      const iInfo = formatInspectionStatus(ent.inspection_status);
      const pBadge = doc.createElement('span');
      pBadge.className = pInfo.className;
      pBadge.dataset.provenance = pInfo.key;
      pBadge.textContent = `出自: ${pInfo.label}`;
      const iBadge = doc.createElement('span');
      iBadge.className = iInfo.className;
      iBadge.dataset.inspectionStatus = iInfo.key;
      iBadge.textContent = `検査状況: ${iInfo.label}`;
      badges.appendChild(pBadge);
      badges.appendChild(iBadge);
      detailPane.appendChild(badges);

      const metaTable = doc.createElement('table');
      metaTable.className = 'ui-table kt-meta-table';
      const metaRows = [
        ['安定 ID', ent.id],
        ['URL', ent.url || '—'],
        ['Actor', ent.actor || '—'],
        ['Correlation ID', ent.correlation_id || '—'],
        ['参照バージョン', ent.ref_version || '—'],
      ];
      metaRows.forEach(([k, v]) => {
        const tr = doc.createElement('tr');
        const th = doc.createElement('th');
        th.textContent = k;
        const td = doc.createElement('td');
        td.textContent = safeText(v);
        tr.appendChild(th);
        tr.appendChild(td);
        metaTable.appendChild(tr);
      });
      detailPane.appendChild(metaTable);

      // Evidence links (reachable in UI & API)
      const evHeading = doc.createElement('h4');
      evHeading.className = 'kt-subheading';
      evHeading.textContent = '証跡参照 (Evidence / Traffic / Findings)';
      detailPane.appendChild(evHeading);

      const links = extractEvidenceLinks(ent);
      if (links.length === 0) {
        const none = doc.createElement('p');
        none.className = 'kt-empty';
        none.textContent = '証跡参照なし';
        detailPane.appendChild(none);
      } else {
        const linkList = doc.createElement('div');
        linkList.className = 'kt-link-list';
        links.forEach((lk) => {
          const a = doc.createElement('a');
          a.className = 'history-btn kt-evidence-link';
          a.href = lk.ui_link;
          a.dataset.evidenceKind = lk.kind;
          a.dataset.apiPath = lk.api_path;
          a.textContent = `[${lk.kind}] ${lk.label}`;
          if (typeof opts.onNavigate === 'function') {
            a.addEventListener('click', () => opts.onNavigate(lk.ui_link));
          }
          linkList.appendChild(a);
        });
        detailPane.appendChild(linkList);
      }

      // Related edges
      const relEdges = edges.filter((e) => e && (e.source === ent.id || e.target === ent.id));
      if (relEdges.length > 0) {
        const edgeHeading = doc.createElement('h4');
        edgeHeading.className = 'kt-subheading';
        edgeHeading.textContent = `関連グラフ (${relEdges.length})`;
        detailPane.appendChild(edgeHeading);
        const ul = doc.createElement('ul');
        ul.className = 'kt-edge-list';
        relEdges.slice(0, 30).forEach((edge) => {
          const li = doc.createElement('li');
          const otherId = edge.source === ent.id ? edge.target : edge.source;
          const dir = edge.source === ent.id ? '→' : '←';
          li.textContent = `${dir} ${edge.kind} : ${otherId} (${edge.provenance})`;
          ul.appendChild(li);
        });
        detailPane.appendChild(ul);
      }
    }

    function renderList() {
      clearEl(listPane);
      const filtered = filterKnowledgeEntities(entities, filters);
      countSpan.textContent = `${filtered.length} / ${entities.length} 件`;

      if (filtered.length === 0) {
        const empty = doc.createElement('p');
        empty.className = 'kt-empty';
        empty.textContent = '条件に一致する知識エンティティはありません。';
        listPane.appendChild(empty);
        renderDetail(null);
        return;
      }

      const table = doc.createElement('table');
      table.className = 'ui-table kt-table';
      const thead = doc.createElement('thead');
      const htr = doc.createElement('tr');
      ['種別', 'ラベル / ID', '出自 (Provenance)', '検査状況', '証跡'].forEach((t) => {
        const th = doc.createElement('th');
        th.textContent = t;
        htr.appendChild(th);
      });
      thead.appendChild(htr);
      table.appendChild(thead);

      const tbody = doc.createElement('tbody');
      let selectedEntity = null;
      const rowElements = [];
      filtered.forEach((ent) => {
        if (ent.id === selectedId) selectedEntity = ent;
        const tr = doc.createElement('tr');
        const isSelected = ent.id === selectedId;
        tr.className = isSelected ? 'kt-row active' : 'kt-row';
        tr.tabIndex = 0;
        tr.dataset.entityId = ent.id;
        tr.setAttribute('aria-selected', String(isSelected));

        const tdKind = doc.createElement('td');
        tdKind.textContent = ENTITY_KIND_LABELS[ent.kind] || ent.kind;

        const tdLabel = doc.createElement('td');
        const labelDiv = doc.createElement('div');
        labelDiv.textContent = safeText(ent.label);
        const idDiv = doc.createElement('div');
        idDiv.className = 'kt-id-sub';
        idDiv.textContent = safeText(ent.id);
        tdLabel.appendChild(labelDiv);
        tdLabel.appendChild(idDiv);

        const tdProv = doc.createElement('td');
        const pInfo = formatProvenance(ent.provenance);
        const pSpan = doc.createElement('span');
        pSpan.className = pInfo.className;
        pSpan.textContent = pInfo.label;
        tdProv.appendChild(pSpan);

        const tdInsp = doc.createElement('td');
        const iInfo = formatInspectionStatus(ent.inspection_status);
        const iSpan = doc.createElement('span');
        iSpan.className = iInfo.className;
        iSpan.textContent = iInfo.label;
        tdInsp.appendChild(iSpan);

        const tdEv = doc.createElement('td');
        tdEv.textContent = String((ent.evidence_refs || []).length);

        tr.append(tdKind, tdLabel, tdProv, tdInsp, tdEv);
        const onSelect = () => {
          selectedId = ent.id;
          rowElements.forEach((row) => {
            const active = row.dataset.entityId === selectedId;
            row.classList.toggle('active', active);
            row.setAttribute('aria-selected', String(active));
          });
          renderDetail(ent);
        };
        tr.addEventListener('click', onSelect);
        tr.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            onSelect();
          }
        });
        rowElements.push(tr);
        tbody.appendChild(tr);
      });
      if (!selectedEntity && filtered.length > 0 && rowElements.length > 0) {
        selectedEntity = filtered[0];
        selectedId = selectedEntity.id;
        rowElements[0].classList.add('active');
        rowElements[0].setAttribute('aria-selected', 'true');
      }
      table.appendChild(tbody);
      listPane.appendChild(table);
      renderDetail(selectedEntity);
    }

    kindSelect.addEventListener('change', () => { filters.kind = kindSelect.value; renderList(); });
    provSelect.addEventListener('change', () => { filters.provenance = provSelect.value; renderList(); });
    inspSelect.addEventListener('change', () => { filters.inspection = inspSelect.value; renderList(); });
    renderList();
  }

  function renderTaskView(container, data, options) {
    const opts = options || {};
    const doc = opts.document || (typeof document !== 'undefined' ? document : null);
    if (!doc || !container) return;
    clearEl(container);

    const view = data && typeof data === 'object' ? data : {};
    const goals = Array.isArray(view.goals) ? view.goals : [];
    const allWorkItems = Array.isArray(view.work_items) ? view.work_items : [];
    const workItems = opts.query ? filterTaskItems(allWorkItems, { query: opts.query }) : allWorkItems;
    const selectedTaskId = opts.selectedTaskId || '';
    const missing = Array.isArray(view.missing_observations) ? view.missing_observations : [];
    const completion = view.completion_summary && typeof view.completion_summary === 'object' ? view.completion_summary : {};
    const scanId = (view.context && view.context.scan_id) || opts.scanId || '';

    const root = doc.createElement('div');
    root.className = 'kt-root kt-task-root';
    root.dataset.view = 'tasks';

    root.appendChild(renderContextBar(doc, view.context, view.completeness, view.schema_id, view.schema_version));

    // Goals & Completion Summary
    const topGrid = doc.createElement('div');
    topGrid.className = 'kt-summary-grid';

    const goalsCard = doc.createElement('section');
    goalsCard.className = 'kt-card';
    const gTitle = doc.createElement('h3');
    gTitle.textContent = `探索目的 (Goals: ${goals.length})`;
    goalsCard.appendChild(gTitle);
    if (goals.length === 0) {
      const p = doc.createElement('p');
      p.className = 'kt-empty';
      p.textContent = '探索目的の記録がありません。';
      goalsCard.appendChild(p);
    } else {
      goals.forEach((g) => {
        const div = doc.createElement('div');
        div.className = 'kt-goal-item';
        div.textContent = `${safeText(g.title)} [${safeText(g.status)}]`;
        goalsCard.appendChild(div);
      });
    }

    const compCard = doc.createElement('section');
    compCard.className = 'kt-card';
    const cTitle = doc.createElement('h3');
    cTitle.textContent = '完了・再開状況';
    compCard.appendChild(cTitle);
    const cText = doc.createElement('p');
    cText.textContent = `状態: ${safeText(completion.status || 'unknown')} / 完了理由: ${safeText(completion.stop_reason || '—')} / 再開: ${completion.resumed ? 'あり' : 'なし'} (gen ${completion.checkpoint_generation || 0})`;
    compCard.appendChild(cText);

    topGrid.appendChild(goalsCard);
    topGrid.appendChild(compCard);
    root.appendChild(topGrid);

    // WorkItems Table
    const workSection = doc.createElement('section');
    workSection.className = 'kt-card';
    const wTitle = doc.createElement('h3');
    wTitle.textContent = `探索タスク (WorkItems: ${workItems.length})`;
    workSection.appendChild(wTitle);

    if (workItems.length === 0) {
      const empty = doc.createElement('p');
      empty.className = 'kt-empty';
      empty.textContent = '記録された WorkItem はありません。';
      workSection.appendChild(empty);
    } else {
      const table = doc.createElement('table');
      table.className = 'ui-table kt-table';
      const thead = doc.createElement('thead');
      const htr = doc.createElement('tr');
      ['WorkItem', 'Worker', '状態', '依存', '完了理由', 'Knowledge 参照', '証跡参照'].forEach((h) => {
        const th = doc.createElement('th');
        th.textContent = h;
        htr.appendChild(th);
      });
      thead.appendChild(htr);
      table.appendChild(thead);

      const tbody = doc.createElement('tbody');
      workItems.forEach((wi) => {
        const tr = doc.createElement('tr');
        const isSelected = Boolean(selectedTaskId && wi.work_id === selectedTaskId);
        tr.className = isSelected ? 'kt-row active' : 'kt-row';
        tr.dataset.workId = safeText(wi.work_id);
        tr.setAttribute('aria-selected', String(isSelected));

        const tdTitle = doc.createElement('td');
        const tMain = doc.createElement('div');
        tMain.textContent = safeText(wi.title);
        const tId = doc.createElement('div');
        tId.className = 'kt-id-sub';
        tId.textContent = safeText(wi.work_id);
        tdTitle.append(tMain, tId);

        const tdWorker = doc.createElement('td');
        tdWorker.textContent = safeText(wi.worker);

        const tdStatus = doc.createElement('td');
        tdStatus.textContent = safeText(wi.status);

        const tdDeps = doc.createElement('td');
        const deps = Array.isArray(wi.dependencies) ? wi.dependencies : [];
        tdDeps.textContent = deps.length > 0 ? deps.join(', ') : '—';

        const tdReason = doc.createElement('td');
        tdReason.textContent = safeText(wi.completion_reason || '—');

        const tdKRefs = doc.createElement('td');
        const kRefs = Array.isArray(wi.knowledge_refs) ? wi.knowledge_refs : [];
        if (kRefs.length === 0) {
          tdKRefs.textContent = '—';
        } else {
          kRefs.slice(0, 4).forEach((kid) => {
            const a = doc.createElement('a');
            a.className = 'kt-inline-link';
            a.href = buildKnowledgeLink(scanId, kid);
            a.dataset.knowledgeRef = kid;
            a.textContent = kid;
            if (typeof opts.onSelectKnowledgeNode === 'function') {
              a.addEventListener('click', (e) => {
                e.preventDefault();
                opts.onSelectKnowledgeNode(kid);
              });
            }
            tdKRefs.appendChild(a);
          });
        }

        const tdEvRefs = doc.createElement('td');
        const evLinks = extractEvidenceLinks(wi);
        if (evLinks.length === 0) {
          tdEvRefs.textContent = '—';
        } else {
          evLinks.slice(0, 3).forEach((lk) => {
            const a = doc.createElement('a');
            a.className = 'kt-inline-link';
            a.href = lk.ui_link;
            a.dataset.evidenceKind = lk.kind;
            a.textContent = `[${lk.kind}] ${lk.label}`;
            tdEvRefs.appendChild(a);
          });
        }

        tr.append(tdTitle, tdWorker, tdStatus, tdDeps, tdReason, tdKRefs, tdEvRefs);
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      workSection.appendChild(table);
    }
    root.appendChild(workSection);

    // Missing Observations Section
    const missSection = doc.createElement('section');
    missSection.className = 'kt-card';
    const mTitle = doc.createElement('h3');
    mTitle.textContent = `欠落観測 (Missing Observations: ${missing.length})`;
    missSection.appendChild(mTitle);
    if (missing.length === 0) {
      const p = doc.createElement('p');
      p.className = 'kt-empty';
      p.textContent = '記録された欠落観測はありません。';
      missSection.appendChild(p);
    } else {
      const ul = doc.createElement('ul');
      ul.className = 'kt-missing-list';
      missing.forEach((m) => {
        const li = doc.createElement('li');
        li.textContent = `[${safeText(m.kind)}] ${safeText(m.target || '—')} — ${safeText(m.reason)} (${safeText(m.source)})`;
        ul.appendChild(li);
      });
      missSection.appendChild(ul);
    }
    root.appendChild(missSection);

    container.appendChild(root);
  }

  const exported = Object.freeze({
    ENTITY_KIND_LABELS,
    PROVENANCE_LABELS,
    INSPECTION_LABELS,
    formatProvenance,
    formatInspectionStatus,
    buildKnowledgeLink,
    buildTaskLink,
    filterKnowledgeEntities,
    filterTaskItems,
    extractEvidenceLinks,
    renderKnowledgeView,
    renderTaskView,
  });

  global.VulixKnowledgeTaskView = exported;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exported;
  }
})(typeof window !== 'undefined' ? window : globalThis);
